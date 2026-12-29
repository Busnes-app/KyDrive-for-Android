package org.kysecurity.drive.core

import org.json.JSONObject
import java.io.IOException
import java.util.Base64

/** Why a sign-in in the app did not finish. None of these deletes anything. */
enum class SignInProblem {
    /** The server doesn't offer sign-in in the app (yet). */
    UNAVAILABLE,

    /** The person stopped in the browser. */
    CANCELLED,

    /** The code or the page ran out, or the server could not verify the answer: start again. */
    EXPIRED,

    /** The person signed in with another account than the one this phone holds. */
    OTHER_ACCOUNT,

    /** The account has no free place for another phone. */
    TOO_MANY,

    /** Too many attempts for now. */
    BUSY,

    /** This account can't sign in here. */
    REFUSED,

    /** The account has no encryption key yet, or this browser sign-in brought none along. */
    NO_KEY,

    /** What the browser handed over isn't this account's enrolled key. The sign-in stops. */
    WRONG_KEY,

    /** This version of the app is not made for what the server now says. */
    UPDATE,

    /** Anything else. */
    FAILED,
}

/** A sign-in that stopped for [problem]. */
class SignInFailed(val problem: SignInProblem, cause: Throwable? = null) : IOException("the sign-in stopped: $problem", cause)

/** The answer that started a sign-in. */
class StartedSignIn(val authorizeUrl: String, val state: String)

/** What the phone sends for its code. [keyringKey] and [verifier] are the ones the sign-in started with. */
class SignInCode(val code: String, val state: String, val verifier: String, val keyringKey: String, val name: String)

/** The link a sign-in renews: its ID, and every key the server may hold for it, the likeliest first. */
class RenewedLink(val deviceId: String, val keys: List<DeviceKey>)

/** A finished exchange: the phone's new token, and whose it is. */
class NativeSession(val token: String, val userId: String, val user: String, val org: String, val deviceId: String)

/** What `GET /api/vault/account` says: whose sign-in this is, and whom the server trusts, to compare with [ServerTrust]. */
class VaultAccount(
    val userId: String,
    val org: String,
    val identityOrigin: String,
    val witnessKey: String,
    val seenWitnessKey: String,
    val deployment: String,
    val noticeKeys: List<String>,
)

private const val NATIVE = "/api/sso/kysignon/native"

/** A link that only reads and also needs a recent sign-in, by the token the server gives it. */
internal fun readOnly(token: String?): Boolean = token?.startsWith("kyd_ro.") == true

fun Api.startSignIn(keyringKey: String, challenge: String): StartedSignIn {
    val body = JSONObject().put("keyring_pk", keyringKey).put("code_challenge", challenge).put("code_challenge_method", "S256")
    val json = call("POST", "$NATIVE/start", body)
    return StartedSignIn(json.need("authorize_url"), json.need("state"))
}

/**
 * Exchanges [code] for a token bound to [next]. A renewal proves itself with whichever key the
 * server holds: when an earlier answer got lost, that is the key offered then. No such refusal
 * spends the code, so when none fits, the same code makes a new link.
 */
fun Api.exchange(origin: String, code: SignInCode, next: DeviceKey, renews: RenewedLink?, now: () -> Long = { System.currentTimeMillis() }): NativeSession {
    val path = "$NATIVE/exchange"
    fun post(deviceId: String?, key: DeviceKey?): NativeSession {
        val body = JSONObject().put("code", code.code).put("state", code.state).put("code_verifier", code.verifier).put("keyring_pk", code.keyringKey)
            .put("public_key", Base64.getEncoder().encodeToString(next.spki)).put("name", code.name).put("platform", "android")
            .apply { if (deviceId != null) put("device_id", deviceId) }.toString().toByteArray()
        val type = mapOf("Content-Type" to "application/json")
        val signed = key?.let { RequestSigning.headers(it, origin, "POST", path, type, body, 0, body.size, now()) }.orEmpty()
        val json = open("POST", path, type + signed, body).answer { Api.parse(it) }
        val token = json.need("token")
        if (!readOnly(token)) throw IOException("KyDrive returned no phone token")
        return NativeSession(token, json.need("user_id"), json.need("user"), json.need("org_id"), json.need("device_id"))
    }
    for (key in renews?.keys.orEmpty()) {
        try {
            return post(renews?.deviceId, key)
        } catch (e: ApiError) {
            if (e.status != 401 || e.code != "device_key") throw e
        }
    }
    return post(null, null)
}

/** The sign-in's binding, exactly as sent. The server gives it out once. */
fun Api.binding(): ByteArray = open("POST", "$NATIVE/binding", body = ByteArray(0)).answer { it.toByteArray() }

/** Only an account answer for this link counts; a sign-in that ran out throws. */
fun Api.vaultAccount(ms: Long = Api.SOON_MS): VaultAccount = soon(VAULT_ACCOUNT, ms) { Api.parse(it) }.let {
    VaultAccount(
        it.need("user_id"), it.need("org_id"), it.need("identity_origin"),
        it.optString("witness_key"), it.optString("seen_witness_key"), it.optString("deployment"), it.optJSONArray("notice_keys").strings(),
    )
}

/** The account's stored, encrypted recovery record, or null when it has none. */
fun Api.vaultRecovery(): ByteArray? = orNull { open("GET", "/api/vault-recovery").answer { it.toByteArray() } }

/**
 * The fingerprint of [userId]'s enrolled encryption key, or null when there is none: SHA-256 over the
 * key as the server writes it. The values need no escaping; any that did would match nothing.
 */
fun Api.vaultFingerprint(userId: String): String? = orNull {
    val key = call("GET", "/api/vault-keys/${Api.enc(userId)}")
    RequestSigning.sha256Hex("""{"recipient":"${key.need("recipient")}","signing":"${key.need("signing")}"}""".toByteArray())
}

private fun <T> orNull(read: () -> T): T? = try {
    read()
} catch (e: ApiError) {
    if (e.status == 404) null else throw e
}

/**
 * What a refused start or exchange means for the person, or null when the answer is about the link
 * or the connection and [judge] has to say. [starting]: the start route is missing, not a state.
 */
fun ApiError.signInProblem(starting: Boolean): SignInProblem? = when {
    revoked || clockOff || inactive || status >= 500 || status in 300..399 || status == 408 -> null
    status == 404 -> if (starting) SignInProblem.UNAVAILABLE else SignInProblem.EXPIRED
    status == 429 -> SignInProblem.BUSY
    reason == "different_account" -> SignInProblem.OTHER_ACCOUNT
    reason == "too_many_devices" -> SignInProblem.TOO_MANY
    status == 403 -> SignInProblem.REFUSED
    status == 400 || status == 401 -> if (starting) SignInProblem.FAILED else SignInProblem.EXPIRED
    else -> SignInProblem.FAILED
}

internal const val VAULT_ACCOUNT = "/api/vault/account"

private fun JSONObject.need(key: String): String = optString(key).ifEmpty { throw IOException("KyDrive's answer lacks $key") }
