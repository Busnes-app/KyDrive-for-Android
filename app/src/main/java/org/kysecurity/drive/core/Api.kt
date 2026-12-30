package org.kysecurity.drive.core

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URLEncoder
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection

/**
 * A non-2xx answer from [path]. [code] is the server's `error` text, never shown verbatim to the
 * user, and [reason] its `code`. [wipe] is null unless the answer carried it as a boolean.
 * [limit] is the `reason` a refused upload (413) may name.
 */
class ApiError(val status: Int, val code: String, val wipe: Boolean?, val path: String, val reason: String, val limit: String = "") : IOException("KyDrive answered $status") {
    /** The server says this device was revoked. One such answer deletes nothing: see [judge]. */
    val revoked: Boolean get() = status == 401 && code == "device_revoked" && wipe != null

    /** The request's date is too far from the server's clock. It says nothing about the link. */
    val clockOff: Boolean get() = status == 401 && code == "device_clock"

    /** Only the sign-in is over: the link stands, and the person signs in once more. */
    val signInAgain: Boolean get() = status == 401 && code == "sign_in_again"

    /** The server lost a file's contents. Unlike other trouble there, waiting brings nothing back. */
    val contentMissing: Boolean get() = status == 503 && reason == "content_missing"

    /** KyDrive's own answer that the person's organization is stopped for now. It ends nothing. */
    val inactive: Boolean get() = status == 403 && reason == "org_not_active"
}

/** The server answered with more than this app reads at once. It is no outage. */
class AnswerTooLarge : IOException("KyDrive's answer is too large")

/** An answer whatever its status, for the Go library. [retryAfter] is in seconds, 0 without the header. [error] is null for a success. */
class RawAnswer(val status: Int, val retryAfter: Int, val body: ByteArray, val error: ApiError?)

/** The token answer from `POST /api/devices/token`. */
class Linked(val token: String, val userId: String, val user: String)

/** The account a device token belongs to, from `GET /api/drive/device`. */
data class Account(val userId: String, val user: String)

/**
 * The KyDrive HTTP API. Blocking; call it off the main thread. [origin] comes from a parsed
 * [LinkUri], so it is a bare HTTPS origin. Redirects are refused rather than followed. With a
 * [key], every request the [token] makes is signed ([RequestSigning]).
 *
 * Every HTTPS connection requires [tls], which checks platform trust, the certificate floor
 * and then the leaf in [pins]. With no pin
 * yet, the leaf of the first 2xx answer is pinned (trust on first use). A wrong leaf triggers one
 * signed rollover ([TlsPins.accept]) and one retry; without the server's identity key it fails.
 */
class Api(
    private val origin: String,
    private val token: String? = null,
    private val key: DeviceKey? = null,
    private val pins: PinStore = MemoryPins(),
    private val tls: Tls? = null,
    private val now: () -> Long = { System.currentTimeMillis() / 1000 },
    /**
     * Sends a body once, without a copy that the platform could send again by itself. Only JVM tests
     * turn it off: desktop Java drops the text of a 401 to a streamed body, Android keeps it.
     */
    private val streamed: Boolean = true,
) {

    /** Redeems a scanned phone code, enrolling [key] when there is one. A used or expired code is a 400. */
    fun redeem(code: String, name: String): Linked {
        var form = "grant=qr&code=${enc(code)}&name=${enc(name)}&platform=android"
        key?.let { form += "&publicKey=" + enc(java.util.Base64.getEncoder().encodeToString(it.spki)) }
        val json = learning("POST", "/api/devices/token", "application/x-www-form-urlencoded", form.toByteArray())
        val token = json.optString("token")
        if (!token.startsWith("kyd_")) throw IOException("KyDrive returned no device token")
        return Linked(token, json.str("user_id"), json.str("user"))
    }

    fun account(): Account {
        val json = learning("GET", DEVICE)
        return Account(json.str("user_id"), json.str("user"))
    }

    /** Whether the server accepts this device right now. Only a well-formed account answer counts. */
    internal fun accepted(): Boolean = runCatching { account() }.isSuccess

    /**
     * Asks the routes that must confirm a revocation met on [asked]: what each read throws, or null
     * where the server accepts this device. A `200` counts only with the answer that route gives;
     * anything else throws too.
     */
    internal fun probe(asked: String): List<Throwable?> {
        val reads: List<() -> Any> = when {
            // Only these two tell a read-only link of its end however old its sign-in is, so both must say it.
            readOnly(token) -> listOf(DEVICE to { account() }, VAULT_ACCOUNT to { vaultAccount() }).filter { it.first != asked }.map { it.second }
            asked != DEVICE -> listOf { account() }
            else -> listOf { Drive(this, MemoryMarks()).workspaces() }
        }
        return reads.map { runCatching(it).exceptionOrNull() }
    }

    /** Revokes this device on the server. Already revoked counts as done. */
    fun unlink() {
        try {
            call("DELETE", "/api/devices/self")
        } catch (e: ApiError) {
            if (!e.revoked) throw e
        }
    }

    /** Exchanges a store-reviewer code at the compiled-in demo review helper, with no device credentials. */
    fun exchangeReviewCode(path: String, code: String, app: String): JSONObject {
        val payload = JSONObject().put("code", code).put("app", app).toString().toByteArray()
        val conn = send("POST", path, mapOf("Content-Type" to "application/json"), payload, 0, payload.size, pin = null, credentials = false)
        return conn.answer { if (it.isEmpty()) JSONObject() else parse(it) }
    }

    internal fun call(method: String, path: String, type: String? = null, body: ByteArray? = null): JSONObject =
        open(method, path, type?.let { mapOf("Content-Type" to it) }.orEmpty(), body).answer { if (it.isEmpty()) JSONObject() else parse(it) }

    internal fun call(method: String, path: String, json: JSONObject): JSONObject =
        call(method, path, "application/json", json.toString().toByteArray())

    /** A route that answers a JSON array. */
    internal fun array(method: String, path: String): JSONArray = open(method, path).answer { parseArray(it) }

    /** A small answer that others may be waiting for: all of it within [ms]. */
    internal fun <T> soon(path: String, ms: Long, read: (String) -> T): T = Deadline(ms).use { open("GET", path, deadline = it).answer(it::check, read) }

    /** One upload chunk: [len] bytes of [buf] from [off], at [range] ("bytes a-b/total"). */
    internal fun put(path: String, range: String, buf: ByteArray, off: Int, len: Int) {
        open("PUT", path, mapOf("Content-Type" to "application/octet-stream", "Content-Range" to range), buf, off, len).answer { }
    }

    /** One request whose answer is read whatever its status, up to [limit] bytes and for at most [ms]. */
    internal fun fetch(method: String, path: String, headers: Map<String, String>, body: ByteArray?, limit: Long, ms: Long = ANSWER_MS): RawAnswer = Deadline(ms).use { deadline ->
        val conn = open(method, path, headers, body, deadline = deadline)
        try {
            val status = conn.responseCode
            val bytes = (if (status >= 400) conn.errorStream else conn.inputStream)?.use { it.bytes(limit, ::AnswerTooLarge, deadline::check) } ?: ByteArray(0)
            val error = if (status in 200..299) null else error(status, conn.url.path, runCatching { parse(bytes.toString(Charsets.UTF_8)) }.getOrNull())
            RawAnswer(status, conn.getHeaderFieldInt("Retry-After", 0).coerceAtLeast(0), bytes, error)
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Opens [path] with [headers], signed when there is a key, sends [len] bytes of [body] from [off] and reads the
     * status. The caller closes [deadline] when it has read the answer.
     */
    internal fun open(method: String, path: String, headers: Map<String, String> = emptyMap(), body: ByteArray? = null, off: Int = 0, len: Int = body?.size ?: 0, deadline: Deadline? = null): HttpURLConnection {
        val pin = pins.current()
        val conn = try {
            send(method, path, headers, body, off, len, pin?.leaf, credentials = true, deadline)
        } catch (e: IOException) {
            if (pin == null || !e.isPinMismatch() || !roll(pin)) throw e
            // The one retry: a server flapping between leaves fails here instead of rolling again.
            send(method, path, headers, body, off, len, pins.current()?.leaf ?: throw e, credentials = true, deadline)
        }
        if (pin == null && conn.responseCode in 200..299) conn.leaf()?.let { pins.replace(null, TlsPin.first(it, now())) }
        return conn
    }

    /**
     * A JSON call whose answer may carry `identity_key`. It is learned once, over the pinned leaf,
     * and never replaced: whoever holds a leaf's key (the TLS proxy) must not gain later rollovers.
     */
    private fun learning(method: String, path: String, type: String? = null, body: ByteArray? = null): JSONObject {
        val conn = open(method, path, type?.let { mapOf("Content-Type" to it) }.orEmpty(), body)
        val leaf = conn.leaf()
        val json = conn.answer { if (it.isEmpty()) JSONObject() else parse(it) }
        val identity = TlsPins.identityKeyOrNull(json.optString("identity_key").ifEmpty { null }) ?: return json
        val stored = pins.current() ?: return json
        if (stored.leaf == leaf && stored.identityKey == null) pins.replace(stored, stored.copy(identityKey = identity))
        return json
    }

    /**
     * After [failed] met another leaf: one credential-free fetch of the signed pin over platform
     * trust and the certificate floor. True when the stored pin moved (here or by a concurrent call) and the request is
     * worth one retry. Serialized so one renewal costs one fetch, which has its own limit: others wait for it.
     */
    private fun roll(failed: TlsPin): Boolean = synchronized(ROLL) { Deadline(SOON_MS).use { rollLocked(failed, it) } }

    private fun rollLocked(failed: TlsPin, deadline: Deadline): Boolean {
        val stored = pins.current() ?: return false
        if (stored != failed) return stored.leaf != failed.leaf
        if (stored.identityKey == null) return false
        val conn = send("GET", "/api/devices/tls-pin", emptyMap(), null, 0, 0, null, credentials = false, deadline)
        val next = try {
            val observed = conn.leaf()
            if (conn.responseCode != 200 || observed == null) return false
            val statement = parse(conn.inputStream.use { it.readBounded(4096, check = deadline::check) })
            TlsPins.accept(stored, URI(origin).host.lowercase(), observed, statement, now())
        } finally {
            conn.disconnect()
        }
        // Compare-and-swap: an unlink or re-link during the fetch is never undone.
        return next != null && pins.replace(stored, next)
    }

    /** A connection pinned to [pin] (null: platform trust and strength floor). Without [credentials] it carries no token and no signature. */
    private fun send(method: String, path: String, headers: Map<String, String>, body: ByteArray?, off: Int, len: Int, pin: String?, credentials: Boolean, deadline: Deadline? = null): HttpURLConnection {
        deadline?.check()
        val url = URI(origin + path).toURL()
        val conn = url.openConnection() as HttpURLConnection
        deadline?.watch(conn)
        try {
            if (conn is HttpsURLConnection) {
                checkNotNull(tls) { "an HTTPS Api was built without a certificate floor" }.secure(conn, pin)
            }
            conn.requestMethod = method
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.connectTimeout = 15_000
            conn.readTimeout = 60_000
            conn.setRequestProperty("Accept", "application/json")
            if (credentials) token?.let { conn.setRequestProperty("Authorization", "Bearer $it") }
            if (path.startsWith("/api/vault")) conn.setRequestProperty("KyDrive-Vault-Format", "2") // KyDrive answers none of them without it
            headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
            if (credentials && token != null && key != null) {
                RequestSigning.headers(key, origin, method, url.file, headers, body ?: ByteArray(0), off, len).forEach { (k, v) -> conn.setRequestProperty(k, v) }
            }
            if (body != null) {
                conn.doOutput = true
                if (streamed) conn.setFixedLengthStreamingMode(len)
                conn.outputStream.use { it.write(body, off, len) }
            }
            conn.responseCode
            // One that was ended within its headers may still show the status it began with.
            deadline?.check()
            return conn
        } catch (e: IOException) {
            conn.disconnect()
            throw e
        }
    }

    /** Reads a 2xx body as text, asking [check] after every read, or throws [ApiError]; always disconnects. */
    internal fun <T> HttpURLConnection.answer(check: () -> Unit = {}, read: (String) -> T): T = try {
        val status = responseCode
        if (status !in 200..299) throw error(this, check)
        read(inputStream.use { it.bytes(MAX_JSON, ::AnswerTooLarge, check).toString(Charsets.UTF_8) })
    } finally {
        disconnect()
    }

    companion object {
        private const val MAX_JSON = 8L shl 20

        /** For an answer that is small however much the account holds. */
        internal const val SOON_MS = 60_000L

        /** As long as the Go library gives a whole check, so that this ends no answer it still waits for. */
        private const val ANSWER_MS = 15 * 60 * 1000L
        private const val DEVICE = "/api/drive/device"
        private val ROLL = Any()
        private fun HttpURLConnection.leaf(): String? =
            (this as? HttpsURLConnection)?.serverCertificates?.firstOrNull()?.let { TlsPins.of(it as X509Certificate) }

        fun enc(s: String): String = URLEncoder.encode(s, "UTF-8") // the Charset overload needs API 33

        /** The refusal [conn] brought. [check], asked after every read, throws when its body took too long: without its code it could mean anything. */
        internal fun error(conn: HttpURLConnection, check: () -> Unit = {}): ApiError {
            val json = conn.errorStream?.use { runCatching { parse(it.readBounded(4096, check = check)) }.getOrNull() }
            check()
            return error(conn.responseCode, conn.url.path, json)
        }

        private fun error(status: Int, path: String, json: JSONObject?) =
            ApiError(status, json?.optString("error").orEmpty(), json?.opt("wipe") as? Boolean, path, json?.opt("code") as? String ?: "", json?.opt("reason") as? String ?: "")

        internal fun parse(text: String): JSONObject = try {
            JSONObject(text)
        } catch (e: JSONException) {
            throw IOException("KyDrive sent malformed JSON", e)
        }

        internal fun parseArray(text: String): JSONArray = try {
            JSONArray(text)
        } catch (e: JSONException) {
            throw IOException("KyDrive sent malformed JSON", e)
        }

        private fun JSONObject.str(key: String): String =
            optString(key).ifEmpty { throw IOException("KyDrive's answer lacks $key") }

        private fun InputStream.readBounded(max: Int, tooLarge: () -> IOException = { IOException("KyDrive's answer is too large") }, check: () -> Unit = {}): String =
            bytes(max.toLong(), tooLarge, check).toString(Charsets.UTF_8)

        private fun InputStream.bytes(max: Long, tooLarge: () -> IOException, check: () -> Unit = {}): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (true) {
                val n = read(buf)
                check()
                if (n < 0) break
                out.write(buf, 0, n)
                if (out.size() > max) throw tooLarge()
            }
            return out.toByteArray()
        }
    }
}
