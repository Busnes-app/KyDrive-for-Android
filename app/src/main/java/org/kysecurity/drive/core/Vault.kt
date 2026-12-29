package org.kysecurity.drive.core

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.io.RandomAccessFile
import java.util.Base64

/** Why an encrypted workspace can't be read, when it is about neither the link nor the connection. It deletes nothing. */
open class VaultError(message: String, cause: Throwable? = null) : IOException(message, cause)

/** This version of the app is not made for the keys the server now names. */
class OutdatedApp : VaultError("the server names other keys than this app has")

/** The account's encryption key isn't on this phone, or can't be read while the phone is locked. */
class NoVaultKey : VaultError("this phone has no readable vault identity")

/**
 * The keys this app trusts for one server, compiled in from `app/trust`. [ready] is false where none are
 * known yet: such a build opens no encrypted workspace.
 */
class ServerTrust(private val identityOrigin: String, json: String) {
    private val keys = if (json.isEmpty()) JSONObject() else JSONObject(json)
    private val witness = keys.optString("witness_key")
    private val seenWitness = keys.optString("seen_witness_key")
    private val deployment = keys.optString("deployment")
    private val notices = keys.optJSONArray("notice_keys").strings()

    val ready: Boolean get() = witness.isNotEmpty() && identityOrigin.isNotEmpty()

    /** Whether the server means the same keys. It never changes what the app trusts. */
    fun matches(a: VaultAccount): Boolean = ready && a.identityOrigin == identityOrigin && a.witnessKey == witness &&
        a.seenWitnessKey == seenWitness && a.deployment == deployment && a.noticeKeys.toSet() == notices.toSet()

    /** `Trust` of the Go library. */
    fun json(): ByteArray = JSONObject().put("identity_origin", identityOrigin).put("witness_key", witness).put("seen_witness_key", seenWitness)
        .put("deployment", deployment).put("notice_keys", JSONArray(notices)).put("no_seen_witness", seenWitness.isEmpty()).toString().toByteArray()
}

internal fun JSONArray?.strings(): List<String> = if (this == null) emptyList() else List(length()) { getString(it) }

/** What the server's list showed a workspace as. One served as the other is refused. */
enum class VaultKind(val id: String) { WORKSPACE("workspace"), PEOPLE("people") }

/** A restored copy the person is asked about: [id] agrees to it, [signer] accepted the loss of what came after [from], up to [lost]. */
data class Restart(val id: String, val signer: String, val from: Long, val lost: Long, val announced: Boolean)

/** A member whose key is not the one this phone knows. */
data class KeyChange(val user: String, val known: String, val now: String)

/**
 * What the Go library found in one check (`Outcome` in `pkg/vaultmobile`). [code] names it. Only a check that
 * comes with a workspace shows anything, whatever the code.
 */
class VaultOutcome(
    val code: String,
    /** Opened with less to compare than usual, and not confirmed by the person since. */
    val reduced: Boolean,
    val held: Boolean,
    /** Whose record space is used up: account, org, instance or nobody's. */
    val full: String,
    val restart: Restart?,
    val change: KeyChange?,
    private val wipe: Boolean,
) {
    /** The answer about the link behind this outcome. [judge] confirms it like any other before something is deleted. */
    private fun answer() = ApiError(401, code, if (code == "device_revoked") wipe else null, VAULT_ACCOUNT, "")

    /**
     * Throws when the outcome is about the phone's link instead of the workspace. The account's record can want
     * a new sign-in too, so for that KyDrive itself is asked: only its own answer pauses the whole app.
     */
    fun requireLink(api: Api): Unit = when (code) {
        "device_revoked", "device_wipe_pending", "device_clock" -> throw answer()
        "sign_in_again" -> {
            api.vaultAccount()
            Unit
        }
        else -> Unit
    }

    companion object {
        private val NO_NOTICE = "0".repeat(64)

        fun parse(data: ByteArray): VaultOutcome = parsed {
            val o = JSONObject(data.toString(Charsets.UTF_8))
            val restart = o.optJSONObject("acknowledge")?.let {
                val notice = it.optString("notice")
                Restart(o.getString("ack"), it.getString("signer"), it.getJSONObject("from").getLong("sequence"), it.getJSONObject("lost").getLong("sequence"), notice.isNotEmpty() && notice != NO_NOTICE)
            }
            val change = o.optJSONObject("change")?.let { KeyChange(it.getString("user"), it.getString("known"), it.getString("now")) }
            VaultOutcome(o.getString("code"), o.optBoolean("reduced"), o.optBoolean("held"), o.optString("full"), restart, change, o.optBoolean("wipe"))
        }
    }
}

/** A file or folder of a checked workspace. [size] is null for one without a version; [name] is null when it can't be read. */
data class VaultItem(val id: String, val folder: Boolean, val parent: String, val live: Boolean, val latest: Long, val size: Long?, val name: String?) {
    companion object {
        fun parse(data: ByteArray): List<VaultItem> = parsed {
            val list = JSONArray(data.toString(Charsets.UTF_8))
            List(list.length()) {
                val o = list.getJSONObject(it)
                VaultItem(
                    o.getString("id"), o.getString("kind") == "folder", o.optString("parent"), o.getString("state") == "live", o.optLong("latest"),
                    if (o.has("size")) o.getLong("size") else null, if (o.optBoolean("name_error")) null else o.getString("name"),
                )
            }
        }
    }
}

/** A stored version of a file, with its readable size. */
data class VaultVersion(val number: Long, val size: Long) {
    companion object {
        fun parse(data: ByteArray): List<VaultVersion> = parsed {
            val list = JSONArray(data.toString(Charsets.UTF_8))
            List(list.length()) { list.getJSONObject(it).let { v -> VaultVersion(v.getLong("number"), v.getLong("size")) } }
        }
    }
}

private fun <T> parsed(read: () -> T): T = try {
    read()
} catch (e: JSONException) {
    throw VaultError("the Go library's answer can't be read", e)
}

/** A checked file, readable at any position. What is stored of it is encrypted. */
interface PlainFile : Closeable {
    val size: Long

    /** Exactly [length] bytes at [offset], at most [PIECE]; the caller stays within [size]. */
    fun read(offset: Long, length: Int): ByteArray

    companion object {
        /** The most the Go library reads at once. */
        const val PIECE = 1 shl 20
    }
}

private const val FORMAT = "KyDrive-Vault-Format"
private val vaultHeaders = mapOf(FORMAT to "2")

/**
 * The vault the server names for the account's own workspace, or null when it names none. It is only the
 * server's word: `Vaults` compares it with the one this phone knows.
 */
internal fun Api.personalVault(ms: Long = Api.SOON_MS): String? {
    val all = soon("/api/drive/workspaces", ms) { Api.parseArray(it) }
    val own = (0 until all.length()).map(all::getJSONObject).firstOrNull { it.getString("kind") == "personal" }
    return if (own == null || own.isNull("vault")) null else own.getString("vault").ifEmpty { null }
}

/** Asks whether this phone may still read [vault]. Returns only for the server's yes. */
internal fun Api.vaultAccess(vault: String, ms: Long = Api.SOON_MS): Unit = Deadline(ms).use { deadline ->
    val conn = open("GET", "/api/vaults/${Api.enc(vault)}/notices", vaultHeaders, deadline = deadline)
    try {
        if (conn.responseCode != 200) throw Api.error(conn, deadline::check)
    } finally {
        conn.disconnect()
    }
}

/** The Go library's words for a check that ran into its own time limit. */
internal const val CHECK_TIME = "The check took too long"

/**
 * What [e], thrown by the Go library, means after [last], why the last request brought no success. That limit
 * is an outage whatever the last answer was: the servers were too slow.
 */
internal fun checkFailed(e: Exception, last: IOException?): IOException =
    if (e.message?.contains(CHECK_TIME) == true) IOException("the servers answered too slowly", e) else last ?: VaultError("the check could not be made", e)

/** At least the bytes a version of [plain] readable bytes has when encrypted: age's header, a nonce, and a tag per 64 KiB. */
internal fun sealedSize(plain: Long): Long = 1627 + 16 + plain + 16 * (plain / 65_536 + 2)

/** How long a download of [sealed] bytes may take: two minutes, and one second for every 8 KB. */
internal fun downloadMs(sealed: Long): Long = 120_000 + sealed / 8

/** Opens [name], a new empty file, and takes its name away: it is gone once closed, also when the app is killed. */
internal fun unnamed(name: File): RandomAccessFile {
    val file = try {
        RandomAccessFile(name, "rw")
    } catch (e: IOException) {
        name.delete()
        throw e
    }
    if (!name.delete()) {
        file.close()
        throw IOException("a temporary file kept its name")
    }
    return file
}

/**
 * Downloads version [number] of [file], still encrypted, into [into], and returns the signed manifest sent
 * with it. Nothing here is checked yet: the Go library compares every byte before it reads any.
 * [progress] hears how many bytes have arrived; what it throws ends the download.
 */
internal fun Api.vaultDownload(
    vault: String, file: String, number: Long, plain: Long, into: RandomAccessFile, ms: Long = downloadMs(sealedSize(plain)), progress: (Long) -> Unit = {},
): ByteArray = Deadline(ms).use { deadline ->
    require(number > 0 && plain >= 0)
    val conn = open("GET", "/api/vaults/${Api.enc(vault)}/files/${Api.enc(file)}/versions/$number", vaultHeaders, deadline = deadline)
    try {
        if (conn.responseCode != 200) throw Api.error(conn, deadline::check)
        val manifest = conn.getHeaderField("Kydrive-Vault-Revision") ?: throw TransferError("the file came without its manifest")
        val decoded = try {
            Base64.getUrlDecoder().decode(manifest)
        } catch (_: IllegalArgumentException) {
            throw TransferError("the file's manifest can't be read")
        }
        val most = sealedSize(plain)
        var arrived = 0L
        val buf = ByteArray(64 * 1024)
        conn.inputStream.use {
            while (true) {
                val n = it.read(buf)
                deadline.check()
                if (n < 0) break
                arrived += n
                if (arrived > most) throw TransferError("the file is longer than the workspace says")
                onThisPhone { into.write(buf, 0, n) }
                progress(arrived)
            }
        }
        decoded
    } finally {
        conn.disconnect()
    }
}

/**
 * How long this phone goes on reading a workspace without hearing from the server. [require] stands before
 * every piece that is read: a file open in another app is asked about by its reads, and without one nothing
 * leaves the app. [confirmed] is when a request the server granted was sent.
 *
 * After [ASK_MS] it asks again beside the reads, with [background]; from [LIMIT_MS] on reads wait for the
 * answer. A refusal ends the file for good and calls [ended] once, outside any lock. Without an answer
 * they fail, and go on after the next good one.
 */
internal class VaultAccess(
    private var confirmed: PhoneTime,
    private val now: () -> PhoneTime,
    private val background: (() -> Unit) -> Unit,
    private val ended: () -> Unit = {},
    /** Throws unless the server still grants access. */
    private val ask: () -> Unit,
) {
    private var refused: IOException? = null
    private var unanswered: IOException? = null
    private var tried: PhoneTime? = null
    private var asking = false

    fun require() {
        val late = synchronized(this) {
            refused?.let { throw it }
            val at = now()
            if (confirmed.within(ASK_MS, at)) return
            val late = !confirmed.within(LIMIT_MS, at)
            val again = tried?.within(RETRY_MS, at) != true
            if (late && !again) unanswered?.let { throw it }
            if (!late && (asking || !again)) return
            if (!late) asking = true
            late
        }
        if (late) return request()
        background {
            try {
                request()
            } catch (_: IOException) {
                // Kept for the next piece.
            } finally {
                synchronized(this) { asking = false }
            }
        }
    }

    private fun request() {
        val sent = now()
        val failed = try {
            ask()
            null
        } catch (e: IOException) {
            e
        }
        val over = synchronized(this) {
            refused?.let { throw it }
            if (failed == null) {
                // A slow answer never takes back a newer one.
                if (confirmed.boot != sent.boot || sent.elapsedMs > confirmed.elapsedMs) confirmed = sent
                unanswered = null
                tried = null
                return
            }
            if (failed is ApiError && failed.status in 400..499 && failed.status != 408 && failed.status != 429) refused = failed
            unanswered = failed
            tried = now()
            refused != null
        }
        if (over) ended()
        throw checkNotNull(failed)
    }

    companion object {
        const val ASK_MS = 5 * 60 * 1000L
        const val LIMIT_MS = 10 * 60 * 1000L
        const val RETRY_MS = 30 * 1000L
    }
}

/**
 * Writes [file] into the document the person chose, decrypting piece by piece; no readable copy exists besides
 * that document. [allowed] throws once nothing more may be read; it is asked before the document is opened,
 * so a refusal there leaves it as it was, before every piece, and once more at the end. Throws [IncompleteSave] when it stops
 * after that. Like [saveTo], it never deletes the document.
 */
internal fun saveVaultFile(file: PlainFile, allowed: () -> Unit, open: () -> OutputStream, documentSize: () -> Long?) {
    allowed()
    val out = onThisPhone(open)
    try {
        out.use {
            var at = 0L
            while (at < file.size) {
                allowed()
                val piece = file.read(at, minOf(PlainFile.PIECE.toLong(), file.size - at).toInt())
                it.write(piece)
                at += piece.size
            }
            allowed()
        }
        val reported = documentSize()
        if (reported != null && reported != file.size) throw IOException("the document has $reported bytes instead of ${file.size}")
    } catch (e: IOException) {
        throw IncompleteSave(e)
    }
}
