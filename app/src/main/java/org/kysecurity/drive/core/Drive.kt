package org.kysecurity.drive.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * A workspace the user can see. [kind] is "personal" or "shared"; [role] reader, editor or manager.
 * [encrypted] is for display: calls on its files take a [PlainWorkspace].
 */
data class Workspace(val id: String, val name: String, val kind: String, val role: String, val head: Long, val encrypted: Boolean = false) {
    val canWrite: Boolean get() = role == "editor" || role == "manager"
}

/** A folder or file. Names come from the server and are untrusted: shown, never used as paths. */
sealed interface Item {
    val id: String
    val workspace: String
    val parent: String
    val name: String
}

data class Folder(override val id: String, override val workspace: String, override val parent: String, override val name: String) : Item

data class FileItem(
    override val id: String,
    override val workspace: String,
    override val parent: String,
    override val name: String,
    val revision: Long,
    val size: Long,
    val digest: String,
    val modified: String,
) : Item

/** An item someone shared with the user directly, outside their workspaces. */
data class SharedItem(val kind: String, val id: String, val workspace: String, val workspaceName: String, val name: String, val role: String)

/** A transfer whose bytes do not match what the server listed; nothing from it is kept. */
class TransferError(message: String) : IOException(message)

/** This phone could not read or store a file. It says nothing about the server. */
open class LocalError(cause: IOException) : IOException(cause)

/** The last step of a save failed, so the document the user chose may hold only part of the file. */
class IncompleteSave(cause: IOException) : LocalError(cause)

/** Runs [block], which touches only this phone's storage. */
internal inline fun <T> onThisPhone(block: () -> T): T = try {
    block()
} catch (e: IOException) {
    throw LocalError(e)
}

/** One folder's contents. */
data class Listing(val folders: List<Folder>, val files: List<FileItem>)

/** The drive routes a phone uses, on top of [Api]. Blocking; call off the main thread. */
class Drive(private val api: Api, private val marks: Marks, private val pause: (Long) -> Unit = { Thread.sleep(it) }) {

    fun workspaces(): List<Workspace> = api.array("GET", "/api/drive/workspaces").objects().map {
        val id = it.getString("id")
        if (it.marked("vault")) keep(id)
        Workspace(id, it.getString("name"), it.getString("kind"), it.optString("role"), it.optLong("head"), marks.has(id))
    }

    private fun keep(id: String) = try {
        marks.add(id)
    } catch (e: LocalError) {
        throw if (e is DamagedMarks || e is UnkeptMark) e else UnkeptMark(e)
    }

    /**
     * Asks the server, then gives workspace [id] for use, or throws [Encrypted]. The list leaves out
     * the workspace of a direct share. The share itself answers for that one: a workspace that holds
     * a file or folder cannot become encrypted. An ID the server names nowhere is not found.
     */
    fun plain(id: String): PlainWorkspace {
        val listed = workspaces() // signed, and first: a revoked phone or a stopped organization shows here
        requireReadable()
        val workspace = PlainWorkspace.of(id, marks)
        if (listed.none { it.id == id } && sharedWithMe().none { it.workspace == id }) {
            throw ApiError(404, "not found", null, "/api/drive/workspaces", "")
        }
        return workspace
    }

    /**
     * Throws [Encrypted] on a server that stores only encrypted files. A refusal here is an older
     * server or a proxy, so it says nothing; no answer at all stops the caller.
     */
    fun requireReadable() {
        if (!marks.has(Marks.SERVER)) {
            val settings = try {
                api.call("GET", "/api/settings")
            } catch (e: ApiError) {
                if (e.status !in 400..499 || e.status == 408 || e.status == 429) throw e
                null
            }
            if (settings?.marked("e2e_only") == true) keep(Marks.SERVER)
        }
        if (marks.has(Marks.SERVER)) throw Encrypted(server = true)
    }

    /**
     * Runs one request on this workspace, or on its [item]. The server's own refusal of readable
     * files is remembered, and is [Encrypted] too.
     */
    private inline fun <T> PlainWorkspace.ask(item: Item? = null, request: () -> T): T {
        require(item == null || item.workspace == id) { "the item is in another workspace" }
        check()
        try {
            return request()
        } catch (e: ApiError) {
            val server = e.status == 403 && e.reason == "e2e_only"
            if (!server && !(e.status == 409 && e.code == BOUND)) throw e
            try {
                keep(if (server) Marks.SERVER else id)
            } catch (e: LocalError) {
                throw e // the person must know that this phone could not note it
            } catch (_: IOException) {
                // The link has ended meanwhile. The refusal stands.
            }
            throw Encrypted(server)
        }
    }

    /** The user's own workspace, created on first use the way the web app does. */
    fun personal(): Workspace {
        val own = workspaces().firstOrNull { it.kind == "personal" }
        requireReadable()
        if (own != null) return own
        val id = api.call("POST", "/api/drive/personal-workspace").getString("id")
        return workspaces().first { it.id == id }
    }

    /** The live (or trashed) contents of [parent] ("" is the workspace root). */
    fun list(workspace: PlainWorkspace, parent: String, trashed: Boolean = false): Listing = workspace.ask {
        val q = if (trashed) "?trash=true" else ""
        val folders = api.array("GET", "/api/drive/workspaces/${seg(workspace.id)}/folders$q").objects().map(::folder)
        val files = api.array("GET", "/api/drive/workspaces/${seg(workspace.id)}/files$q").objects().map(::file)
        // Trash shows every trashed item flat; a live listing is one folder.
        if (trashed) Listing(folders, files) else Listing(folders.filter { it.parent == parent }, files.filter { it.parent == parent })
    }

    /** A folder shared directly with the user; its workspace may be unreadable as a whole. */
    fun children(workspace: PlainWorkspace, folder: String): Listing = workspace.ask {
        val json = api.call("GET", "/api/drive/folders/${seg(folder)}/children")
        Listing(json.getJSONArray("folders").objects().map(::folder), json.getJSONArray("files").objects().map(::file))
    }

    /** Items reached without their workspace. The server keeps none in an encrypted one. */
    fun sharedWithMe(): List<SharedItem> = api.array("GET", "/api/drive/shared-with-me").objects().map {
        SharedItem(it.getString("kind"), it.getString("id"), it.getString("workspace"), it.optString("workspace_name"), it.getString("name"), it.optString("role"))
    }

    fun file(workspace: PlainWorkspace, id: String): FileItem = workspace.ask { file(api.call("GET", "/api/drive/files/${seg(id)}")) }

    fun addFolder(workspace: PlainWorkspace, parent: String, name: String): Folder = workspace.ask {
        folder(api.call("POST", "/api/drive/workspaces/${seg(workspace.id)}/folders", JSONObject().put("parent", parent).put("name", name)))
    }

    fun renameFile(workspace: PlainWorkspace, f: FileItem, name: String): FileItem = workspace.ask(f) {
        file(api.call("PUT", "/api/drive/files/${seg(f.id)}/location", JSONObject().put("revision", f.revision).put("workspace", f.workspace).put("parent", f.parent).put("name", name)))
    }

    fun renameFolder(workspace: PlainWorkspace, f: Folder, name: String): Folder = workspace.ask(f) {
        folder(api.call("PUT", "/api/drive/folders/${seg(f.id)}/location", JSONObject().put("parent", f.parent).put("name", name)))
    }

    fun trash(workspace: PlainWorkspace, item: Item, trashed: Boolean): Unit = workspace.ask(item) {
        when (item) {
            is FileItem -> api.call("PUT", "/api/drive/files/${seg(item.id)}/trash", JSONObject().put("revision", item.revision).put("trashed", trashed))
            is Folder -> api.call("PUT", "/api/drive/folders/${seg(item.id)}/trash", JSONObject().put("trashed", trashed))
        }
    }

    /**
     * Copies [f] to [out] and fails unless it matches the size and SHA-256 the listing gave, so a
     * changed or damaged download is never kept.
     */
    fun download(workspace: PlainWorkspace, f: FileItem, out: java.io.OutputStream): Unit = workspace.ask(f) {
        val conn = api.open("GET", "/api/drive/files/${seg(f.id)}/download")
        try {
            if (conn.responseCode != 200) throw Api.error(conn)
            val sha = MessageDigest.getInstance("SHA-256")
            var n = 0L
            conn.inputStream.use { input ->
                val buf = ByteArray(64 shl 10)
                while (true) {
                    val r = input.read(buf)
                    if (r < 0) break
                    n += r
                    if (n > f.size) throw TransferError("the download is larger than the file")
                    sha.update(buf, 0, r)
                    out.write(buf, 0, r)
                }
            }
            if (n != f.size || hex(sha.digest()) != f.digest) throw TransferError("the download does not match the file's digest")
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Reads [length] bytes of [f] from [offset], only while the server still holds that exact
     * version: If-Range makes a changed file a full 200, which is refused.
     */
    fun range(workspace: PlainWorkspace, f: FileItem, offset: Long, length: Int): ByteArray = workspace.ask(f) {
        val conn = api.open("GET", "/api/drive/files/${seg(f.id)}/download", mapOf("Range" to "bytes=$offset-${offset + length - 1}", "If-Range" to "\"${f.digest}\""))
        try {
            when (conn.responseCode) {
                206 -> {}
                200 -> throw TransferError("the file changed on the server")
                else -> throw Api.error(conn)
            }
            conn.inputStream.use { it.readExactly(length) }
        } finally {
            conn.disconnect()
        }
    }

    /**
     * Uploads a new file through a resumable session in [CHUNK] pieces. [source] yields the
     * content once, front to back; a failed chunk (one that took too long included) is resent from the server's offset, which is
     * never behind the chunk in hand. From the second request on it asks for encrypted workspaces
     * before each piece, so at most one piece follows such a change,
     * and the session is cancelled.
     */
    fun upload(workspace: PlainWorkspace, parent: String, name: String, size: Long, mtime: String?, source: InputStream): FileItem = workspace.ask {
        val start = JSONObject().put("parent", parent).put("name", name).put("file", "").put("revision", 0).put("size", size)
        mtime?.let { start.put("mtime", it) }
        val sid = api.call("POST", "/api/drive/workspaces/${seg(workspace.id)}/upload-sessions", start).getString("id")
        val path = "/api/drive/upload-sessions/${seg(sid)}"
        val chunk = ByteArray(CHUNK)
        var base = 0L
        var thrown = false
        try {
            while (base < size) {
                val len = onThisPhone { source.readUpTo(chunk, minOf(CHUNK.toLong(), size - base).toInt()) }
                if (len == 0) throw TransferError("the file is shorter than its size")
                var sent = 0
                var fails = 0
                while (sent < len) {
                    try {
                        if (base > 0 || fails > 0) workspaces() // it may have become encrypted meanwhile
                        workspace.ask { api.put(path, "bytes ${base + sent}-${base + len - 1}/$size", chunk, sent, len - sent) }
                        sent = len
                    } catch (e: IOException) {
                        if (e is LocalError) throw e
                        if (e is ApiError && e.status != 408 && e.status != 409 && e.status < 500) throw e
                        if (++fails == 5) throw e
                        val received = api.call("GET", path).getLong("received")
                        if (received < base || received > base + len) throw e
                        sent = (received - base).toInt()
                    }
                }
                base += len
            }
        } catch (t: Throwable) {
            thrown = true
            if (t is Encrypted || t is LocalError) cancel(path) // this phone cannot go on with it
            throw t
        } finally {
            // Closing the picked source is this phone's business. A failure here is a local
            // error, never a server outage, and it must not replace an error already thrown
            // above (the server's answer, if any, stands).
            try {
                source.close()
            } catch (e: IOException) {
                if (!thrown) throw LocalError(e)
            }
        }
        try {
            workspace.ask { file(complete(path)) }
        } catch (e: Encrypted) {
            cancel(path)
            throw e
        }
    }

    /** Leaves no readable piece of an upload on the server. If this fails, it expires there. */
    private fun cancel(session: String) {
        runCatching { api.call("DELETE", session) }
    }

    /**
     * Saves a fully sent upload. After KyDrive's own 503 ([SAVED_NOTHING]) only this step is sent
     * again, after the wait it names. After the last such answer it cancels [session], which
     * nothing would use again. After any other failure it leaves [session] alone: the file may be
     * saved, or still being saved.
     */
    private fun complete(session: String): JSONObject {
        var tries = 0
        while (true) {
            val conn = api.open("POST", "$session/complete")
            val wait = conn.getHeaderField("Retry-After")?.toLongOrNull()
            try {
                return with(api) { conn.answer { Api.parse(it) } }
            } catch (e: ApiError) {
                if (e.status != 503 || wait == null || e.code !in SAVED_NOTHING) throw e
                if (++tries == COMPLETE_TRIES) {
                    cancel(session)
                    throw e
                }
                pause(wait.coerceIn(1, 30) * 1000)
            }
        }
    }

    companion object {
        const val CHUNK = 8 shl 20
        private const val COMPLETE_TRIES = 5

        /**
         * The texts of KyDrive's own 503 to a completion: it saved nothing and still holds the
         * bytes. Two of them come without a code. Whoever answers for it (a proxy in front) does
         * not know that, whatever its page or its `Retry-After` says.
         */
        private val SAVED_NOTHING = setOf(
            "KyDrive is temporarily unavailable; try again",
            "Server busy completing uploads; retry",
            "Storage grant is being refreshed; try again shortly",
        )

        /** The text of KyDrive's own 409 for readable files in an encrypted workspace. It has no code. */
        private const val BOUND = "This workspace is end-to-end encrypted"

        /** Whether [key] says "encrypted". Absent, null, false and "" do not; any other value does. */
        private fun JSONObject.marked(key: String): Boolean = opt(key).let { it != null && it != JSONObject.NULL && it != false && it != "" }

        /** The server's ValidName: 1–255 UTF-8 bytes, untrimmed, not . or .., no slashes or control or format characters. */
        fun validName(name: String): Boolean {
            if (name.isEmpty() || name.toByteArray().size > 255 || name.trim() != name || name == "." || name == "..") return false
            return name.codePoints().toArray().none {
                it == '/'.code || it == '\\'.code || Character.getType(it).let { t -> t == Character.CONTROL.toInt() || t == Character.FORMAT.toInt() }
            }
        }

        private fun seg(id: String): String = Api.enc(id).replace("+", "%20")

        private fun folder(o: JSONObject) = Folder(o.getString("id"), o.getString("workspace"), o.optString("parent"), o.getString("name"))

        private fun file(o: JSONObject) = FileItem(
            o.getString("id"), o.getString("workspace"), o.optString("parent"), o.getString("name"),
            o.getLong("revision"), o.getLong("size"), o.optString("digest"), o.optString("modified"),
        )

        private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }

        private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

        private fun InputStream.readUpTo(buf: ByteArray, max: Int): Int {
            var n = 0
            while (n < max) {
                val r = read(buf, n, max - n)
                if (r < 0) break
                n += r
            }
            return n
        }

        private fun InputStream.readExactly(len: Int): ByteArray {
            val buf = ByteArray(len)
            val n = readUpTo(buf, len)
            return if (n == len) buf else buf.copyOf(n)
        }
    }
}
