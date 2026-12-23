package org.kysecurity.drive.core

import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URLEncoder
import java.util.Base64
import java.util.Collections
import kotlin.concurrent.thread

/**
 * What reaches a server when a workspace, or all of the server, is encrypted. The server here is a
 * bare socket that keeps every byte it is sent, request line and headers included.
 */
class EncryptedTest {
    private val socket = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    private val sent = Collections.synchronizedList(mutableListOf<ByteArray>())
    private val lines get() = synchronized(sent) { sent.map { it.toString(Charsets.ISO_8859_1).substringBefore(" HTTP/") } }

    /** What the server says about workspace w1 and about itself; tests change it on the way. */
    @Volatile private var vault = ""
    @Volatile private var settings: Pair<Int, String> = 200 to """{"app_name":"KyDrive"}"""

    /** Answers instead of the usual one when the request line starts with a key. */
    private val special = Collections.synchronizedMap(mutableMapOf<String, Pair<Int, String>>())
    @Volatile private var onRequest: (String) -> Unit = {}

    private val api = Api("http://127.0.0.1:${socket.localPort}", "kyd_t", SoftwareKey())
    private val marks = MemoryMarks()
    private val drive = Drive(api, marks) {}

    private val file = FileItem("f1", "w1", "", "listed.txt", 1, CONTENT.length.toLong(), sha(CONTENT), "")
    private val folder = Folder("d1", "w1", "", "listed")

    init {
        thread(isDaemon = true) {
            while (!socket.isClosed) {
                val c = runCatching { socket.accept() }.getOrNull() ?: break
                c.use {
                    val input = it.getInputStream()
                    val head = ByteArrayOutputStream()
                    while (!head.toString("ISO-8859-1").endsWith("\r\n\r\n")) {
                        val b = input.read()
                        if (b < 0) break
                        head.write(b)
                    }
                    val text = head.toString("ISO-8859-1")
                    if (text.isEmpty()) return@use
                    val length = Regex("(?i)\r\ncontent-length: (\\d+)").find(text)?.groupValues?.get(1)?.toInt() ?: 0
                    sent += head.toByteArray() + input.readNBytes(length)
                    val line = text.substringBefore(" HTTP/")
                    onRequest(line)
                    val (status, body) = answer(line)
                    val bytes = body.toByteArray()
                    it.getOutputStream().write("HTTP/1.1 $status X\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n".toByteArray() + bytes)
                }
            }
        }
    }

    @After
    fun stop() = socket.close()

    private fun answer(line: String): Pair<Int, String> {
        synchronized(special) { special.entries.firstOrNull { line.startsWith(it.key) }?.let { return it.value } }
        val f = JSONObject().put("id", "f1").put("workspace", "w1").put("parent", "").put("name", "listed.txt").put("revision", 1).put("size", CONTENT.length).put("digest", sha(CONTENT)).toString()
        val d = """{"id":"d1","workspace":"w1","parent":"","name":"listed"}"""
        return when {
            line == "GET /api/drive/workspaces" -> 200 to """[{"id":"w1","name":"Mine","kind":"personal","role":"manager"${if (vault.isEmpty()) "" else ""","vault":"$vault""""}},{"id":"w2","name":"Team","kind":"shared","role":"editor"}]"""
            line == "GET /api/settings" -> settings
            line == "POST /api/drive/personal-workspace" -> 200 to """{"id":"w1"}"""
            line.endsWith("/shared-with-me") || line.endsWith("/folders") && line.startsWith("GET") || line.contains("/files?") || line.endsWith("w1/files") -> 200 to "[]"
            line.contains("/folders?") -> 200 to "[]"
            line.endsWith("/children") -> 200 to """{"folders":[],"files":[]}"""
            line.endsWith("/upload-sessions") -> 201 to """{"id":"s1"}"""
            line.startsWith("PUT /api/drive/upload-sessions/") -> 204 to ""
            line.endsWith("/download") -> 200 to CONTENT
            line.endsWith("/trash") -> 200 to "{}"
            line.contains("/folders") -> 200 to d
            else -> 200 to f
        }
    }

    /** Every call on files, each as the app makes it: [Drive.plain] first, inside the same action. */
    private val actions: Map<String, () -> Unit> = mapOf(
        "list" to { drive.list(drive.plain("w1"), "") },
        "list the trash" to { drive.list(drive.plain("w1"), "", trashed = true) },
        "children" to { drive.children(drive.plain("w1"), "d1") },
        "file" to { drive.file(drive.plain("w1"), "f1") },
        "addFolder" to { drive.addFolder(drive.plain("w1"), "", NAME) },
        "renameFile" to { drive.renameFile(drive.plain("w1"), file, NAME) },
        "renameFolder" to { drive.renameFolder(drive.plain("w1"), folder, NAME) },
        "trash" to { drive.trash(drive.plain("w1"), file, true) },
        "restore a folder" to { drive.trash(drive.plain("w1"), folder, false) },
        "download" to { drive.download(drive.plain("w1"), file, ByteArrayOutputStream()) },
        "range" to { runCatching { drive.range(drive.plain("w1"), file, 0, 1) }.onFailure { if (it !is TransferError) throw it } },
        "upload" to { upload() },
    )

    private fun upload(source: InputStream = CONTENT.byteInputStream()) =
        drive.upload(drive.plain("w1"), "", NAME, CONTENT.length.toLong(), null, source)

    /** Runs every action; each must end in [Encrypted], and nothing but the two questions is asked. */
    private fun assertNothingLeaves(server: Boolean) {
        sent.clear()
        for ((name, action) in actions) {
            val e = assertThrows(name, Encrypted::class.java) { action() }
            assertEquals(name, server, e.server)
            assertEquals("$name is about the request, not the phone", Verdict.OTHER, api.judge(e))
        }
        assertEquals(setOf("GET /api/drive/workspaces") + if (server) emptySet() else setOf("GET /api/settings"), lines.toSet() - if (server) setOf("GET /api/settings") else emptySet())
        assertUnseen()
    }

    /** Neither the name nor the content was sent, as text or in a common encoding. */
    private fun assertUnseen() = assertEquals(emptyList<String>(), found())

    private fun found(): List<String> {
        val all = synchronized(sent) { sent.toList() }.map { it.toString(Charsets.ISO_8859_1).lowercase() }
        return listOf(NAME, CONTENT).flatMap { secret ->
            val bytes = secret.toByteArray()
            // Base64 at each of the three alignments, without the characters the neighbours share.
            val base64 = (0..2).map { Base64.getEncoder().encodeToString(ByteArray(it) + bytes).let { s -> s.substring(4, s.length - 4) } }
            val forms = listOf(secret, bytes.toString(Charsets.ISO_8859_1), secret.substringBefore(' '), URLEncoder.encode(secret, "UTF-8"), hex(bytes), hex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes))) +
                base64 + base64.map { it.replace('+', '-').replace('/', '_') }
            forms.map { it.lowercase() }.filter { form -> all.any { form in it } }
        }
    }

    @Test
    fun theRecorderSeesWhatAReadableWorkspaceIsSent() {
        // The control: without it, an empty record would prove nothing. Self-hosted use is unchanged.
        for ((name, action) in actions) {
            sent.clear()
            action()
            assertEquals(name, name in setOf("addFolder", "renameFile", "renameFolder", "upload", "range" /* by its digest */), found().isNotEmpty())
        }
        assertEquals(listOf("GET /api/drive/workspaces", "GET /api/settings", "POST /api/drive/workspaces/w1/upload-sessions", "PUT /api/drive/upload-sessions/s1", "POST /api/drive/upload-sessions/s1/complete"), lines)
    }

    @Test
    fun nothingIsSentToAnEncryptedWorkspace() {
        vault = "v1"
        assertTrue(drive.workspaces().first { it.id == "w1" }.encrypted)
        assertFalse(drive.workspaces().first { it.id == "w2" }.encrypted)
        assertNothingLeaves(server = false)
        assertEquals("the one beside it stays usable", "w2", drive.plain("w2").id)
    }

    @Test
    fun aMarkThatDisappearsStaysTrue() {
        vault = "v1"
        drive.workspaces()
        vault = ""
        assertTrue(drive.workspaces().first { it.id == "w1" }.encrypted)
        assertNothingLeaves(server = false)
        special["GET /api/drive/workspaces"] = 200 to "[]" // gone from the list altogether
        assertNothingLeaves(server = false)
    }

    @Test
    fun aReadableWorkspaceMayBecomeEncrypted() {
        drive.addFolder(drive.plain("w1"), "", "before")
        vault = "v1"
        assertNothingLeaves(server = false)
    }

    /**
     * The gap no question can close: the workspace becomes encrypted after the last answer. Only an
     * empty one can, so the one thing on its way is a new name. The server refuses it, and that is all.
     */
    @Test
    fun aWorkspaceThatBecomesEncryptedAfterTheQuestionsGetsOneRefusedRequest() {
        val refusal = 409 to """{"error":"This workspace is end-to-end encrypted"}"""
        for ((action, path) in listOf("addFolder" to "folders", "upload" to "upload-sessions")) {
            val fresh = MemoryMarks()
            val d = Drive(api, fresh) {}
            special.clear()
            onRequest = { if (it == "GET /api/settings") special["POST /api/drive/workspaces/w1/$path"] = refusal }
            sent.clear()
            val untouched = object : InputStream() {
                override fun read(): Int = throw AssertionError("the file was read")
            }
            assertThrows(action, Encrypted::class.java) {
                val to = d.plain("w1")
                if (action == "upload") d.upload(to, "", NAME, 3, null, untouched) else d.addFolder(to, "", NAME)
            }
            assertEquals(action, listOf("GET /api/drive/workspaces", "GET /api/settings", "POST /api/drive/workspaces/w1/$path"), lines)
            assertTrue("remembered", fresh.has("w1"))
        }
    }

    @Test
    fun aWorkspaceTheListLeavesOutNeedsADirectShare() {
        val shares = "GET /api/drive/shared-with-me"
        assertEquals(404, assertThrows(ApiError::class.java) { drive.addFolder(drive.plain("w9"), "", NAME) }.status)
        assertUnseen()
        special[shares] = 200 to """[{"kind":"folder","id":"d9","workspace":"w9","workspace_name":"Hers","name":"n","role":"editor"}]"""
        assertEquals("w9", drive.plain("w9").id)
        assertThrows(ApiError::class.java) { drive.plain("w8") }
        special[shares] = 503 to ""
        assertThrows(IOException::class.java) { drive.plain("w9") }
        sent.clear()
        drive.plain("w1")
        assertTrue("not asked for a listed one", shares !in lines)
    }

    @Test
    fun nothingIsSentToAServerOfEncryptedFiles() {
        actions.getValue("list")()
        settings = 200 to """{"app_name":"KyDrive","e2e_only":true}"""
        assertNothingLeaves(server = true)
        assertTrue(assertThrows(Encrypted::class.java) { drive.personal() }.server)
        assertTrue("no workspace is made there", lines.none { it.startsWith("POST") })
        settings = 200 to "{}"
        assertNothingLeaves(server = true)
        assertTrue(assertThrows(Encrypted::class.java) { drive.requireReadable() }.server)
    }

    @Test
    fun unknownOrMissingMarksChangeNothing() {
        for (answer in listOf(200 to "{}", 200 to """{"e2e_only":false}""", 200 to """{"e2e_only":null,"e2e_mode":"x"}""", 404 to "", 403 to "<html>", 401 to "{}")) {
            settings = answer
            assertEquals("$answer", "w1", drive.plain("w1").id)
        }
        assertEquals("w1", drive.personal().id)
    }

    @Test
    fun aServerThatDoesNotAnswerIsNotTakenForReadable() {
        for (answer in listOf(503 to "", 500 to "{}", 429 to "", 200 to "<html>", 302 to "")) {
            settings = answer
            sent.clear()
            assertThrows("$answer", IOException::class.java) { drive.addFolder(drive.plain("w1"), "", NAME) }
            assertUnseen()
        }
    }

    @Test
    fun aRevokedPhoneIsStillNoticedOnAnEncryptedServer() {
        marks.add(Marks.SERVER)
        special["GET /api/drive/"] = 401 to """{"error":"device_revoked","wipe":true}"""
        val e = assertThrows(ApiError::class.java) { drive.plain("w1") }
        assertEquals(Verdict.WIPE, api.judge(e))
    }

    @Test
    fun aStoppedOrganizationIsStillNoticedOnAnEncryptedServer() {
        marks.add(Marks.SERVER)
        special["GET /api/drive/"] = 403 to """{"error":"x","code":"org_not_active"}"""
        assertEquals(Verdict.INACTIVE, api.judge(assertThrows(ApiError::class.java) { drive.personal() }))
    }

    @Test
    fun aWaitingUploadStopsWithoutReadingTheFile() {
        // It was chosen while the workspace was readable, and its turn comes after the change.
        drive.list(drive.plain("w1"), "")
        vault = "v1"
        sent.clear()
        val untouched = object : InputStream() {
            override fun read(): Int = throw AssertionError("the file was read")
        }
        assertThrows(Encrypted::class.java) { upload(untouched) }
        assertUnseen()
    }

    @Test
    fun anUploadUnderWayStopsAtTheFirstRefusalAndIsNotTriedAgain() {
        for ((answer, server) in listOf((403 to """{"error":"x","code":"e2e_only"}""") to true, (409 to """{"error":"This workspace is end-to-end encrypted"}""") to false)) {
            val fresh = MemoryMarks()
            val d = Drive(api, fresh) {}
            special["PUT /api/drive/upload-sessions/"] = answer
            sent.clear()
            val to = d.plain("w1")
            val e = assertThrows(Encrypted::class.java) { d.upload(to, "", "n", 3, null, "abc".byteInputStream()) }
            assertEquals(server, e.server)
            assertEquals(1, lines.count { it.startsWith("PUT") })
            assertTrue("no question about the offset either", lines.none { it.startsWith("GET /api/drive/upload-sessions") })
            // Remembered, so the next try asks for nothing on files.
            sent.clear()
            assertThrows(Encrypted::class.java) { d.addFolder(to, "", NAME) }
            assertEquals(emptyList<String>(), lines)
        }
    }

    /** Marks on a disk that fails from the first chunk on. */
    private fun failingMarks(): Marks {
        var broken = false
        onRequest = { if (it.startsWith("PUT")) broken = true }
        return object : Marks {
            override fun has(id: String) = if (broken) throw LocalError(IOException("disk")) else false
            override fun add(id: String) = throw LocalError(IOException("disk"))
        }
    }

    @Test
    fun aRefusalThatCannotBeKeptIsStillNotTriedAgain() {
        special["PUT /api/drive/upload-sessions/"] = 403 to """{"error":"x","code":"e2e_only"}"""
        val d = Drive(api, failingMarks()) {}
        assertThrows(UnkeptMark::class.java) { d.upload(d.plain("w1"), "", "n", 3, null, "abc".byteInputStream()) }
        assertEquals(1, lines.count { it.startsWith("PUT") })
        assertEquals("DELETE /api/drive/upload-sessions/s1", lines.last())
    }

    @Test
    fun theServersAnswerStandsWhenThePhoneCannotReadItsMarks() {
        special["PUT /api/drive/upload-sessions/"] = 403 to """{"error":"x","code":"org_not_active"}"""
        val d = Drive(api, failingMarks()) {}
        val e = assertThrows(ApiError::class.java) { d.upload(d.plain("w1"), "", "n", 3, null, "abc".byteInputStream()) }
        assertEquals(Verdict.INACTIVE, api.judge(e))
    }

    @Test
    fun aMarkMetByAnotherRequestStopsTheNextChunk() {
        val size = Drive.CHUNK + 3
        onRequest = { if (it.startsWith("PUT")) marks.add("w1") }
        assertThrows(Encrypted::class.java) { drive.upload(drive.plain("w1"), "", "n", size.toLong(), null, ByteArray(size).inputStream()) }
        assertEquals(1, lines.count { it.startsWith("PUT") })
    }

    @Test
    fun anUploadUnderWayAsksAgainBeforeEachFurtherPiece() {
        // Nothing refuses a piece here: only the question between two pieces can stop the upload.
        val size = 2 * Drive.CHUNK + 3
        onRequest = { if (it.startsWith("PUT")) vault = "v1" }
        assertThrows(Encrypted::class.java) { drive.upload(drive.plain("w1"), "", "n", size.toLong(), null, ByteArray(size).inputStream()) }
        assertEquals(1, lines.count { it.startsWith("PUT") })
        assertTrue(lines.none { it.endsWith("/complete") })
        assertEquals("no readable piece stays there", "DELETE /api/drive/upload-sessions/s1", lines.last())
    }

    @Test
    fun anUploadIsCancelledWhenThePhoneCannotKeepTheMark() {
        val full = object : Marks {
            override fun has(id: String) = false
            override fun add(id: String) = throw LocalError(IOException("no space"))
        }
        val size = Drive.CHUNK + 3
        val d = Drive(api, full) {}
        onRequest = { if (it.startsWith("PUT")) vault = "v1" }
        assertThrows(UnkeptMark::class.java) { d.upload(d.plain("w1"), "", "n", size.toLong(), null, ByteArray(size).inputStream()) }
        assertEquals(1, lines.count { it.startsWith("PUT") })
        assertEquals("DELETE /api/drive/upload-sessions/s1", lines.last())
        settings = 200 to """{"e2e_only":true}"""
        assertThrows(UnkeptMark::class.java) { d.requireReadable() }
    }

    @Test
    fun anUploadRefusedAtItsLastStepIsCancelledToo() {
        special["POST /api/drive/upload-sessions/s1/complete"] = 409 to """{"error":"This workspace is end-to-end encrypted"}"""
        special["DELETE"] = 503 to "" // the refusal is what the person hears, also when this fails
        assertThrows(Encrypted::class.java) { upload() }
        assertEquals(1, lines.count { it.endsWith("/complete") })
        assertEquals("DELETE /api/drive/upload-sessions/s1", lines.last())
        assertTrue(marks.has("w1"))
    }

    @Test
    fun anItemOfAnotherWorkspaceIsNotTakenAlong() {
        val other = drive.plain("w2")
        vault = "v1"
        drive.workspaces()
        sent.clear()
        assertThrows(IllegalArgumentException::class.java) { drive.renameFile(other, file, NAME) }
        assertEquals(emptyList<String>(), lines)
    }

    @Test
    fun everyCallOnFilesAsksForAReadableWorkspace() {
        // A new call must either take the type or be added here, with a reason.
        val free = setOf(
            "workspaces", "requireReadable", "plain", "personal", // they find out
            "sharedWithMe", // names nothing, and the server keeps no such items when encrypted
        )
        val calls = Drive::class.java.declaredMethods.filter { java.lang.reflect.Modifier.isPublic(it.modifiers) && !it.isSynthetic }
        assertNotNull(calls.find { it.name == "upload" })
        assertEquals(free, calls.filter { PlainWorkspace::class.java !in it.parameterTypes }.map { it.name }.toSet())
        assertEquals("only the check makes one", 0, PlainWorkspace::class.java.constructors.count { !it.isSynthetic })
    }

    private companion object {
        const val NAME = "Zebramarke Ärztin 7731.txt"
        const val CONTENT = "Giraffenmarke, the content of the file 4408"
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        fun sha(s: String) = hex(java.security.MessageDigest.getInstance("SHA-256").digest(s.toByteArray()))
    }
}
