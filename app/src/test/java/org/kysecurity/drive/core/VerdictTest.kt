package org.kysecurity.drive.core

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import javax.net.ssl.SSLHandshakeException
import kotlin.io.path.createTempDirectory

/** Which answers may delete anything, against a local HTTP server. */
class VerdictTest {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { start() }
    private val api = Api("http://127.0.0.1:${server.address.port}", "kyd_t")
    private val seen = mutableListOf<String>()

    @After
    fun stop() = server.stop(0)

    private fun route(path: String, status: Int, body: String) {
        server.createContext(path) { ex: HttpExchange ->
            seen += ex.requestURI.path
            val bytes = body.toByteArray()
            ex.sendResponseHeaders(status, if (bytes.isEmpty()) -1 else bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
    }

    /** The verdict on a listing that met [status] and [body], with [second] on the device route. */
    private fun verdict(status: Int, body: String, second: Pair<Int, String> = 401 to REVOKED_WIPE): Verdict {
        route(SHARED, status, body)
        route(DEVICE, second.first, second.second)
        return api.judge(assertThrows(IOException::class.java) { Drive(api).sharedWithMe() })
    }

    @Test
    fun twoRoutesConfirmAWipe() {
        assertEquals(Verdict.WIPE, verdict(401, REVOKED_WIPE))
        assertEquals(listOf(SHARED, DEVICE), seen)
    }

    @Test
    fun twoRoutesConfirmAnUnlinkWithoutAWipe() = assertEquals(Verdict.UNLINKED, verdict(401, REVOKED_KEEP, 401 to REVOKED_KEEP))

    @Test
    fun theDeviceRouteIsConfirmedByAnotherOne() {
        route(DEVICE, 401, REVOKED_WIPE)
        route(WORKSPACES, 503, """{"code":"unavailable"}""")
        assertEquals(Verdict.PAUSED, api.judge(assertThrows(ApiError::class.java) { api.account() }))
        assertEquals(listOf(DEVICE, WORKSPACES), seen)
    }

    @Test
    fun theOtherRouteAcceptsThePhoneOnlyWithItsOwnAnswer() {
        val cases = mapOf(
            "[]" to Verdict.OTHER,
            """[{"id":"w1","name":"Mine","kind":"personal"}]""" to Verdict.OTHER,
            "<html>" to Verdict.PAUSED,
            "{}" to Verdict.PAUSED,
            """[{"hello":1}]""" to Verdict.PAUSED,
        )
        route(DEVICE, 401, REVOKED_WIPE)
        val e = assertThrows(ApiError::class.java) { api.account() }
        for ((body, want) in cases) {
            route(WORKSPACES, 200, body)
            assertEquals(body, want, api.judge(e))
            server.removeContext(WORKSPACES)
        }
    }

    @Test
    fun anAnswerAboutAnEarlierLinkIsNeverReportedAsAboutThisOne() {
        val aboutThePhone = setOf(Verdict.PAUSED, Verdict.CLOCK, Verdict.INACTIVE, Verdict.SIGN_IN, Verdict.UNLINKED, Verdict.WIPE)
        val clock = OutageClock({ null }, { error("an earlier link started an outage") }, { PhoneTime(1_000L, 7) })
        for (v in Verdict.entries) {
            for (unfinished in listOf(false, true)) {
                assertEquals(if (v in aboutThePhone) Verdict.STALE else v, v.settled(earlierLink = true, unfinished = unfinished))
            }
            assertEquals(v, v.settled(earlierLink = false, unfinished = false))
            assertEquals(if (v in aboutThePhone) Verdict.PAUSED else v, v.settled(earlierLink = false, unfinished = true))
        }
        assertFalse(Verdict.STALE.pauses(clock) { error("files were closed") })
    }

    @Test
    fun anUnconfirmedRevocationOnlyPauses() {
        val seconds = listOf(
            503 to """{"error":"x","code":"unavailable"}""",
            401 to """{"error":"Invalid device credential"}""",
            401 to """{"error":"device_wipe_pending"}""",
            401 to CLOCK,
            403 to """{"error":"Document access denied"}""",
            403 to STOPPED,
            302 to "",
            401 to "<html>",
            401 to REVOKED_KEEP, // the two disagree about the wipe
            200 to "<html>Please sign in</html>",
            200 to "{}",
            200 to "nonsense",
            200 to "",
        )
        for (second in seconds) {
            assertEquals("$second", Verdict.PAUSED, verdict(401, REVOKED_WIPE, second))
            server.removeContext(SHARED)
            server.removeContext(DEVICE)
        }
    }

    @Test
    fun aServerThatStillAcceptsThePhoneOverrulesARevocation() =
        assertEquals(Verdict.OTHER, verdict(401, REVOKED_WIPE, 200 to """{"user_id":"u1","user":"ana"}"""))

    @Test
    fun otherRefusalsDeleteNothingAndAskNothingMore() {
        val cases = mapOf(
            (401 to """{"error":"Invalid device credential"}""") to Verdict.PAUSED,
            (401 to """{"error":"device_key_required"}""") to Verdict.PAUSED,
            (401 to """{"error":"device_wipe_pending"}""") to Verdict.PAUSED,
            (401 to """{"error":"device_revoked"}""") to Verdict.PAUSED,
            (401 to """{"error":"device_revoked","wipe":"true"}""") to Verdict.PAUSED,
            (401 to "<html>") to Verdict.PAUSED,
            (401 to CLOCK) to Verdict.CLOCK,
            (403 to CLOCK) to Verdict.OTHER,
            (401 to """{"error":"sign_in_again"}""") to Verdict.SIGN_IN,
            (403 to """{"error":"sign_in_again"}""") to Verdict.OTHER,
            (403 to REVOKED_WIPE) to Verdict.OTHER,
            (403 to STOPPED) to Verdict.INACTIVE,
            (403 to """{"error":"org_not_active"}""") to Verdict.OTHER,
            (403 to """{"error":"x","code":"admin_required"}""") to Verdict.OTHER,
            (403 to """{"error":"x","code":["org_not_active"]}""") to Verdict.OTHER,
            (403 to "<html>org_not_active</html>") to Verdict.OTHER,
            (404 to STOPPED) to Verdict.OTHER,
            (401 to STOPPED) to Verdict.PAUSED,
            (503 to STOPPED) to Verdict.OUTAGE,
            (404 to "") to Verdict.OTHER,
            (302 to "") to Verdict.OUTAGE,
            (429 to "") to Verdict.OUTAGE,
            (500 to REVOKED_WIPE) to Verdict.OUTAGE,
            (503 to """{"code":"unavailable"}""") to Verdict.OUTAGE,
            (200 to "<html>") to Verdict.OUTAGE,
        )
        for ((answer, want) in cases) {
            assertEquals("$answer", want, verdict(answer.first, answer.second))
            server.removeContext(SHARED)
            server.removeContext(DEVICE)
        }
        assertEquals(List(cases.size) { SHARED }, seen)
    }

    @Test
    fun aStoppedOrganizationPausesAtOnceAndClosesOpenFiles() {
        val clock = OutageClock({ null }, { error("the stop started an outage") }, { PhoneTime(1_000L, 7) })
        var closed = 0
        assertTrue(Verdict.INACTIVE.pauses(clock) { closed++ })
        assertEquals(1, closed)
        assertEquals(Verdict.INACTIVE, Verdict.INACTIVE.rechecked(clock) { error("asked again") })
    }

    @Test
    fun aWrongClockPausesAtOnceAndClosesOpenFiles() {
        val clock = OutageClock({ null }, { error("a wrong clock started an outage") }, { PhoneTime(1_000L, 7) })
        var closed = 0
        assertTrue(Verdict.CLOCK.pauses(clock) { closed++ })
        assertEquals(1, closed)
    }

    @Test
    fun anAnswerThisAppCannotReadAtOnceIsNoOutage() {
        route(SHARED, 200, "[" + " ".repeat(8 shl 20) + "]")
        val e = assertThrows(AnswerTooLarge::class.java) { Drive(api).sharedWithMe() }
        assertEquals(Verdict.OTHER, api.judge(e))
        assertEquals(listOf(SHARED), seen)
    }

    @Test
    fun anUploadTheStopEndsReportsIt() {
        route("/api/drive/workspaces/w/upload-sessions", 200, """{"id":"s"}""")
        route("/api/drive/upload-sessions/s", 403, STOPPED)
        val e = assertThrows(ApiError::class.java) { Drive(api).upload("w", "", "a.txt", 3, null, "abc".byteInputStream()) }
        assertEquals(Verdict.INACTIVE, api.judge(e))
    }

    @Test
    fun onlyAnAccountAnswerShowsTheServerAcceptsThePhone() {
        val cases = mapOf(
            (200 to """{"user_id":"u1","user":"ana"}""") to true,
            (200 to "<html>") to false,
            (200 to "{}") to false,
            (403 to "<html>") to false,
            (403 to STOPPED) to false,
            (404 to "") to false,
            (503 to "") to false,
        )
        for ((answer, want) in cases) {
            route(DEVICE, answer.first, answer.second)
            assertEquals("$answer", want, api.accepted())
            server.removeContext(DEVICE)
        }
    }

    @Test
    fun noAnswerIsAnOutage() {
        for (e in listOf(SocketTimeoutException(), SSLHandshakeException("x"), IOException("offline"))) assertEquals(Verdict.OUTAGE, api.judge(e))
        assertEquals(Verdict.OTHER, api.judge(TransferError("damaged")))
        assertEquals(emptyList<String>(), seen)
    }

    @Test
    fun aSpanOfRunningTimeEndsWithItsLimitOrARestart() {
        val start = PhoneTime(1_000L, 7)
        fun within(elapsedMs: Long, boot: Int = 7) = start.within(500, PhoneTime(elapsedMs, boot))
        assertTrue(within(1_000) && within(1_499))
        assertFalse(within(1_500))
        assertFalse("an earlier moment belongs to another start", within(999))
        assertFalse(within(1_001, boot = 8))
    }

    @Test
    fun anOutagePausesAfterADayAndAnAnswerEndsIt() {
        var since: PhoneTime? = null
        var now = PhoneTime(1_000L, 7)
        val clock = OutageClock({ since }, { since = it }, { now })
        assertFalse(clock.running)
        assertFalse(clock.failed())
        assertTrue(clock.running)
        now = now.copy(elapsedMs = now.elapsedMs + OutageClock.LIMIT_MS - 1)
        assertFalse(clock.failed())
        now = now.copy(elapsedMs = now.elapsedMs + 1)
        assertTrue(clock.failed())
        clock.answered()
        assertNull(since)
        assertFalse(clock.failed())
    }

    @Test
    fun aRestartDuringAnOutagePausesUntilTheServerAnswers() {
        var since: PhoneTime? = null
        var now = PhoneTime(1_000L, 7)
        val clock = OutageClock({ since }, { since = it }, { now })
        assertFalse("no outage, so a restart changes nothing", clock.overdue())
        assertFalse(clock.failed())
        // A moment later by the running clock: only the count of starts tells.
        now = PhoneTime(2_000L, 8)
        assertTrue(clock.overdue())
        assertTrue(clock.failed())
        assertEquals("the start is kept", PhoneTime(1_000L, 7), since)
        clock.answered()
        assertFalse(clock.running)
        assertFalse(clock.failed())
        assertEquals(now, since)
    }

    @Test
    fun onlyAPauseEndsFilesOpenInOtherApps() {
        var since: PhoneTime? = null
        var now = PhoneTime(1_000L, 7)
        var closed = 0
        val clock = OutageClock({ since }, { since = it }, { now })
        fun pauses(v: Verdict) = v.pauses(clock) { closed++ }
        for (v in listOf(Verdict.OTHER, Verdict.UNLINKED, Verdict.WIPE)) assertFalse(pauses(v))
        assertNull("only an outage starts the clock", since)
        assertFalse(pauses(Verdict.OUTAGE))
        assertEquals(0, closed)
        assertTrue(pauses(Verdict.PAUSED))
        assertEquals(1, closed)
        now = now.copy(elapsedMs = now.elapsedMs + OutageClock.LIMIT_MS)
        assertTrue(pauses(Verdict.OUTAGE))
        assertEquals(2, closed)
    }

    @Test
    fun anAnswerOfAnUnexpectedShapeIsAnOutage() {
        val asks = listOf<Triple<String, String, () -> Any?>>(
            Triple(WORKSPACES, """[{"id":"w1","name":"Mine"}]""") { api.personalVault() },
            Triple(WORKSPACES, """["w1"]""") { api.personalVault() },
            Triple(WORKSPACES, """[{"id":"w1","kind":"personal","vault":{}}]""") { api.personalVault() },
            Triple(WORKSPACES, """[{"id":"w1"}]""") { Drive(api).workspaces() },
            Triple(VAULT_ACCOUNT, """{"user_id":"u","org_id":"o","identity_origin":"i","notice_keys":[{}]}""") { api.vaultAccount() },
        )
        for ((path, body, ask) in asks) {
            route(path, 200, body)
            assertEquals(body, Verdict.OUTAGE, api.judge(assertThrows(Exception::class.java) { ask() }))
            server.removeContext(path)
        }
    }

    @Test
    fun troubleOnThisPhoneIsNotAnOutage() {
        assertEquals(Verdict.OTHER, api.judge(LocalError(IOException("disk full"))))
        assertEquals(Verdict.OTHER, api.judge(IncompleteSave(IOException("disk full"))))
        val gone = object : java.io.InputStream() {
            override fun read(): Int = throw IOException("card removed")
        }
        route("/api/drive/workspaces/w/upload-sessions", 200, """{"id":"s"}""")
        assertThrows(LocalError::class.java) { Drive(api).upload("w", "", "a.txt", 3, null, gone) }
    }

    @Test
    fun aFailureClosingTheUploadsSourceIsALocalError() {
        route("/api/drive/workspaces/w/upload-sessions", 200, """{"id":"s"}""")
        route("/api/drive/upload-sessions/s/complete", 200, """{"id":"f","workspace":"w","parent":"","name":"a.txt","revision":1,"size":3,"digest":"","modified":""}""")
        route("/api/drive/upload-sessions/s", 200, "{}")
        // Every chunk is accepted; only closing the picked source fails. That is this phone's
        // trouble, so it surfaces as a local error, never a server outage.
        val closeFails = object : java.io.InputStream() {
            private val data = "abc".toByteArray()
            private var pos = 0
            override fun read(): Int = if (pos < data.size) (data[pos++].toInt() and 0xff) else -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (pos >= data.size) return -1
                val n = minOf(len, data.size - pos)
                System.arraycopy(data, pos, b, off, n)
                pos += n
                return n
            }
            override fun close() = throw IOException("card removed on close")
        }
        assertThrows(LocalError::class.java) { Drive(api).upload("w", "", "a.txt", 3, null, closeFails) }
    }

    @Test
    fun aServerErrorIsNotMaskedByACloseFailure() {
        route("/api/drive/workspaces/w/upload-sessions", 200, """{"id":"s"}""")
        route("/api/drive/upload-sessions/s", 403, """{"error":"denied"}""")
        // The server refuses the chunk; a later close failure must not hide that answer.
        val closeFails = object : java.io.InputStream() {
            override fun read(): Int = 0x61
            override fun read(b: ByteArray, off: Int, len: Int): Int { b[off] = 0x61; return 1 }
            override fun close() = throw IOException("card removed on close")
        }
        val e = assertThrows(ApiError::class.java) { Drive(api).upload("w", "", "a.txt", 3, null, closeFails) }
        assertEquals(403, e.status)
    }

    /** The chosen document, which held [before], after a save of [download]. No temporary file may stay. */
    private fun saved(before: String, download: (java.io.OutputStream) -> Unit): String {
        val dir = createTempDirectory().toFile()
        var doc = ByteArrayOutputStream().apply { write(before.toByteArray()) }
        var opened = false
        val result = runCatching {
            saveTo(dir, { opened = true; ByteArrayOutputStream().also { doc = it } }) {
                assertEquals("no named copy while downloading", 0, dir.list()?.size)
                download(it)
            }
        }
        assertEquals("opened only after a finished download", result.isSuccess, opened)
        assertEquals(0, dir.list()?.size)
        dir.delete()
        return doc.toString()
    }

    @Test
    fun aFailedDownloadLeavesTheChosenDocumentAlone() {
        route("/api/drive/files/f/download", 401, REVOKED_WIPE)
        val refused = { out: java.io.OutputStream -> Drive(api).download(FileItem("f", "w", "", "a.txt", 1, 3, "", ""), out) }
        val cutOff = { out: java.io.OutputStream -> out.write(1); throw IOException("cut off") }
        val large = { out: java.io.OutputStream -> out.write(ByteArray(1 shl 20)); throw IOException("cut off") }
        for (before in listOf("mine", "")) {
            for (download in listOf(refused, cutOff, large)) assertEquals(before, saved(before, download))
        }
    }

    @Test
    fun aFinishedDownloadReplacesTheChosenDocument() {
        assertEquals("new", saved("mine, and longer") { it.write("new".toByteArray()) })
        assertEquals("", saved("mine") { })
        val big = "0123456789".repeat(100_000)
        assertEquals(big, saved("mine") { it.write(big.toByteArray()) })
    }

    @Test
    fun aDocumentOfAnotherSizeIsReported() {
        val dir = createTempDirectory().toFile()
        // A provider that overwrites without truncating keeps the end of the old document.
        val doc = java.io.File(dir, "doc").apply { writeText("mine, and longer") }
        assertThrows(IncompleteSave::class.java) {
            saveTo(dir, { java.io.RandomAccessFile(doc, "rw").let { java.io.FileOutputStream(it.fd) } }, documentSize = doc::length) { it.write("new".toByteArray()) }
        }
        assertEquals("newe, and longer", doc.readText())
        doc.delete()
        // A matching size, and a provider that reports none, both save cleanly.
        saveTo(dir, { ByteArrayOutputStream() }, documentSize = { 3L }) { it.write("new".toByteArray()) }
        saveTo(dir, { ByteArrayOutputStream() }, documentSize = { null }) { it.write("new".toByteArray()) }
        assertEquals(0, dir.list()?.size)
        dir.delete()
    }

    @Test
    fun theServerAnswerIsMarkedBeforeTheLocalCopy() {
        val dir = createTempDirectory().toFile()
        val order = mutableListOf<String>()
        saveTo(
            dir,
            open = { order += "open"; ByteArrayOutputStream() },
            onServerAnswered = { order += "answered" },
        ) { order += "download"; it.write("x".toByteArray()) }
        assertEquals(listOf("download", "answered", "open"), order)
        assertEquals(0, dir.list()?.size)
        dir.delete()
    }

    @Test
    fun aFailedSaveIsReported() {
        val dir = createTempDirectory().toFile()
        assertThrows(IOException::class.java) { saveTo(dir, { ByteArrayOutputStream() }) { throw IOException("cut off") } }
        assertThrows(LocalError::class.java) { saveTo(dir, { throw IOException("not writable") }) { it.write(1) } }
        val full = object : java.io.OutputStream() {
            override fun write(b: Int) = throw IOException("full")
        }
        assertThrows(IncompleteSave::class.java) { saveTo(dir, { full }) { it.write(1) } }
        assertEquals(0, dir.list()?.size)
        dir.delete()
    }

    private companion object {
        const val DEVICE = "/api/drive/device"
        const val WORKSPACES = "/api/drive/workspaces"
        const val SHARED = "/api/drive/shared-with-me"
        const val REVOKED_WIPE = """{"error":"device_revoked","wipe":true}"""
        const val REVOKED_KEEP = """{"error":"device_revoked","wipe":false}"""
        private const val CLOCK = """{"error":"device_clock"}"""
        private const val STOPPED = """{"error":"KyDrive is not active for your organization","code":"org_not_active"}"""
    }

    @Test
    fun anOpenFileEndsWithTheOutageLimitWithoutAnyRequest() {
        val minute = 60_000L
        val start = PhoneTime(1_000_000L, 7)
        val later = mapOf(
            PhoneTime(start.elapsedMs + OutageClock.LIMIT_MS - minute, 7) to true,
            PhoneTime(start.elapsedMs + OutageClock.LIMIT_MS + minute, 7) to false,
            PhoneTime(start.elapsedMs + minute, 8) to false, // the phone restarted
        )
        for ((then, open) in later) {
            var since: PhoneTime? = null
            var now = start
            var fetched = 0
            val clock = OutageClock({ since }, { since = it }, { now })
            val reader = RangeReader(4, 4, { !clock.overdue() }) { _, n -> fetched++; ByteArray(n) }
            assertEquals(2, reader.read(0, 2, ByteArray(2)))
            assertFalse("no outage, no limit", clock.overdue())
            clock.failed()
            now = then
            assertEquals("at $then", open, runCatching { reader.read(2, 2, ByteArray(2)) }.isSuccess)
            assertEquals("bytes already fetched need no request", 1, fetched)
            assertEquals("looking changed the start", start, since)
        }
    }

    @Test
    fun aPhoneTheServerStillAcceptsEndsTheOutage() {
        val start = PhoneTime(1_000L, 7)
        var since: PhoneTime? = start
        val clock = OutageClock({ since }, { since = it }, { PhoneTime(2_000L, 7) })
        assertEquals(Verdict.PAUSED, Verdict.PAUSED.rechecked(clock) { false })
        for (v in Verdict.entries - Verdict.PAUSED) assertEquals(v, v.rechecked(clock) { error("asked for $v") })
        assertEquals(start, since)
        assertEquals(Verdict.OTHER, Verdict.PAUSED.rechecked(clock) { true })
        assertNull(since)
    }
}
