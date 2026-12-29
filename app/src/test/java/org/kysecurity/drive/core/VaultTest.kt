package org.kysecurity.drive.core

import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.util.Base64
import kotlin.concurrent.thread

/** What the app does around the Go library's checks: the requests, the limits on access, and a save. */
class VaultTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val asked = mutableListOf<String>()
    private var status = 200
    private var headers = emptyMap<String, String>()
    private var body = ByteArray(0)
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        createContext("/") { ex ->
            asked += "${ex.requestMethod} ${ex.requestURI} format=${ex.requestHeaders.getFirst("KyDrive-Vault-Format")} body=${ex.requestBody.readBytes().decodeToString()}"
            headers.forEach { (k, v) -> ex.responseHeaders.add(k, v) }
            ex.sendResponseHeaders(status, if (body.isEmpty()) -1 else body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        start()
    }
    private val api = Api("http://127.0.0.1:${server.address.port}", "kyd_ro.t", streamed = false)

    @After
    fun stop() = server.stop(0)

    private fun answer(status: Int, body: String, vararg headers: Pair<String, String>) {
        this.status = status
        this.body = body.toByteArray()
        this.headers = headers.toMap()
    }

    @Test
    fun aRawRequestReturnsEveryAnswer() {
        answer(200, "yes")
        val yes = api.fetch("PUT", "/api/x?y=1", mapOf("KyDrive-Vault-Format" to "2"), "sent".toByteArray(), 3)
        assertEquals("200 0 yes", "${yes.status} ${yes.retryAfter} ${yes.body.decodeToString()}")
        assertNull(yes.error)
        assertEquals("PUT /api/x?y=1 format=2 body=sent", asked.single())
        answer(503, """{"error":"busy"}""", "Retry-After" to "7")
        val busy = api.fetch("GET", "/api/x", emptyMap(), null, 100)
        assertEquals("""503 7 {"error":"busy"}""", "${busy.status} ${busy.retryAfter} ${busy.body.decodeToString()}")
        assertEquals(503 to "busy", busy.error!!.let { it.status to it.code })
        answer(401, """{"error":"device_revoked","wipe":true}""")
        val revoked = api.fetch("GET", "/api/x", emptyMap(), null, 100).error!!
        assertTrue(revoked.revoked && revoked.wipe == true)
        assertEquals("/api/x", revoked.path)
        answer(404, "")
        assertEquals(0, api.fetch("GET", "/api/x", emptyMap(), null, 100).body.size)
    }

    @Test
    fun aRawAnswerOverItsLimitIsAnError() {
        for (code in listOf(200, 500)) {
            answer(code, "1234")
            assertEquals(4, api.fetch("GET", "/api/x", emptyMap(), null, 4).body.size)
            assertThrows(AnswerTooLarge::class.java) { api.fetch("GET", "/api/x", emptyMap(), null, 3) }
        }
    }

    private fun trust(json: String, origin: String = "https://id.example") = ServerTrust(origin, json)

    @Test
    fun onlyAServerWithTheSameKeysIsTrusted() {
        val keys = """{"witness_key":"w","seen_witness_key":"s","deployment":"d","notice_keys":["1","2"]}"""
        fun account(origin: String = "https://id.example", w: String = "w", s: String = "s", d: String = "d", n: List<String> = listOf("2", "1")) =
            VaultAccount("u", "o", origin, w, s, d, n)
        val trust = trust(keys)
        assertTrue(trust.ready && trust.matches(account()))
        val others = listOf(account(origin = "https://other.example"), account(w = "x"), account(w = ""), account(s = ""), account(d = ""), account(n = listOf("1")), account(n = listOf("1", "2", "3")))
        others.forEachIndexed { i, a -> assertFalse("$i", trust.matches(a)) }
        val json = JSONObject(trust.json().decodeToString())
        assertEquals("https://id.example w s d", listOf("identity_origin", "witness_key", "seen_witness_key", "deployment").joinToString(" ", transform = json::getString))
        assertEquals(listOf("1", "2"), json.getJSONArray("notice_keys").strings())
        assertFalse(json.getBoolean("no_seen_witness"))
        assertTrue(JSONObject(trust("""{"witness_key":"w"}""").json().decodeToString()).getBoolean("no_seen_witness"))
    }

    @Test
    fun aBuildWithoutKeysTrustsNoServer() {
        val none = VaultAccount("u", "o", "https://id.example", "", "", "", emptyList())
        for (t in listOf(trust(""), trust("""{"witness_key":""}"""))) assertFalse(t.ready || t.matches(none))
        assertFalse(trust("""{"witness_key":"w"}""", "").ready)
    }

    @Test
    fun theRecordedAccountAnswerNamesTheServersKeys() = NativeAnswers().use { answers ->
        answers.on(NativeAnswers.ACCOUNT, "vault_account")
        val a = Api(answers.origin, "kyd_ro.t").vaultAccount()
        assertTrue(a.witnessKey.isNotEmpty())
        assertEquals(answers.body("vault_account").getString("witness_key"), a.witnessKey)
        assertTrue(trust("""{"witness_key":"${a.witnessKey}"}""", a.identityOrigin).matches(a))
    }

    private fun outcome(json: String) = VaultOutcome.parse(json.toByteArray())

    @Test
    fun anOutcomeKeepsWhatThePersonIsAsked() {
        assertEquals("ok", outcome("""{"code":"ok"}""").code)
        val asks = """{"code":"ack_required","ack":"h1","reduced":true,"held":true,"full":"org","acknowledge":{"signer":"ana","from":{"sequence":4},"lost":{"sequence":9}%s}}"""
        val o = outcome(asks.format(""))
        assertEquals(Restart("h1", "ana", 4, 9, false), o.restart)
        assertTrue(o.reduced && o.held && o.full == "org")
        assertFalse(outcome(asks.format(""","notice":"${"0".repeat(64)}"""")).restart!!.announced)
        assertTrue(outcome(asks.format(""","notice":"${"a".repeat(64)}"""")).restart!!.announced)
        assertEquals(KeyChange("ben", "k1", "k2"), outcome("""{"code":"key_changed","change":{"user":"ben","known":"k1","now":"k2"}}""").change)
        for (bad in listOf("", "[]", "{}")) assertThrows(VaultError::class.java) { outcome(bad) }
    }

    @Test
    fun onlyAnswersAboutTheLinkLeaveTheWorkspace() {
        fun thrown(json: String) = assertThrows(ApiError::class.java) { outcome(json).requireLink(api) }
        val wipe = thrown("""{"code":"device_revoked","wipe":true}""")
        assertTrue(wipe.revoked && wipe.wipe == true)
        assertEquals(false, thrown("""{"code":"device_revoked"}""").wipe)
        val deciding = thrown("""{"code":"device_wipe_pending","wipe":true}""")
        assertFalse(deciding.revoked)
        assertTrue(thrown("""{"code":"device_clock"}""").clockOff)
        for (code in listOf("ok", "forked", "refused", "busy", "key_lost", "new_code")) outcome("""{"code":"$code","wipe":true}""").requireLink(api)
        assertEquals("none of these asks the server", 0, asked.size)
    }

    @Test
    fun theAccountsRecordAloneDoesNotEndTheSignIn() = NativeAnswers().use { answers ->
        val native = Api(answers.origin, "kyd_ro.t")
        answers.on(NativeAnswers.ACCOUNT, "vault_account")
        outcome("""{"code":"sign_in_again"}""").requireLink(native)
        answers.answer(NativeAnswers.ACCOUNT, 401 to """{"error":"sign_in_again"}""")
        assertTrue(assertThrows(ApiError::class.java) { outcome("""{"code":"sign_in_again"}""").requireLink(native) }.signInAgain)
    }

    @Test
    fun listsAreReadAsTheLibraryWritesThem() {
        val items = VaultItem.parse(
            """[{"id":"d","kind":"folder","parent":"","state":"live","latest":0,"name":"Plans"},
                {"id":"f","kind":"file","parent":"d","state":"trashed","latest":3,"size":0,"name":"","name_error":true}]""".toByteArray(),
        )
        assertEquals(listOf(VaultItem("d", true, "", true, 0, null, "Plans"), VaultItem("f", false, "d", false, 3, 0, null)), items)
        assertEquals(listOf(VaultVersion(2, 5), VaultVersion(1, 0)), VaultVersion.parse("""[{"number":2,"size":5},{"number":1,"size":0}]""".toByteArray()))
        assertThrows(VaultError::class.java) { VaultItem.parse("null".toByteArray()) }
    }

    private fun download(plain: Long, into: (RandomAccessFile) -> Unit = {}): ByteArray =
        RandomAccessFile(tmp.newFile(), "rw").use { f -> api.vaultDownload("v/1", "f1", 3, plain, f).also { into(f) } }

    @Test
    fun aDownloadKeepsTheBytesAndTheManifest() {
        val manifest = """{"a":"?>~"}"""
        val sent = Base64.getUrlEncoder().withoutPadding().encodeToString(manifest.toByteArray())
        body = ByteArray(200_000) { it.toByte() }
        headers = mapOf("Kydrive-Vault-Revision" to sent)
        val got = download(198_400) {
            it.seek(0)
            assertArrayEquals(body, ByteArray(it.length().toInt()).also(it::readFully))
        }
        assertEquals(manifest, got.decodeToString())
        assertEquals("GET /api/vaults/v%2F1/files/f1/versions/3 format=2 body=", asked.single())
        headers = mapOf("Kydrive-Vault-Revision" to "***")
        assertThrows(TransferError::class.java) { download(198_400) }
        headers = emptyMap()
        assertThrows(TransferError::class.java) { download(198_400) }
    }

    @Test
    fun aDownloadTellsHowFarItIsAndEndsWhenToldTo() {
        headers = mapOf("Kydrive-Vault-Revision" to "e30")
        body = ByteArray(200_000)
        val seen = mutableListOf<Long>()
        RandomAccessFile(tmp.newFile(), "rw").use { f -> api.vaultDownload("v1", "f1", 3, 198_400, f, progress = seen::add) }
        assertEquals(seen.sorted(), seen)
        assertEquals(200_000L, seen.last())
        val e = assertThrows(IllegalStateException::class.java) {
            RandomAccessFile(tmp.newFile(), "rw").use { f -> api.vaultDownload("v1", "f1", 3, 198_400, f) { error("cancelled") } }
        }
        assertEquals("cancelled", e.message)
    }

    @Test
    fun theOwnWorkspaceIsThePersonalOneAndNoOther() {
        fun own(list: String): String? {
            answer(200, list)
            return api.personalVault()
        }
        val shared = """{"id":"w2","name":"Team","kind":"shared","role":"editor","vault":"v2"}"""
        fun mine(vault: String) = """{"id":"w1","name":"Mine","kind":"personal","role":"manager"$vault}"""
        assertEquals("v1", own("[$shared,${mine(""","vault":"v1"""")}]"))
        for (none in listOf("[]", "[$shared]", "[$shared,${mine("")}]", "[${mine(""","vault":""""")}]", "[${mine(""","vault":null""")}]")) assertNull(none, own(none))
        assertEquals("GET /api/drive/workspaces", asked.first().substringBefore(" format"))
    }

    @Test
    fun aDownloadStopsAtTheSizeTheWorkspaceNames() {
        headers = mapOf("Kydrive-Vault-Revision" to "e30")
        for (plain in listOf(0L, 1L, 65_535L, 65_536L, 65_537L)) {
            val chunks = maxOf(1, (plain + 65_535) / 65_536)
            assertTrue("$plain", sealedSize(plain) >= 1627 + 16 + plain + 16 * chunks)
        }
        body = ByteArray(sealedSize(10).toInt())
        download(10)
        body = ByteArray(sealedSize(10).toInt() + 1)
        assertThrows(TransferError::class.java) { download(10) }
    }

    /** A server that sends [status] and [head] at once and then a byte every 20 ms, for ever. Null: never a whole header. */
    private fun <T> dripping(head: String?, status: String = "200 OK", ask: (Api) -> T): T = ServerSocket(0, 8, InetAddress.getLoopbackAddress()).use { socket ->
        thread(isDaemon = true) {
            runCatching {
                while (true) {
                    val client = socket.accept()
                    thread(isDaemon = true) {
                        runCatching {
                            client.use {
                                val out = it.getOutputStream()
                                out.write("HTTP/1.1 $status\r\n${head ?: "X-Slow: "}".toByteArray())
                                while (true) {
                                    out.write('a'.code)
                                    out.flush()
                                    Thread.sleep(20)
                                }
                            }
                        }
                    }
                }
            }
        }
        ask(Api("http://127.0.0.1:${socket.localPort}", "kyd_ro.t", streamed = false))
    }

    @Test(timeout = 30_000)
    fun aSlowAnswerEnds() {
        val body = "Content-Length: 1000000\r\nKydrive-Vault-Revision: e30\r\n\r\n"
        for (head in listOf(null, body)) {
            dripping(head) { slow ->
                val answer = assertThrows(IOException::class.java) { slow.fetch("GET", "/api/x", emptyMap(), null, 1_000_000, ms = 300) }
                assertEquals("$head", Verdict.OUTAGE, slow.judge(answer))
                val file = assertThrows(IOException::class.java) {
                    RandomAccessFile(tmp.newFile(), "rw").use { slow.vaultDownload("v", "f", 3, 1_000_000, it, ms = 300) }
                }
                assertEquals("$head", Verdict.OUTAGE, slow.judge(file))
            }
        }
        dripping(null) { slow -> assertThrows(IOException::class.java) { slow.vaultAccess("v", ms = 300) } }
        for (head in listOf(null, body)) {
            dripping(head) { slow ->
                for (ask in listOf({ slow.vaultAccount(ms = 300) }, { slow.personalVault(ms = 300) })) {
                    assertEquals("$head", Verdict.OUTAGE, slow.judge(assertThrows(IOException::class.java) { ask() }))
                }
            }
        }
        dripping(body, "401 Unauthorized") { slow -> // no plain 401: its code never came
            val asks = listOf({ slow.vaultAccount(ms = 300) }, { slow.personalVault(ms = 300) }, { slow.vaultAccess("v", ms = 300) }, {
                RandomAccessFile(tmp.newFile(), "rw").use { slow.vaultDownload("v", "f", 3, 1_000_000, it, ms = 300) }
            })
            for ((i, ask) in asks.withIndex()) assertEquals("$i", Verdict.OUTAGE, slow.judge(assertThrows(IOException::class.java) { ask() }))
        }
        assertEquals("a gigabyte may take over a day at 8 KB a second", 120_000 + 125_000_000L, downloadMs(1_000_000_000))
    }

    @Test
    fun aTemporaryFileLosesItsNameOrIsNotUsed() {
        val named = tmp.newFile()
        unnamed(named).use {
            assertFalse(named.exists())
            it.write(1)
        }
        val stuck = object : File(tmp.newFile().path) {
            override fun delete() = false
        }
        assertThrows(IOException::class.java) { unnamed(stuck) }
        assertThrows(IOException::class.java) { unnamed(File(tmp.root, "none/x")) }
    }

    /** Ending the connection from another thread may have to wait for the read, so the limit is asked between reads. */
    @Test
    fun theLimitIsAskedAfterEveryReadOfARefusal() {
        var reads = 0
        val slow = object : HttpURLConnection(URI("http://127.0.0.1/api/x").toURL()) {
            override fun connect() = Unit
            override fun disconnect() = Unit
            override fun usingProxy() = false
            override fun getResponseCode() = 401
            override fun getErrorStream() = object : InputStream() {
                override fun read(): Int = error("read in pieces")
                override fun read(b: ByteArray, off: Int, len: Int): Int = 1.also { reads++; b[off] = 'a'.code.toByte() }
            }
        }
        val late = IOException("late")
        assertSame(late, assertThrows(IOException::class.java) { Api.error(slow) { if (reads >= 3) throw late } })
        assertEquals(3, reads)
    }

    @Test
    fun aCheckThatTookTooLongIsAnOutage() {
        val missing = ApiError(404, "gone", null, "/api/x", "", "")
        for (last in listOf(null, missing)) assertEquals(Verdict.OUTAGE, api.judge(checkFailed(Exception(CHECK_TIME), last)))
        for (other in listOf(null, "The check needs too much data")) assertEquals(Verdict.OTHER, api.judge(checkFailed(Exception(other), null)))
        assertSame(missing, checkFailed(Exception("not found"), missing))
        val library = File("../gocore/kydrive-server/pkg/vaultmobile/host.go")
        assumeTrue("built without the library's source", library.exists())
        assertTrue("the library's own words", "errors.New(\"$CHECK_TIME\")" in library.readText())
    }

    @Test
    fun missingContentsAreNoOutage() {
        answer(503, """{"error":"The file's contents are missing","code":"content_missing"}""")
        val e = assertThrows(ApiError::class.java) { download(10) }
        assertEquals(Verdict.OTHER, api.judge(e))
        answer(503, """{"error":"busy"}""")
        assertEquals(Verdict.OUTAGE, api.judge(assertThrows(ApiError::class.java) { download(10) }))
        for (own in listOf(OutdatedApp(), NoVaultKey(), VaultError("x"))) assertEquals(Verdict.OTHER, api.judge(own))
    }

    @Test
    fun accessIsAskedOfTheWorkspaceItself() {
        api.vaultAccess("v1")
        assertEquals("GET /api/vaults/v1/notices format=2 body=", asked.single())
        answer(403, """{"error":"Vault access denied"}""")
        assertEquals(403, assertThrows(ApiError::class.java) { api.vaultAccess("v1") }.status)
    }

    private inner class Clock {
        var now = PhoneTime(1_000_000, 1)
        var answer: () -> Unit = {}
        var asks = 0
        var ended = 0
        val waiting = mutableListOf<() -> Unit>()
        val access: VaultAccess = VaultAccess(now, { now }, { waiting += it }, { end() }) {
            asks++
            answer()
        }

        fun pass(ms: Long) {
            now = now.copy(elapsedMs = now.elapsedMs + ms)
        }

        private fun end() {
            assertFalse("closing waits for reads, so never under the lock", Thread.holdsLock(access))
            ended++
        }

        fun background() = waiting.toList().also { waiting.clear() }.forEach { it() }
        fun refused() = assertThrows(IOException::class.java) { access.require() }
    }

    private val minute = 60_000L

    @Test
    fun readingAsksAgainAfterFiveMinutesWithoutWaiting() {
        val c = Clock()
        c.pass(5 * minute - 1)
        c.access.require()
        assertEquals(0, c.waiting.size)
        c.pass(1)
        repeat(3) { c.access.require() }
        assertEquals("one question at a time", 1, c.waiting.size)
        assertEquals("a read never waits for it", 0, c.asks)
        c.background()
        c.pass(5 * minute - 1)
        c.access.require()
        assertEquals(1 to 0, c.asks to c.waiting.size)
    }

    @Test
    fun aRefusalEndsTheFileForGood() {
        for (status in listOf(400, 401, 403, 404, 409)) {
            val c = Clock()
            val no = ApiError(status, "", null, "/x", "")
            c.answer = { throw no }
            c.pass(5 * minute)
            c.access.require()
            assertEquals(0, c.ended)
            c.background()
            assertEquals("closed without another read", 1, c.ended)
            assertSame(no, c.refused())
            c.answer = {}
            c.pass(minute)
            assertSame("$status", no, c.refused())
            assertEquals(1 to 1, c.asks to c.ended)
        }
        val c = Clock()
        c.answer = { throw ApiError(403, "", null, "/x", "") }
        c.pass(10 * minute)
        c.refused()
        assertEquals("a read that waited closes it too", 1, c.ended)
    }

    @Test
    fun withoutAnAnswerReadingStopsAfterTenMinutesAndGoesOnWithTheNextOne() {
        for (none in listOf(IOException("offline"), ApiError(503, "", null, "/x", ""), ApiError(429, "", null, "/x", ""), ApiError(408, "", null, "/x", ""))) {
            val c = Clock()
            c.answer = { throw none }
            c.pass(5 * minute)
            c.access.require()
            c.background()
            c.access.require()
            assertEquals("not again within 30 seconds", 0, c.waiting.size)
            c.pass(30_000)
            c.access.require()
            c.background()
            c.pass(5 * minute - 30_000 - 1)
            c.access.require()
            c.background()
            c.pass(1)
            val asks = c.asks
            assertSame(none, c.refused())
            assertEquals("asked a moment ago", asks, c.asks)
            c.pass(30_000)
            assertSame(none, c.refused())
            assertEquals(asks + 1, c.asks)
            c.answer = {}
            c.pass(30_000)
            c.access.require()
            c.access.require()
            assertEquals(asks + 2 to 0, c.asks to c.ended)
        }
    }

    @Test
    fun aRestartOfThePhoneMakesReadingWaitForAnAnswer() {
        val c = Clock()
        c.now = PhoneTime(1_000_001, 2)
        c.answer = { throw IOException("offline") }
        c.refused()
        assertEquals(1, c.asks)
    }

    @Test
    fun accessCountsFromTheQuestionNotTheAnswer() {
        val c = Clock()
        c.pass(10 * minute)
        c.answer = { c.pass(4 * minute) }
        c.access.require()
        c.pass(minute)
        c.access.require()
        assertEquals("five minutes after the question", 1, c.waiting.size)
    }

    private class Plain(val data: ByteArray, val broken: Long = Long.MAX_VALUE) : PlainFile {
        var most = 0
        override val size = data.size.toLong()
        override fun read(offset: Long, length: Int): ByteArray {
            most = maxOf(most, length)
            if (offset >= broken) throw TransferError("damaged")
            return data.copyOfRange(offset.toInt(), offset.toInt() + length)
        }
        override fun close() = Unit
    }

    private val data = ByteArray(PlainFile.PIECE * 2 + 5) { (it * 7).toByte() }

    @Test
    fun aSaveWritesTheWholeFileInPieces() {
        for (d in listOf(data, ByteArray(0))) {
            val out = ByteArrayOutputStream()
            val plain = Plain(d)
            saveVaultFile(plain, {}, { out }, { out.size().toLong() })
            assertArrayEquals(d, out.toByteArray())
            assertTrue(plain.most <= PlainFile.PIECE)
        }
        saveVaultFile(Plain(data), {}, { ByteArrayOutputStream() }, { null })
        assertThrows(IncompleteSave::class.java) { saveVaultFile(Plain(data), {}, { ByteArrayOutputStream() }, { 4 }) }
    }

    @Test
    fun aSaveThatIsNotAllowedLeavesTheDocumentAlone() {
        var opened = 0
        val e = assertThrows(IOException::class.java) { saveVaultFile(Plain(data), { throw IOException("ended") }, { opened++; ByteArrayOutputStream() }, { null }) }
        assertFalse(e is IncompleteSave)
        assertEquals(0, opened)
        assertThrows(LocalError::class.java) { saveVaultFile(Plain(data), {}, { throw IOException("gone") }, { null }) }
    }

    @Test
    fun aSaveStopsBeforeThePieceThatIsNoLongerAllowed() {
        val out = ByteArrayOutputStream()
        var asks = 0
        // Once before the document is opened, then before every piece, and at the end.
        assertThrows(IncompleteSave::class.java) { saveVaultFile(Plain(data), { if (++asks == 3) throw IOException("ended") }, { out }, { null }) }
        assertEquals(PlainFile.PIECE, out.size())
        asks = 0
        assertThrows(IncompleteSave::class.java) { saveVaultFile(Plain(data), { if (++asks == 5) throw IOException("ended") }, { ByteArrayOutputStream() }, { null }) }
        assertThrows(IncompleteSave::class.java) { saveVaultFile(Plain(data, broken = 1), {}, { ByteArrayOutputStream() }, { null }) }
        val full = object : OutputStream() {
            override fun write(b: Int) = throw IOException("full")
        }
        assertThrows(IncompleteSave::class.java) { saveVaultFile(Plain(data), {}, { full }, { null }) }
    }
}
