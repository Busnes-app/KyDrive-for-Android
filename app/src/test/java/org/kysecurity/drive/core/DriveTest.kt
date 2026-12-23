package org.kysecurity.drive.core

import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetSocketAddress

class DriveTest {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { start() }
    private val seen = mutableListOf<String>()
    private val waits = mutableListOf<Long>()

    @After
    fun stop() = server.stop(0)

    @Test
    fun namesTheServerRefusesAreCaughtFirst() {
        for (bad in listOf("", " a", "a ", ".", "..", "a/b", "a\\b", "a\u0000b", "a\u200Bb", "x".repeat(256))) {
            assertTrue(bad, !Drive.validName(bad))
        }
        assertTrue(Drive.validName("Résumé 2026 (final).pdf"))
    }

    /** Uploads five bytes; the completion answers [answers] in turn (status to Retry-After), then 201. */
    private fun upload(vararg answers: Pair<Int, String?>): FileItem {
        val left = answers.toMutableList()
        server.createContext("/api/drive/") { ex ->
            ex.requestBody.readBytes()
            val step = "${ex.requestMethod} ${ex.requestURI.path.substringAfterLast('/')}"
            seen += step
            val (status, body) = when (step) {
                "POST upload-sessions" -> 201 to """{"id":"s1"}"""
                "PUT s1" -> 204 to ""
                "DELETE s1" -> 500 to "" // changes nothing: the busy answer is the one reported
                else -> left.removeFirstOrNull()?.let { (status, retry) ->
                    retry?.let { ex.responseHeaders.add("Retry-After", it) }
                    status to """{"error":"busy"}"""
                } ?: (201 to """{"id":"f1","workspace":"w","name":"a.txt","revision":1,"size":5}""")
            }
            val bytes = body.toByteArray()
            ex.sendResponseHeaders(status, if (bytes.isEmpty()) -1 else bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        val api = Api("http://127.0.0.1:${server.address.port}", "kyd_t")
        return Drive(api) { waits += it }.upload("w", "", "a.txt", 5, null, "hello".byteInputStream())
    }

    @Test
    fun aBusyServerIsAskedToSaveAgainWithoutSendingTheFileAgain() {
        assertEquals("f1", upload(503 to "7", 503 to "0", 503 to "3600").id)
        assertEquals(listOf("POST upload-sessions", "PUT s1") + List(4) { "POST complete" }, seen)
        assertEquals(listOf(7_000L, 1_000L, 30_000L), waits)
    }

    @Test
    fun aServerThatStaysBusyIsReportedAfterFiveTries() {
        val e = assertThrows(ApiError::class.java) { upload(*Array(9) { 503 to "5" }) }
        assertEquals(503, e.status)
        assertEquals(listOf("POST upload-sessions", "PUT s1") + List(5) { "POST complete" } + "DELETE s1", seen)
        assertEquals(4, waits.size)
    }

    @Test
    fun onlyTheServersOwnBusyAnswerIsTriedAgain() {
        // A proxy's page names no wait, and after any other answer the file may have been saved.
        for (answer in listOf(503 to null, 503 to "Wed, 23 Dec 2026 00:00:00 GMT", 502 to "5", 409 to "5", 500 to "5")) {
            runCatching { server.removeContext("/api/drive/") }
            seen.clear()
            val e = assertThrows(ApiError::class.java) { upload(answer) }
            assertEquals(answer.first, e.status)
            assertEquals(listOf("POST upload-sessions", "PUT s1", "POST complete"), seen)
        }
        assertTrue(waits.isEmpty())
    }
}
