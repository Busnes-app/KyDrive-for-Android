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

    private val busy = """{"error":"Server busy completing uploads; retry"}"""

    /** Uploads five bytes; the completion answers [answers] in turn (status to Retry-After) with [bodies], the last for the rest, then 201. */
    private fun upload(vararg answers: Pair<Int, String?>, bodies: List<String> = listOf(busy)): FileItem {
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
                    status to bodies.getOrElse(answers.size - left.size - 1) { bodies.last() }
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
        val reasons = listOf(
            busy,
            """{"error":"KyDrive is temporarily unavailable; try again","code":"unavailable"}""",
            """{"error":"Storage grant is being refreshed; try again shortly"}""",
        )
        assertEquals("f1", upload(503 to "7", 503 to "0", 503 to "3600", bodies = reasons).id)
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
        // After any other answer the file may have been saved.
        for (answer in listOf(503 to null, 503 to "Wed, 23 Dec 2026 00:00:00 GMT", 502 to "5", 409 to "5", 500 to "5")) {
            runCatching { server.removeContext("/api/drive/") }
            seen.clear()
            val e = assertThrows(ApiError::class.java) { upload(answer) }
            assertEquals(answer.first, e.status)
            assertEquals(listOf("POST upload-sessions", "PUT s1", "POST complete"), seen)
        }
        assertTrue(waits.isEmpty())
    }

    /** Answers each part of "hello" with [answers] in turn, then 204, and the session's state with [received] bytes. */
    private fun parts(received: Long, vararg answers: Int): List<String> {
        val left = answers.toMutableList()
        val sent = mutableListOf<String>()
        server.createContext("/api/drive/") { ex ->
            val body = String(ex.requestBody.readBytes())
            val step = "${ex.requestMethod} ${ex.requestURI.path.substringAfterLast('/')}"
            val (status, answer) = when (step) {
                "POST upload-sessions" -> 201 to """{"id":"s1"}"""
                "PUT s1" -> {
                    sent += "${ex.requestHeaders.getFirst("Content-Range")} $body"
                    (left.removeFirstOrNull() ?: 204) to """{"error":"The upload took too long; send it again"}"""
                }
                "GET s1" -> 200 to """{"received":$received}"""
                "GET workspaces" -> 200 to "[]"
                else -> 201 to """{"id":"f1","workspace":"w","name":"a.txt","revision":1,"size":5}"""
            }
            val bytes = if (status == 204) ByteArray(0) else answer.toByteArray()
            ex.sendResponseHeaders(status, if (bytes.isEmpty()) -1 else bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        val api = Api("http://127.0.0.1:${server.address.port}", "kyd_t")
        val e = runCatching { Drive(api).upload("w", "", "a.txt", 5, null, "hello".byteInputStream()) }.exceptionOrNull()
        return sent + listOfNotNull((e as? ApiError)?.status?.toString())
    }

    @Test
    fun aPartThatTookTooLongIsSentAgainFromWhereTheServerIs() {
        assertEquals(listOf("bytes 0-4/5 hello", "bytes 2-4/5 llo"), parts(2, 408))
    }

    @Test
    fun aPartIsNotSentAgainForever() {
        assertEquals(List(5) { "bytes 0-4/5 hello" } + "408", parts(0, 408, 408, 408, 408, 408, 408))
    }

    @Test
    fun aRefusedPartIsNotSentAgain() {
        assertEquals(listOf("bytes 0-4/5 hello", "413"), parts(0, 413))
    }

    /** A proxy in front can answer so after the file was saved: nothing is sent again or cancelled. */
    @Test
    fun aProxysBusyPageIsNotTheServersAnswer() {
        for (page in listOf("<html><h1>503 Service Unavailable</h1></html>", """{"code":"unavailable","message":"no healthy upstream"}""", "")) {
            for (before in 0..4 step 4) {
                runCatching { server.removeContext("/api/drive/") }
                seen.clear()
                val e = assertThrows(ApiError::class.java) { upload(*Array(9) { 503 to "5" }, bodies = List(before) { busy } + page) }
                assertEquals(503, e.status)
                assertEquals(listOf("POST upload-sessions", "PUT s1") + List(before + 1) { "POST complete" }, seen)
            }
        }
    }
}
