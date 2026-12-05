package org.kysecurity.drive.core

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.drive.BuildConfig
import java.net.InetSocketAddress
import java.net.URLEncoder

class ReviewPairingTest {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { start() }
    private val localOrigin = "http://127.0.0.1:${server.address.port}"

    private val demoPairUrl = "https://id.demo.krotri.app/review/pair"
    private val demoDriveOrigin = "https://drive.demo.krotri.app"
    private val validReviewCode = "KR-7F3A9-2K4M8-5N6P7-8Q9R2"
    private val validQrCode = "0123456789abcdef0123456789abcdef0123456789a"

    @After
    fun stop() = server.stop(0)

    private fun linkFor(srv: String, code: String = validQrCode): String =
        "kydrive://link?srv=${URLEncoder.encode(srv, "UTF-8")}&code=$code"

    @Test
    fun reviewCodeNormalizationRequiresAtLeast100BitsOfCrockfordBase32() {
        assertEquals(validReviewCode, ReviewCode.normalize("kr-7f3a9 2k4m8-5n6p7 8q9r2"))
        assertEquals(validReviewCode, ReviewCode.normalize("  KR-7F3A92K4M85N6P78Q9R2  "))
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9R")) // 19 symbols (< 100 bits)
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RI")) // 'I' forbidden in Crockford
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RL")) // 'L' forbidden
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RO")) // 'O' forbidden
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RU")) // 'U' forbidden
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9R!"))
        assertNull(ReviewCode.normalize("not-a-review-code"))
    }

    @Test
    fun validReviewCodeRoutesOnlyToCompiledDemoEndpointAndRedactsToString() {
        val route = ManualLinkRouter.route(validReviewCode.lowercase(), demoPairUrl, demoDriveOrigin)
        assertTrue(route is ManualLinkRoute.Review)
        val rev = route as ManualLinkRoute.Review
        assertEquals(validReviewCode, rev.code)
        assertEquals(demoPairUrl, rev.endpoint)
        assertEquals(demoDriveOrigin, rev.expectedOrigin)
        assertFalse(rev.toString().contains(validReviewCode))
        assertFalse(rev.toString().contains("7F3A9"))
    }

    @Test
    fun malformedReviewCodeFailsClosedLocally() {
        val cases = listOf(
            "KR-",
            "KR-SHORT",
            "KR-7F3A9-2K4M8-5N6P7-8Q9R",
            "KR-7F3A9-2K4M8-5N6P7-8Q9RO",
        )
        for (raw in cases) {
            val route = ManualLinkRouter.route(raw, demoPairUrl, demoDriveOrigin)
            assertEquals("malformed case $raw", ManualLinkRoute.Rejected(ManualLinkRejection.MALFORMED_REVIEW_CODE), route)
        }
    }

    @Test
    fun normalCodeNeverRoutesToDemoOrigin() {
        val normal = ManualLinkRouter.route(linkFor("https://drive.example.org"), demoPairUrl, demoDriveOrigin)
        assertTrue(normal is ManualLinkRoute.Normal)
        assertEquals("https://drive.example.org", (normal as ManualLinkRoute.Normal).link.origin)

        val demoLink = ManualLinkRouter.route(linkFor(demoDriveOrigin), demoPairUrl, demoDriveOrigin)
        assertEquals(ManualLinkRoute.Rejected(ManualLinkRejection.DEMO_ORIGIN_REQUIRES_REVIEW_CODE), demoLink)
    }

    @Test
    fun kyFlavorHasNoDemoOriginAndRefusesReviewCodes() {
        val route = ManualLinkRouter.route(validReviewCode, reviewPairUrl = "", reviewAppOrigin = "")
        assertEquals(ManualLinkRoute.Rejected(ManualLinkRejection.REVIEW_UNAVAILABLE), route)
    }

    @Test
    fun currentFlavorBuildConfigMatchesContract() {
        val route = ManualLinkRouter.route(validReviewCode, BuildConfig.REVIEW_PAIR_URL, BuildConfig.REVIEW_APP_ORIGIN)
        if (BuildConfig.BRAND_PROFILE == "krotri") {
            assertTrue(route is ManualLinkRoute.Review)
            val rev = route as ManualLinkRoute.Review
            assertEquals(demoPairUrl, rev.endpoint)
            assertEquals(demoDriveOrigin, rev.expectedOrigin)
        } else {
            assertEquals(ManualLinkRoute.Rejected(ManualLinkRejection.REVIEW_UNAVAILABLE), route)
        }
    }

    @Test
    fun exchangePostsOnlyToDemoOriginAndAcceptsMatchingDemoPayload() {
        val requestedOrigins = mutableListOf<String>()
        var seenMethod = ""
        var seenPath = ""
        var seenAuth: String? = "unset"
        var seenBody = ""
        server.createContext("/review/pair") { ex: HttpExchange ->
            seenMethod = ex.requestMethod
            seenPath = ex.requestURI.toString()
            seenAuth = ex.requestHeaders.getFirst("Authorization")
            seenBody = ex.requestBody.readBytes().toString(Charsets.UTF_8)
            val resp = JSONObject()
                .put("origin", demoDriveOrigin)
                .put("payload", linkFor(demoDriveOrigin))
                .toString()
                .toByteArray()
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }

        val route = ManualLinkRoute.Review(validReviewCode, demoPairUrl, demoDriveOrigin)
        val result = ReviewPairing.exchange(route) { origin ->
            requestedOrigins += origin
            Api(localOrigin)
        }

        assertEquals(listOf("https://id.demo.krotri.app"), requestedOrigins)
        assertEquals("POST", seenMethod)
        assertEquals("/review/pair", seenPath)
        assertNull(seenAuth)
        val sentJson = JSONObject(seenBody)
        assertEquals(validReviewCode, sentJson.getString("code"))
        assertEquals("kydrive", sentJson.getString("app"))

        assertTrue(result is ReviewExchangeResult.Ready)
        val ready = result as ReviewExchangeResult.Ready
        assertEquals(demoDriveOrigin, ready.link.origin)
        assertEquals(validQrCode, ready.link.code)
    }

    @Test
    fun parseResponseRefusesPayloadNamingAnotherOrigin() {
        val badCases = listOf(
            JSONObject().put("origin", "https://drive.krotri.app").put("payload", linkFor(demoDriveOrigin)),
            JSONObject().put("origin", "https://evil.example").put("payload", linkFor(demoDriveOrigin)),
            JSONObject().put("origin", "http://drive.demo.krotri.app").put("payload", linkFor(demoDriveOrigin)),
            JSONObject().put("origin", "https://drive.demo.krotri.app/path").put("payload", linkFor(demoDriveOrigin)),
            JSONObject().put("origin", demoDriveOrigin).put("payload", linkFor("https://drive.krotri.app")),
            JSONObject().put("origin", demoDriveOrigin).put("payload", linkFor("https://evil.example")),
            JSONObject().put("origin", demoDriveOrigin).put("payload", linkFor("https://drive.demo.krotri.app:8443")),
            JSONObject().put("origin", demoDriveOrigin).put("payload", ""),
            JSONObject().put("origin", demoDriveOrigin).put("payload", "https://drive.demo.krotri.app/not-kydrive"),
        )
        badCases.forEachIndexed { idx, json ->
            val res = ReviewPairing.parseResponse(json, demoDriveOrigin)
            assertTrue("bad case #$idx must be refused: $res", res is ReviewExchangeResult.Failed)
        }
    }

    @Test
    fun exchangeMaps4xxToInvalidCodeWithoutEchoingSecret() {
        server.createContext("/review/pair") { ex: HttpExchange ->
            ex.requestBody.readBytes()
            val resp = """{"error":"invalid_code"}""".toByteArray()
            ex.sendResponseHeaders(404, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }
        val route = ManualLinkRoute.Review(validReviewCode, demoPairUrl, demoDriveOrigin)
        val res = ReviewPairing.exchange(route) { Api(localOrigin) }
        assertEquals(ReviewExchangeResult.Failed(ReviewFailure.INVALID_CODE), res)
    }
}
