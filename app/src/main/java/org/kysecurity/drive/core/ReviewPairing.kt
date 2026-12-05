package org.kysecurity.drive.core

import org.json.JSONObject
import java.net.URI
import java.net.URISyntaxException

/**
 * Store-reviewer pairing codes (`KR-XXXXX-XXXXX-XXXXX-XXXXX`, >= 20 Crockford base32 symbols =
 * 100+ bits of entropy). Pure JVM; no Android imports.
 */
object ReviewCode {
    private const val MIN_SYMBOLS = 20
    private val CROCKFORD = Regex("^[0-9A-HJKMNP-TV-Z]+$")

    /** True when the user's entry is intended as a `KR-` review code rather than a `kydrive://` link. */
    fun looksLikeReviewCode(raw: String): Boolean = raw.trim().uppercase().startsWith("KR-")

    /**
     * Validates and canonicalizes a `KR-` review code into `KR-XXXXX-...`. Rejects anything with
     * fewer than 20 Crockford base32 symbols or any non-Crockford character (including I, L, O, U).
     */
    fun normalize(raw: String): String? {
        val trimmed = raw.trim().uppercase()
        if (!trimmed.startsWith("KR-")) return null
        val rest = trimmed.removePrefix("KR-")
        if (rest.isEmpty()) return null
        val sb = StringBuilder(rest.length)
        for (ch in rest) {
            when {
                ch == '-' || ch == ' ' -> continue
                else -> sb.append(ch)
            }
        }
        val symbols = sb.toString()
        if (symbols.length < MIN_SYMBOLS || !CROCKFORD.matches(symbols)) return null
        return "KR-" + symbols.chunked(5).joinToString("-")
    }
}

enum class ManualLinkRejection {
    EMPTY,
    MALFORMED_REVIEW_CODE,
    REVIEW_UNAVAILABLE,
    DEMO_ORIGIN_REQUIRES_REVIEW_CODE,
    INVALID_LINK,
}

sealed interface ManualLinkRoute {
    data class Review(val code: String, val endpoint: String, val expectedOrigin: String) : ManualLinkRoute {
        override fun toString(): String = "Review(endpoint=$endpoint, expectedOrigin=$expectedOrigin, code=<redacted>)"
    }

    data class Normal(val link: LinkUri) : ManualLinkRoute

    data class Rejected(val reason: ManualLinkRejection) : ManualLinkRoute
}

/**
 * Classifies manual pairing input before any network call:
 * - `KR-` review codes are routed exclusively to the compiled-in demo review endpoint and fail
 *   closed locally when malformed or when the build has no review endpoint configured.
 * - Normal `kydrive://link` codes are never allowed to target the demo app origin.
 */
object ManualLinkRouter {
    fun route(raw: String, reviewPairUrl: String, reviewAppOrigin: String): ManualLinkRoute {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ManualLinkRoute.Rejected(ManualLinkRejection.EMPTY)

        if (ReviewCode.looksLikeReviewCode(trimmed)) {
            val normalized = ReviewCode.normalize(trimmed)
                ?: return ManualLinkRoute.Rejected(ManualLinkRejection.MALFORMED_REVIEW_CODE)
            val pairEndpoint = parseEndpoint(reviewPairUrl)
                ?: return ManualLinkRoute.Rejected(ManualLinkRejection.REVIEW_UNAVAILABLE)
            val expected = LinkUri.parseOrigin(reviewAppOrigin)
                ?: return ManualLinkRoute.Rejected(ManualLinkRejection.REVIEW_UNAVAILABLE)
            return ManualLinkRoute.Review(
                code = normalized,
                endpoint = pairEndpoint.first + pairEndpoint.second,
                expectedOrigin = expected,
            )
        }

        val parsed = LinkUri.parse(trimmed)
            ?: return ManualLinkRoute.Rejected(ManualLinkRejection.INVALID_LINK)
        val demoOrigin = LinkUri.parseOrigin(reviewAppOrigin)
        if (demoOrigin != null && parsed.origin.equals(demoOrigin, ignoreCase = true)) {
            return ManualLinkRoute.Rejected(ManualLinkRejection.DEMO_ORIGIN_REQUIRES_REVIEW_CODE)
        }
        return ManualLinkRoute.Normal(parsed)
    }

    /** Parses an HTTPS endpoint URL into `(bareOrigin, path)`, refusing userinfo, query or fragment. */
    internal fun parseEndpoint(url: String): Pair<String, String>? {
        val uri = try {
            URI(url.trim())
        } catch (_: URISyntaxException) {
            return null
        }
        val host = uri.host?.lowercase() ?: return null
        val path = uri.rawPath.orEmpty()
        if (uri.scheme != "https" || uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
        if (path.isEmpty() || !path.startsWith("/")) return null
        val origin = "https://" + host + if (uri.port == -1) "" else ":${uri.port}"
        return origin to path
    }
}

enum class ReviewFailure {
    INVALID_CODE,
    ORIGIN_MISMATCH,
    INVALID_RESPONSE,
    UNREACHABLE,
}

sealed interface ReviewExchangeResult {
    data class Ready(val link: LinkUri) : ReviewExchangeResult
    data class Failed(val reason: ReviewFailure) : ReviewExchangeResult
}

/**
 * Posts a validated `KR-` review code solely to the compiled-in demo review endpoint and verifies
 * that both the top-level `origin` and the returned `kydrive://link` payload name the exact
 * expected demo app origin before handing off to normal confirmation and device linking.
 */
object ReviewPairing {
    const val APP_ID = "kydrive"

    fun exchange(
        route: ManualLinkRoute.Review,
        apiFactory: (origin: String) -> Api,
    ): ReviewExchangeResult {
        val (endpointOrigin, path) = ManualLinkRouter.parseEndpoint(route.endpoint)
            ?: return ReviewExchangeResult.Failed(ReviewFailure.INVALID_RESPONSE)
        val json = try {
            apiFactory(endpointOrigin).exchangeReviewCode(path, route.code, APP_ID)
        } catch (e: ApiError) {
            return if (e.status in 400..499) {
                ReviewExchangeResult.Failed(ReviewFailure.INVALID_CODE)
            } else {
                ReviewExchangeResult.Failed(ReviewFailure.UNREACHABLE)
            }
        } catch (_: Exception) {
            return ReviewExchangeResult.Failed(ReviewFailure.UNREACHABLE)
        }
        return parseResponse(json, route.expectedOrigin)
    }

    fun parseResponse(json: JSONObject, expectedOrigin: String): ReviewExchangeResult {
        val expected = LinkUri.parseOrigin(expectedOrigin)
            ?: return ReviewExchangeResult.Failed(ReviewFailure.ORIGIN_MISMATCH)
        val returnedOrigin = LinkUri.parseOrigin(json.optString("origin"))
            ?: return ReviewExchangeResult.Failed(ReviewFailure.ORIGIN_MISMATCH)
        if (!returnedOrigin.equals(expected, ignoreCase = true)) {
            return ReviewExchangeResult.Failed(ReviewFailure.ORIGIN_MISMATCH)
        }
        val payload = json.optString("payload").trim()
        if (payload.isEmpty()) return ReviewExchangeResult.Failed(ReviewFailure.INVALID_RESPONSE)
        val link = LinkUri.parse(payload)
            ?: return ReviewExchangeResult.Failed(ReviewFailure.INVALID_RESPONSE)
        if (!link.origin.equals(expected, ignoreCase = true)) {
            return ReviewExchangeResult.Failed(ReviewFailure.ORIGIN_MISMATCH)
        }
        return ReviewExchangeResult.Ready(link)
    }
}
