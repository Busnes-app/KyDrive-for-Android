package org.kysecurity.drive.core

import java.io.IOException
import java.io.OutputStream

/** What a failed request says about this phone's link. Only [UNLINKED] and [WIPE] delete anything. */
enum class Verdict {
    /** About the request, not the phone: a refused folder, a conflict, a damaged transfer. */
    OTHER,

    /** No usable answer: offline, a timeout, TLS trouble, a redirect, a 5xx or a rate limit. */
    OUTAGE,

    /** The server did not accept the phone. Access pauses and is tried again. */
    PAUSED,

    /** Confirmed revocation without a wipe: the link ends and nothing else is touched. */
    UNLINKED,

    /** Confirmed revocation with a wipe. */
    WIPE,
}

/**
 * Judges [e], which a request of this Api threw. A revocation counts only when a second route
 * gives the same answer, wipe flag included; blocking then, so call it off the main thread.
 */
fun Api.judge(e: Throwable): Verdict = when {
    e is TransferError -> Verdict.OTHER
    e !is ApiError -> if (e is IOException) Verdict.OUTAGE else Verdict.OTHER
    e.revoked -> when (val second = probe(e.path)) {
        null -> Verdict.OTHER // the server accepts the phone after all
        else -> when {
            second !is ApiError || !second.revoked || second.wipe != e.wipe -> Verdict.PAUSED
            e.wipe == true -> Verdict.WIPE
            else -> Verdict.UNLINKED
        }
    }
    e.status == 401 -> Verdict.PAUSED
    e.status >= 500 || e.status in 300..399 || e.status == 408 || e.status == 429 -> Verdict.OUTAGE
    else -> Verdict.OTHER
}

/**
 * How long the server has been failing to answer. Access pauses once that reaches [LIMIT_MS];
 * [since] and [store] keep the start of the outage across launches.
 */
class OutageClock(private val since: () -> Long?, private val store: (Long?) -> Unit, private val now: () -> Long = System::currentTimeMillis) {
    /** Whether an outage has started and no success has ended it. */
    val running: Boolean get() = since() != null

    fun answered() {
        if (since() != null) store(null)
    }

    /** Records a failure; true once the outage has lasted long enough to pause access. */
    fun failed(): Boolean {
        val at = now()
        // A start in the future means the clock was set back: count again from now.
        val start = since()?.takeIf { it <= at } ?: at.also(store)
        return at - start >= LIMIT_MS
    }

    companion object {
        const val LIMIT_MS = 24 * 60 * 60 * 1000L
    }
}

/**
 * Runs [download] into the document the user chose. [open] truncates it, so it is called only
 * once content arrives: a refused download leaves a file that was already there as it was.
 * [delete] removes only a half-written copy or the empty document the picker made ([size] 0).
 */
fun saveTo(size: Long?, open: () -> OutputStream, delete: () -> Unit, download: (OutputStream) -> Unit) {
    var out: OutputStream? = null
    val lazy = object : OutputStream() {
        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) = (out ?: open().also { out = it }).write(b, off, len)
    }
    try {
        try {
            download(lazy)
            if (out == null) out = open() // an empty file
        } finally {
            out?.close()
        }
    } catch (e: Exception) {
        if (out != null || size == 0L) runCatching(delete)
        throw e
    }
}
