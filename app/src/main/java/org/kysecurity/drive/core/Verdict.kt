package org.kysecurity.drive.core

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.io.RandomAccessFile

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
 * Saves a [download] to the document the user chose. The download is finished and checked in a
 * temporary file under [dir] first, and only then does [open] truncate the document: a download
 * that fails at any point leaves it as it was. Nothing here deletes the document, because the
 * app can't tell one the picker just made from one that was already there.
 *
 * The temporary file loses its name as soon as it is open, so a crash leaves no copy behind.
 */
fun saveTo(dir: File, open: () -> OutputStream, download: (OutputStream) -> Unit) {
    val name = File.createTempFile("save", null, dir)
    val temp = try {
        RandomAccessFile(name, "rw")
    } finally {
        name.delete()
    }
    temp.use {
        FileOutputStream(it.fd).buffered().let { out ->
            download(out)
            out.flush()
        }
        it.seek(0)
        val copy = FileInputStream(it.fd)
        open().use { out -> copy.copyTo(out) }
    }
}
