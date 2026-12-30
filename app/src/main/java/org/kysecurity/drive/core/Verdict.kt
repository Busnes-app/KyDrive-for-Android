package org.kysecurity.drive.core

import org.json.JSONException
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.OutputStream
import java.io.RandomAccessFile

/** What a failed request says about this phone's link. Only [UNLINKED] and [WIPE] delete anything. */
enum class Verdict {
    /** About the request, not the phone: a refused folder, a conflict, a damaged transfer. */
    OTHER,

    /** No usable answer: offline, a timeout, TLS trouble, a redirect, a 5xx, a rate limit or JSON of an unexpected shape. */
    OUTAGE,

    /** The server did not accept the phone. Access pauses and is tried again. */
    PAUSED,

    /** This phone's clock and the server's are too far apart. Access pauses; the link and everything else stay. */
    CLOCK,

    /** The person's organization is stopped for now. Access pauses; the link and everything else stay. */
    INACTIVE,

    /** The sign-in ran out or was ended. Access pauses until the person signs in again; the link and everything else stay. */
    SIGN_IN,

    /** The answer is about an earlier link of this phone, so nothing was touched. */
    STALE,

    /** Confirmed revocation without a wipe: the link ends and nothing else is touched. */
    UNLINKED,

    /** Confirmed revocation with a wipe. */
    WIPE,
}

/**
 * Judges [e], which a request of this Api threw. A revocation counts only when a second route
 * ([Api.probe]; for a read-only link both of its two) gives the same answer, wipe flag included;
 * blocking then, so call it off the main thread.
 */
fun Api.judge(e: Throwable): Verdict = when {
    e is TransferError || e is LocalError || e is AnswerTooLarge || e is VaultError -> Verdict.OTHER
    e !is ApiError -> if (e is IOException || e is JSONException) Verdict.OUTAGE else Verdict.OTHER
    e.revoked -> probe(e.path).let { others ->
        when {
            null in others -> Verdict.OTHER // the server accepts the phone after all
            !others.all { it is ApiError && it.revoked && it.wipe == e.wipe } -> Verdict.PAUSED
            e.wipe == true -> Verdict.WIPE
            else -> Verdict.UNLINKED
        }
    }
    e.clockOff -> Verdict.CLOCK
    e.signInAgain -> Verdict.SIGN_IN
    e.status == 401 -> Verdict.PAUSED
    e.inactive -> Verdict.INACTIVE
    e.contentMissing -> Verdict.OTHER
    e.status >= 500 || e.status in 300..399 || e.status == 408 || e.status == 429 -> Verdict.OUTAGE
    else -> Verdict.OTHER
}

/**
 * This verdict about the phone once it is known whose link it is about and what was done.
 * [earlierLink]: another link has replaced the one asked with. [unfinished]: a confirmed
 * revocation left something behind.
 */
fun Verdict.settled(earlierLink: Boolean, unfinished: Boolean): Verdict = when (this) {
    Verdict.PAUSED, Verdict.CLOCK, Verdict.INACTIVE, Verdict.SIGN_IN, Verdict.UNLINKED, Verdict.WIPE -> if (earlierLink) Verdict.STALE else if (unfinished) Verdict.PAUSED else this
    else -> this
}

/**
 * This verdict after a plain `401`, which can come from a route that takes sessions only: asks the
 * device route once. If the server [accepts] the phone, only the request was refused, and the
 * answer ends an outage on [clock].
 */
fun Verdict.rechecked(clock: OutageClock, accepts: () -> Boolean): Verdict {
    if (this != Verdict.PAUSED || !accepts()) return this
    clock.answered()
    return Verdict.OTHER
}

/** A moment on the clock nobody can set: [elapsedMs] since the phone started, and which start that was. */
data class PhoneTime(val elapsedMs: Long, val boot: Int) {
    /** Whether [now] is less than [limitMs] after this moment. Never after a restart: nothing says how long that took. */
    fun within(limitMs: Long, now: PhoneTime): Boolean = now.boot == boot && now.elapsedMs - elapsedMs in 0 until limitMs
}

/**
 * How long the server has been failing to answer. Access pauses once that reaches [LIMIT_MS];
 * [since] and [store] keep the start of the outage across launches. The wall clock plays no part, and
 * after a restart of the phone nothing says how long the outage has been, so access pauses then too.
 */
class OutageClock(private val since: () -> PhoneTime?, private val store: (PhoneTime?) -> Unit, private val now: () -> PhoneTime) {
    /** Whether an outage has started and no success has ended it. */
    val running: Boolean get() = since() != null

    fun answered() {
        if (since() != null) store(null)
    }

    /** Records a failure; true once the outage has lasted long enough to pause access. */
    fun failed(): Boolean {
        if (since() == null) store(now())
        return overdue()
    }

    /** Whether the running outage has lasted long enough to pause access. Asks and records nothing. */
    fun overdue(): Boolean {
        val start = since() ?: return false
        return !start.within(LIMIT_MS, now())
    }

    companion object {
        const val LIMIT_MS = 24 * 60 * 60 * 1000L
    }
}

/**
 * Whether this verdict on a failed request pauses access, counting an outage on [clock]. A pause
 * also ends every file handed to another app, through [closeFiles].
 */
fun Verdict.pauses(clock: OutageClock, closeFiles: () -> Unit): Boolean =
    (this == Verdict.PAUSED || this == Verdict.CLOCK || this == Verdict.INACTIVE || this == Verdict.SIGN_IN || (this == Verdict.OUTAGE && clock.failed())).also { if (it) closeFiles() }

/**
 * Saves a [download] to the document the user chose. The download is finished and checked in a
 * temporary file under [dir] first, and only then does [open] truncate the document: a download
 * that fails at any point leaves it as it was. Nothing here deletes the document, because the
 * app can't tell one the picker just made from one that was already there.
 *
 * The temporary file loses its name before anything is written to it, so it is gone however this
 * ends, a killed process included. [onServerAnswered] runs once the download is complete, before
 * the local copy, so a copy that ends late cannot clear a newer outage. When [documentSize] reports
 * a size, the document is checked against the temporary file afterwards. Throws [IncompleteSave]
 * when only the last copy failed, or when the document ends up a different size than the download.
 */
fun saveTo(
    dir: File,
    open: () -> OutputStream,
    documentSize: () -> Long? = { null },
    onServerAnswered: () -> Unit = {},
    download: (OutputStream) -> Unit,
) {
    val temp = onThisPhone {
        val name = File.createTempFile("save", null, dir)
        try {
            RandomAccessFile(name, "rw")
        } finally {
            name.delete()
        }
    }
    temp.use {
        download(object : OutputStream() {
            override fun write(b: Int) = onThisPhone { it.write(b) }
            override fun write(b: ByteArray, off: Int, len: Int) = onThisPhone { it.write(b, off, len) }
        })
        onServerAnswered()
        val expected = onThisPhone { it.length() }
        onThisPhone { it.seek(0) }
        val out = onThisPhone(open)
        try {
            out.use { o -> FileInputStream(it.fd).copyTo(o) }
        } catch (e: IOException) {
            throw IncompleteSave(e)
        }
        // A provider may ignore the "t" in "wt" and keep the end of a longer old document, or drop
        // bytes without an error. Without a reported size there is nothing to compare.
        val reported = documentSize()
        if (reported != null && reported != expected) {
            throw IncompleteSave(IOException("the document has $reported bytes instead of $expected"))
        }
    }
}
