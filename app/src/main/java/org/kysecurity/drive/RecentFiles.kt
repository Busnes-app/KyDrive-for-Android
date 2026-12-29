package org.kysecurity.drive

import java.io.Closeable

/**
 * The checked files other apps were given, each with its encrypted copy on disk. Nobody says when such an app is
 * done for good, so the last [max] stay for a second look, and the oldest one that nobody reads goes.
 * Files are closed outside the lock: closing waits for a read that is under way.
 */
internal class RecentFiles(private val max: Int) {
    private class Kept(val file: Closeable) {
        var readers = 0
    }

    private val files = LinkedHashMap<String, Kept>()

    /** Perhaps not opened yet by the app it was given to, so it never goes to make room. */
    private var newest: String? = null

    fun add(token: String, file: Closeable) = closing {
        files[token] = Kept(file)
        newest = token
        trim()
    }

    /** Counts one more reader. False when the file has gone. */
    fun acquire(token: String): Boolean = synchronized(files) { files[token]?.let { it.readers++ } != null }

    fun release(token: String) = closing {
        files[token]?.let { it.readers-- }
        trim()
    }

    fun drop(token: String) = closing { listOfNotNull(files.remove(token)) }

    fun clear() = closing { files.values.toList().also { files.clear() } }

    private fun trim(): List<Kept> {
        val idle = files.filter { (token, kept) -> kept.readers <= 0 && token != newest }.keys.take(maxOf(files.size - max, 0))
        return idle.mapNotNull(files::remove)
    }

    private fun closing(take: () -> List<Kept>) = synchronized(files) { take() }.forEach { it.file.close() }
}
