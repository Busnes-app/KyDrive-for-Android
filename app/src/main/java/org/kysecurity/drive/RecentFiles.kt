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

    fun add(token: String, file: Closeable) = closing {
        files[token] = Kept(file)
        trim(newest = token)
    }

    /** Counts one more reader. False when the file has gone. */
    fun acquire(token: String): Boolean = synchronized(files) { files[token]?.let { it.readers++ } != null }

    fun release(token: String) = closing {
        files[token]?.let { it.readers-- }
        trim(newest = null)
    }

    fun drop(token: String) = closing { listOfNotNull(files.remove(token)) }

    fun clear() = closing { files.values.toList().also { files.clear() } }

    /** The newest one was never read yet, so it doesn't count as idle. */
    private fun trim(newest: String?): List<Kept> {
        val idle = files.filter { (token, kept) -> kept.readers <= 0 && token != newest }.keys.take(maxOf(files.size - max, 0))
        return idle.mapNotNull(files::remove)
    }

    private fun closing(take: () -> List<Kept>) = synchronized(files) { take() }.forEach { it.file.close() }
}
