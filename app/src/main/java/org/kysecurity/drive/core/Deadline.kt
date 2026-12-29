package org.kysecurity.drive.core

import java.io.Closeable
import java.io.IOException
import java.net.HttpURLConnection
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * The most time one request may take, from its first byte to its answer's last. The connection's own
 * timeouts bound a silence only: a server that sends a byte now and then would hold the caller for ever.
 */
internal class Deadline(private val ms: Long) : Closeable {
    private val begun = System.nanoTime()
    @Volatile private var conn: HttpURLConnection? = null

    // Again every second: a connection that is still being opened can't be ended yet.
    private val timer = CLOCK.scheduleWithFixedDelay({ runCatching { conn?.disconnect() } }, ms, 1000, TimeUnit.MILLISECONDS)

    /** Ends [conn] once the time is up. */
    fun watch(conn: HttpURLConnection) {
        this.conn = conn
    }

    /** Throws once the time is up. Asked after every read of the answer, its end included. */
    fun check() {
        if (System.nanoTime() - begun >= ms * 1_000_000) throw IOException("KyDrive took too long to answer")
    }

    override fun close() {
        timer.cancel(false)
        conn = null
    }

    private companion object {
        val CLOCK = Executors.newSingleThreadScheduledExecutor { Thread(it, "deadlines").apply { isDaemon = true } }
    }
}
