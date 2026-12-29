package org.kysecurity.drive

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.OsConstants
import android.webkit.MimeTypeMap
import org.kysecurity.drive.core.FileItem
import org.kysecurity.drive.core.RangeReader
import org.kysecurity.drive.core.refuse
import org.kysecurity.drive.lock.Lock
import java.io.FileNotFoundException
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Hands a file to the app the user opens it in, without a readable copy on disk. Reads of a plain file go to
 * the server as ranges pinned to the listed version (If-Range on its digest). An encrypted file is
 * downloaded and checked before it gets here; each read decrypts only its own pieces, in memory.
 * Not exported; each URI is granted to one app by the intent that opens it. Its random ID is no
 * credential: without that grant Android lets nobody in, and it lives at most as long as the process.
 */
class OpenProvider : ContentProvider() {
    override fun onCreate() = true

    // A locked app hands nothing out: not a file, nor even its name or type.
    override fun getType(uri: Uri): String? = live(uri)?.let { mimeType(it.name) }

    override fun query(uri: Uri, projection: Array<out String>?, selection: String?, args: Array<out String>?, sort: String?): Cursor? {
        val o = live(uri) ?: return null
        val cols = projection ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        return MatrixCursor(cols, 1).apply {
            addRow(cols.map { if (it == OpenableColumns.SIZE) o.size else if (it == OpenableColumns.DISPLAY_NAME) o.name else null })
        }
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        val o = live(uri) ?: throw FileNotFoundException()
        if (mode != "r") throw SecurityException("read only")
        val app = context!!.applicationContext
        val id = uri.lastPathSegment!!
        if (o is Sealed && !recent.acquire(id)) throw FileNotFoundException()
        val done = { if (o is Sealed) recent.release(id) }
        val fetch = o.reader(app)
        // The generation recorded when the URI was made: a wipe at any point after that,
        // even between the lookup above and here, leaves this reader dead.
        val ours = { generation == o.generation && open(app) }
        // Asking may take a while, and the app may be locked meanwhile.
        val range = RangeReader(o.size, WINDOW, { ours() && o.held(app) && o.allowed() && ours() }, fetch)
        val storage = app.getSystemService(StorageManager::class.java)
        return try {
            storage.openProxyFileDescriptor(ParcelFileDescriptor.MODE_READ_ONLY, Reader(o.size, range, done), handler)
        } catch (e: Exception) {
            done()
            throw e
        }
    }

    private fun live(uri: Uri): Opened? = if (open(context!!)) opened[uri.lastPathSegment]?.takeIf { it.held(context!!) } else null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, args: Array<out String>?) = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, args: Array<out String>?) = 0

    private class Reader(private val size: Long, private val range: RangeReader, private val done: () -> Unit) : ProxyFileDescriptorCallback() {
        override fun onGetSize() = size

        override fun onRead(offset: Long, size: Int, data: ByteArray): Int = try {
            range.read(offset, size, data)
        } catch (_: Exception) {
            throw ErrnoException("read", OsConstants.EIO)
        }

        override fun onRelease() {
            range.close()
            done()
        }
    }

    private abstract class Opened(val session: Session, val name: String, val size: Long) {
        val generation = OpenProvider.generation

        /** Whether it is still there for other apps; asks nobody. */
        open fun held(context: Context): Boolean = true

        /** Whether one more piece may be read now; may ask the server. */
        open fun allowed(): Boolean = true

        /** What fetches the pieces for one opening. */
        abstract fun reader(app: Context): (Long, Int) -> ByteArray
    }

    private class Streamed(session: Session, private val file: FileItem) : Opened(session, file.name, file.size) {
        /** Not marked as encrypted since. */
        override fun held(context: Context): Boolean = runCatching { SessionStore(context).marks(session).refuse(file.workspace) }.isSuccess

        override fun reader(app: Context): (Long, Int) -> ByteArray {
            val drive = session.drive(app)
            val workspace by lazy { drive.plain(file.workspace) } // on the first read, off this thread
            return { off, len ->
                try {
                    drive.range(workspace, file, off, len).also { answered(app, session) }
                } catch (e: Exception) {
                    // Revoked or paused while another app reads: act on it now, as any other request would.
                    failure(app, session, e)
                    throw e
                }
            }
        }
    }

    private class Sealed(session: Session, name: String, private val file: OpenVaultFile) : Opened(session, name, file.plain.size) {
        override fun allowed(): Boolean = runCatching(file::allowed).isSuccess
        override fun reader(app: Context): (Long, Int) -> ByteArray = file.plain::read
    }

    companion object {
        private const val WINDOW = 1 shl 20
        private val opened = ConcurrentHashMap<String, Opened>()
        private val recent = RecentFiles(max = 4, Executors.newSingleThreadExecutor { Thread(it, "close-files").apply { isDaemon = true } })

        // Bumped by forget(): readers opened under an older generation return nothing more.
        private val forgotten = AtomicInteger()
        private val generation get() = forgotten.get()
        private val handler by lazy { Handler(HandlerThread("open-files").apply { start() }.looper) }

        fun uri(context: Context, session: Session, file: FileItem): Uri = uri(context, UUID.randomUUID().toString(), Streamed(session, file))

        /** Takes over [file], and closes it once other files or a lock, pause or unlinking end it. */
        internal fun uri(context: Context, session: Session, name: String, file: OpenVaultFile): Uri {
            val id = UUID.randomUUID().toString()
            val sealed = Sealed(session, name, file)
            return uri(context, id, sealed).also {
                recent.add(id) {
                    opened.remove(id)
                    file.plain.close()
                }
                if (generation != sealed.generation || file.over) drop(it) // forgotten in between, or just before
            }
        }

        private fun uri(context: Context, id: String, o: Opened): Uri {
            opened[id] = o
            return Uri.Builder().scheme("content").authority("${context.packageName}.open").appendPath(id).build()
        }

        /** No app took [uri]. */
        fun drop(uri: Uri) {
            val id = uri.lastPathSegment ?: return
            opened.remove(id)
            recent.drop(id)
        }

        /**
         * Whether files may be read at all: the app is unlocked, and neither an outage nor the sign-in has reached its limit.
         * Asked at every lookup and read, so bytes already fetched end with the 24 hours too.
         */
        private fun open(context: Context): Boolean {
            if (Lock.app.isLocked()) return false
            return !(outageClock(context).overdue() || signInOver(context)).also { if (it) forget() }
        }

        /** Unlink, revoke, pause, lock, and a check that asks or refuses: no granted URI opens again, open ones stop reading, and encrypted copies go. */
        fun forget() {
            forgotten.incrementAndGet()
            opened.clear()
            recent.clear()
        }

        fun mimeType(name: String): String =
            MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substringAfterLast('.', "").lowercase()) ?: "application/octet-stream"
    }
}
