package org.kysecurity.drive

import android.content.Context
import android.os.ParcelFileDescriptor
import org.kysecurity.drive.core.NoVaultKey
import org.kysecurity.drive.core.OutdatedApp
import org.kysecurity.drive.core.PlainFile
import org.kysecurity.drive.core.ServerTrust
import org.kysecurity.drive.core.VaultAccess
import org.kysecurity.drive.core.VaultError
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.VaultVersion
import org.kysecurity.drive.core.onThisPhone
import org.kysecurity.drive.core.personalVault
import org.kysecurity.drive.core.sealedSize
import org.kysecurity.drive.core.unnamed
import org.kysecurity.drive.core.vaultAccess
import org.kysecurity.drive.core.vaultAccount
import org.kysecurity.drive.core.vaultDownload
import java.io.File
import java.io.IOException

/**
 * Keeps one [VaultClient] for the sign-in with a given token. [close] is called under the session's lock, so
 * nothing here asks the session while it holds its own.
 */
internal class VaultHolder {
    private class Held(val token: String, val client: VaultClient)

    private var held: Held? = null
    private var closed = 0

    /** The client of [token], made with [make] when there is none. One that a [close] overtook is never handed out. */
    fun get(token: String, make: () -> VaultClient): VaultClient {
        val before = synchronized(this) {
            held?.takeIf { it.token == token }?.let { return it.client }
            closed
        }
        val made = make()
        synchronized(this) {
            val other = held?.takeIf { it.token == token }
            if (closed == before && other == null) {
                held?.client?.close()
                held = Held(token, made)
                return made
            }
            made.close()
            return other?.client ?: throw VaultError("the session has ended") // no outage
        }
    }

    /** The keys in memory go, and with them every open workspace and file. */
    fun close(): Unit = synchronized(this) {
        closed++
        held?.client?.close()
        held = null
    }
}

/** A checked file and the server's word that this phone may read it. */
internal class OpenVaultFile(val plain: PlainFile, private val access: VaultAccess, private val newest: LastCheck.Stands, private val stands: () -> Unit) : AutoCloseable by plain {
    /** Whether a check ended it for good. Asks nobody and doesn't wait. */
    val over: Boolean get() = newest.over

    /** Throws unless one more piece may be read now, after any check that runs: none refused since, the same link, a sign-in in time, and access confirmed lately. */
    fun allowed() {
        stands()
        access.require()
    }
}

/** The encrypted workspaces of a phone that is signed in with an account. Blocking, off the main thread. */
internal object Vaults {
    private val holder = VaultHolder()
    private val last = LastCheck(ended = OpenProvider::forget)

    /** Called when a link ends, is replaced or is wiped. The app's own lock doesn't: it must not stop a save. */
    fun close() {
        last.end()
        holder.close()
    }

    private fun client(context: Context, session: Session): VaultClient = holder.get(session.token) {
        val clients = vaultClients ?: throw OutdatedApp()
        val trust = ServerTrust(BuildConfig.IDENTITY_ORIGIN, BuildConfig.VAULT_TRUST)
        if (!trust.ready || session.origin != BuildConfig.HOSTED_SERVER) throw OutdatedApp()
        val api = session.api(context)
        if (!trust.matches(api.vaultAccount())) throw OutdatedApp()
        val key = DeviceSigningKey.load(session.keyAlias) ?: throw VaultError("this link's signing key is missing")
        val identity = SessionStore(context).identity(session) ?: throw NoVaultKey()
        clients.open(identity, FloorsStore(context, session.org, session.userId), api, key, trust)
    }

    /**
     * Checks [vault], as the account's own workspace, against everything this phone and the account know of it.
     * Throws for what [failure] handles; what the check found about the workspace itself is in the outcome.
     * There is no check for a workspace of somebody else: those stay in the browser.
     */
    private fun checkOwn(context: Context, session: Session, vault: String, accepted: List<String>): VaultClient.Checked {
        val app = context.applicationContext
        val client = client(app, session)
        val checked = client.checkOwn(vault, accepted)
        checked.outcome.requireLink(session.api(app))
        answered(app, session)
        if (checked.vault != null) Work.launch { runCatching(client::report) }
        return checked
    }

    /**
     * What to show for the account's own workspace. A vault other than the one this phone knows is opened only
     * when it is [instead], which the person agreed to; it becomes the known one once its files are shown.
     */
    fun personal(context: Context, session: Session, accepted: List<String>, instead: String?): VaultScreen {
        val app = context.applicationContext
        return last.check(phoneTime(app)) {
            val vault = session.api(app).personalVault()
            val floors = FloorsStore(app, session.org, session.userId)
            personalScreen(vault, onThisPhone(floors::knownVault), instead, session.userId, { onThisPhone { floors.keepVault(it) } }) {
                checkOwn(app, session, it, accepted)
            }
        }
    }

    /** Whether [screen] can still be drawn: its files only while their check is the newest one. */
    fun stands(context: Context, screen: VaultScreen): Boolean = screen !is VaultScreen.Files || last.good(screen.vault, phoneTime(context))

    fun acceptKey(context: Context, session: Session, user: String, fingerprint: String) = client(context, session).acceptKey(user, fingerprint)
    fun confirmReduced(context: Context, session: Session, vault: String) = client(context, session).confirmReduced(vault)
    fun recheck(context: Context, session: Session) = client(context, session).recheck()

    /**
     * Lists the stored versions of [item], newest first, along with the confirmed workspace they came from.
     * Rechecks the personal workspace first when the check behind [vault] is no longer good ([LastCheck]).
     */
    fun versions(
        context: Context,
        session: Session,
        vault: CheckedVault,
        item: VaultItem,
        allowTrashed: Boolean = false,
    ): LastCheck.ListedVersions {
        val app = context.applicationContext
        return last.versions(vault, item, phoneTime(app), { personal(app, session, emptyList(), null) }, allowTrashed)
    }

    /**
     * Downloads [version] (or the newest version when null) of [item], a file of the personal workspace [vault],
     * and opens it once all of it is checked. When the check behind [vault] is no longer good, the workspace is
     * checked again first ([LastCheck]). What is stored stays encrypted, and its file has no name before the first
     * byte arrives, so it is gone however this ends. [progress] hears how many percent have arrived.
     */
    fun open(
        context: Context,
        session: Session,
        vault: CheckedVault,
        item: VaultItem,
        version: Long? = null,
        allowTrashed: Boolean = false,
        progress: (Int) -> Unit = {},
    ): OpenVaultFile {
        val app = context.applicationContext
        return last.open(vault, item, phoneTime(app), { personal(app, session, emptyList(), null) }, version, allowTrashed) { from, entry, chosen, stands ->
            download(app, session, from, entry.id, chosen.number, chosen.size, stands, progress)
        }
    }

    private fun download(app: Context, session: Session, vault: CheckedVault, file: String, number: Long, size: Long, stands: LastCheck.Stands, progress: (Int) -> Unit): OpenVaultFile {
        val api = session.api(app)
        val temp = onThisPhone {
            if (app.cacheDir.usableSpace < sealedSize(size) + SPARE) throw IOException("not enough free space")
            unnamed(File.createTempFile("sealed", null, app.cacheDir))
        }
        val sent = phoneTime(app)
        val plain = temp.use {
            val manifest = api.vaultDownload(vault.id, file, number, size, it, progress = { arrived -> progress((arrived * 100 / sealedSize(size)).toInt()) })
            // The library opens it by this process's own name for it, and keeps it open.
            ParcelFileDescriptor.dup(it.fd).use { fd -> vault.open(file, number, manifest, "/proc/self/fd/${fd.fd}") }
        }
        answered(app, session)
        val access = VaultAccess(sent, { phoneTime(app) }, { ask -> Work.launch { ask() } }, ended = plain::close) {
            try {
                api.vaultAccess(vault.id)
                answered(app, session)
            } catch (e: IOException) {
                failure(app, session, e)
                throw e
            }
        }
        return OpenVaultFile(plain, access, stands) {
            stands()
            val now = SessionStore(app).load()
            if (now?.token != session.token || now.signInOver(phoneTime(app))) throw VaultError("the sign-in has ended") // no outage
        }
    }

    /** Free space that stays for the phone. */
    private const val SPARE = 32L shl 20
}
