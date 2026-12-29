package org.kysecurity.drive

import androidx.annotation.StringRes
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.VaultError
import org.kysecurity.drive.core.VaultItem

/** A file that is not read, because of what the newest check of its workspace found. [text] tells the person. */
internal class NotShown(@param:StringRes val text: Int) : VaultError("the workspace is not shown")

/**
 * What the newest check of the account's own workspace found. A file is opened or saved only from a check that
 * is still good, however old the screen is that names it. Once a check asks or refuses, nothing from an
 * earlier one is read any more. Trouble says nothing: files being read go on, new ones need a new check.
 */
internal class LastCheck {
    private var started = 0
    private var stopped = 0
    private var shown: Pair<CheckedVault, PhoneTime>? = null

    /** Runs [check], asked for at [at]. While it runs, no earlier result is good; a result that a later check overtook never is. */
    fun check(at: PhoneTime, check: () -> VaultScreen): VaultScreen {
        val mine = synchronized(this) {
            shown = null
            ++started
        }
        val screen = check()
        synchronized(this) {
            when (screen) {
                is VaultScreen.Files -> if (mine == started) shown = screen.vault to at
                is VaultScreen.Panel -> if (screen.kind != VaultScreen.Kind.TROUBLE) stop()
            }
        }
        return screen
    }

    /** Whether [vault] is the newest result, and still good at [now]. */
    fun good(vault: CheckedVault, now: PhoneTime): Boolean = synchronized(this) {
        shown?.let { (last, at) -> last === vault && at.within(KeptScreen.FOR_MS, now) } == true
    }

    /** The link ended. */
    fun end() = synchronized(this) {
        started++
        stop()
    }

    private fun stop() {
        shown = null
        stopped++
    }

    /**
     * Gives [open] the workspace and the entry to read for [item], which came from [vault]: these while they are
     * good at [now], else those of a new check by [again]. [open] also gets what throws once a later check
     * asked or refused; it is called here once more, and closes nothing itself.
     */
    fun <T : AutoCloseable> open(vault: CheckedVault, item: VaultItem, now: PhoneTime, again: () -> VaultScreen, open: (CheckedVault, VaultItem, stands: () -> Unit) -> T): T {
        val before = synchronized(this) { stopped }
        val stands = { if (synchronized(this) { stopped } != before) throw NotShown(R.string.vault_not_shown) }
        val from = if (good(vault, now)) vault else (again() as? VaultScreen.Files)?.vault ?: throw NotShown(R.string.vault_not_shown)
        val entry = from.list(item.parent).find { it.id == item.id && it.live && !it.folder && it.size != null } ?: throw NotShown(R.string.error_gone)
        val opened = open(from, entry, stands)
        return try {
            opened.also { stands() }
        } catch (e: NotShown) {
            opened.close()
            throw e
        }
    }
}
