package org.kysecurity.drive

import androidx.annotation.StringRes
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.VaultError
import org.kysecurity.drive.core.VaultItem
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** A file that is not read, because of what the newest check of its workspace found. [text] tells the person. */
internal class NotShown(@param:StringRes val text: Int) : VaultError("the workspace is not shown")

/**
 * What the newest check of the account's own workspace found. A file is opened or saved only from a check that
 * is still good, however old the screen is that names it. Once a check asks or refuses, nothing from an
 * earlier one is read any more. Trouble says nothing: files being read go on, new ones need a new check.
 * While a check runs, reads wait for what it finds.
 */
internal class LastCheck {
    private val lock = ReentrantLock()
    private val changed = lock.newCondition()

    /** Checks are numbered as they start. [settled] is the newest one that said something. */
    private var started = 0
    private var settled = 0
    private val running = mutableSetOf<Int>()
    private var stopped = 0
    private var shown: Pair<CheckedVault, PhoneTime>? = null

    /**
     * Runs [check], asked for at [at]. While it runs, no earlier result is good. Of checks that overlap, a result
     * counts only until one that started later has said something: a late refusal ends nothing then.
     */
    fun check(at: PhoneTime, check: () -> VaultScreen): VaultScreen {
        val mine = lock.withLock {
            shown = null
            (++started).also(running::add)
        }
        try {
            val screen = check()
            lock.withLock { found(mine, screen, at) }
            return screen
        } finally {
            lock.withLock {
                running -= mine
                changed.signalAll()
            }
        }
    }

    private fun found(mine: Int, screen: VaultScreen, at: PhoneTime) {
        if (mine <= settled || (screen as? VaultScreen.Panel)?.kind == VaultScreen.Kind.TROUBLE) return
        settled = mine
        when (screen) {
            is VaultScreen.Files -> if (mine == started) shown = screen.vault to at
            is VaultScreen.Panel -> stop()
        }
    }

    /** Whether [vault] is the newest result, and still good at [now]. */
    fun good(vault: CheckedVault, now: PhoneTime): Boolean = lock.withLock {
        shown?.let { (last, at) -> last === vault && at.within(KeptScreen.FOR_MS, now) } == true
    }

    /** The link ended. */
    fun end() = lock.withLock {
        settled = ++started
        stop()
        changed.signalAll()
    }

    private fun stop() {
        shown = null
        stopped++
    }

    /** Waits for the checks that run, then throws if any since [before] asked or refused. Never called inside a check. */
    private fun requireSince(before: Int) = lock.withLock {
        while (running.any { it > settled }) changed.awaitUninterruptibly()
        if (stopped != before) throw NotShown(R.string.vault_not_shown)
    }

    /**
     * Gives [open] the workspace and the entry to read for [item], which came from [vault]: these while they are
     * good at [now], else those of a new check by [again]. [open] also gets what throws once a later check
     * asked or refused, and waits for one that runs; it is called here once more, and closes nothing itself.
     */
    fun <T : AutoCloseable> open(vault: CheckedVault, item: VaultItem, now: PhoneTime, again: () -> VaultScreen, open: (CheckedVault, VaultItem, stands: () -> Unit) -> T): T {
        val before = lock.withLock { stopped }
        val stands = { requireSince(before) }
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
