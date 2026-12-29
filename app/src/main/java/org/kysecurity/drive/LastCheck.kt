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
 * While a check runs, reads wait for what it finds. [ended] is called, outside any lock, when one asked or refused.
 */
internal class LastCheck(private val ended: () -> Unit = {}) {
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
            if (lock.withLock { found(mine, screen, at) }) ended()
            return screen
        } finally {
            lock.withLock {
                running -= mine
                changed.signalAll()
            }
        }
    }

    /** Whether this result ends what was read from an earlier one. */
    private fun found(mine: Int, screen: VaultScreen, at: PhoneTime): Boolean {
        if (mine <= settled || (screen as? VaultScreen.Panel)?.kind == VaultScreen.Kind.TROUBLE) return false
        settled = mine
        when (screen) {
            is VaultScreen.Files -> if (mine == started) shown = screen.vault to at
            is VaultScreen.Panel -> stop()
        }
        return screen is VaultScreen.Panel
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

    /** Whether what was opened now still stands later. */
    inner class Stands : () -> Unit {
        private val before = lock.withLock { stopped }

        /** Whether a check asked or refused since, or the link ended. Never waits for a check. */
        val over: Boolean get() = lock.withLock { stopped != before }

        /** Waits for the checks that run, unless it is over anyway; throws once it is. Never called inside a check. */
        override fun invoke(): Unit = lock.withLock {
            while (!over && running.any { it > settled }) changed.awaitUninterruptibly()
            if (over) throw NotShown(R.string.vault_not_shown)
        }
    }

    /**
     * Gives [open] the workspace and the entry to read for [item], which came from [vault]: these while they are
     * good at [now], else those of a new check by [again]. [open] also gets what throws once a later check
     * asked or refused, and waits for one that runs; it is called here once more, and closes nothing itself.
     */
    fun <T : AutoCloseable> open(vault: CheckedVault, item: VaultItem, now: PhoneTime, again: () -> VaultScreen, open: (CheckedVault, VaultItem, stands: Stands) -> T): T {
        val stands = Stands()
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
