package org.kysecurity.drive

import androidx.annotation.StringRes
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.VaultError
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.VaultVersion
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** A file that is not read, because of what the newest check of its workspace found. [text] tells the person. */
internal class NotShown(@param:StringRes val text: Int) : VaultError("the workspace is not shown")

/** A check has run for longer than a read waits for one. It says nothing about the file: a later read may go on. */
internal class StillChecking : VaultError("the workspace is still being checked")

/**
 * What the newest check of the account's own workspace found. A file is opened or saved only from a check that
 * is still good, however old the screen is that names it. Once a check asks or refuses, nothing from an
 * earlier one is read any more. Trouble says nothing: files being read go on, new ones need a new check.
 * While a check runs, reads wait for what it finds, until [waitMs] after it began. [ended] is called when one
 * asked or refused. Its caller holds this lock, so that it closes nothing from a newer check: it must not wait.
 */
internal class LastCheck(private val waitMs: Long = WAIT_MS, private val ended: () -> Unit = {}) {
    private val lock = ReentrantLock()
    private val changed = lock.newCondition()

    /** Checks are numbered as they start. [settled] is the newest one that said something. */
    private var started = 0
    private var settled = 0

    /** The checks that run, with [System.nanoTime] of their start. */
    private val running = mutableMapOf<Int, Long>()
    private var stopped = 0
    private var shown: Pair<CheckedVault, PhoneTime>? = null

    /**
     * Runs [check], asked for at [at]. While it runs, no earlier result is good. Of checks that overlap, a result
     * counts only until one that started later has said something: a late refusal ends nothing then.
     */
    fun check(at: PhoneTime, check: () -> VaultScreen): VaultScreen {
        val mine = lock.withLock {
            shown = null
            (++started).also { running[it] = System.nanoTime() }
        }
        try {
            val screen = check()
            lock.withLock { if (found(mine, screen, at)) ended() }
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

        /**
         * Waits for the checks that run, unless it is over anyway; throws once it is. The time is counted from the
         * start of the oldest of them, so neither more reads nor more checks make it longer. Never called inside a check.
         */
        override fun invoke(): Unit = lock.withLock {
            while (!over) {
                val left = running.filterKeys { it > settled }.values.minOfOrNull { it - System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitMs) } ?: return
                if (left <= 0) throw StillChecking()
                try {
                    changed.awaitNanos(left)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw StillChecking()
                }
            }
            throw NotShown(R.string.vault_not_shown)
        }
    }

    /**
     * Gives [open] the workspace and the entry to read for [item], which came from [vault]: these while they are
     * good at [now], else those of a new check by [again]. [open] also gets what throws once a later check
     * asked or refused, and waits for one that runs; it is called here once more, and closes nothing itself.
     */
    fun <T : AutoCloseable> open(vault: CheckedVault, item: VaultItem, now: PhoneTime, again: () -> VaultScreen, open: (CheckedVault, VaultItem, stands: Stands) -> T): T =
        open(vault, item, now, again, version = null, allowTrashed = false) { from, entry, _, stands -> open(from, entry, stands) }

    /**
     * Like [open], for a chosen [version] (null for the newest) and optionally a trashed item ([allowTrashed]).
     * When [version] is set, that version must be present in the confirmed workspace's version list.
     */
    fun <T : AutoCloseable> open(
        vault: CheckedVault,
        item: VaultItem,
        now: PhoneTime,
        again: () -> VaultScreen,
        version: Long?,
        allowTrashed: Boolean,
        open: (CheckedVault, VaultItem, VaultVersion, stands: Stands) -> T,
    ): T {
        val stands = Stands()
        val from = if (good(vault, now)) vault else (again() as? VaultScreen.Files)?.vault ?: throw NotShown(R.string.vault_not_shown)
        val entry = from.list(item.parent).find { it.id == item.id && !it.folder && (allowTrashed || it.live) } ?: throw NotShown(R.string.error_gone)
        val chosen = if (version == null) {
            val size = entry.size ?: throw NotShown(R.string.error_gone)
            VaultVersion(entry.latest, size)
        } else {
            from.versions(entry.id).find { it.number == version } ?: throw NotShown(R.string.error_gone)
        }
        val opened = open(from, entry, chosen, stands)
        return try {
            opened.also { stands() }
        } catch (e: VaultError) {
            opened.close()
            throw e
        }
    }

    /** Confirmed versions of an encrypted file from one checked workspace. */
    data class ListedVersions(val vault: CheckedVault, val item: VaultItem, val versions: List<VaultVersion>)

    /**
     * Lists the stored versions of [item] from [vault] while it is good at [now], or after a fresh check by [again].
     * Returns the confirmed workspace and refreshed item alongside the versions, newest first, once [Stands] confirms
     * nothing refused meanwhile.
     */
    fun versions(
        vault: CheckedVault,
        item: VaultItem,
        now: PhoneTime,
        again: () -> VaultScreen,
        allowTrashed: Boolean = false,
    ): ListedVersions {
        val stands = Stands()
        val from = if (good(vault, now)) vault else (again() as? VaultScreen.Files)?.vault ?: throw NotShown(R.string.vault_not_shown)
        val entry = from.list(item.parent).find { it.id == item.id && !it.folder && (allowTrashed || it.live) } ?: throw NotShown(R.string.error_gone)
        val list = from.versions(entry.id)
        stands()
        return ListedVersions(from, entry, list)
    }

    companion object {
        const val WAIT_MS = 2 * 60 * 1000L
    }
}
