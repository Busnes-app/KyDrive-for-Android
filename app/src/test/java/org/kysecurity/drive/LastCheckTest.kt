package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import org.kysecurity.drive.VaultScreen.Files
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.PlainFile
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.VaultOutcome
import org.kysecurity.drive.core.VaultVersion
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** A file is read only as long as the newest check of its workspace lets it. */
class LastCheckTest {
    private class Vault(private val byFile: Map<String, List<VaultVersion>>, private vararg val items: VaultItem) : CheckedVault {
        constructor(vararg items: VaultItem) : this(emptyMap(), *items)

        override val id = "v1"
        override fun list(parent: String): List<VaultItem> = items.filter { it.parent == parent }
        override fun versions(file: String): List<VaultVersion> = byFile[file].orEmpty()
        override fun open(file: String, number: Long, manifest: ByteArray, path: String): PlainFile = error("not opened here")
    }

    private class Opened(val from: CheckedVault, val item: VaultItem, val stands: LastCheck.Stands) : AutoCloseable {
        var closed = 0
        override fun close() { closed++ }
    }

    /** A read that waits for ever fails its test. */
    @get:Rule val limit: Timeout = Timeout.seconds(20)

    private val item = VaultItem("f1", folder = false, parent = "d1", live = true, latest = 3, size = 9, name = "a.txt")
    private val vault = Vault(item)
    private var ends = 0
    private val last = LastCheck { ends++ }
    private val at = PhoneTime(1_000, 7)
    private val refused = vaultScreen("v1", VaultOutcome.parse("""{"code":"forked"}""".toByteArray()), null, "ana")

    private fun shows(v: CheckedVault, time: PhoneTime = at) = last.check(time) { Files(v, null) }
    private fun open(now: PhoneTime = at, during: () -> Unit = {}, again: () -> VaultScreen = { error("checked again") }) =
        last.open(vault, item, now, again) { from, entry, stands -> Opened(from, entry, stands).also { made = it; during() } }

    private var made: Opened? = null

    @Test
    fun aGoodCheckIsNotRepeated() {
        shows(vault)
        val file = open()
        assertSame(vault, file.from)
        file.stands()
        assertEquals(0, file.closed)
    }

    @Test
    fun aScreenThatWasRefusedMeanwhileOpensNothing() {
        shows(vault)
        last.check(at) { refused }
        assertThrows(NotShown::class.java) { open { last.check(at) { refused } } }
        assertEquals(null, made)
    }

    @Test
    fun anOldOrUnansweredCheckIsMadeAgainAndItsEntryIsUsed() {
        val newer = item.copy(latest = 4, size = 12)
        val again = { shows(Vault(newer)) }
        shows(vault)
        assertEquals(newer, open(PhoneTime(1_000 + KeptScreen.FOR_MS, 7), again = again).item)
        shows(vault)
        assertThrows(IllegalStateException::class.java) { last.check(at) { error("no answer") } }
        assertEquals(newer, open(again = again).item)
        shows(vault)
        last.check(at) { trouble(R.string.vault_busy) }
        assertEquals(newer, open(again = again).item)
        shows(vault)
        last.check(at) {
            assertFalse("while a new one runs", last.good(vault, at))
            Files(vault, null)
        }
        assertTrue(last.good(vault, at))
    }

    @Test
    fun aRefusalWhileItArrivesOrIsReadEndsIt() {
        shows(vault)
        assertThrows(NotShown::class.java) { open(during = { last.check(at) { refused } }) }
        assertEquals("closed at once", 1, made!!.closed)
        shows(vault)
        val file = open()
        last.check(at) { trouble(R.string.vault_busy) }
        file.stands()
        last.check(at) { notOpened } // a question ends it too
        assertThrows(NotShown::class.java) { file.stands() }
        shows(vault)
        assertThrows("a later good one does not bring it back", NotShown::class.java) { file.stands() }
    }

    /** What [read] ends with when it starts while a check runs that then does [finish]; null when it goes on. */
    private fun whileChecking(read: () -> Unit, finish: () -> VaultScreen): Throwable? {
        val runs = CountDownLatch(1)
        val go = CountDownLatch(1)
        val check = thread(isDaemon = true) { runCatching { last.check(at) { runs.countDown(); go.await(); finish() } } }
        assertTrue(runs.await(5, TimeUnit.SECONDS))
        var ended: Throwable? = null
        val reader = thread(isDaemon = true) { ended = runCatching(read).exceptionOrNull() }
        val limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (reader.state != Thread.State.TIMED_WAITING && reader.isAlive && System.nanoTime() < limit) Thread.sleep(1)
        assertEquals("it waits", Thread.State.TIMED_WAITING, reader.state)
        go.countDown()
        reader.join(5_000)
        check.join(5_000)
        assertFalse("still waiting", reader.isAlive)
        return ended
    }

    @Test
    fun aReadWaitsForTheCheckThatRuns() {
        shows(vault)
        val file = open()
        assertEquals(null, whileChecking(file.stands) { Files(vault, null) })
        assertEquals(null, whileChecking(file.stands) { trouble(R.string.vault_busy) })
        assertEquals(null, whileChecking(file.stands) { error("no answer") })
        assertTrue(whileChecking(file.stands) { refused } is NotShown)
        shows(vault)
        assertTrue(whileChecking(open().stands) { last.end(); error("the link ended") } is NotShown)
    }

    @Test
    fun aReadGivesUpOnACheckThatTakesTooLong() {
        val last = LastCheck(waitMs = 300) { ends++ }
        val again = { error("checked again") }
        last.check(at) { Files(vault, null) }
        val file = last.open(vault, item, at, again) { from, entry, stands -> Opened(from, entry, stands) }
        lateinit var late: Opened
        last.check(at) {
            assertThrows(StillChecking::class.java) { file.stands() }
            val since = System.nanoTime()
            assertThrows("counted from the check's start", StillChecking::class.java) { file.stands() }
            assertTrue(System.nanoTime() - since < TimeUnit.MILLISECONDS.toNanos(200))
            Files(vault, null)
        }
        file.stands() // goes on
        assertThrows(StillChecking::class.java) {
            last.open(vault, item, at, again) { from, entry, stands ->
                late = Opened(from, entry, stands)
                thread(isDaemon = true) { last.check(at) { Thread.sleep(2_000); Files(vault, null) } }
                while (last.good(vault, at)) Thread.sleep(1)
                late
            }
        }
        assertEquals("closed at once", 1, late.closed)
        assertEquals(0, ends)
    }

    @Test
    fun whatAnOlderRefusalClosesIsNeverFromANewerCheck() {
        lateinit var newer: Thread
        lateinit var last: LastCheck
        last = LastCheck {
            newer = thread(isDaemon = true) { last.check(at) { Files(vault, null) } }
            newer.join(200)
            assertTrue("shown while the older files are being closed", newer.isAlive)
        }
        last.check(at) { refused }
        newer.join(5_000)
        assertTrue(last.good(vault, at))
    }

    @Test
    fun aFileThatArrivesDuringACheckWaitsForIt() {
        shows(vault)
        val arrived = CountDownLatch(1)
        val checking = CountDownLatch(1)
        var ended: Throwable? = null
        val opener = thread(isDaemon = true) { ended = runCatching { open(during = { arrived.countDown(); checking.await() }) }.exceptionOrNull() }
        assertTrue(arrived.await(5, TimeUnit.SECONDS))
        last.check(at) {
            checking.countDown()
            opener.join(200)
            assertTrue("not handed over yet", opener.isAlive)
            refused
        }
        opener.join(5_000)
        assertTrue(ended is NotShown)
        assertEquals(1, made!!.closed)
    }

    @Test
    fun theEndOfTheLinkWakesAReadAtOnce() {
        shows(vault)
        val file = open()
        last.check(at) {
            var ended: Throwable? = null
            val reader = thread(isDaemon = true) { ended = runCatching(file.stands).exceptionOrNull() }
            reader.join(100)
            assertTrue(reader.isAlive)
            last.end()
            reader.join(5_000)
            assertTrue("while the check still runs", ended is NotShown)
            Files(vault, null)
        }
    }

    @Test
    fun aReadThatIsOverWaitsForNoOtherCheck() {
        shows(vault)
        val file = open()
        assertFalse(file.stands.over)
        last.end()
        assertTrue(file.stands.over)
        last.check(at) { // the next link's
            assertThrows(NotShown::class.java) { file.stands() }
            Files(vault, null)
        }
        assertTrue(file.stands.over)
    }

    @Test
    fun onlyAQuestionOrARefusalEndsWhatOtherAppsWereGiven() {
        shows(vault)
        last.check(at) { trouble(R.string.vault_busy) }
        last.check(at) {
            shows(vault)
            refused // overtaken
        }
        assertEquals(0, ends)
        last.check(at) { refused }
        assertEquals(1, ends)
        last.check(at) { notOpened }
        assertEquals(2, ends)
    }

    @Test
    fun aRefusalThatALaterGoodCheckOvertookEndsNothing() {
        lateinit var file: Opened
        last.check(at) {
            shows(vault)
            file = open()
            file.stands() // does not wait for the older one
            refused
        }
        assertTrue(last.good(vault, at))
        file.stands()
    }

    @Test
    fun aRefusalCountsWhenTheLaterCheckFoundNothing() {
        shows(vault)
        val file = open()
        last.check(at) {
            last.check(at) { trouble(R.string.vault_busy) }
            refused
        }
        assertThrows(NotShown::class.java) { file.stands() }
    }

    @Test
    fun aCheckThatALaterOneOvertookIsNotTheNewest() {
        val late = Vault(item)
        last.check(at) {
            shows(vault)
            Files(late, null)
        }
        assertFalse(last.good(late, at))
        assertTrue(last.good(vault, at))
    }

    @Test
    fun anOlderResultIsNotGoodWhileANewerCheckRuns() {
        val runs = CountDownLatch(1)
        val go = CountDownLatch(1)
        lateinit var newer: Thread
        last.check(at) {
            newer = thread(isDaemon = true) { last.check(at) { runs.countDown(); go.await(); refused } }
            assertTrue(runs.await(5, TimeUnit.SECONDS))
            Files(vault, null)
        }
        assertFalse(last.good(vault, at))
        go.countDown()
        newer.join(5_000)
        assertFalse(last.good(vault, at))
    }

    @Test
    fun theEndOfTheLinkEndsIt() {
        shows(vault)
        val file = open()
        last.check(at) {
            last.end()
            Files(vault, null)
        }
        assertFalse(last.good(vault, at))
        assertThrows(NotShown::class.java) { file.stands() }
    }

    @Test
    fun whatIsNoLongerThereIsNotRead() {
        for (gone in listOf(item.copy(live = false), item.copy(size = null), item.copy(folder = true), item.copy(id = "f2"))) {
            val e = assertThrows(NotShown::class.java) { open { shows(Vault(gone)) } }
            assertEquals(R.string.error_gone, e.text)
        }
    }

    @Test
    fun olderVersionAndTrashedFileAreCheckedAgainstTheConfirmedWorkspace() {
        val v3 = VaultVersion(3, 9)
        val v2 = VaultVersion(2, 6)
        val withHistory = Vault(mapOf("f1" to listOf(v3, v2)), item)
        shows(withHistory)

        var openedVer: VaultVersion? = null
        val file = last.open(withHistory, item, at, { error("checked again") }, version = 2L, allowTrashed = false) { from, entry, ver, stands ->
            openedVer = ver
            Opened(from, entry, stands)
        }
        assertEquals(v2, openedVer)
        assertEquals(0, file.closed)

        val missing = assertThrows(NotShown::class.java) {
            last.open(withHistory, item, at, { error("checked again") }, version = 1L, allowTrashed = false) { from, entry, _, stands ->
                Opened(from, entry, stands)
            }
        }
        assertEquals(R.string.error_gone, missing.text)

        val trashed = item.copy(live = false)
        val trashedVault = Vault(mapOf("f1" to listOf(v3, v2)), trashed)
        shows(trashedVault)
        val deniedLive = assertThrows(NotShown::class.java) {
            last.open(trashedVault, trashed, at, { error("checked again") }, version = null, allowTrashed = false) { from, entry, _, stands ->
                Opened(from, entry, stands)
            }
        }
        assertEquals(R.string.error_gone, deniedLive.text)

        var openedTrashed: VaultVersion? = null
        last.open(trashedVault, trashed, at, { error("checked again") }, version = 2L, allowTrashed = true) { from, entry, ver, stands ->
            openedTrashed = ver
            Opened(from, entry, stands)
        }
        assertEquals(v2, openedTrashed)
    }

    @Test
    fun versionsRechecksWhenStaleAndRefusesWhenWorkspaceRefused() {
        val v3 = VaultVersion(3, 9)
        val v4 = VaultVersion(4, 15)
        val newerItem = item.copy(latest = 4, size = 15)
        val initial = Vault(mapOf("f1" to listOf(v3)), item)
        val refreshed = Vault(mapOf("f1" to listOf(v4, v3)), newerItem)
        shows(initial)

        val cached = last.versions(initial, item, at, { error("checked again") })
        assertSame(initial, cached.vault)
        assertEquals(listOf(v3), cached.versions)

        val updated = last.versions(initial, item, PhoneTime(1_000 + KeptScreen.FOR_MS, 7), { shows(refreshed) })
        assertSame(refreshed, updated.vault)
        assertEquals(newerItem, updated.item)
        assertEquals(listOf(v4, v3), updated.versions)

        last.check(at) { refused }
        assertThrows(NotShown::class.java) {
            last.versions(refreshed, newerItem, at, { last.check(at) { refused } })
        }
    }
}
