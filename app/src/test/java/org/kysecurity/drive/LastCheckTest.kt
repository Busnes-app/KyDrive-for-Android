package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.drive.VaultScreen.Files
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.PlainFile
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.VaultOutcome
import org.kysecurity.drive.core.VaultVersion

/** A file is read only as long as the newest check of its workspace lets it. */
class LastCheckTest {
    private class Vault(private vararg val items: VaultItem) : CheckedVault {
        override val id = "v1"
        override fun list(parent: String): List<VaultItem> = items.filter { it.parent == parent }
        override fun versions(file: String): List<VaultVersion> = emptyList()
        override fun open(file: String, number: Long, manifest: ByteArray, path: String): PlainFile = error("not opened here")
    }

    private class Opened(val from: CheckedVault, val item: VaultItem, val stands: () -> Unit) : AutoCloseable {
        var closed = 0
        override fun close() { closed++ }
    }

    private val item = VaultItem("f1", folder = false, parent = "d1", live = true, latest = 3, size = 9, name = "a.txt")
    private val vault = Vault(item)
    private val last = LastCheck()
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
}
