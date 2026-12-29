package org.kysecurity.drive

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStoreException

/** An account's safety record: a lost or unreadable one is never taken for a first use. */
class FloorsStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val keys = FakeKeys()
    private lateinit var dir: File
    private lateinit var store: FloorsStore
    private val one = "one".toByteArray()
    private val two = "two".toByteArray()

    @Before
    fun open() {
        dir = tmp.newFolder("no_backup")
        store = store()
    }

    private fun store(org: String = "org", user: String = "ana") = FloorsStore(dir, keys, org, user)
    private val file get() = dir.listFiles()!!.single { '.' !in it.name }

    @Test
    fun whatWasSavedComesBackAndAFirstUseIsEmpty() {
        assertEquals(0, store.load().size)
        assertEquals("reading stores nothing", 0, dir.list()!!.size + keys.floors().size)
        store.save(one)
        assertArrayEquals(one, store().load())
        store.save(two)
        assertArrayEquals(two, store().load())
        assertEquals(1, dir.list()!!.size)
        assertEquals(listOf(file.name), keys.floors())
        assertFalse("two" in file.readText(Charsets.ISO_8859_1))
    }

    @Test
    fun everyAccountHasItsOwnRecordAndNoNameInIt() {
        store.save(one)
        for (other in listOf(store("org", "ben"), store("orga", "na"), store("or", "gana"))) assertEquals(0, other.load().size)
        store("orga", "na").save(two)
        assertArrayEquals(one, store.load())
        assertEquals(2, keys.floors().size)
        assertTrue(dir.listFiles()!!.all { FloorsStore.keepsFile(it) && "ana" !in it.name })
    }

    @Test
    fun aLostRecordOrKeyIsAnErrorAndStaysOne() {
        store.save(one)
        val kept = file.readBytes()
        val name = file.name
        assertTrue(file.delete())
        assertThrows(IOException::class.java) { store.load() }
        assertThrows(IOException::class.java) { store.save(two) }
        assertThrows("the failed save must not make it a first use", IOException::class.java) { store.load() }

        File(dir, name).writeBytes(kept)
        val key = keys.held.remove(name)
        assertThrows(IOException::class.java) { store.load() }
        assertThrows(IOException::class.java) { store.save(two) }
        assertFalse("a new key replaced a lost one", name in keys.held)
        keys.held[name] = key
        assertArrayEquals(one, store.load())
    }

    @Test
    fun aDamagedRecordIsAnError() {
        store.save(one)
        val whole = file.readBytes()
        for (bad in listOf(ByteArray(0), whole.copyOf(5), whole.copyOf(whole.size - 1), whole.clone().also { it[0] = 2 })) {
            file.writeBytes(bad)
            assertThrows(IOException::class.java) { load() }
        }
        file.writeBytes(whole.clone().also { it[20] = (it[20] + 1).toByte() })
        assertThrows(IOException::class.java) { load() }
    }

    /** A cipher's refusal counts like an I/O error here: Go sees both as an error. */
    private fun load() = try {
        store.load()
    } catch (e: GeneralSecurityException) {
        throw IOException(e)
    }

    @Test
    fun aBusyKeystoreIsAnErrorAndChangesNothing() {
        keys.busy = true
        assertThrows(KeyStoreException::class.java) { store.save(one) }
        keys.busy = false
        assertEquals("nothing was stored yet", 0, store.load().size)
        store.save(one)
        keys.busy = true
        assertThrows(KeyStoreException::class.java) { store.load() }
        assertThrows(KeyStoreException::class.java) { store.save(two) }
        keys.busy = false
        assertArrayEquals(one, store.load())
        keys.silent = true
        assertThrows("without a file the keys must say that nothing was stored", KeyStoreException::class.java) { store("org", "ben").load() }
    }

    @Test
    fun aWriteThatWasInterruptedLeavesTheOlderRecord() {
        // The first one, before and after its key was made: nothing was ever stored.
        val name = store.run { save(one); file.name }
        val first = File(dir, "$name.first")
        assertTrue(File(dir, name).renameTo(first))
        assertEquals(0, store.load().size)
        keys.held.remove(name)
        first.writeText("")
        assertEquals(0, store.load().size)
        store.save(one)
        assertArrayEquals(one, store.load())
        assertFalse(first.exists())
        val next = File(dir, "$name.tmp")
        // A later one.
        next.writeText("half")
        assertArrayEquals(one, store.load())
        assertFalse(next.exists())
        // One that cannot be stored.
        assertTrue(next.mkdir() && File(next, "x").createNewFile())
        assertThrows(IOException::class.java) { store.save(two) }
        assertArrayEquals(one, store.load())
        // What a later write left behind doesn't make a lost record a first use.
        assertTrue(next.deleteRecursively() && next.createNewFile() && File(dir, name).delete())
        keys.held.remove(name)
        assertThrows(IOException::class.java) { store.load() }
        assertThrows(IOException::class.java) { store.save(two) }
    }

    @Test
    fun thePhoneKeepsItsIdForAnAccount() {
        val id = store.phoneId()
        assertEquals(id, java.util.UUID.fromString(id).toString())
        assertEquals(id, store().phoneId())
        assertFalse("another account must not see the same phone", id == store("org", "ben").phoneId())
        assertTrue(dir.listFiles()!!.all(FloorsStore::keepsFile))
        assertEquals("the ID is no record", 0, store.load().size)
        val file = dir.listFiles()!!.single { it.readText() == id }
        file.writeText(id.dropLast(1))
        val next = store.phoneId()
        assertEquals(36, next.length)
        assertEquals(next, file.readText())
        assertTrue(file.delete() && file.mkdir())
        assertThrows("one that can't be read is not replaced", IOException::class.java) { store.phoneId() }
    }

    @Test
    fun onlyItsOwnNamesAreKept() {
        val name = "floors-" + "a1".repeat(32)
        fun file(name: String) = File(dir, name).apply { writeText("x") }
        for (kept in listOf("$name.first", "$name.id", "$name.tmp", name)) assertTrue(kept, FloorsStore.keepsFile(file(kept)))
        assertFalse("a later write goes while its record is there", FloorsStore.keepsFile(File(dir, "$name.tmp")))
        val others = listOf("session", "floors", "floors-", "x$name", "$name.bak", "$name.id.tmp", "$name\n", name.dropLast(1), name.uppercase())
        for (other in others) assertFalse(other, FloorsStore.keepsFile(file(other)) || FloorsStore.keepsKey(other))
        assertTrue(FloorsStore.keepsKey(name))
        for (other in listOf("$name.first", "$name.id", "$name.tmp")) assertFalse(other, FloorsStore.keepsKey(other))
        val folder = "floors-" + "b2".repeat(32)
        assertTrue(File(dir, folder).mkdir())
        assertFalse("a directory is no record", FloorsStore.keepsFile(File(dir, folder)))
        assertThrows("a file whose kind can't be told", IOException::class.java) { FloorsStore.keepsFile(File(dir, "floors-" + "c3".repeat(32))) }
    }

    @Test
    fun theKnownWorkspaceStaysAndADamagedNoteIsNoFirstUse() {
        val (first, second) = "11111111-1111-4111-8111-111111111111" to "22222222-2222-4222-8222-222222222222"
        assertEquals(null, store.knownVault())
        store.keepVault(first)
        assertEquals(first, store().knownVault())
        assertEquals("another account's", null, store("org", "ben").knownVault())
        store.keepVault(second)
        assertEquals(second, store().knownVault())
        assertTrue("an erase must leave it", dir.listFiles()!!.all(FloorsStore::keepsFile))
        for (bad in listOf("", "../x", first.uppercase().replace('1', 'A'))) assertThrows(IllegalArgumentException::class.java) { store.keepVault(bad) }
        dir.listFiles()!!.single().writeText("")
        assertThrows(IOException::class.java) { store.knownVault() }
    }
}
