package org.kysecurity.drive

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.KeyStoreException
import java.security.UnrecoverableKeyException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** What each way of ending a link deletes, on real files and stand-in Keystore entries. */
class SessionStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private class FakeKeys : Keys {
        val held = mutableMapOf<String, SecretKey?>("signing-1" to null, "signing-2" to null, "pin-pepper" to null, "biometric" to null)
        var busy = false
        var unusable = false

        /** Aliases whose next delete throws once, as a transient Keystore fault would. */
        val failDelete = mutableSetOf<String>()

        override fun get(): SecretKey? = when {
            busy -> throw KeyStoreException("busy")
            unusable -> throw UnrecoverableKeyException("unusable")
            else -> held["session"]
        }
        override fun create(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also {
            held["session"] = it
            unusable = false
        }
        override fun aliases() = held.keys.toList()
        override fun delete(alias: String) {
            if (failDelete.remove(alias)) throw KeyStoreException("cannot delete $alias")
            held.remove(alias)
        }
    }

    private val keys = FakeKeys()
    private val session = Session("https://drive.example", "kyd_1", "u1", "ana", "Pixel", "signing-1")
    private lateinit var store: SessionStore
    private lateinit var kept: List<File>
    private lateinit var sealed: File
    private var closed = 0
    private var forgotten = 0

    @Before
    fun link() {
        val (dir, cache, files) = listOf("no_backup", "cache", "files").map { tmp.newFolder(it) }
        kept = listOf(File(dir, "other"), File(cache, "opened"), File(files, "offline")).onEach { it.writeText("x") }
        sealed = File(dir, "session")
        store = SessionStore(dir, listOf(cache, files), keys, { closed++ }, { forgotten++ })
        store.save(session)
        SessionStore.cached = null // as in a new process
    }

    @After
    fun reset() {
        SessionStore.cached = null
    }

    private fun assertNothingDeleted() {
        assertEquals(setOf("session", "signing-1", "signing-2", "pin-pepper", "biometric"), keys.held.keys)
        assertTrue(sealed.exists() && kept.all { it.exists() })
        assertEquals(0, forgotten)
    }

    @Test
    fun revokedWithoutAWipeEndsOnlyTheLink() {
        store.revoke("kyd_1", wipe = false)
        assertNull(store.load())
        assertEquals(setOf("signing-2", "pin-pepper", "biometric"), keys.held.keys)
        assertFalse(sealed.exists())
        assertTrue(kept.all { it.exists() })
        assertEquals("open files are closed, the app lock stays", 1 to 0, closed to forgotten)
    }

    @Test
    fun aFailedSigningKeyDeleteKeepsTheLinkForARetry() {
        // The signing key goes first. If its delete throws, nothing else is touched, so the next
        // request finds the revocation again and a retry finishes the unlink.
        keys.failDelete += "signing-1"
        assertThrows(KeyStoreException::class.java) { store.revoke("kyd_1", wipe = false) }
        assertTrue(sealed.exists())
        assertEquals(setOf("session", "signing-1", "signing-2", "pin-pepper", "biometric"), keys.held.keys)
        assertEquals("files were closed before the first delete", 1, closed)
        store.revoke("kyd_1", wipe = false)
        assertNull(store.load())
        assertEquals(setOf("signing-2", "pin-pepper", "biometric"), keys.held.keys)
        assertFalse(sealed.exists())
    }

    @Test
    fun aFileThatWillNotDeleteKeepsTheLink() {
        // Keep the session in memory so read() needs no on-disk file, then make the session file
        // impossible to delete by turning its path into a non-empty directory (step two).
        store.save(session)
        assertTrue(sealed.delete() && sealed.mkdir())
        File(sealed, "child").writeText("x")
        assertThrows(IllegalStateException::class.java) { store.revoke("kyd_1", wipe = false) }
        // The signing key went, but the file could not, so the link is not ended yet.
        assertFalse("signing-1" in keys.held)
        assertTrue("session" in keys.held && sealed.exists())
        // Clear the obstruction, re-save, and a retry finishes.
        File(sealed, "child").delete()
        assertTrue(sealed.delete())
        store.save(session)
        store.revoke("kyd_1", wipe = false)
        assertNull(store.load())
        assertFalse(sealed.exists())
    }

    @Test
    fun aFailedSealingKeyDeleteStillUnlinks() {
        // The session's own sealing key goes last and best-effort (step three). A failure there is
        // not reported: the file is gone, so the link is ended, and a left-over sealing key without
        // a file is harmless: the next link reuses or replaces it.
        keys.failDelete += "session"
        store.revoke("kyd_1", wipe = false)
        assertNull(store.load())
        assertFalse(sealed.exists())
        assertFalse("signing-1" in keys.held)
        assertTrue("session" in keys.held)
    }

    @Test
    fun revokedWithAWipeErasesEverything() {
        store.revoke("kyd_1", wipe = true)
        assertNull(store.load())
        assertEquals(emptySet<String>(), keys.held.keys)
        assertFalse(sealed.exists() || kept.any { it.exists() })
        assertEquals(1 to 1, closed to forgotten)
    }

    @Test
    fun aRevocationOfAnOlderLinkTouchesNothing() {
        store.revoke("kyd_0", wipe = true)
        assertEquals(session, store.load())
        assertNothingDeleted()
    }

    @Test
    fun aBusyKeystoreDeletesNothing() {
        keys.busy = true
        assertNull(store.load())
        store.revoke("kyd_1", wipe = true)
        assertNothingDeleted()
        keys.busy = false
        assertEquals(session, store.load())
    }

    @Test
    fun aKeystoreGoneBusyAfterLoadingStillEndsARevokedLink() {
        for (wipe in listOf(false, true)) {
            assertEquals(session, store.load())
            keys.busy = true
            store.revoke("kyd_1", wipe)
            keys.busy = false
            assertFalse(sealed.exists())
            assertFalse("session" in keys.held || "signing-1" in keys.held)
            assertEquals("kept without a wipe", !wipe, kept.all { it.exists() })
            store.save(session)
        }
    }

    @Test
    fun aDamagedSessionIsKeptUntilTheNextLinkReplacesIt() {
        sealed.writeText("damaged")
        assertNull(store.load())
        assertNothingDeleted()
        val next = session.copy(token = "kyd_2")
        store.save(next)
        SessionStore.cached = null
        assertEquals(next, store.load())
    }

    @Test
    fun onlyANewLinkReplacesAnUnusableKey() {
        keys.unusable = true
        assertNull(store.load())
        assertThrows(UnrecoverableKeyException::class.java) { store.save(session) }
        assertNothingDeleted()
        val next = session.copy(token = "kyd_2")
        store.save(next, linking = true)
        SessionStore.cached = null
        assertEquals(next, store.load())
    }

    @Test
    fun aBusyKeystoreKeepsItsKeyEvenWhileLinking() {
        keys.busy = true
        assertThrows(KeyStoreException::class.java) { store.save(session.copy(token = "kyd_2"), linking = true) }
        keys.busy = false
        assertEquals(session, store.load())
    }
}
