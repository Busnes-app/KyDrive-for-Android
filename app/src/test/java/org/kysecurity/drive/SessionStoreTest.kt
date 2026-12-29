package org.kysecurity.drive

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.drive.core.DamagedMarks
import org.kysecurity.drive.core.LocalError
import org.kysecurity.drive.core.Marks
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.UnkeptMark
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.KeyStoreException
import java.security.UnrecoverableKeyException

/** What each way of ending a link deletes, on real files and stand-in Keystore entries. */
class SessionStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val keys = FakeKeys("signing-1", "signing-2", "pin-pepper", "biometric")
    private val session = Session("https://drive.example", "kyd_1", "u1", "ana", "Pixel", "signing-1")
    private lateinit var store: SessionStore
    private lateinit var kept: List<File>
    private lateinit var sealed: File
    private var closed = 0
    private var vaults = 0
    private var forgotten = 0

    @Before
    fun link() {
        val (dir, cache, files) = listOf("no_backup", "cache", "files").map { tmp.newFolder(it) }
        kept = listOf(File(dir, "other"), File(cache, "opened"), File(files, "offline")).onEach { it.writeText("x") }
        sealed = File(dir, "session")
        store = SessionStore(dir, listOf(cache, files), keys, { closed++ }, { vaults++ }, { forgotten++ })
        store.save(session)
        SessionStore.cached = null // as in a new process
    }

    @After
    fun reset() {
        SessionStore.cached = null
        SessionStore.unkept.clear()
        SessionStore.begun = false
        SessionStore.unrecorded = null
        SessionStore.redeeming.clear()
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
        assertEquals("the vault keys leave the memory", 1, vaults)
    }

    @Test
    fun aSignInsKeysAndIdentityEndWithItsLink() {
        val used = "${DeviceSigningKey.PREFIX}a"
        val offered = "${DeviceSigningKey.PREFIX}b"
        for (wipe in listOf(false, true)) {
            keys.create(used)
            val s = session.copy(token = "kyd_ro.1", keyAlias = used, org = "o1", deviceId = "d1")
            store.signedIn(store.load()?.token, s)
            store.saveIdentity(s.token, "identity".toByteArray())
            keys.create(offered) // as the next sign-in does when it starts
            store.keepSignIn(KeptSignIn(offered, "saved".toByteArray(), "leaf"))
            SessionStore.cached = null
            assertEquals(s, store.load())
            assertEquals("identity", store.identity(s)?.decodeToString())
            assertEquals(offered, store.keptSignIn()?.key)
            assertFalse(File(sealed.parentFile, "identity").readText(Charsets.ISO_8859_1).contains("identity"))
            assertEquals(Ending.DONE, store.revoke(s.token, wipe))
            assertNull(store.identity(s))
            assertNull(store.keptSignIn())
            assertTrue(keys.held.keys.none { it in listOf(used, offered, "identity", "signin") })
            assertTrue(sealed.parentFile!!.list()!!.none { it.startsWith("identity") || it.startsWith("signin") })
            assertThrows(IOException::class.java) { store.saveIdentity(s.token, ByteArray(1)) }
            assertThrows(IOException::class.java) { store.keepSignIn(KeptSignIn(offered)) }
            assertThrows("a late sign-in undid it", IOException::class.java) { store.signedIn(null, s) }
        }
    }

    @Test
    fun aSignInReplacesOnlyTheLinkItBeganWith() {
        val next = session.copy(token = "kyd_ro.2", keyAlias = "signing-2")
        for (expected in listOf(null, "kyd_0")) {
            assertThrows(IOException::class.java) { store.signedIn(expected, next) }
            assertEquals(session, store.load())
        }
        assertNothingDeleted()
        assertEquals("a refused sign-in closed the workspaces", 0, vaults)
        store.signedIn("kyd_1", next)
        assertEquals(next, store.load())
        assertEquals("the earlier account's workspaces stayed open", 1, vaults)
    }

    @Test
    fun aReplacedSignInLeavesNothingThatOpens() {
        val (a, b, c) = listOf("a", "b", "c").map { DeviceSigningKey.PREFIX + it }.onEach(keys::create)
        val first = session.copy(token = "kyd_ro.1", keyAlias = a, org = "o1", deviceId = "d1")
        val next = first.copy(token = "kyd_ro.2", keyAlias = b)
        store.signedIn("kyd_1", first)
        store.saveIdentity(first.token, "identity".toByteArray())
        assertEquals("only the session's own key stays", setOf(a), keys.held.keys.filter { it.startsWith(DeviceSigningKey.PREFIX) }.toSet())
        listOf(b, c).forEach(keys::create)

        // While the old identity can't be deleted, the old link stays.
        keys.failDelete += "identity"
        assertThrows(IOException::class.java) { store.signedIn(first.token, next) }
        assertEquals(first, store.load())

        // A replaced session opens nothing, even with its identity still there.
        store.save(next, linking = true)
        assertTrue(File(sealed.parentFile, "identity").exists())
        assertNull(store.identity(first))
        assertNull(store.identity(next))
        store.save(first, linking = true)
        assertEquals("identity", store.identity(first)?.decodeToString())

        // A signing key that won't go is tried again by the next step.
        store.keepSignIn(KeptSignIn(b))
        assertEquals("a key nobody offers stayed", false, c in keys.held)
        assertTrue("the offered key went", b in keys.held)
        keys.failDelete += listOf(a)
        SessionStore.cached = null
        store.signedIn(first.token, next)
        assertNull(store.keptSignIn())
        store.saveIdentity(next.token, "newer".toByteArray())
        assertFalse(a in keys.held)
        assertEquals("newer", store.identity(next)?.decodeToString())
    }

    @Test
    fun aCodeReplacesOnlyTheLinkItBeganWith() {
        val byCode = session.copy(token = "kyd_2", keyAlias = "signing-2")
        val signedIn = session.copy(token = "kyd_ro.1", keyAlias = "${DeviceSigningKey.PREFIX}a", org = "o1", deviceId = "d1")
        keys.create(signedIn.keyAlias)
        store.signedIn("kyd_1", signedIn)
        store.saveIdentity(signedIn.token, "identity".toByteArray())
        keys.create("signing-2")
        for (expected in listOf(null, "kyd_1")) {
            assertThrows(LinkChanged::class.java) { store.linked(expected, byCode) }
            assertEquals(signedIn, store.load())
            assertEquals("identity", store.identity(signedIn)?.decodeToString())
        }
        keys.delete("signing-2") // a wipe or a sign-in took it
        vaults = 0
        assertThrows(LinkChanged::class.java) { store.linked(signedIn.token, byCode) }
        assertEquals(signedIn, store.load())
        assertEquals(0, vaults)
        keys.create("signing-2")
        store.linked(signedIn.token, byCode)
        assertEquals("the signed-in account's workspaces stayed open", 1, vaults)
    }

    @Test
    fun aLinkWithACodeKeepsNothingOfAnEarlierSignIn() {
        val (a, b) = listOf("a", "b").map { DeviceSigningKey.PREFIX + it }
        val signedIn = session.copy(token = "kyd_ro.1", keyAlias = a, org = "o1", deviceId = "d1")
        val byCode = session.copy(token = "kyd_2", keyAlias = "signing-2")
        fun nothingLeft() {
            assertTrue(keys.held.keys.none { it in listOf(a, b, "identity", "signin") })
            assertTrue(sealed.parentFile!!.list()!!.none { it.startsWith("identity") || it.startsWith("signin") })
        }
        fun signIn() {
            keys.create(a)
            store.signedIn(store.load()?.token, signedIn)
            store.saveIdentity(signedIn.token, "identity".toByteArray())
            keys.create(b)
            store.keepSignIn(KeptSignIn(b))
            keys.create("signing-2")
        }
        signIn()
        keys.failDelete += "identity"
        assertThrows(IOException::class.java) { store.linked(signedIn.token, byCode) }
        assertEquals("the last link stays while its identity does", signedIn, store.load())
        keys.failDelete += "signin"
        assertThrows(IOException::class.java) { store.linked(signedIn.token, byCode) }
        assertEquals("nor while a waiting sign-in does", signedIn, store.load())
        keys.failDelete += b // tried again when this link ends, or at the next one
        store.linked(signedIn.token, byCode)
        assertEquals(byCode, store.load())
        assertTrue(b in keys.held)
        store.linked(byCode.token, byCode)
        nothingLeft()

        // Whatever came to be there all the same ends with the link; the key of a code being redeemed stays.
        for (wipe in listOf(false, true)) {
            signIn()
            store.save(byCode, linking = true)
            keys.delete(a)
            forCode("new")
            assertEquals(Ending.DONE, store.revoke("kyd_2", wipe))
            nothingLeft()
            assertEquals(!wipe, "${DeviceSigningKey.PREFIX}new" in keys.held)
        }
    }

    /** Makes a signing key for a code, and returns its alias. */
    private fun forCode(name: String) = store.keyForCode { (DeviceSigningKey.PREFIX + name).also { keys.create(it) } }

    @Test
    fun aCodesKeyOutlivesTheEndOfASignInMeanwhile() {
        val signedIn = session.copy(token = "kyd_ro.1", keyAlias = "${DeviceSigningKey.PREFIX}a", org = "o1", deviceId = "d1")
        keys.create(signedIn.keyAlias)
        store.signedIn("kyd_1", signedIn)
        val made = forCode("code")
        val left = "${DeviceSigningKey.PREFIX}left".also { keys.create(it) }
        store.saveIdentity(signedIn.token, "identity".toByteArray()) // a step of a sign-in cleans up too
        assertTrue(made in keys.held && left !in keys.held)
        assertEquals(Ending.DONE, store.revoke(signedIn.token, wipe = false))
        assertTrue(made in keys.held && signedIn.keyAlias !in keys.held)

        // The link the code was to replace has ended, and stays so.
        val byCode = session.copy(token = "kyd_2", keyAlias = made)
        assertThrows(LinkChanged::class.java) { store.linked(signedIn.token, byCode) }
        assertNull(store.load())
        assertTrue(made in keys.held)

        // Given up without its key being deleted: the next link takes it away.
        store.codeDone(made)
        store.linked(null, byCode.copy(keyAlias = "signing-2"))
        assertFalse(made in keys.held)
    }

    @Test
    fun aLinkThatEndsDuringARedemptionIsNotReplaced() {
        val byCode = session.copy(token = "kyd_2", keyAlias = "signing-2")
        assertEquals(Ending.DONE, store.revoke("kyd_1", wipe = false))
        assertThrows(LinkChanged::class.java) { store.linked("kyd_1", byCode) }
        assertNull(store.load())
        store.linked(null, byCode)
        assertEquals(byCode, store.load())
    }

    @Test
    fun aSignInCountsFromItsStartUntilTheServerConfirmsItAfterARestart() {
        val began = PhoneTime(5_000, 7)
        fun at(hours: Long, boot: Int = 7) = PhoneTime(began.elapsedMs + hours * 3_600_000, boot)
        val s = session.copy(token = "kyd_ro.1", org = "o1", deviceId = "d1", signInAt = began)
        store.save(s, linking = true)
        SessionStore.cached = null
        assertEquals("kept with the session", s, store.load())
        assertFalse(s.signInOver(at(0)) || s.signInOver(at(23)))
        assertTrue(s.signInOver(at(24)))
        assertTrue("a restart counts as reaching it", s.signInOver(at(1, boot = 8)))
        assertTrue("so does an earlier moment", s.signInOver(PhoneTime(1, 7)))
        assertFalse("a link made with a code has no such limit", session.signInOver(at(24)))

        // Within one start the server's word makes it no longer.
        assertTrue(store.signInConfirmed(s.token, at(23)))
        assertFalse(store.signInConfirmed(s.token, at(24)))
        assertEquals(began, store.load()?.signInAt)

        // After a restart it counts from the moment the server was asked.
        assertTrue(store.signInConfirmed(s.token, at(1, boot = 8)))
        SessionStore.cached = null
        val confirmed = checkNotNull(store.load())
        assertEquals(s.copy(signInAt = at(1, boot = 8)), confirmed)
        assertFalse(confirmed.signInOver(at(24, boot = 8)))
        assertTrue(confirmed.signInOver(at(25, boot = 8)))

        // Without a known start it is over until then.
        store.save(s.copy(signInAt = null))
        assertTrue(store.load()!!.signInOver(at(0)))
        assertTrue(store.signInConfirmed(s.token, at(0)))
        assertFalse(store.load()!!.signInOver(at(1)))

        // A late answer about an earlier link changes nothing, and none of this deletes anything.
        assertThrows(IOException::class.java) { store.signInConfirmed("kyd_ro.0", at(0, boot = 9)) }
        assertEquals(at(0), store.load()?.signInAt)
        assertNothingDeleted()
    }

    @Test
    fun aRevocationTheStorageCannotRecordIsNotForgotten() {
        val dir = sealed.parentFile!!
        val inTheWay = File(dir, "revoked.tmp/child")
        for (wipe in listOf(false, true)) {
            store.save(session, linking = true)
            // About this link: carried out once the session can be read.
            SessionStore.cached = null
            inTheWay.mkdirs()
            keys.busy = true
            assertEquals(Ending.UNFINISHED, store.revoke("kyd_1", wipe))
            assertFalse(File(dir, "revoked").exists())
            assertNull(store.load())
            keys.busy = false
            assertNull("wipe: $wipe", store.load())
            assertFalse(sealed.exists())
            inTheWay.parentFile!!.deleteRecursively()

            // Recorded as soon as the storage takes it, so that it outlives the app.
            store.save(session, linking = true)
            SessionStore.cached = null
            inTheWay.mkdirs()
            keys.busy = true
            store.revoke("kyd_1", wipe)
            inTheWay.parentFile!!.deleteRecursively()
            assertNull(store.load())
            restart()
            keys.busy = false
            assertNull("wipe: $wipe", store.load())
            assertFalse(sealed.exists())

            // About an earlier link: dropped.
            store.save(session, linking = true)
            SessionStore.cached = null
            inTheWay.mkdirs()
            keys.busy = true
            store.revoke("kyd_0", wipe)
            keys.busy = false
            repeat(2) { assertEquals(session, store.load()) }
            inTheWay.parentFile!!.deleteRecursively()
        }
    }

    @Test
    fun aNewLinkNeverReplacesOneWhoseRevocationIsOpen() {
        val dir = sealed.parentFile!!
        val next = session.copy(token = "kyd_2", keyAlias = "signing-2")
        for (stored in listOf(true, false)) {
            listOf("signing-1", "signing-2").forEach { keys.create(it) }
            store.save(session, linking = true)
            SessionStore.cached = null
            val inTheWay = File(dir, "revoked.tmp/child")
            if (!stored) inTheWay.mkdirs()
            keys.unusable = true
            assertEquals(Ending.UNFINISHED, store.revoke("kyd_1", wipe = true))
            val before = sealed.readBytes().toList()
            assertNull(store.load())
            assertTrue(store.unfinished)
            assertThrows(UnfinishedWipe::class.java) { store.save(next, linking = true) }
            val identity = File(dir, "identity").apply { writeText("x") }
            assertThrows(UnfinishedWipe::class.java) { store.signedIn(null, next) }
            assertTrue("a refused sign-in deletes nothing", identity.exists())
            assertEquals(before, sealed.readBytes().toList())
            keys.unusable = false
            // Also once it can be read, until a load has carried it out.
            assertThrows(UnfinishedWipe::class.java) { store.save(next, linking = true) }
            assertNull(store.load())
            assertFalse("stored: $stored", kept.any { it.exists() } || sealed.exists() || store.unfinished)
            inTheWay.parentFile!!.deleteRecursively()
            keys.create("signing-2")
            store.save(next, linking = true)
            assertEquals(next, store.load())
            assertEquals(Ending.DONE, store.revoke("kyd_2", wipe = false))
            kept.forEach { it.writeText("x") }
        }
    }

    @Test
    fun aRevocationOfAnEarlierLinkHoldsNoNewLinkBack() {
        SessionStore.cached = null
        keys.busy = true
        store.revoke("kyd_0", wipe = true)
        assertTrue(store.unfinished)
        keys.busy = false
        assertFalse(store.unfinished)
        store.save(session.copy(token = "kyd_2"), linking = true)
        assertEquals("kyd_2", store.load()?.token)
        assertTrue(kept.all { it.exists() })
    }

    @Test
    fun aRecordThatCannotBeReadGivesNoSession() {
        val record = File(sealed.parentFile, "revoked").apply { mkdir() } // reading it fails
        assertNull(store.load())
        assertThrows(UnfinishedWipe::class.java) { store.save(session, linking = true) }
        assertNothingDeleted()
        record.delete()
        assertEquals(session, store.load())
    }

    @Test
    fun aFailedSigningKeyDeleteIsFinishedByTheNextLoad() {
        keys.failDelete += "signing-1"
        assertEquals(Ending.UNFINISHED, store.revoke("kyd_1", wipe = false))
        assertTrue(sealed.exists())
        assertEquals(setOf("session", "signing-1", "signing-2", "pin-pepper", "biometric"), keys.held.keys)
        assertEquals(1, closed)
        SessionStore.cached = null // the app starts again
        assertNull("a revoked link was given out", store.load())
        assertEquals(setOf("signing-2", "pin-pepper", "biometric"), keys.held.keys)
        assertFalse(sealed.exists() || File(sealed.parentFile, "revoked").exists())
        assertTrue(kept.all { it.exists() })
    }

    @Test
    fun aFileThatWillNotDeleteNeverGivesTheLinkBack() {
        store.save(session) // in memory, so the file isn't needed to know the link
        assertTrue(sealed.delete() && sealed.mkdir())
        val child = File(sealed, "child").apply { writeText("x") }
        assertEquals(Ending.UNFINISHED, store.revoke("kyd_1", wipe = false))
        assertFalse("signing-1" in keys.held)
        repeat(2) { assertNull(store.load()) }
        child.delete()
        assertNull(store.load())
        assertFalse(sealed.exists() || File(sealed.parentFile, "revoked").exists())
    }

    @Test
    fun aRevocationWhileTheSessionCannotBeReadIsCarriedOutLater() {
        for (wipe in listOf(false, true)) {
            store.save(session)
            SessionStore.cached = null
            keys.busy = true
            closed = 0
            vaults = 0
            assertEquals(Ending.UNFINISHED, store.revoke("kyd_1", wipe))
            assertEquals("open files stayed open", 1, closed)
            assertEquals("the vault keys stayed in memory", 1, vaults)
            assertNull(store.load())
            assertTrue(sealed.exists())
            keys.busy = false
            assertNull("wipe: $wipe", store.load())
            assertFalse(sealed.exists() || "session" in keys.held)
            assertEquals(!wipe, kept.all { it.exists() })
        }
    }

    @Test
    fun aRevocationOfAnUnreadableLinkThatIsNotItsOwnIsDropped() {
        keys.busy = true
        assertEquals(Ending.UNFINISHED, store.revoke("kyd_0", wipe = true))
        keys.busy = false
        assertEquals(session, store.load())
        assertNothingDeleted()
        assertFalse(File(sealed.parentFile, "revoked").exists())
        assertFalse("the record holds the token", sealed.parentFile!!.walk().any { it.isFile && "kyd_" in it.readText(Charsets.ISO_8859_1) })
    }

    @Test
    fun aWipeThatLeavesAKeyOrAFileKeepsGoing() {
        val marker = File(sealed.parentFile, "wiping")
        // A key.
        keys.failDelete += "biometric"
        assertFalse(store.wipe())
        assertTrue(marker.exists())
        assertEquals(setOf("biometric"), keys.held.keys)
        assertNull(store.load())
        assertFalse(marker.exists())
        assertEquals(emptySet<String>(), keys.held.keys)
        // A Keystore that doesn't answer: nothing says the keys are gone.
        keys.held["left"] = null
        keys.silent = true
        assertFalse(store.wipe())
        assertTrue(marker.exists())
        assertThrows(UnfinishedWipe::class.java) { store.save(session, linking = true) }
        assertFalse("a new link was stored during a wipe", sealed.exists())
        keys.silent = false
        keys.held["signing-1"] = null // the new link's key, made before the link is stored
        assertThrows(UnfinishedWipe::class.java) { store.save(session, linking = true) }
        assertTrue("storing the new link deleted its key", "signing-1" in keys.held)
        assertNull(store.load())
        assertFalse(store.wiping)
        store.save(session, linking = true)
        assertEquals(session, store.load())
        assertFalse(marker.exists() || "left" in keys.held)
        // A file: its folder can't be written to.
        val stuck = File(kept[1].parentFile, "stuck").apply { mkdir() }
        File(stuck, "x").writeText("x")
        assumeTrue(stuck.setWritable(false))
        try {
            assertEquals(Ending.UNFINISHED, store.revoke("kyd_1", wipe = true))
            assertTrue(marker.exists() && !sealed.exists())
            assertNull(store.load())
            assertTrue(marker.exists())
        } finally {
            stuck.setWritable(true)
        }
        assertNull(store.load())
        assertFalse(marker.exists() || stuck.exists())
    }

    @Test
    fun aFailedSealingKeyDeleteStillUnlinks() {
        // The session's own sealing key goes last and best-effort (step three). A failure there is
        // not reported: the file is gone, so the link is ended, and a left-over sealing key without
        // a file is harmless: the next link reuses or replaces it.
        keys.failDelete += "session"
        assertEquals(Ending.DONE, store.revoke("kyd_1", wipe = false))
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
        assertEquals(1, vaults)
    }

    @Test
    fun everyEraseLeavesTheSafetyRecordsAndCountsAsFinished() {
        val dir = sealed.parentFile!!
        val floors = FloorsStore(dir, keys, "org", "ana").apply { save("seen".toByteArray()) }
        val name = keys.floors().single()
        val folder = File(dir, "floors-" + "b2".repeat(32)) // named like a record, and none
        val key = "$name.tmp" // a name that only a file of a record has
        for (erase in listOf({ store.wipe() }, { store.revoke("kyd_1", wipe = true) == Ending.DONE })) {
            assertTrue(folder.mkdir() && File(folder, "x").createNewFile())
            File(dir, "$name.tmp").writeText("interrupted")
            keys.create(key)
            assertTrue("the record kept the erase from finishing", erase())
            assertNull(store.load())
            assertFalse(store.wiping || store.removable)
            assertEquals(setOf(name), keys.held.keys)
            assertEquals("an interrupted write stayed", listOf(name), dir.list()!!.toList())
            assertEquals("seen", floors.load().decodeToString())
            store.save(session, linking = true)
        }
        store.revoke("kyd_1", wipe = false)
        assertEquals("seen", floors.load().decodeToString())
    }

    @Test
    fun anEraseLeavesTheSignsOfALostRecord() {
        val dir = sealed.parentFile!!
        val floors = FloorsStore(dir, keys, "org", "ana").apply { save("seen".toByteArray()) }
        val record = File(dir, floors.name)
        assertTrue(record.renameTo(File(dir, "${floors.name}.tmp")))
        assertTrue(store.wipe())
        assertEquals(listOf("${floors.name}.tmp"), dir.list()!!.toList())
        assertThrows(IOException::class.java) { floors.load() }
    }

    @Test
    fun aPinThatCouldNotBeForgottenKeepsItsKeyAndTheWipeIsNotFinished() {
        val dir = sealed.parentFile!!
        var full = true
        val store = SessionStore(dir, kept.drop(1).map { it.parentFile!! }, keys, {}, {}, { check(!full) })
        assertFalse("the PIN is still stored", store.wipe())
        assertTrue(store.wiping && File(dir, "wiping").exists())
        assertEquals("nobody could pass the lock", setOf("pin-pepper"), keys.held.keys)
        assertFalse(sealed.exists() || kept.any { it.exists() })
        restart()
        assertNull(store.load())
        assertTrue(store.wiping)
        full = false
        assertNull(store.load())
        assertFalse(store.wiping || File(dir, "wiping").exists())
        assertEquals(emptySet<String>(), keys.held.keys)
        // Without a PIN no key is left to tell: settings that are still stored count too.
        full = true
        assertFalse(store.wipe())
        assertTrue(store.wiping && File(dir, "wiping").exists())
        full = false
        assertNull(store.load())
        assertFalse(store.wiping)
    }

    /** The app starts again: what only the memory held is gone. */
    private fun restart() {
        SessionStore.cached = null
        SessionStore.begun = false
        SessionStore.unrecorded = null
    }

    /** Whether [dir] now refuses new, renamed and deleted files. Not for root. */
    private fun refuseWrites(dir: File) = dir.setWritable(false) && !File(dir, "probe").runCatching { createNewFile() }.getOrDefault(false)

    @Test
    fun aWipeIsNotedBeforeItTouchesTheLink() {
        val dir = sealed.parentFile!!
        val seen = mutableListOf<Boolean>()
        val caches = kept.drop(1).map { it.parentFile!! }
        // The app lock is forgotten first of all that can't be taken back.
        assertTrue(SessionStore(dir, caches, keys, {}, {}, { seen += File(dir, "wiping").exists() && sealed.exists() && "session" in keys.held && kept.all { it.exists() } }).wipe())
        assertEquals(listOf(true), seen)
    }

    @Test
    fun withoutANoteOnlyTheCopiesGoAndTheWipeIsTriedAgain() {
        val dir = sealed.parentFile!!
        assumeTrue(refuseWrites(dir))
        try {
            assertFalse(store.wipe())
            assertEquals("the copies make room", listOf(true, false, false), kept.map { it.exists() })
            assertEquals("the link and the lock stay whole", setOf("session", "signing-1", "signing-2", "pin-pepper", "biometric"), keys.held.keys)
            assertTrue(sealed.exists() && forgotten == 0)
            assertTrue("the wipe looks finished", store.wiping && store.removable)
            assertNull("the link was given out", store.load())
            assertThrows(UnfinishedWipe::class.java) { store.save(session, linking = true) }
            assertEquals(Ending.UNFINISHED, store.revoke("kyd_1", wipe = true))
            restart()
            assertEquals("half a link was left", session, store.load())
            assertFalse(store.wipe())
        } finally {
            dir.setWritable(true)
        }
        assertNull(store.load())
        assertFalse(store.wiping || store.removable)
        assertEquals(emptySet<String>(), keys.held.keys)
        assertEquals(1, forgotten)
    }

    @Test
    fun theSessionBecomesTheNoteWhenNoFileCanBeMade() {
        // A link to a missing folder: nothing can be created under the marker's name, a rename replaces it.
        val marker = File(sealed.parentFile, "wiping")
        Files.createSymbolicLink(marker.toPath(), File(sealed.parentFile, "gone/x").toPath())
        keys.failDelete += "biometric"
        assertFalse(store.wipe())
        assertTrue(marker.isFile && !sealed.exists())
        restart()
        assertNull(store.load())
        assertFalse(store.wiping)
        assertEquals(emptySet<String>(), keys.held.keys)
    }

    @Test
    fun aRecordThatCannotBeLookedAtStaysAndTheWipeIsNotFinished() {
        val dir = sealed.parentFile!!
        val floors = FloorsStore(dir, keys, "org", "ana").apply { save("seen".toByteArray()) }
        val record = File(dir, floors.name)
        var hidden = false
        // Names can be listed, but not what they are, from the moment the wipe is noted.
        val blind = SessionStore(dir, kept.drop(1).map { it.parentFile!! }, keys, {}, {}, { hidden = dir.setExecutable(false) && !record.exists() })
        val done = try {
            blind.wipe()
        } finally {
            dir.setExecutable(true)
        }
        assumeTrue(hidden)
        assertFalse(done)
        assertTrue(store.wiping)
        assertNull(store.load())
        assertFalse(store.wiping)
        assertEquals("seen", floors.load().decodeToString())
    }

    @Test
    fun theHourlyCheckAsksForTheStoredLinkAndActsOnTheAnswer() {
        val seen = mutableListOf<String>()
        val accepted = checkAccess(store, { seen += "asked ${it.token}" }, { seen += "answered" }) { _, _ -> "failed" }
        assertNull(accepted)
        assertEquals(listOf("asked kyd_1", "answered"), seen)
        assertNothingDeleted()
        assertTrue(store.removable)

        val revoked = checkAccess(store, { throw IOException("revoked") }, { seen += "wrong" }) { s, _ -> store.revoke(s.token, wipe = true) }
        assertEquals(Ending.DONE, revoked)
        assertFalse(store.removable)
        assertNull(checkAccess(store, { seen += "wrong" }, { seen += "wrong" }) { _, _ -> "failed" })
        assertEquals(2, seen.size)
    }

    @Test
    fun theHourlyCheckFinishesAnEraseBeforeItAsks() {
        keys.failDelete += "signing-1"
        assertFalse(store.wipe())
        SessionStore.cached = null
        assertTrue(store.removable)
        assertNull(checkAccess(store, { error("no link is left to ask for") }, {}) { _, e -> throw e })
        assertFalse(store.wiping)
        assertFalse(store.removable)
        assertTrue(keys.held.isEmpty())
    }

    @Test
    fun theHourlyCheckStaysWhileTheLinkCannotBeRead() {
        keys.busy = true
        assertNull(checkAccess(store, { error("nothing to ask with") }, {}) { _, e -> throw e })
        assertTrue(store.removable)
        keys.busy = false
        assertNothingDeleted()
    }

    @Test
    fun aRevocationOfAnOlderLinkTouchesNothing() {
        assertEquals(Ending.OTHER_LINK, store.revoke("kyd_0", wipe = true))
        assertEquals(session, store.load())
        assertNothingDeleted()
    }

    @Test
    fun aBusyKeystoreDeletesNothing() {
        keys.busy = true
        assertNull(store.load())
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

    @Test
    fun whatWasSeenAsEncryptedOutlivesTheProcessAndTheLinkButNotAnErase() {
        val marks = store.marks(session)
        assertFalse(marks.has("w1") || marks.has(Marks.SERVER))
        marks.add("w1")
        marks.add("w1")
        SessionStore.cached = null // a new process
        assertTrue(store.marks(session).has("w1"))
        assertFalse(store.marks(session).has("w2") || store.marks(session).has(Marks.SERVER))
        assertFalse("another server's workspace", store.marks(session.copy(origin = "https://other.example")).has("w1"))
        val file = File(sealed.parentFile, "encrypted")
        assertFalse("names the server or the workspace", file.readText().let { "w1" in it || "drive.example" in it })
        store.marks(session).add(Marks.SERVER)
        assertTrue(store.marks(session).has(Marks.SERVER) && store.marks(session).has("w1"))

        // Without an erase every other file stays, as before; the next link to the server knows it still.
        assertEquals(Ending.DONE, store.revoke("kyd_1", wipe = false))
        store.save(session.copy(token = "kyd_2"), linking = true)
        assertTrue(store.marks(session.copy(token = "kyd_2")).has("w1"))

        assertTrue(store.wipe())
        assertFalse(file.exists())
        assertThrows("a late answer writes nothing behind an erase", IOException::class.java) { marks.add("w1") }
        assertFalse(file.exists())
    }

    @Test
    fun marksThatCannotBeReadOrKeptStopTheCaller() {
        val file = File(sealed.parentFile, "encrypted").apply { mkdir() } // neither read nor replaced
        File(file, "child").writeText("x")
        assertThrows(LocalError::class.java) { store.marks(session).has("w1") }
        assertThrows(LocalError::class.java) { store.marks(session).add("w1") }
    }

    @Test
    fun aDamagedListOfMarksStopsTheCallerAndLosesNoneQuietly() {
        store.marks(session).add("w1")
        store.marks(session).add("w2")
        val file = File(sealed.parentFile, "encrypted")
        val whole = file.readText()
        val (first, second, sum) = whole.lines()
        for (damaged in listOf("", "\n", first, "$first\n$second", "$first\n$sum", "$second\n$sum", sum, whole.dropLast(1), whole.replaceFirstChar { if (it == '0') '1' else '0' })) {
            file.writeText(damaged)
            assertThrows(damaged, DamagedMarks::class.java) { store.marks(session).has("w1") }
            assertThrows(damaged, DamagedMarks::class.java) { store.marks(session).add("w3") }
            assertEquals("not written over", damaged, file.readText())
        }
        file.writeText(whole)
        assertTrue(store.marks(session).has("w1") && store.marks(session).has("w2"))
    }

    /** The app or the phone stopped after writing the new list and before it took the old one's place. */
    @Test
    fun anInterruptedWriteOfTheMarksIsFinishedOrStopsTheCaller() {
        val list = File(sealed.parentFile, "encrypted")
        val next = File(sealed.parentFile, "encrypted.tmp")
        for (before in listOf(emptyList(), listOf("w1"))) {
            fun start(ids: List<String>) {
                assertTrue(store.wipe())
                store.save(session, linking = true)
                for (id in ids) store.marks(session).add(id)
            }
            start(before + "w2")
            val whole = list.readText()
            start(before)
            val old = if (list.exists()) list.readText() else null

            for (part in listOf("", whole.take(10), whole.dropLast(1))) {
                next.writeText(part)
                assertThrows(DamagedMarks::class.java) { store.marks(session).has("w2") }
                assertThrows(DamagedMarks::class.java) { store.marks(session).add("w3") }
                assertEquals(old, if (list.exists()) list.readText() else null)
            }
            next.writeText(whole)
            assertTrue((before + "w2").all { store.marks(session).has(it) })
            assertFalse(next.exists())
            assertEquals(whole, list.readText())
        }
    }

    @Test
    fun aListOfMarksThatIsGoneIsDamageAndNotAnEmptyOne() {
        val list = File(sealed.parentFile, "encrypted")
        assertFalse("a phone that never saw a mark", store.marks(session).has("w1"))

        // The Keystore fails after the list was written: the next mark makes up for the note.
        SessionStore.cached = null
        store.load()
        keys.busy = true
        store.marks(session).add("w1")
        keys.busy = false
        assertFalse(store.load()!!.marks)
        store.marks(session).add("w1")
        assertTrue(store.load()!!.marks && store.marks(session).has("w1"))

        store.save(session) // from a caller that knows nothing of the note
        val whole = list.readText()
        for (process in listOf("the same", "a new one")) {
            list.delete()
            assertThrows(process, DamagedMarks::class.java) { store.marks(session).has("w1") }
            assertThrows(process, DamagedMarks::class.java) { store.marks(session).add("w2") }
            assertFalse(list.exists())
            SessionStore.cached = null
        }

        // A new link without an erase finds the list, and notes it again.
        list.writeText(whole)
        assertEquals(Ending.DONE, store.revoke("kyd_1", wipe = false))
        val next = session.copy(token = "kyd_2")
        store.save(next, linking = true)
        list.delete()
        assertThrows(DamagedMarks::class.java) { store.marks(next).has("w1") }

        // The way out: unlinking takes the note too.
        assertTrue(store.wipe())
        store.save(session, linking = true)
        assertFalse(store.marks(session).has("w1"))
    }

    @Test
    fun aMarkThatCannotBeStoredStopsEverythingUntilItIs() {
        val dir = checkNotNull(sealed.parentFile)
        for (before in listOf(emptyList(), listOf("w1"))) {
            for (id in before) store.marks(session).add(id)
            dir.setWritable(false)
            assumeTrue(!dir.canWrite()) // root writes anyway
            try {
                assertThrows(UnkeptMark::class.java) { store.marks(session).add("w$before") }
                // The server says nothing any more, and another screen asks: still not forgotten.
                assertThrows(UnkeptMark::class.java) { store.marks(session).has("w$before") }
                assertThrows(UnkeptMark::class.java) { store.marks(session).has("w9") }
            } finally {
                dir.setWritable(true)
            }
            assertFalse(store.marks(session).has("w9")) // there is space again
            SessionStore.cached = null
            assertTrue((before + "w$before").all { store.marks(session).has(it) })
        }
        dir.setWritable(false)
        assertThrows(UnkeptMark::class.java) { store.marks(session).add("w5") }
        dir.setWritable(true)
        assertTrue(store.wipe())
        store.save(session, linking = true)
        assertFalse("an erase takes it too", store.marks(session).has("w5"))
    }

    @Test
    fun aListLostBeforeTheLinkEndedIsStillDamageToTheNextLink() {
        val list = File(sealed.parentFile, "encrypted")
        store.marks(session).add("w1")
        list.delete()
        assertEquals(Ending.DONE, store.revoke("kyd_1", wipe = false))
        val next = session.copy(token = "kyd_2")
        store.save(next, linking = true)
        SessionStore.cached = null
        assertThrows(DamagedMarks::class.java) { store.marks(next).has("w1") }
        assertThrows(DamagedMarks::class.java) { store.marks(next).add("w2") }
        assertTrue(store.wipe())
        store.save(next, linking = true)
        assertFalse(store.marks(next).has("w1"))
    }

    @Test
    fun everyHostedAddressIsEncryptedExceptTheReviewersDemo() {
        val demo = "https://drive.demo.krotri.app"
        for (origin in listOf("https://drive.krotri.app", "https://drive.krotri.app:443", "https://drive.staging.krotri.app",
            "https://drive.KROTRI.App", "https://drive.krotri.app.", "https://krotri.app", "https://drive.krotri.app:8443", "$demo:8443"))
            assertTrue(origin, alwaysEncrypted(origin, demo))
        for (origin in listOf(demo, "$demo:443", "https://drive.krotri.app.example", "https://notkrotri.app", "https://drive.example"))
            assertFalse(origin, alwaysEncrypted(origin, demo))
        assertTrue(alwaysEncrypted(demo, "")) // a build without store review
    }

    @Test
    fun theHostedServiceIsAlwaysEncrypted() {
        val hosted = BuildConfig.HOSTED_SERVER
        assertEquals(BuildConfig.BRAND_PROFILE == "krotri", hosted.isNotEmpty())
        if (hosted.isEmpty()) return
        for (origin in listOf(hosted, "$hosted:443")) assertTrue(origin, store.marks(session.copy(origin = origin)).has(Marks.SERVER))
        assertFalse(store.marks(session.copy(origin = "$hosted.example")).has(Marks.SERVER))
    }
}
