package org.kysecurity.drive

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.drive.gocore.vaultmobile.Floors
import org.kysecurity.drive.gocore.vaultmobile.Vaultmobile
import java.io.File
import java.io.IOException

/** The Go library on Android, over a real Keystore. Krotri builds only: `kyFdroid` doesn't carry it. */
@RunWith(AndroidJUnit4::class)
class GoCoreTest {
    private val app = ApplicationProvider.getApplicationContext<Context>()
    private val floors = FloorsStore(app, "org-test", "user-test")

    /** A made-up identity of no account, from `vaultclient.GenerateIdentity`. */
    private val identity = """{"org":"org-test","user":"user-test",
        "recipient":"AGE-SECRET-KEY-PQ-1Y7NQUGJ096TD9R8XN366XD26TPEZRYNJ6GTSCJ4H5LJQ66AHWPQQL06CCA",
        "ml":"feKBQSZUlS4mNzOGFY53ePFxHOORLkCYqnq2t/T6ZmA=",
        "ed":"5l6cV9uPzucQofdsjdMg/j+lGOUP6OkU/Rp0nqLhku8="}""".toByteArray()

    private fun record(user: String) = """{"version":1,"org":"org-test","user":"$user","values":{}}""".toByteArray()

    /** This test's own record and key, no other account's; only a test may delete one. */
    @Before
    @After
    fun forgetTheRecord() {
        for (end in listOf("", ".first", ".tmp")) File(app.noBackupFilesDir, floors.name + end).delete()
        if (floors.name in AndroidKeys.aliases()) AndroidKeys.delete(floors.name)
    }

    @Test
    fun aSignInStarts() {
        val trust = """{"identity_origin":"https://id.example","client_id":"kydrive",
            "redirect_uri":"https://drive.example/auth/android/callback"}""".toByteArray()
        val signIn = Vaultmobile.newSignIn(trust)
        try {
            assertTrue(signIn.publicKey().isNotEmpty())
            assertEquals("a SHA-256 in base64url", 43, signIn.challenge().length)
        } finally {
            signIn.close()
        }
        assertThrows(Exception::class.java) { Vaultmobile.newSignIn("{}".toByteArray()) }
    }

    @Test
    fun anAccountOpensOverItsOwnRecordOnly() {
        Vaultmobile.openAccount(identity, GoFloors(floors)).close()
        floors.save(record("user-test"))
        Vaultmobile.openAccount(identity, GoFloors(floors)).close()
        floors.save(record("somebody-else"))
        assertThrows(Exception::class.java) { Vaultmobile.openAccount(identity, GoFloors(floors)) }
    }

    @Test
    fun aRecordThatCannotBeReadIsAnErrorAndNotAFreshStart() {
        val unreadable = object : Floors {
            override fun load(): ByteArray = throw IOException("busy")
            override fun save(data: ByteArray) = throw IOException("busy")
        }
        assertThrows(Exception::class.java) { Vaultmobile.openAccount(identity, unreadable) }
        floors.save(record("user-test"))
        assertTrue(File(app.noBackupFilesDir, floors.name).delete())
        assertThrows(Exception::class.java) { Vaultmobile.openAccount(identity, GoFloors(floors)) }
    }

    @Test
    fun anEraseLeavesOnlyTheRecord() {
        val data = ByteArray(300_000) { it.toByte() } // far more than one Keystore call takes
        floors.save(data)
        val session = SessionStore(app)
        session.save(Session("https://drive.example", "kyd_1", "u1", "ana", "Pixel", "signing-1"), linking = true)
        File(app.noBackupFilesDir, "other").writeText("x")
        File(app.noBackupFilesDir, floors.name + ".tmp").writeText("interrupted")
        assertNotNull(session.load())
        assertTrue("the record alone must not keep an erase unfinished", session.wipe())
        assertNull(session.load())
        assertFalse(session.wiping)
        assertEquals(listOf(floors.name), app.noBackupFilesDir.list().orEmpty().filter { it.startsWith(floors.name) })
        assertTrue(app.noBackupFilesDir.listFiles().orEmpty().all(FloorsStore::keepsFile))
        assertTrue(AndroidKeys.aliases().all(FloorsStore::keepsKey))
        assertArrayEquals(data, FloorsStore(app, "org-test", "user-test").load())
    }
}
