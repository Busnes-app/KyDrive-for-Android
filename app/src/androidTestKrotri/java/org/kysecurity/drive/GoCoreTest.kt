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

    /** Everything the safety records left; only a test may delete them. */
    @Before
    @After
    fun forgetTheRecords() {
        app.noBackupFilesDir.listFiles().orEmpty().filter { FloorsStore.keeps(it.name) }.forEach { it.delete() }
        AndroidKeys.aliases().filter(FloorsStore::keeps).forEach(AndroidKeys::delete)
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
        app.noBackupFilesDir.listFiles().orEmpty().single { FloorsStore.keeps(it.name) }.delete()
        assertThrows(Exception::class.java) { Vaultmobile.openAccount(identity, GoFloors(floors)) }
    }

    @Test
    fun anEraseLeavesOnlyTheRecord() {
        val data = ByteArray(300_000) { it.toByte() } // far more than one Keystore call takes
        floors.save(data)
        val session = SessionStore(app)
        session.save(Session("https://drive.example", "kyd_1", "u1", "ana", "Pixel", "signing-1"), linking = true)
        File(app.noBackupFilesDir, "other").writeText("x")
        assertNotNull(session.load())
        assertTrue("the record alone must not keep an erase unfinished", session.wipe())
        assertNull(session.load())
        assertFalse(session.wiping)
        assertTrue(app.noBackupFilesDir.listFiles().orEmpty().all { FloorsStore.keeps(it.name) })
        assertTrue(AndroidKeys.aliases().all(FloorsStore::keeps))
        assertArrayEquals(data, FloorsStore(app, "org-test", "user-test").load())
    }
}
