package org.kysecurity.drive

import android.app.job.JobScheduler
import android.content.Context
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.drive.core.TransferError
import org.kysecurity.drive.core.Verdict
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.judge
import org.kysecurity.drive.core.saveVaultFile
import org.kysecurity.drive.lock.Lock
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CancellationException

/**
 * A phone and an encrypted workspace, from the sign-in to the revocation, against a real KyDrive server.
 * `scripts/e2e/run.sh` runs these steps in its order, each in a new process; every other run skips them.
 * Below the screens everything is the app's own; the browser and KyIdentity are `phone_server_test.go.txt`.
 */
@RunWith(AndroidJUnit4::class)
class EndToEndTest {
    private val app = ApplicationProvider.getApplicationContext<Context>()

    /** From one step to the next. */
    private val notes = app.getSharedPreferences("e2e", Context.MODE_PRIVATE)
    private val session get() = checkNotNull(SessionStore(app).load()) { "no session" }

    @Before
    fun onlyWithItsServer() {
        assumeTrue("scripts/e2e/run.sh runs this", InstrumentationRegistry.getArguments().getString("e2e") != null)
        assertTrue(BuildConfig.HOSTED_SERVER, BuildConfig.HOSTED_SERVER.startsWith("https://10.0.2.2:"))
    }

    @Test
    fun theAppIsKilledBehindTheBrowser() {
        assertNull(SessionStore(app).load())
        assertTrue(notes.edit().putString("link", link()).commit())
        kill()
    }

    @Test
    fun theSignInGoesOnAndFilesOpen() {
        val link = checkNotNull(notes.getString("link", null))
        assertTrue(notes.edit().clear().commit())
        assertTrue((landed(link) as HostedSignIn.Outcome.Done).first)
        val s = session
        assertTrue(s.token.startsWith("kyd_ro."))
        val known = { FloorsStore(app, s.org, s.userId).knownVault() }
        fun refused(mode: String, title: Int?, text: Int) {
            e2e("mode", mode)
            val p = screen() as VaultScreen.Panel
            // The text too: with a refusal for another reason, or an answer that can't be read, this proves nothing.
            assertEquals(mode, Triple(VaultScreen.Kind.REFUSED, title, listOf(text)), Triple(p.kind, p.title, p.text.map { it.id }))
            assertFalse(mode, p.yes is Choice.OpenReduced || p.no is Choice.OpenReduced)
        }
        fun asked(mode: String, instead: String? = null): String {
            e2e("mode", mode)
            val p = Vaults.personal(app, s, emptyList(), instead) as VaultScreen.Panel
            assertEquals(mode, VaultScreen.Kind.ASK to R.string.vault_reduced_title, p.kind to p.title)
            return (p.yes as Choice.OpenReduced).vault
        }
        refused("somebody-elses", R.string.vault_not_own_title, R.string.vault_not_own)
        refused("made-up", null, R.string.vault_refused)
        refused("earlier-key-unproven", R.string.vault_own_key_title, R.string.vault_own_key)
        val early = asked("earlier-key")
        val another = asked("another")
        val own = asked("")
        assertEquals(3, setOf(early, another, own).size)
        assertEquals("the question stays until it is answered", own, asked(""))
        assertNull("nothing was agreed to", known())
        Vaults.confirmReduced(app, s, own)
        val vault = files()
        assertEquals(own, known())
        files() // known now: no question
        assertEquals("another one of this person is a question again", another, asked("another", instead = another))
        assertEquals(own, known())
        e2e("mode", "")
        files()
        // The folder a friend shares with this person is in the browser only, and is no trouble here.
        assertEquals(setOf("Papers", "Plan.txt"), vault.list("").map { it.name }.toSet())
        Vaults.open(app, s, vault, vault.plan()).use { plan ->
            assertEquals("the first plan", plan.text())
            Vaults.open(app, s, vault, vault.long()).use { long ->
                val document = ByteArrayOutputStream()
                saveVaultFile(long.plain, long::allowed, { document }) { document.size().toLong() }
                assertArrayEquals(longFile, document.toByteArray())
                nothingReadableIsStored(s)
            }
        }
    }

    @Test
    fun theAppIsKilledDuringADownload() {
        val vault = files()
        e2e("mode", "stalled")
        Vaults.open(app, session, vault, vault.long()) { percent -> if (percent >= 20) kill() }.close()
    }

    @Test
    fun nothingIsLeftOfADownloadThatEnded() {
        assertEquals("a killed download", emptyList<String>(), sealed())
        assertNotNull(SessionStore(app).identity(session))
        e2e("mode", "")
        val vault = files()
        e2e("mode", "stalled")
        assertThrows(CancellationException::class.java) {
            Vaults.open(app, session, vault, vault.long()) { percent -> if (percent >= 20) throw CancellationException() }
        }
        assertEquals("a cancelled download", emptyList<String>(), sealed())
        e2e("mode", "")
        Vaults.open(app, session, vault, vault.long()).use { assertEquals(longFile.size.toLong(), it.plain.size) }
    }

    @Test
    fun onlyTheNewestFilesAreShown() {
        val s = session
        e2e("remember")
        e2e("save", "the second plan")
        val vault = files()
        val opened = Vaults.open(app, s, vault, vault.plan())
        assertEquals("the second plan", opened.text())

        e2e("mode", "old-version")
        val old = assertThrows(TransferError::class.java) { Vaults.open(app, s, vault, vault.plan()) }
        assertEquals("the library refused it, not the download", "the file isn't the one the workspace names", old.message)
        assertEquals(Verdict.OTHER, failure(app, s, old).verdict)

        // No answer proves nothing: what is open goes on, and nothing is deleted.
        e2e("mode", "down")
        val none = failure(app, s, assertThrows(Exception::class.java) { screen() })
        assertEquals(Verdict.OUTAGE, none.verdict)
        assertFalse(none.pauses)
        assertEquals("the second plan", opened.text())
        assertTrue(outageClock(app).running)
        assertEquals(s.token, session.token)
        assertNotNull(SessionStore(app).identity(s))

        e2e("mode", "old-log")
        val refused = screen() as VaultScreen.Panel
        assertEquals(VaultScreen.Kind.REFUSED, refused.kind)
        assertEquals(R.string.vault_rolled_back_title, refused.title)
        assertThrows(NotShown::class.java) { opened.allowed() }
        opened.close()
        assertThrows("nothing opens from the earlier check either", NotShown::class.java) { Vaults.open(app, s, vault, vault.plan()) }

        e2e("mode", "")
        val again = files()
        assertFalse(outageClock(app).running)
        Vaults.open(app, s, again, again.plan()).use { assertEquals("the second plan", it.text()) }
    }

    @Test
    fun theAppIsKilledDuringAnErase() {
        val s = session
        e2e("revoke-and-wipe", s.deviceId)
        val e = assertThrows(Exception::class.java) { screen() }
        assertEquals(Verdict.WIPE, s.api(app).judge(e))
        // The app's own store, but for where it forgets the preferences: that is after its note and before the keys.
        SessionStore(app.noBackupFilesDir, listOf(app.cacheDir, app.filesDir), AndroidKeys, {}, {}, ::kill).revoke(s.token, wipe = true)
    }

    @Test
    fun theEraseGoesOnAndTheRecordStays() {
        val store = SessionStore(app)
        assertNull(store.load())
        assertFalse(store.wiping)
        val left = app.noBackupFilesDir.listFiles().orEmpty().toList()
        assertTrue("$left", left.isNotEmpty() && left.all(FloorsStore::keepsFile))
        val keys = AndroidKeys.aliases()
        assertTrue("$keys", keys.isNotEmpty() && keys.all(FloorsStore::keepsKey))
    }

    @Test
    fun aRevokedPhoneSignsInAgain() {
        assertTrue((landed(link()) as HostedSignIn.Outcome.Done).first)
        val s = session
        val vault = files() // the record stayed, so there is nothing to ask
        Vaults.open(app, s, vault, vault.plan()).use { assertEquals("the second plan", it.text()) }

        // What another app holds open ends with a lock, and with the link. Read far behind what Android may have fetched already.
        fun handedOut() = OpenProvider.uri(app, s, "Long.bin", Vaults.open(app, s, vault, vault.long()))
        fun ParcelFileDescriptor.at(offset: Int) = ByteArray(1).also { assertEquals(1, Os.pread(fileDescriptor, it, 0, 1, offset.toLong())) }[0]
        val locked = handedOut()
        app.contentResolver.openFileDescriptor(locked, "r")!!.use { open ->
            assertEquals(longFile[0], open.at(0))
            Lock.app.setPin("13572468".toCharArray(), Lock.app.entered())
            assertEquals("a PIN alone closes nothing", longFile[1 shl 20], open.at(1 shl 20))
            Lock.app.lockNow()
            assertThrows(ErrnoException::class.java) { open.at(3 shl 20) }
            Lock.app.disable()
            assertThrows("nor after unlocking", ErrnoException::class.java) { open.at(3 shl 20) }
            assertThrows(FileNotFoundException::class.java) { app.contentResolver.openFileDescriptor(locked, "r") }
        }
        val open = app.contentResolver.openFileDescriptor(handedOut(), "r")!!
        assertEquals(longFile[0], open.at(0))
        val jobs = app.getSystemService(JobScheduler::class.java)
        assertNotNull(jobs.getPendingJob(AccessCheckJob.JOB_ID))

        e2e("revoke", s.deviceId)
        val ended = failure(app, s, assertThrows(Exception::class.java) { screen() })
        assertEquals(Verdict.UNLINKED, ended.verdict)
        assertThrows(ErrnoException::class.java) { open.at(3 shl 20) }
        open.close()
        assertNull("nothing is left to ask about", jobs.getPendingJob(AccessCheckJob.JOB_ID))
        assertNull(SessionStore(app).load())
        assertFalse(s.keyAlias in AndroidKeys.aliases())
        assertFalse(File(app.noBackupFilesDir, "identity").exists())
        assertNotEquals(emptyList<String>(), app.noBackupFilesDir.listFiles().orEmpty().filter(FloorsStore::keepsFile))
    }

    /** Starts a sign-in and lets the person finish it in the browser: the link that comes back to the app. */
    private fun link(): String {
        HostedSignIn.start(app)
        return e2e("browser", (outcome() as HostedSignIn.Outcome.Page).url)
    }

    private fun landed(link: String): HostedSignIn.Outcome {
        HostedSignIn.land(app, link)
        return outcome()
    }

    private fun outcome(): HostedSignIn.Outcome {
        val end = System.nanoTime() + 60_000_000_000
        while (System.nanoTime() < end) {
            val o = HostedSignIn.take()
            if (o is HostedSignIn.Outcome.Failed) throw AssertionError("the sign-in failed", o.error)
            if (o != null) return o
            Thread.sleep(50)
        }
        throw AssertionError("the sign-in did not end")
    }

    private fun screen() = Vaults.personal(app, session, emptyList(), null)

    private fun files(): CheckedVault = screen().let { (it as? VaultScreen.Files ?: throw AssertionError("shown instead: $it")).vault }

    private fun CheckedVault.plan(): VaultItem = list("").single { it.name == "Plan.txt" }
    private fun CheckedVault.long(): VaultItem = list(list("").single { it.name == "Papers" }.id).single { it.name == "Long.bin" }

    private fun OpenVaultFile.text(): String {
        allowed()
        return plain.read(0, plain.size.toInt()).decodeToString()
    }

    /** `longFile` of the server. */
    private val longFile get() = ByteArray((3 shl 20) + 17) { (it * 31 + it / 251).toByte() }

    private fun sealed() = app.cacheDir.list().orEmpty().filter { it.startsWith("sealed") }

    /** Looks through every file of the app, while files are open. */
    private fun nothingReadableIsStored(s: Session) {
        fun holding(text: String) = app.dataDir.walk().filter { it.isFile && text in it.readText(Charsets.ISO_8859_1) }.map { it.name }.toList()
        val marker = File(app.filesDir, "e2e-marker").apply { writeText("a marker to find") }
        assertEquals("the search itself", listOf(marker.name), holding("a marker to find"))
        assertTrue(marker.delete())
        val piece = String(longFile, 2_000_000, 64, Charsets.ISO_8859_1)
        for (secret in listOf("the first plan", piece, "Plan.txt", "Long.bin", "Papers", s.token, "AGE-SECRET-KEY")) assertEquals(secret, emptyList<String>(), holding(secret))
    }

    /** Ends this process like the system does, with no code of the app after it. The status tells run.sh that it was meant. */
    private fun kill() {
        InstrumentationRegistry.getInstrumentation().sendStatus(7, Bundle())
        Process.killProcess(Process.myPid())
        Thread.sleep(60_000)
        throw AssertionError("still alive")
    }

    private fun e2e(what: String, body: String = ""): String {
        val c = URL("${BuildConfig.HOSTED_SERVER}/e2e/$what").openConnection() as HttpURLConnection
        c.requestMethod = "POST"
        c.connectTimeout = 30_000
        c.readTimeout = 30_000
        c.doOutput = true
        c.outputStream.use { it.write(body.toByteArray()) }
        assertEquals(what, 200, c.responseCode)
        return c.inputStream.use { it.readBytes().decodeToString() }
    }
}
