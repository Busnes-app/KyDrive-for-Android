package org.kysecurity.drive

import android.app.job.JobScheduler
import android.content.Context
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.drive.lock.Attempt
import org.kysecurity.drive.lock.Lock
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Android accepts the hourly check, keeps the one that waits, and forgets it when there is no link. */
@RunWith(AndroidJUnit4::class)
class AccessCheckJobTest {
    private val app = ApplicationProvider.getApplicationContext<Context>()
    private val jobs = app.getSystemService(JobScheduler::class.java)

    @Test
    fun theCheckWaitsOnlyWhileItIsWanted() {
        try {
            AccessCheckJob.keep(app) { true }
            val job = jobs.getPendingJob(AccessCheckJob.JOB_ID)
            assertNotNull(job)
            assertEquals(AccessCheckJob.EVERY_MS, job!!.intervalMillis)
            assertTrue("also after a restart of the phone", job.isPersisted)
            AccessCheckJob.keep(app) { true }
            assertEquals(1, jobs.allPendingJobs.count { it.id == AccessCheckJob.JOB_ID })
        } finally {
            AccessCheckJob.keep(app) // this phone has no link
        }
        assertNull(jobs.getPendingJob(AccessCheckJob.JOB_ID))
    }

    /** Somebody who found nothing to erase must not take away the check of an account saved meanwhile. */
    @Test
    fun aCheckAskedForMeanwhileIsNeverTakenAway() {
        try {
            AccessCheckJob.keep(app) { true }
            val asked = CountDownLatch(1)
            val slow = thread { AccessCheckJob.keep(app) { asked.countDown(); Thread.sleep(500); false } }
            assertTrue(asked.await(5, TimeUnit.SECONDS))
            // Looked at while the newer one is asked: Android may start the check at once, and on this phone,
            // which has no link, the check then takes itself away again.
            var olderIsDone = false
            AccessCheckJob.keep(app) { olderIsDone = jobs.getPendingJob(AccessCheckJob.JOB_ID) == null; true }
            slow.join()
            assertTrue("the older answer is carried out before the newer one is asked", olderIsDone)
        } finally {
            AccessCheckJob.keep(app) // this phone has no link
        }
    }

    /** With a link: without one, the check Android starts at once would take itself away. */
    @Test
    fun theWrongPinEraseTakesTheCheckAway() {
        try {
            SessionStore(app).save(link, linking = true)
            AccessCheckJob.keep(app)
            assertNotNull(jobs.getPendingJob(AccessCheckJob.JOB_ID))
            tooManyWrongPins()
            assertFalse(SessionStore(app).removable)
            assertNull(jobs.getPendingJob(AccessCheckJob.JOB_ID))
        } finally {
            SessionStore(app).wipe()
            AccessCheckJob.keep(app)
        }
    }

    /** While something is left of the link, the check goes on with the erase. */
    @Test
    fun anUnfinishedEraseAsksForTheCheck() {
        val stuck = File(app.noBackupFilesDir, "stuck").apply { mkdir() }
        try {
            SessionStore(app).save(link, linking = true)
            jobs.cancel(AccessCheckJob.JOB_ID) // so that only the erase can ask for it
            File(stuck, "left").writeText("x")
            assertTrue(stuck.setWritable(false)) // what is in it can't be deleted
            tooManyWrongPins()
            assertTrue(SessionStore(app).wiping)
            assertNotNull(jobs.getPendingJob(AccessCheckJob.JOB_ID))
        } finally {
            stuck.setWritable(true)
            assertTrue(SessionStore(app).wipe())
            AccessCheckJob.keep(app)
        }
        assertNull(jobs.getPendingJob(AccessCheckJob.JOB_ID))
    }

    private val link = Session("https://drive.example", "kyd_1", "u1", "ana", "Pixel", "signing-1")

    private fun tooManyWrongPins() {
        Lock.app.setPin("13572468".toCharArray(), Lock.app.entered())
        Lock.app.wipeAfter = 1
        assertEquals(Attempt.Wiped, Lock.app.attempt("86427531".toCharArray(), Lock.app.entered()))
    }

    private val updated = Intent(Intent.ACTION_MY_PACKAGE_REPLACED).setPackage(app.packageName)

    @Test
    fun anUpdateReachesTheAppAndNobodyElseCanSendIt() {
        val found = app.packageManager.queryBroadcastReceivers(updated, 0).map { it.activityInfo }
            .single { it.name == UpdatedReceiver::class.java.name }
        assertFalse(found.exported)
    }

    @Test
    fun afterAnUpdateTheAppLooksAgainWhatItNeeds() {
        AccessCheckJob.keep(app) { true }
        UpdatedReceiver().onReceive(app, updated)
        assertNull("this phone has no link", jobs.getPendingJob(AccessCheckJob.JOB_ID))
    }
}
