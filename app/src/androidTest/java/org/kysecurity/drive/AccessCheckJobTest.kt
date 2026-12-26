package org.kysecurity.drive

import android.app.job.JobScheduler
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Android accepts the hourly check, keeps the one that waits, and forgets it when there is no link. */
@RunWith(AndroidJUnit4::class)
class AccessCheckJobTest {
    private val app = ApplicationProvider.getApplicationContext<Context>()
    private val jobs = app.getSystemService(JobScheduler::class.java)

    @Test
    fun theCheckWaitsOnlyWhileItIsWanted() {
        try {
            AccessCheckJob.keep(app, wanted = true)
            val job = jobs.getPendingJob(AccessCheckJob.JOB_ID)
            assertNotNull(job)
            assertEquals(AccessCheckJob.EVERY_MS, job!!.intervalMillis)
            assertTrue("also after a restart of the phone", job.isPersisted)
            AccessCheckJob.keep(app, wanted = true)
            assertEquals(1, jobs.allPendingJobs.count { it.id == AccessCheckJob.JOB_ID })
        } finally {
            AccessCheckJob.keep(app) // this phone has no link
        }
        assertNull(jobs.getPendingJob(AccessCheckJob.JOB_ID))
    }
}
