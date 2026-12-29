package org.kysecurity.drive

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.Toast
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Goes on with a removal that isn't finished, then asks the server whether the link that is left still
 * holds. [failed] judges a failure as it does for every request, and carries out a confirmed revocation.
 * Null when there is no link to ask for, or the server accepts it.
 */
internal fun <T> checkAccess(store: SessionStore, ask: (Session) -> Unit, answered: (Session) -> Unit, failed: (Session, Throwable) -> T): T? {
    val session = store.load() ?: return null
    return runCatching { ask(session) }.fold({ answered(session); null }, { failed(session, it) })
}

/**
 * Asks about every hour whether the server still accepts this phone, so a revoked one is erased although
 * nobody opens the app. Android decides the moment, and waits longer for an app that is rarely used.
 */
class AccessCheckJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        val app = applicationContext
        Work.launch {
            val failure = runCatching {
                checkAccess(SessionStore(app), { it.api(app).account() }, { answered(app, it) }) { s, e -> failure(app, s, e) }
            }.getOrNull()
            withContext(Dispatchers.Main) {
                // A folder on the screen follows at once when the link ended or access pauses.
                val visible = Work.changed
                if (failure != null && failure.changesAccess && visible != null) {
                    Toast.makeText(app, failure.text, Toast.LENGTH_LONG).show()
                    visible()
                }
                keep(app)
                jobFinished(params, false)
            }
        }
        return true
    }

    /** The next hour asks again. A removal under way goes on by itself, or at the next start. */
    override fun onStopJob(params: JobParameters): Boolean = false

    companion object {
        internal const val JOB_ID = 4001
        internal const val EVERY_MS = 60 * 60 * 1000L

        /**
         * Has the check wait while there is a link or an unfinished erase, and forgets it otherwise. Trouble
         * with Android's scheduler stops nothing else; the next start of the app tries again.
         */
        fun keep(context: Context) = keep(context) { SessionStore(context).removable }

        /** [isWanted] is asked under the lock, so an older answer never undoes what a newer one arranged. */
        @Synchronized
        internal fun keep(context: Context, isWanted: () -> Boolean) {
            runCatching {
                val wanted = isWanted()
                val jobs = context.getSystemService(JobScheduler::class.java)
                if (wanted == (jobs.getPendingJob(JOB_ID) != null)) return
                if (!wanted) return jobs.cancel(JOB_ID)
                val job = JobInfo.Builder(JOB_ID, ComponentName(context, AccessCheckJob::class.java))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPeriodic(EVERY_MS)
                    .setPersisted(true)
                    .build()
                jobs.schedule(job)
            }
        }
    }
}

/** After an update nothing else may start the app, and a version without the check had none waiting. */
class UpdatedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        // Not exported, and only Android can send this action: the check below is all the verification needed.
        if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) AccessCheckJob.keep(context.applicationContext)
    }
}
