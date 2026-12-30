package org.kysecurity.drive

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.Toast
import androidx.annotation.StringRes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.drive.core.AnswerTooLarge
import org.kysecurity.drive.core.ApiError
import org.kysecurity.drive.core.DamagedMarks
import org.kysecurity.drive.core.Encrypted
import org.kysecurity.drive.core.IncompleteSave
import org.kysecurity.drive.core.LocalError
import org.kysecurity.drive.core.NoVaultKey
import org.kysecurity.drive.core.OutageClock
import org.kysecurity.drive.core.OutdatedApp
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.TransferError
import org.kysecurity.drive.core.UnkeptMark
import org.kysecurity.drive.core.VaultError
import org.kysecurity.drive.core.Verdict
import org.kysecurity.drive.core.isPinMismatch
import org.kysecurity.drive.core.judge
import org.kysecurity.drive.core.pauses
import org.kysecurity.drive.core.rechecked
import org.kysecurity.drive.core.settled
import javax.net.ssl.SSLException
import kotlin.random.Random

/**
 * Uploads and downloads outlive the screen that started them: they run here, for as long as
 * the process does, and report with a toast. [changed] reloads the visible folder.
 */
object Work {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Set by the screen showing a folder while it is resumed; called on the main thread. */
    var changed: (() -> Unit)? = null

    /**
     * Runs [block], which calls [answered] itself, and reports [done] or what went wrong; for an
     * [Encrypted] workspace or server, what [refused] gives.
     */
    fun run(context: Context, session: Session, done: String, refused: ((Encrypted) -> String)? = null, block: () -> Unit) {
        val app = context.applicationContext
        scope.launch {
            // The block marks the outage answered itself, at the point the server's answer is
            // complete (an upload's last call, a save's download). The local copy of a save can
            // finish much later and must not clear a newer outage.
            val text = runCatching(block).fold({ done }, {
                val failed = failure(app, session, it).text
                if (it is Encrypted && refused != null) refused(it) else failed
            })
            withContext(Dispatchers.Main) {
                Toast.makeText(app, text, Toast.LENGTH_LONG).show()
                changed?.invoke()
            }
        }
    }

    /** Runs a short process-scoped task (such as review-code exchange) that survives Activity recreation. */
    fun launch(block: suspend () -> Unit) {
        scope.launch { block() }
    }
}

/** [id] with the product name (`brand_name`) as `%1$s`, then [args]. */
fun Context.branded(@StringRes id: Int, vararg args: Any): String = getString(id, getString(R.string.brand_name), *args)

/** What to tell the user about [e]. */
fun Context.encryptedText(e: Encrypted): String = if (e.server) branded(R.string.encrypted_server) else getString(R.string.encrypted_workspace)

/** What a failed request means for the link, whether it [pauses] access, and what to tell the user. */
class Failure(val verdict: Verdict, val pauses: Boolean, val text: String) {
    /** Whether the link ended with it, or access pauses. */
    val changesAccess: Boolean get() = pauses || verdict == Verdict.UNLINKED || verdict == Verdict.WIPE
}

/** What to tell the user about an upload refused for its size, from the [limit] the server named, if any. */
@StringRes
internal fun refusedUpload(limit: String): Int = when (limit) {
    "workspace_quota" -> R.string.error_quota
    "file_size_limit" -> R.string.error_file_size
    "upload_session_limit" -> R.string.error_upload_sessions
    "storage_grant_missing", "storage_grant_expired", "storage_grant_exhausted" -> R.string.error_storage
    else -> R.string.error_quota_or_size
}

/** Whether [session] is still this phone's link: an answer about an older one changes nothing. */
private fun current(context: Context, session: Session) = SessionStore(context).load()?.token == session.token

/** Whether another link has replaced [session]. Not so when there is none, or none that can be read now. */
private fun replaced(context: Context, session: Session) = SessionStore(context).load()?.let { it.token != session.token } == true

/** The server answered a request of [session], which ends an outage. */
fun answered(context: Context, session: Session) {
    if (current(context, session)) outageClock(context).answered()
}

/**
 * Judges [e] and deletes what a confirmed revocation calls for, whichever screen or job met the
 * answer first. Nothing else a server answers deletes anything. A pause is decided here too, so
 * files already open in other apps end with it. Off the main thread only: a revocation is
 * confirmed with a second request.
 */
fun failure(context: Context, session: Session, e: Throwable): Failure {
    val judged = runCatching { session.api(context).judge(e) }.getOrDefault(Verdict.OTHER)
    val revoked = judged == Verdict.UNLINKED || judged == Verdict.WIPE
    // Trouble here must not end the job, nor be reported as done: every load goes on with it.
    val ending = if (!revoked) null else runCatching { SessionStore(context).revoke(session.token, judged == Verdict.WIPE) }.getOrDefault(Ending.UNFINISHED)
    val unfinished = ending == Ending.UNFINISHED
    val mine = current(context, session)
    val verdict = judged.settled(ending == Ending.OTHER_LINK || replaced(context, session), unfinished)
    // After the last look at the store: each one may finish what the revocation left.
    if (revoked) AccessCheckJob.keep(context.applicationContext)
    // Asked before a pause ends files open in other apps.
    val plain401 = e is ApiError && e.status == 401 && !e.revoked
    val clock = outageClock(context)
    val shown = if (plain401 && mine) verdict.rechecked(clock) { runCatching { session.api(context).accepted() }.getOrDefault(false) } else verdict
    val pauses = mine && shown.pauses(clock, OpenProvider::forget)
    val text = when {
        shown == Verdict.STALE -> context.getString(R.string.error_earlier_link)
        unfinished -> context.getString(R.string.removal_unfinished, session.host)
        shown == Verdict.WIPE -> context.branded(R.string.revoked)
        shown == Verdict.UNLINKED -> context.getString(R.string.unlinked_by_server, session.host)
        shown == Verdict.PAUSED -> context.getString(R.string.error_signed_out, session.host)
        shown == Verdict.SIGN_IN -> context.getString(R.string.error_sign_in_again)
        shown == Verdict.CLOCK -> context.getString(R.string.error_clock, session.host)
        shown == Verdict.INACTIVE -> context.getString(R.string.error_org_inactive)
        e is Encrypted -> context.encryptedText(e)
        e is ApiError && e.status == 403 -> context.getString(R.string.error_denied)
        e is ApiError && e.status == 404 -> context.getString(R.string.error_gone)
        e is ApiError && e.status == 409 -> context.getString(R.string.error_conflict)
        e is ApiError && e.contentMissing -> context.getString(R.string.error_content_missing)
        e is ApiError && e.status == 413 -> context.getString(refusedUpload(e.limit))
        e is ApiError -> context.branded(R.string.error_server, e.status)
        e.isPinMismatch() -> context.getString(R.string.error_pin, session.host)
        e is SSLException -> context.getString(R.string.error_certificate, session.host)
        e is IncompleteSave -> context.getString(R.string.error_save_incomplete)
        e is DamagedMarks -> context.getString(R.string.error_marks_damaged)
        e is UnkeptMark -> context.getString(R.string.error_mark_not_kept)
        e is LocalError -> context.getString(R.string.error_local)
        e is AnswerTooLarge -> context.getString(R.string.error_answer_too_large)
        e is TransferError -> context.getString(R.string.error_transfer)
        e is OutdatedApp -> context.branded(R.string.error_outdated_app)
        e is NoVaultKey -> context.getString(R.string.error_vault_key)
        e is NotShown -> context.getString(e.text)
        e is StillChecking -> context.getString(R.string.vault_checking)
        e is VaultError -> context.getString(R.string.error_vault)
        else -> context.getString(R.string.error_unreachable, session.host)
    }
    return Failure(shown, pauses, text)
}

/** For a phone that doesn't count its starts: a number of this process only, so a new start of the app counts as one. */
private val unknownBoot = -Random.nextInt(1, Int.MAX_VALUE)

internal const val OUTAGE_PREFS = "outage"

/** The outage clock, kept across launches. Its start time is not a secret. */
fun outageClock(context: Context): OutageClock {
    val prefs = context.getSharedPreferences(OUTAGE_PREFS, Context.MODE_PRIVATE)
    return OutageClock(
        since = { if (prefs.contains("boot")) PhoneTime(prefs.getLong("elapsed", 0), prefs.getInt("boot", 0)) else null },
        store = { if (it == null) prefs.edit().clear().apply() else prefs.edit().putLong("elapsed", it.elapsedMs).putInt("boot", it.boot).apply() },
        now = { phoneTime(context) },
    )
}

/** This moment, by the clock nobody can set. */
internal fun phoneTime(context: Context) = PhoneTime(
    SystemClock.elapsedRealtime(),
    runCatching { Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT) }.getOrDefault(unknownBoot),
)

/** Whether the time of the stored link's sign-in is up, by this phone's own clock ([Session.signInOver]). */
internal fun signInOver(context: Context): Boolean = SessionStore(context).load()?.signInOver(phoneTime(context)) == true

/**
 * The only way this app makes a text field: the keyboard is told not to learn or suggest
 * from file names (SourceRulesTest keeps it the only one).
 */
fun privateText(context: Context, value: String): EditText = EditText(context).apply {
    inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
    imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or EditorInfo.IME_ACTION_DONE
    isSingleLine = true
    setText(value)
}

/** A PIN field: digits, hidden, and kept out of the keyboard's learning like [privateText]. */
fun privatePin(context: Context): EditText = EditText(context).apply {
    // This makes it one line too. Setting isSingleLine afterwards would show the digits.
    inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
    imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or EditorInfo.IME_ACTION_DONE
    filters = arrayOf(android.text.InputFilter.LengthFilter(org.kysecurity.drive.lock.PinPolicy.MAX_LENGTH))
}

/** The field's PIN as characters; the field is cleared so the text does not linger in it. */
fun EditText.takePin(): CharArray {
    val e = text
    val pin = CharArray(e.length) { e[it] }
    e.clear()
    return pin
}
