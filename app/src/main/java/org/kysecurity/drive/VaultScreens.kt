package org.kysecurity.drive

import androidx.annotation.StringRes
import org.kysecurity.drive.core.KeyChange
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.VaultOutcome

/** One paragraph for the person: the string [id] with [args]. */
internal data class Say(@StringRes val id: Int, val args: List<Any> = emptyList())

/** What the screen shows for an encrypted workspace. */
internal sealed interface VaultScreen {
    /** Its files, from the last check. [note] is what the person should know beside them. */
    data class Files(val vault: CheckedVault, val note: Say?) : VaultScreen

    /** Text in place of files. [yes] and [no] are its buttons. */
    data class Panel(val kind: Kind, @StringRes val title: Int?, val text: List<Say>, val yes: Choice?, val no: Choice? = null) : VaultScreen

    enum class Kind {
        /** Stays until the person answers. */
        ASK,

        /** The check found something wrong: made again on every load, and no failed request hides it. */
        REFUSED,

        /** No result this time. */
        TROUBLE,
    }
}

/** What the person can do about a [VaultScreen.Panel]. */
internal sealed class Choice(@StringRes val label: Int) {
    data object Retry : Choice(R.string.link_retry)
    data object Recheck : Choice(R.string.vault_recheck)
    data object SignIn : Choice(R.string.vault_sign_in)
    data object Browser : Choice(R.string.open_browser)
    data object NotNow : Choice(R.string.lock_offer_later)

    /** The person says that [vault] is their own workspace. */
    data class OpenReduced(val vault: String) : Choice(R.string.vault_reduced_open)

    /** Opens the restored copy that [restart] names. */
    data class OpenRestored(val restart: String) : Choice(R.string.vault_restored_open)
    data class TrustKey(val change: KeyChange) : Choice(R.string.vault_key_trust)

    /** Goes on with [vault] in place of the one this phone knows. */
    data class Replace(val vault: String) : Choice(R.string.vault_other_use)
}

/** A result that stays good for a while, so that moving between folders makes no new check. */
internal class KeptScreen(val screen: VaultScreen, private val at: PhoneTime) {
    fun good(now: PhoneTime): Boolean = at.within(FOR_MS, now) && (screen !is VaultScreen.Panel || screen.kind == VaultScreen.Kind.ASK)

    companion object {
        const val FOR_MS = 5 * 60 * 1000L
    }
}

private fun refused(@StringRes text: Int, @StringRes title: Int? = null, yes: Choice = Choice.Retry) =
    VaultScreen.Panel(VaultScreen.Kind.REFUSED, title, listOf(Say(text)), yes)

/** Something went wrong before there was a result. */
internal fun trouble(@StringRes text: Int, vararg args: Any) = VaultScreen.Panel(VaultScreen.Kind.TROUBLE, null, listOf(Say(text, args.toList())), Choice.Retry)

/** After the person decided against opening it. */
internal val notOpened = VaultScreen.Panel(VaultScreen.Kind.ASK, R.string.vault_not_opened_title, listOf(Say(R.string.vault_not_opened)), Choice.Retry)

/** Hosted lists what others share in the browser only. */
internal val sharedInBrowser = VaultScreen.Panel(VaultScreen.Kind.REFUSED, null, listOf(Say(R.string.vault_shared)), Choice.Browser)

/** The folder on screen is not in the checked workspace any more. */
internal val folderGone = refused(R.string.vault_folder_gone)

/**
 * The account's own workspace, which the server says is [vault]. This phone knows it as [known], and never opens
 * another one, or takes none for an answer, unless the person chose [instead]. [keep] notes the one whose
 * files are shown.
 */
internal fun personalScreen(vault: String?, known: String?, instead: String?, me: String, keep: (String) -> Unit, check: (String) -> VaultClient.Checked): VaultScreen {
    if (vault == null) return if (known == null) noVault else otherVault(null)
    if (known != null && vault != known && vault != instead) return otherVault(vault)
    val checked = check(vault)
    val screen = vaultScreen(vault, checked.outcome, checked.vault, me)
    if (screen is VaultScreen.Files && vault != known) keep(vault)
    return screen
}

private val noVault = VaultScreen.Panel(VaultScreen.Kind.TROUBLE, R.string.vault_none_title, listOf(Say(R.string.vault_none)), Choice.Browser, Choice.Retry)

private fun otherVault(vault: String?) = VaultScreen.Panel(
    VaultScreen.Kind.REFUSED,
    R.string.vault_other_title,
    if (vault == null) listOf(Say(R.string.vault_other_none), Say(R.string.vault_other_none_why)) else listOf(Say(R.string.vault_other), Say(R.string.vault_other_why)),
    Choice.Retry,
    vault?.let(Choice::Replace),
)

/** What the check [o] of the workspace [id] shows to the account [me]. Files only ever come with a [vault]. */
internal fun vaultScreen(id: String, o: VaultOutcome, vault: CheckedVault?, me: String): VaultScreen {
    if (vault != null) {
        if (!o.reduced) return VaultScreen.Files(vault, note(o))
        return VaultScreen.Panel(VaultScreen.Kind.ASK, R.string.vault_reduced_title, listOf(Say(R.string.vault_reduced_own), Say(R.string.vault_reduced), Say(R.string.vault_reduced_normal)), Choice.OpenReduced(id), Choice.NotNow)
    }
    val restart = o.restart
    if (restart != null) {
        // The changes that are gone are those after `from`, up to `lost`.
        val lost = listOf(restart.from + 1, restart.lost)
        val who = if (restart.signer == me) Say(R.string.vault_restored_you, lost) else Say(R.string.vault_restored, listOf<Any>(restart.signer) + lost)
        val why = Say(if (restart.announced) R.string.vault_restored_announced else R.string.vault_restored_unannounced)
        return VaultScreen.Panel(VaultScreen.Kind.ASK, R.string.vault_restored_title, listOf(who, why, Say(R.string.vault_restored_kept)), Choice.OpenRestored(restart.id), Choice.NotNow)
    }
    val change = o.change
    if (o.code == "key_changed" && change != null) {
        return VaultScreen.Panel(VaultScreen.Kind.ASK, R.string.vault_key_title, listOf(Say(R.string.vault_key, listOf(change.user))), Choice.TrustKey(change), Choice.NotNow)
    }
    if (o.code == "record_full" || o.code == "unrecorded" && o.full.isNotEmpty()) {
        val room = if (o.full == "org" || o.full == "instance") R.string.vault_full_org else R.string.vault_full_account
        return VaultScreen.Panel(VaultScreen.Kind.TROUBLE, null, listOf(Say(R.string.vault_full_closed), Say(room)), Choice.Retry)
    }
    return when (o.code) {
        "unrecorded" -> trouble(R.string.vault_unrecorded)
        "seen_behind" -> trouble(R.string.vault_seen_behind)
        "behind", "clock", "ack_required" -> trouble(R.string.error_vault)
        "members_changed" -> trouble(R.string.vault_members_changed)
        "restore_notice" -> trouble(R.string.vault_restore_notice)
        "busy" -> trouble(R.string.vault_busy)
        "sign_in_again" -> VaultScreen.Panel(VaultScreen.Kind.TROUBLE, R.string.vault_sign_in_title, listOf(Say(R.string.vault_sign_in_again)), Choice.SignIn, Choice.Retry)
        "rolled_back" -> refused(R.string.vault_rolled_back, R.string.vault_rolled_back_title)
        "forked" -> refused(R.string.vault_forked, R.string.vault_rolled_back_title)
        "seen_refused" -> VaultScreen.Panel(
            VaultScreen.Kind.REFUSED, R.string.vault_seen_refused_title, listOf(Say(R.string.vault_seen_refused), Say(R.string.vault_seen_refused_recheck)), Choice.Recheck, Choice.Retry,
        )
        "cancelled_saved" -> refused(R.string.vault_cancelled_saved)
        "cancelled_damaged" -> refused(R.string.vault_cancelled_damaged)
        "intent_damaged" -> refused(R.string.vault_intent_damaged)
        "past_hold" -> refused(R.string.vault_past_hold)
        "too_many_vaults" -> refused(R.string.vault_too_many)
        "reserve_missing" -> refused(R.string.vault_reserve_missing)
        "not_listed" -> refused(R.string.vault_not_listed)
        "restore_closed" -> refused(R.string.vault_restore_closed)
        "key_lost" -> refused(R.string.vault_key_lost)
        "founder_changed" -> refused(R.string.vault_founder_changed)
        "not_own_workspace" -> refused(R.string.vault_not_own, R.string.vault_not_own_title)
        "own_key_unproven" -> VaultScreen.Panel(VaultScreen.Kind.REFUSED, R.string.vault_own_key_title, listOf(Say(R.string.vault_own_key)), Choice.Browser, Choice.Retry)
        else -> refused(R.string.vault_refused) // also a code newer than this app
    }
}

/** What to say beside files that are shown. */
private fun note(o: VaultOutcome): Say? = when {
    o.code == "too_many_cancelled" -> Say(R.string.vault_note_cancelled)
    o.code == "account_too_many_cancelled" -> Say(R.string.vault_note_account_cancelled)
    o.code == "record_full" -> Say(R.string.vault_note_full)
    o.code == "vault_held" -> Say(R.string.vault_note_held)
    else -> null
}
