package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.drive.VaultScreen.Files
import org.kysecurity.drive.VaultScreen.Kind
import org.kysecurity.drive.VaultScreen.Panel
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.PlainFile
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.VaultOutcome
import org.kysecurity.drive.core.VaultVersion

/** What a person sees for each result of a check, and when a workspace is taken for this phone's own. */
class VaultScreensTest {
    private class Shown(override val id: String) : CheckedVault {
        override fun list(parent: String): List<VaultItem> = emptyList()
        override fun versions(file: String): List<VaultVersion> = emptyList()
        override fun open(file: String, number: Long, manifest: ByteArray, path: String): PlainFile = error("not opened here")
    }

    private val vault = Shown("v1")
    private fun outcome(json: String) = VaultOutcome.parse(json.toByteArray())
    private fun code(code: String, more: String = "") = outcome("""{"code":"$code"$more}""")
    private fun refused(code: String, more: String = "") = vaultScreen("v1", code(code, more), null, "ana") as Panel

    @Test
    fun filesComeOnlyWithACheckedWorkspace() {
        assertEquals(Files(vault, null), vaultScreen("v1", code("ok"), vault, "ana"))
        assertEquals(Kind.REFUSED, refused("ok").kind)
        for ((code, note) in mapOf(
            "too_many_cancelled" to R.string.vault_note_cancelled, "account_too_many_cancelled" to R.string.vault_note_account_cancelled,
            "record_full" to R.string.vault_note_full, "vault_held" to R.string.vault_note_held,
        )) assertEquals(Files(vault, Say(note)), vaultScreen("v1", code(code), vault, "ana"))
        assertEquals("held alone is no warning", Files(vault, null), vaultScreen("v1", code("ok", ""","held":true"""), vault, "ana"))
    }

    @Test
    fun aFirstOpenIsAskedAboutBeforeAnythingShows() {
        val ask = vaultScreen("v1", code("ok", ""","reduced":true"""), vault, "ana") as Panel
        assertEquals(Triple(Kind.ASK, Choice.OpenReduced("v1"), Choice.NotNow), Triple(ask.kind, ask.yes, ask.no))
        assertEquals("whose files, and how new", listOf(R.string.vault_reduced_own, R.string.vault_reduced, R.string.vault_reduced_normal), ask.text.map { it.id })
    }

    @Test
    fun everyRefusalStaysAndOffersNoWayPast() {
        val refusals = listOf(
            "rolled_back", "forked", "cancelled_saved", "cancelled_damaged", "past_hold", "too_many_vaults", "reserve_missing", "intent_damaged", "restore_not_covered",
            "restore_epoch_cap", "refused", "not_listed", "restore_closed", "key_lost", "founder_changed", "not_own_workspace", "key_changed", "a code from later",
        )
        for (code in refusals) {
            val p = refused(code)
            assertEquals(code, Triple(Kind.REFUSED, Choice.Retry, null), Triple(p.kind, p.yes, p.no))
        }
        assertEquals(R.string.vault_not_own, refused("not_own_workspace").text.single().id)
        val unproven = refused("own_key_unproven")
        assertEquals(Triple(Kind.REFUSED, Choice.Browser, Choice.Retry), Triple(unproven.kind, unproven.yes, unproven.no))
        assertEquals(R.string.vault_own_key, unproven.text.single().id)
        assertEquals(Kind.REFUSED to Choice.Recheck, refused("seen_refused").let { it.kind to it.yes })
        for (code in listOf("unrecorded", "behind", "seen_behind", "clock", "ack_required", "members_changed", "busy", "record_full")) {
            assertEquals(code, Kind.TROUBLE to Choice.Retry, refused(code).let { it.kind to it.yes })
        }
        assertEquals(Choice.SignIn, refused("sign_in_again").yes)
    }

    @Test
    fun aFullRecordNamesWhoseItIs() {
        for ((full, text) in mapOf("account" to R.string.vault_full_account, "org" to R.string.vault_full_org, "instance" to R.string.vault_full_org)) {
            for (code in listOf("record_full", "unrecorded")) assertEquals(text, refused(code, ""","full":"$full"""").text.last().id)
        }
        assertEquals(R.string.vault_unrecorded, refused("unrecorded").text.single().id)
    }

    @Test
    fun aRestoredCopyNamesWhoAcceptedTheLossAndWhatIsGone() {
        fun ask(signer: String, notice: String) = refused(
            "ack_required", ""","ack":"r1","acknowledge":{"signer":"$signer","from":{"sequence":4},"lost":{"sequence":9},"notice":"$notice"}""",
        )
        val ben = ask("ben", "ab".repeat(32))
        assertEquals(Triple(Kind.ASK, Choice.OpenRestored("r1"), Choice.NotNow), Triple(ben.kind, ben.yes, ben.no))
        assertEquals(Say(R.string.vault_restored, listOf("ben", 5L, 9L)), ben.text[0])
        assertEquals(R.string.vault_restored_announced, ben.text[1].id)
        val me = ask("ana", "")
        assertEquals(Say(R.string.vault_restored_you, listOf(5L, 9L)), me.text[0])
        assertEquals(R.string.vault_restored_unannounced, me.text[1].id)
    }

    @Test
    fun aNewKeyIsTrustedOnlyByChoice() {
        val p = refused("key_changed", ""","change":{"user":"ben","known":"k1","now":"k2"}""")
        assertEquals(Kind.ASK to Choice.NotNow, p.kind to p.no)
        assertEquals("k2", (p.yes as Choice.TrustKey).change.now)
        assertEquals(listOf<Any>("ben"), p.text.single().args)
    }

    // The account's own workspace.

    private val kept = mutableListOf<String>()
    private val asked = mutableListOf<String>()

    private fun personal(vault: String?, known: String?, instead: String? = null, more: String = "", code: String = "ok") = personalScreen(vault, known, instead, "ana", { kept += it }) {
        asked += it
        VaultClient.Checked(code(code, more), if (code == "ok") Shown(it) else null)
    }

    @Test
    fun theFirstWorkspaceShownBecomesTheKnownOne() {
        personal("v1", null, more = ""","reduced":true""")
        personal("v1", null, code = "forked")
        assertEquals("a question or a refusal shows nothing", emptyList<String>(), kept)
        assertTrue(personal("v1", null) is Files)
        assertEquals(listOf("v1"), kept)
        personal("v1", "v1")
        assertEquals(listOf("v1"), kept)
    }

    @Test
    fun aKnownWorkspaceIsCheckedAndAskedAboutLikeANewOne() {
        assertEquals(Kind.ASK, (personal("v1", "v1", more = ""","reduced":true""") as Panel).kind)
        for (code in listOf("not_own_workspace", "own_key_unproven")) for (known in listOf(null, "v1")) assertEquals(Kind.REFUSED, (personal("v1", known, code = code) as Panel).kind)
        assertEquals("checked every time", 5, asked.size)
        assertEquals(emptyList<String>(), kept)
    }

    @Test
    fun anotherWorkspaceIsNotEvenCheckedUnasked() {
        val p = personal("v2", "v1") as Panel
        assertEquals(Triple(Kind.REFUSED, Choice.Retry, Choice.Replace("v2")), Triple(p.kind, p.yes, p.no))
        assertEquals("a third one needs its own answer", Kind.REFUSED, (personal("v3", "v1", instead = "v2") as Panel).kind)
        assertEquals(emptyList<String>(), asked + kept)
        assertEquals(Kind.ASK, (personal("v2", "v1", instead = "v2", more = ""","reduced":true""") as Panel).kind)
        assertEquals(emptyList<String>(), kept)
        assertTrue(personal("v2", "v1", instead = "v2") is Files)
        assertEquals(listOf("v2"), kept)
    }

    @Test
    fun aWorkspaceThatIsGoneIsNoNewAccount() {
        val gone = personal(null, "v1") as Panel
        assertEquals(Kind.REFUSED, gone.kind)
        assertNull("there is nothing to use instead", gone.no)
        assertEquals(Choice.Browser, (personal(null, null) as Panel).yes)
    }

    @Test
    fun onlyFilesAndQuestionsAreKeptAndForFiveMinutes() {
        val at = PhoneTime(1_000, 7)
        fun good(screen: VaultScreen, now: PhoneTime = at) = KeptScreen(screen, at).good(now)
        assertTrue(good(Files(vault, null)))
        assertTrue(good(Files(vault, null), PhoneTime(1_000 + KeptScreen.FOR_MS - 1, 7)))
        assertFalse(good(Files(vault, null), PhoneTime(1_000 + KeptScreen.FOR_MS, 7)))
        assertFalse("after a restart", good(Files(vault, null), PhoneTime(1_000, 8)))
        assertTrue(good(notOpened))
        assertFalse(good(refused("forked")))
        assertFalse(good(refused("busy")))
        assertSame(Choice.Browser, sharedInBrowser.yes)
    }
}
