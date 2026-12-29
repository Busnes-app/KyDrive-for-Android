package org.kysecurity.drive.core

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.Base64

/** The sign-in routes, against answers recorded from a real server. */
class NativeSignInTest {
    private val server = NativeAnswers()
    private val api = Api(server.origin, streamed = false)
    private val linked = Api(server.origin, "kyd_ro.t", streamed = false)
    private val old = SoftwareKey()
    private val next = SoftwareKey()
    private val code = SignInCode("c", "s", "v", "pk", "Pixel")

    @After
    fun stop() = server.close()

    private fun exchange(vararg keys: DeviceKey) = api.exchange("https://drive.example", code, next, if (keys.isEmpty()) null else RenewedLink("d1", keys.toList()))

    @Test
    fun aStartSendsTheKeyAndTheChallengeOnly() {
        server.on(NativeAnswers.START, "start")
        val started = api.startSignIn("pk", "ch")
        assertTrue(started.authorizeUrl.startsWith("https://127.0.0.1:52468/authorize?"))
        assertTrue(started.state.isNotEmpty())
        assertEquals(mapOf("keyring_pk" to "pk", "code_challenge" to "ch", "code_challenge_method" to "S256"), server.asked.single().json.let { j -> j.keys().asSequence().associateWith(j::get) })
        assertFalse("authorization" in server.asked.single().headers)
    }

    @Test
    fun aFirstExchangeNamesNoLinkAndIsNotSigned() {
        server.on(NativeAnswers.EXCHANGE, "exchange")
        val made = exchange()
        assertTrue(readOnly(made.token))
        assertEquals(server.body("exchange").getString("device_id"), made.deviceId)
        assertEquals("usr_upmgr", made.userId)
        val asked = server.asked.single()
        assertEquals(setOf("code", "state", "code_verifier", "keyring_pk", "public_key", "name", "platform"), asked.json.keys().asSequence().toSet())
        assertEquals(Base64.getEncoder().encodeToString(next.spki), asked.json.getString("public_key"))
        assertTrue(asked.headers.keys.none { "signature" in it })
    }

    @Test
    fun aRenewalIsSignedWithTheKeyTheServerHolds() {
        server.on(NativeAnswers.EXCHANGE, "renew_wrong_key", "renew")
        exchange(old, next)
        assertEquals(listOf("d1", "d1"), server.asked.map { it.json.getString("device_id") })
        val signatures = server.asked.map { a -> a.headers.filterKeys { "signature" in it } }
        assertTrue(signatures.all { it.isNotEmpty() } && signatures[0] != signatures[1])
    }

    @Test
    fun whenNoKeyFitsTheSameCodeMakesANewLink() {
        server.on(NativeAnswers.EXCHANGE, "renew_wrong_key", "renew_wrong_key", "exchange")
        exchange(old, next)
        assertEquals(listOf(true, true, false), server.asked.map { it.json.has("device_id") })
        assertEquals(listOf("c", "c", "c"), server.asked.map { it.json.getString("code") })
    }

    @Test
    fun onlyAWrongKeyIsTriedAgain() {
        for (name in listOf("renew_clock", "renew_revoked", "other_account", "code_expired", "too_many", "suspended")) {
            server.asked.clear()
            server.on(NativeAnswers.EXCHANGE, name)
            assertThrows(name, ApiError::class.java) { exchange(old, next) }
            assertEquals(name, 1, server.asked.size)
        }
    }

    @Test
    fun aTokenThatIsNotAReadOnlyOneIsRefused() {
        server.answer(NativeAnswers.EXCHANGE, 200 to server.body("exchange").put("token", "kyd_x").toString())
        assertThrows(IOException::class.java) { exchange() }
    }

    @Test
    fun everyRecordedRefusalHasItsMeaning() {
        fun meaning(name: String, starting: Boolean = false): SignInProblem? {
            server.on(NativeAnswers.EXCHANGE, name)
            return assertThrows(ApiError::class.java) { exchange() }.signInProblem(starting)
        }
        assertEquals(SignInProblem.UNAVAILABLE, meaning("state_expired", starting = true))
        assertEquals(SignInProblem.EXPIRED, meaning("state_expired"))
        assertEquals(SignInProblem.EXPIRED, meaning("code_expired"))
        assertEquals(SignInProblem.EXPIRED, meaning("not_verified"))
        assertEquals(SignInProblem.OTHER_ACCOUNT, meaning("other_account"))
        assertEquals(SignInProblem.TOO_MANY, meaning("too_many"))
        for (aboutTheLink in listOf("suspended", "renew_clock", "renew_revoked")) assertNull(aboutTheLink, meaning(aboutTheLink))
        server.answer(NativeAnswers.EXCHANGE, 429 to "", 503 to "")
        assertEquals(SignInProblem.BUSY, assertThrows(ApiError::class.java) { exchange() }.signInProblem(false))
        assertNull(assertThrows(ApiError::class.java) { exchange() }.signInProblem(false))
    }

    @Test
    fun theAccountsAnswersAreReadAsSent() {
        server.on(NativeAnswers.BINDING, "binding", "binding_again")
        server.on(NativeAnswers.ACCOUNT, "vault_account", "vault_account_later")
        server.on(NativeAnswers.KEY, "vault_key", "vault_recovery")
        server.on(NativeAnswers.RECOVERY, "vault_recovery", "suspended")
        assertArrayEquals(server.recorded("binding").second.toByteArray(), linked.binding())
        assertThrows(ApiError::class.java) { linked.binding() }
        linked.vaultAccount().let { assertEquals(listOf("usr_upmgr", "https://127.0.0.1:52468"), listOf(it.userId, it.identityOrigin)) }
        assertTrue(assertThrows(ApiError::class.java) { linked.vaultAccount() }.signInAgain)
        // What the server's own code computes for the same key.
        assertEquals("08173ad9aa651f59462309b295128b800c5d433525d40887b820ab12afa98a25", linked.vaultFingerprint("usr_upmgr"))
        assertNull(linked.vaultFingerprint("usr_upmgr"))
        assertNull(linked.vaultRecovery())
        assertThrows("only 404 says there is none", ApiError::class.java) { linked.vaultRecovery() }
    }

    @Test
    fun aReadOnlyLinkEndsOnlyWhenBothItsRoutesSaySo() {
        fun judged(device: String, account: String): Verdict {
            server.on(NativeAnswers.DEVICE, device)
            server.on(NativeAnswers.ACCOUNT, account)
            return linked.judge(assertThrows(ApiError::class.java) { linked.account() })
        }
        assertEquals(Verdict.WIPE, judged("revoked_device", "revoked_vault_account"))
        assertEquals(Verdict.PAUSED, judged("revoked_device", "vault_account_later"))
        assertEquals(Verdict.OTHER, judged("revoked_device", "vault_account"))
        // Any other route only starts the question: both must still say so.
        fun met(device: Pair<Int, String>, account: Pair<Int, String>): Verdict {
            server.on(NativeAnswers.RECOVERY, "revoked_device")
            server.answer(NativeAnswers.DEVICE, device)
            server.answer(NativeAnswers.ACCOUNT, account)
            return linked.judge(assertThrows(ApiError::class.java) { linked.vaultRecovery() })
        }
        val gone = server.recorded("revoked_device")
        val kept = gone.first to gone.second.replace("true", "false")
        assertEquals(Verdict.WIPE, met(gone, gone))
        assertEquals(Verdict.PAUSED, met(gone, server.recorded("vault_account_later")))
        assertEquals(Verdict.OTHER, met(gone, server.recorded("vault_account")))
        assertEquals(Verdict.OTHER, met(server.recorded("device_later"), gone))
        for ((device, account) in listOf(gone to kept, kept to gone, kept to kept)) assertEquals(Verdict.PAUSED, met(device, account))
        server.on(NativeAnswers.ACCOUNT, "revoked_vault_account")
        server.on(NativeAnswers.DEVICE, "device_later")
        assertEquals(Verdict.OTHER, linked.judge(assertThrows(ApiError::class.java) { linked.vaultAccount() }))
    }

    @Test
    fun aSignInThatIsOverPausesAndAsksNothingMore() {
        server.on(NativeAnswers.ACCOUNT, "vault_account_later")
        assertEquals(Verdict.SIGN_IN, linked.judge(assertThrows(ApiError::class.java) { linked.vaultAccount() }))
        assertEquals(1, server.asked.size)
        val clock = OutageClock({ null }, { error("it started an outage") }, { PhoneTime(1, 1) })
        var closed = 0
        assertTrue(Verdict.SIGN_IN.pauses(clock) { closed++ })
        assertEquals(1, closed)
    }
}
