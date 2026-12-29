package org.kysecurity.drive

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.drive.core.Api
import org.kysecurity.drive.core.ApiError
import org.kysecurity.drive.core.DeviceKey
import org.kysecurity.drive.core.NativeAnswers
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.SignInFailed
import org.kysecurity.drive.core.SignInProblem
import org.kysecurity.drive.core.SoftwareKey
import org.kysecurity.drive.core.TlsPin
import java.io.File
import java.io.IOException

/** A whole sign-in over recorded server answers, with a stand-in for the Go library. */
class SignInFlowTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val server = NativeAnswers()
    private val keys = FakeKeys()
    private val software = mutableMapOf<String, SoftwareKey>()
    private val browser = FakeBrowser()
    private lateinit var store: SessionStore
    private var time = PhoneTime(1_000, 3)

    /** The leaf each connection was held to, before its first answer. */
    private val heldTo = mutableListOf<String?>()

    private val signing = object : SigningKeys {
        override fun create(): Pair<String, DeviceKey> {
            val alias = "${DeviceSigningKey.PREFIX}${software.size}"
            keys.create(alias)
            return alias to SoftwareKey().also { software[alias] = it }
        }
        override fun load(alias: String): DeviceKey? = software[alias]?.takeIf { alias in keys.held }
    }

    /** A new one each time, as after the app was stopped behind the browser. */
    private fun flow(): SignInFlow {
        SessionStore.cached = null
        return SignInFlow(ORIGIN, SignInTrust(ISSUER, "client", "$ORIGIN/auth/android/callback"), browser, store, signing, { "Pixel" }, { time }) { token, key, pins ->
            heldTo += pins.current()?.leaf
            // The leaf a real connection would pin.
            if (pins.current() == null) pins.replace(null, TlsPin.first("leaf", 1))
            Api(server.origin, token, key, pins, streamed = false)
        }
    }

    @Before
    fun setUp() {
        store = SessionStore(tmp.newFolder("no_backup"), listOf(tmp.newFolder("cache")), keys, {}, {}, {})
        server.on(NativeAnswers.START, "start")
        server.on(NativeAnswers.EXCHANGE, "exchange")
        server.on(NativeAnswers.BINDING, "binding")
        server.on(NativeAnswers.DEVICE, "device")
        server.on(NativeAnswers.ACCOUNT, "vault_account")
        server.on(NativeAnswers.KEY, "vault_key")
        server.answer(NativeAnswers.RECOVERY, 200 to "{\"sealed\":1}")
        server.answer(NativeAnswers.UNLINK, 200 to "{}")
    }

    @After
    fun tearDown() {
        server.close()
        SessionStore.cached = null
        SessionStore.unkept.clear()
        SessionStore.begun = false
        SessionStore.unrecorded = null
    }

    private fun problem(step: () -> Unit) = assertThrows(SignInFailed::class.java) { step() }.problem
    private fun signingKeys() = keys.held.keys.filter { it.startsWith(DeviceSigningKey.PREFIX) }.toSet()

    private fun signIn(): Session {
        flow().start()
        assertTrue(flow().finish(LINK))
        return checkNotNull(store.load())
    }

    @Test
    fun aFirstSignInStoresTheLinkAndTheIdentity() {
        assertEquals(server.body("start").getString("authorize_url"), flow().start())
        assertNull(store.load())
        time = PhoneTime(2_000, 3)
        browser.beforeVerifier = { time = PhoneTime(3_000, 3) }
        assertTrue(flow().finish(LINK))
        val s = checkNotNull(store.load())
        assertTrue(s.signedIn)
        assertEquals(listOf(ORIGIN, "usr_upmgr", "Pixel", "leaf"), listOf(s.origin, s.userId, s.device, s.pin?.leaf))
        assertEquals(server.body("exchange").getString("token"), s.token)
        assertArrayEquals("identity".toByteArray(), store.identity(s))
        assertNull("the wait is over", store.keptSignIn())
        assertEquals("counted from before the server was asked", PhoneTime(2_000, 3), s.signInAt)
        assertEquals(setOf(s.keyAlias), signingKeys())
        assertEquals("08173ad9aa651f59462309b295128b800c5d433525d40887b820ab12afa98a25", browser.fingerprint)
        assertEquals(browser.opened, browser.closed)
    }

    @Test
    fun thePageIsCheckedBeforeAnythingIsKept() {
        browser.refuse["authorize"] = "invalid_authorize_url"
        assertEquals(SignInProblem.UPDATE, problem { flow().start() })
        assertNull(store.keptSignIn())
        assertEquals(emptySet<String>(), signingKeys())
    }

    @Test
    fun aServerWithoutTheRoutesSaysSo() {
        server.answer(NativeAnswers.START, 404 to "404 page not found")
        assertEquals(SignInProblem.UNAVAILABLE, problem { flow().start() })
    }

    @Test
    fun somebodyElsesLinkChangesNothing() {
        assertFalse("nothing was started", flow().finish(LINK))
        flow().start()
        assertFalse(flow().finish("https://drive.example/auth/android/callback?state=other&code=c"))
        assertEquals(listOf(NativeAnswers.START), server.routes())
        assertTrue("it no longer waits for the real link", flow().finish(LINK))
        assertFalse("a link counts once", flow().finish(LINK))
    }

    @Test
    fun aRefusalInTheBrowserEndsTheWait() {
        flow().start()
        assertEquals(SignInProblem.CANCELLED, problem { flow().finish("$LINK&error=access_denied") })
        assertFalse(flow().finish(LINK))
        assertEquals(listOf(NativeAnswers.START), server.routes())
    }

    @Test
    fun aRenewalReplacesTheLinkItsKeyAndItsIdentity() {
        val first = signIn()
        browser.identity = "newer"
        server.on(NativeAnswers.EXCHANGE, "renew")
        val next = signIn()
        assertTrue(next.token != first.token && next.keyAlias != first.keyAlias)
        assertEquals(first.deviceId, server.asked.last { it.route == NativeAnswers.EXCHANGE }.json.getString("device_id"))
        assertEquals(setOf(next.keyAlias), signingKeys())
        assertArrayEquals("newer".toByteArray(), store.identity(next))
        assertNull("an identity belongs to one sign-in", store.identity(first))
    }

    @Test
    fun everyStepKeepsToTheCertificateTheFirstOneSaw() {
        signIn()
        assertEquals(listOf(null, "leaf", "leaf"), heldTo)
        heldTo.clear()
        server.on(NativeAnswers.EXCHANGE, "renew")
        signIn()
        assertEquals(listOf("leaf", "leaf", "leaf"), heldTo)
    }

    @Test
    fun aRenewalWithoutAnIdentityLeavesNoneBehind() {
        signIn()
        val identity = File(tmp.root, "no_backup/identity")
        assertTrue(identity.exists())
        server.on(NativeAnswers.EXCHANGE, "renew")
        server.on(NativeAnswers.RECOVERY, "vault_recovery")
        flow().start()
        assertEquals(SignInProblem.NO_KEY, problem { flow().finish(LINK) })
        assertFalse(identity.exists())
    }

    @Test
    fun aRenewalStoresNothingWhileTheLastIdentityCannotBeDeleted() {
        val first = signIn()
        server.on(NativeAnswers.EXCHANGE, "renew")
        flow().start()
        keys.failDelete += "identity"
        assertThrows(IOException::class.java) { flow().finish(LINK) }
        assertEquals("the new link is given back", NativeAnswers.UNLINK, server.routes().last())
        assertEquals(first, store.load())
        val next = signIn()
        assertEquals(next, store.load())
        assertNotNull(store.identity(next))
        assertEquals(setOf(next.keyAlias), signingKeys())
    }

    @Test
    fun aRenewalThatFailsLeavesTheLinkAsItWas() {
        val first = signIn()
        for (answer in listOf("renew_clock", "renew_revoked", "suspended", "other_account", "code_expired")) {
            server.on(NativeAnswers.EXCHANGE, answer)
            flow().start()
            assertThrows(answer, IOException::class.java) { flow().finish(LINK) }
            assertEquals(answer, first, store.load())
            assertNotNull(answer, store.identity(first))
        }
    }

    @Test
    fun afterALostAnswerTheNextTryOffersTheSameKey() {
        val first = signIn()
        server.answer(NativeAnswers.EXCHANGE, 502 to "")
        flow().start()
        assertThrows(ApiError::class.java) { flow().finish(LINK) }
        val offered = checkNotNull(store.keptSignIn()).key
        server.on(NativeAnswers.EXCHANGE, "renew_wrong_key", "renew")
        val next = signIn()
        assertEquals(offered, next.keyAlias)
        assertTrue(first.keyAlias != offered)
        assertEquals("the old key, then the one offered before", 2, server.routes().takeLastWhile { it != NativeAnswers.START }.count { it == NativeAnswers.EXCHANGE })
    }

    @Test
    fun aKeptSignInThatCannotBeReadStillLeavesItsKeyToOffer() {
        val first = signIn()
        server.answer(NativeAnswers.EXCHANGE, 502 to "")
        flow().start()
        assertThrows(ApiError::class.java) { flow().finish(LINK) }
        val offered = signingKeys().single { it != first.keyAlias }
        // Only the Keystore's part is lost, and an older key that would not go stands before it.
        keys.held.remove("signin")
        val held = keys.held.remove(offered)
        val left = signing.create().first
        keys.held[offered] = held
        assertNull(store.keptSignIn())
        assertEquals(offered, store.offerable())
        server.on(NativeAnswers.EXCHANGE, "renew_wrong_key", "renew")
        val next = signIn()
        assertEquals(offered, next.keyAlias)
        assertFalse(left == offered)
        assertEquals(setOf(offered), signingKeys())
    }

    @Test
    fun aSignInWaitsForAnUnfinishedRevocation() {
        val s = signIn()
        SessionStore.cached = null
        keys.busy = true
        store.revoke(s.token, wipe = true)
        val asked = server.asked.size
        assertThrows(UnfinishedWipe::class.java) { flow().start() }
        assertEquals("nothing is asked before", asked, server.asked.size)
    }

    @Test
    fun aLinkForAnotherAccountIsEndedAndNotStored() {
        val first = signIn()
        server.answer(NativeAnswers.EXCHANGE, 200 to server.body("renew").put("user_id", "somebody").toString())
        flow().start()
        assertEquals(SignInProblem.OTHER_ACCOUNT, problem { flow().finish(LINK) })
        assertEquals(first, store.load())
        assertEquals(NativeAnswers.UNLINK, server.routes().last())
    }

    @Test
    fun aPhoneLinkedWithACodeIsNotReplaced() {
        keys.create("signing-1")
        store.save(Session(ORIGIN, "kyd_1", "usr_upmgr", "ana", "Pixel", "signing-1"), linking = true)
        assertEquals(SignInProblem.OTHER_ACCOUNT, problem { flow().start() })
        assertEquals(emptyList<String>(), server.routes())
    }

    @Test
    fun withoutTheAccountsKeyTheLinkStandsAndNothingOpens() {
        val cases = listOf<Pair<SignInProblem, () -> Unit>>(
            SignInProblem.NO_KEY to { server.on(NativeAnswers.RECOVERY, "vault_recovery") },
            SignInProblem.NO_KEY to { server.on(NativeAnswers.KEY, "vault_recovery") },
            SignInProblem.NO_KEY to { browser.refuse["identity"] = "continued_without_key" },
            SignInProblem.WRONG_KEY to { browser.refuse["identity"] = "decrypt_failed" },
            SignInProblem.UPDATE to { server.answer(NativeAnswers.ACCOUNT, 200 to server.body("vault_account").put("identity_origin", "https://id.other").toString()) },
            SignInProblem.FAILED to { server.answer(NativeAnswers.ACCOUNT, 200 to server.body("vault_account").put("org_id", "other").toString()) },
        )
        for ((want, change) in cases) {
            store.wipe()
            setUpAnswers()
            change()
            flow().start()
            assertEquals(want, problem { flow().finish(LINK) })
            val s = checkNotNull(store.load())
            assertNull("$want", store.identity(s))
        }
    }

    private fun setUpAnswers() {
        browser.refuse.clear()
        server.on(NativeAnswers.ACCOUNT, "vault_account")
        server.on(NativeAnswers.KEY, "vault_key")
        server.answer(NativeAnswers.RECOVERY, 200 to "{\"sealed\":1}")
    }

    @Test
    fun aWipeDuringTheExchangeIsNotUndone() {
        flow().start()
        browser.beforeVerifier = { store.wipe() }
        assertThrows(IOException::class.java) { flow().finish(LINK) }
        assertNull(store.load())
        assertEquals("the server's new link was left open", NativeAnswers.UNLINK, server.routes().last())
        assertEquals(emptySet<String>(), keys.held.keys)
    }

    /** Knows its link by the state, as the library does. */
    private class FakeBrowser : BrowserSignIn.Kind {
        val refuse = mutableMapOf<String, String>()
        var identity = "identity"
        var fingerprint = ""
        var opened = 0
        var closed = 0
        var beforeVerifier = {}

        override fun start(trust: SignInTrust) = signIn()
        override fun restore(trust: SignInTrust, saved: ByteArray) = signIn().also { assertEquals("saved", saved.decodeToString()) }

        private fun signIn() = object : BrowserSignIn {
            init {
                opened++
            }
            override val publicKey = "pk"
            override val challenge = "ch"
            override val verifier: String get() = "v".also { beforeVerifier() }
            override fun authorize(page: String) = refused("authorize")
            override fun save() = "saved".toByteArray()
            override fun land(link: String) =
                BrowserSignIn.Landing("state=mine" in link, if ("error=" in link) "" else "c", "s", link.substringAfter("error=", ""))
            override fun identity(binding: ByteArray, org: String, user: String, stored: ByteArray, fingerprint: String): ByteArray {
                refused("identity")
                this@FakeBrowser.fingerprint = fingerprint
                return identity.toByteArray()
            }
            override fun close() {
                closed++
            }
            private fun refused(step: String) = refuse[step]?.let { throw SignInRefused(it) } ?: Unit
        }
    }

    private companion object {
        const val ORIGIN = "https://drive.example"
        const val ISSUER = "https://127.0.0.1:52468"
        const val LINK = "https://drive.example/auth/android/callback?state=mine&code=c"
    }
}
