package org.kysecurity.drive

import org.kysecurity.drive.core.Api
import org.kysecurity.drive.core.ApiError
import org.kysecurity.drive.core.DeviceKey
import org.kysecurity.drive.core.MemoryPins
import org.kysecurity.drive.core.NativeSession
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.PinStore
import org.kysecurity.drive.core.RenewedLink
import org.kysecurity.drive.core.SignInCode
import org.kysecurity.drive.core.SignInFailed
import org.kysecurity.drive.core.SignInProblem
import org.kysecurity.drive.core.TlsPin
import org.kysecurity.drive.core.binding
import org.kysecurity.drive.core.exchange
import org.kysecurity.drive.core.signInProblem
import org.kysecurity.drive.core.startSignIn
import org.kysecurity.drive.core.vaultAccount
import org.kysecurity.drive.core.vaultFingerprint
import org.kysecurity.drive.core.vaultRecovery

/** Makes and finds the phone's signing keys. */
internal interface SigningKeys {
    /** A new key: its alias and the key. */
    fun create(): Pair<String, DeviceKey>
    fun load(alias: String): DeviceKey?
}

/**
 * A sign-in with an account on [origin], from its start to the sealed vault identity. Blocking; call
 * it off the main thread, one step at a time ([HostedSignIn]).
 *
 * Nothing here deletes the session a renewal replaces before its successor is stored, and nothing is
 * stored once an unlink or a wipe came first ([SessionStore.signedIn]). Failures are [SignInFailed],
 * or what the request threw when that is about the link or the connection.
 */
internal class SignInFlow(
    private val origin: String,
    private val trust: SignInTrust,
    private val browser: BrowserSignIn.Kind,
    private val store: SessionStore,
    private val signing: SigningKeys,
    private val name: () -> String,
    private val time: () -> PhoneTime,
    private val now: () -> Long = System::currentTimeMillis,
    private val api: (token: String?, key: DeviceKey?, pins: PinStore) -> Api,
) {
    /** Starts a sign-in and returns the page to open, already checked. */
    fun start(): String {
        val old = store.load()
        if (store.unfinished) throw UnfinishedWipe()
        if (old != null && !old.signedIn) throw SignInFailed(SignInProblem.OTHER_ACCOUNT)
        val signIn = browser.start(trust)
        try {
            val pins = pins(old, null)
            val started = try {
                api(null, null, pins).startSignIn(signIn.publicKey, signIn.challenge)
            } catch (e: ApiError) {
                throw e.signInProblem(starting = true)?.let { SignInFailed(it, e) } ?: e
            }
            refused(SignInProblem.UPDATE) { signIn.authorize(started.authorizeUrl) }
            // The key a lost answer may have left at the server is offered again.
            val alias = store.offerable()?.takeIf { signing.load(it) != null } ?: signing.create().first
            store.keepSignIn(KeptSignIn(alias, signIn.save(), pins.current()?.leaf))
            return started.authorizeUrl
        } finally {
            signIn.close()
        }
    }

    /** Finishes the sign-in with the [link] the browser opened. False when the link isn't its answer: it goes on waiting. */
    fun finish(link: String): Boolean {
        val kept = store.keptSignIn() ?: return false
        val signIn = refused(SignInProblem.EXPIRED) { browser.restore(trust, kept.saved ?: return false) }
        try {
            val landing = refused(SignInProblem.FAILED) { signIn.land(link) }
            if (!landing.mine) return false
            store.keepSignIn(KeptSignIn(kept.key)) // a link counts once
            if (landing.code.isEmpty()) throw SignInFailed(if (landing.error == "access_denied") SignInProblem.CANCELLED else SignInProblem.FAILED)
            val old = store.load()
            if (old != null && !old.signedIn) throw SignInFailed(SignInProblem.OTHER_ACCOUNT)
            val key = signing.load(kept.key) ?: throw SignInFailed(SignInProblem.FAILED)
            val pins = pins(old, kept.leaf)
            val renews = old?.let { RenewedLink(it.deviceId, listOfNotNull(signing.load(it.keyAlias), key)) }
            val began = time() // before the server is asked, so this phone never counts longer than the server
            val made = try {
                api(null, null, pins).exchange(origin, SignInCode(landing.code, landing.state, signIn.verifier, signIn.publicKey, name()), key, renews, now)
            } catch (e: ApiError) {
                throw e.signInProblem(starting = false)?.let { SignInFailed(it, e) } ?: e
            }
            val next = keep(old, made, kept.key, key, pins, began)
            store.saveIdentity(next.token, identity(next, api(next.token, key, store.pins(next.token)), signIn))
            return true
        } finally {
            signIn.close()
        }
    }

    /**
     * Stores the new link at once: from here on the old one opens nothing, and the server forgets the
     * old key with the first request of the new. What can't be stored is unlinked again.
     */
    private fun keep(old: Session?, made: NativeSession, alias: String, key: DeviceKey, pins: PinStore, began: PhoneTime): Session {
        fun undo(problem: SignInProblem): Nothing {
            runCatching { api(made.token, key, pins).unlink() }
            throw SignInFailed(problem)
        }
        if (old != null && old.userId != made.userId) undo(SignInProblem.OTHER_ACCOUNT)
        val pin = pins.current() ?: undo(SignInProblem.FAILED)
        val next = Session(origin, made.token, made.userId, made.user, name(), alias, pin, org = made.org, deviceId = made.deviceId, signInAt = began)
        try {
            store.signedIn(old?.token, next)
        } catch (e: Exception) {
            runCatching { api(made.token, key, MemoryPins(pin)).unlink() }
            throw e
        }
        return next
    }

    /** Claims the binding, which works once, and opens the identity it is for. */
    private fun identity(s: Session, api: Api, signIn: BrowserSignIn): ByteArray {
        val binding = api.binding()
        api.account() // learns the server's identity key over the pinned leaf
        val account = api.vaultAccount()
        if (account.identityOrigin != trust.issuer) throw SignInFailed(SignInProblem.UPDATE)
        if (account.userId != s.userId || account.org != s.org) throw SignInFailed(SignInProblem.FAILED)
        val stored = api.vaultRecovery() ?: throw SignInFailed(SignInProblem.NO_KEY)
        val fingerprint = api.vaultFingerprint(s.userId) ?: throw SignInFailed(SignInProblem.NO_KEY)
        return refused(SignInProblem.WRONG_KEY) { signIn.identity(binding, s.org, s.userId, stored, fingerprint) }
    }

    /** A renewal goes only to the server this phone knows; a first sign-in keeps to the leaf it started with. */
    private fun pins(old: Session?, leaf: String?): PinStore =
        if (old != null) store.pins(old.token) else MemoryPins(leaf?.let { TlsPin.first(it, now() / 1000) })

    private inline fun <T> refused(problem: SignInProblem, ask: () -> T): T = try {
        ask()
    } catch (e: SignInRefused) {
        throw SignInFailed(if (e.code == "continued_without_key" || e.code == "no_keyring_envelope") SignInProblem.NO_KEY else problem, e)
    }
}
