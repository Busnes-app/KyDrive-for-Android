package org.kysecurity.drive

import org.json.JSONObject

/**
 * The browser half of a sign-in with an account: its one-time keys, the check of the page to open and
 * of the link that comes back, and opening the vault identity handed over. The Go library decides all
 * of it (`src/krotri`); the Ky build has none.
 */
internal interface BrowserSignIn {
    val publicKey: String
    val challenge: String
    val verifier: String

    /** Throws unless [page] is the identity server's page for this very sign-in. */
    fun authorize(page: String)

    /** This sign-in, for [Kind.restore]: the app may be stopped behind the browser. */
    fun save(): ByteArray

    fun land(link: String): Landing

    /** The account's identity, to be sealed. Throws [SignInRefused] otherwise. The sign-in is over after it. */
    fun identity(binding: ByteArray, org: String, user: String, stored: ByteArray, fingerprint: String): ByteArray

    fun close()

    /** What a link is to this sign-in. One that isn't [mine] changes nothing: any app can send one. */
    class Landing(val mine: Boolean, val code: String, val state: String, val error: String)

    interface Kind {
        fun start(trust: SignInTrust): BrowserSignIn
        fun restore(trust: SignInTrust, saved: ByteArray): BrowserSignIn
    }
}

/** The library refused what the browser or the server handed over, for the reason its [code] names. */
internal class SignInRefused(val code: String) : Exception("the sign-in was refused")

/** Whom a sign-in trusts, compiled into the app: the identity server, this app's client there, and where it returns to. */
internal class SignInTrust(val issuer: String, val client: String, val redirect: String) {
    fun json(): ByteArray = JSONObject().put("identity_origin", issuer).put("client_id", client).put("redirect_uri", redirect).toString().toByteArray()
}
