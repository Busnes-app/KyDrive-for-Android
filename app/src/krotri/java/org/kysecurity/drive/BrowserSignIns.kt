package org.kysecurity.drive

import org.json.JSONObject
import org.kysecurity.drive.gocore.vaultmobile.SignIn
import org.kysecurity.drive.gocore.vaultmobile.Vaultmobile

internal val browserSignIns: BrowserSignIn.Kind? = object : BrowserSignIn.Kind {
    override fun start(trust: SignInTrust) = refusing { GoSignIn(Vaultmobile.newSignIn(trust.json())) }

    override fun restore(trust: SignInTrust, saved: ByteArray) = refusing { GoSignIn(Vaultmobile.restoreSignIn(trust.json(), saved)) }
}

private class GoSignIn(private val go: SignIn) : BrowserSignIn {
    override val publicKey: String get() = go.publicKey()
    override val challenge: String get() = go.challenge()
    override val verifier: String get() = go.verifier()

    override fun authorize(page: String) = refusing { go.authorize(page) }

    override fun save(): ByteArray = refusing { go.save() }

    override fun land(link: String): BrowserSignIn.Landing = refusing {
        val json = JSONObject(String(go.land(link)))
        BrowserSignIn.Landing(json.getBoolean("mine"), json.optString("code"), json.optString("state"), json.optString("error"))
    }

    override fun identity(binding: ByteArray, org: String, user: String, stored: ByteArray, fingerprint: String): ByteArray =
        refusing { go.identity(binding, org, user, stored, fingerprint) }

    override fun close() = go.close()
}

/** gomobile throws a plain Exception whose message is the library's error code. */
private fun <T> refusing(ask: () -> T): T = try {
    ask()
} catch (e: Exception) {
    throw SignInRefused(e.message.orEmpty())
}
