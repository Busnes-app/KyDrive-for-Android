package org.kysecurity.drive

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/**
 * Takes the link the browser opens at the end of a sign-in and brings the app back. It shows nothing
 * and stays outside the app lock: the main screen behind it asks for the PIN. The link's secret part
 * is dropped from the intent first, and any app can send one ([HostedSignIn.land]).
 */
class SignInCallbackActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        secureWindow(window)
        take(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        take(intent)
    }

    private fun take(incoming: Intent) {
        val link = incoming.dataString
        incoming.data = null
        setIntent(Intent())
        if (link != null) {
            HostedSignIn.land(this, link)
            // The app's own task, and over the browser's page there.
            startActivity(
                Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            )
        }
        finish()
    }
}
