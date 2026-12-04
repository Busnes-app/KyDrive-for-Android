package org.kysecurity.drive

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.view.View
import android.widget.Toast
import androidx.core.net.toUri

/** Wires layout/legal_footer: EULA and Privacy Policy open in the browser; Ky builds hide them. */
fun bindLegalFooter(footer: View) {
    val links = footer.findViewById<View>(R.id.legal_links)
    if (BuildConfig.EULA_URL.isEmpty()) {
        links.visibility = View.GONE
        return
    }
    footer.findViewById<View>(R.id.legal_eula).setOnClickListener { openInBrowser(it.context, BuildConfig.EULA_URL) }
    footer.findViewById<View>(R.id.legal_privacy).setOnClickListener { openInBrowser(it.context, BuildConfig.PRIVACY_URL) }
}

/** A fixed https page, handed to whichever browser the user has. */
private fun openInBrowser(context: Context, url: String) {
    try {
        context.startActivity(Intent(Intent.ACTION_VIEW, url.toUri()).addCategory(Intent.CATEGORY_BROWSABLE))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(context, R.string.no_browser, Toast.LENGTH_SHORT).show()
    }
}
