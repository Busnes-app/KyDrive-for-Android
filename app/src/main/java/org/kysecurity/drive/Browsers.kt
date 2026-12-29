package org.kysecurity.drive

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.verify.domain.DomainVerificationManager
import android.content.pm.verify.domain.DomainVerificationUserState
import android.net.Uri
import android.os.Bundle
import org.kysecurity.drive.core.RequestSigning

/**
 * The browsers a sign-in may use. The page's answer carries the account's keyring, encrypted to this
 * phone, and the person types their password there, so an unknown browser is never opened for it.
 */
internal enum class Browsers(val title: String, private val packageName: String, private val certificate: String) {
    CHROME("Chrome", "com.android.chrome", "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"),
    FIREFOX("Firefox", "org.mozilla.firefox", "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04"),
    ;

    /** The page in a tab over this app where the browser can, else in the browser itself. */
    fun open(url: String): Intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE).setPackage(packageName)
        // What androidx.browser's CustomTabsIntent sends without a session.
        .putExtras(Bundle().apply { putBinder("android.support.customtabs.extra.SESSION", null) })

    /** Installed, enabled, and signed by its maker now, not at some earlier time. */
    private fun genuine(pm: PackageManager): Boolean = runCatching {
        @Suppress("DEPRECATION") // its replacement needs Android 13
        val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        info.applicationInfo?.enabled == true && signedOnlyBy(certificate, info.signingInfo?.apkContentsSigners.orEmpty().map { it.toByteArray() })
    }.getOrDefault(false)

    companion object {
        /** What to offer: the person's own default browser alone when it is listed, else every listed one there is. */
        fun usable(context: Context): List<Browsers> {
            val pm = context.packageManager
            val installed = entries.filter { it.genuine(pm) }
            val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).addCategory(Intent.CATEGORY_BROWSABLE)
            val default = pm.resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo?.packageName
            return installed.filter { it.packageName == default }.ifEmpty { installed }
        }

        /** Whether Android gives this app the links of [origin]. Else the browser would keep the answer. */
        fun returnsHere(context: Context, origin: String): Boolean {
            val state = context.getSystemService(DomainVerificationManager::class.java).getDomainVerificationUserState(context.packageName) ?: return false
            return state.isLinkHandlingAllowed && state.hostToStateMap[Uri.parse(origin).host] == DomainVerificationUserState.DOMAIN_STATE_VERIFIED
        }
    }
}

/** Whether [certificates] are the one whose SHA-256 is [expected], and no other beside it. */
internal fun signedOnlyBy(expected: String, certificates: List<ByteArray>): Boolean =
    certificates.map(RequestSigning::sha256Hex) == listOf(expected)
