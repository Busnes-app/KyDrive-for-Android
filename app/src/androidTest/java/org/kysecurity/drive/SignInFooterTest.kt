package org.kysecurity.drive

import android.view.View
import android.widget.TextView
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The unlinked screen as drawn: legal links (Krotri only) above a one-line operator line, at the bottom. */
@RunWith(AndroidJUnit4::class)
class SignInFooterTest {
    @Test
    fun operatorLineIsOneLinePinnedToTheBottom() {
        SessionStore(ApplicationProvider.getApplicationContext()).wipe()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            scenario.onActivity { a ->
                val screen = a.findViewById<View>(R.id.link)
                val footer = a.findViewById<View>(R.id.legal_footer)
                val links = a.findViewById<View>(R.id.legal_links)
                val line = a.findViewById<TextView>(R.id.link_operator_line)
                assertEquals(View.VISIBLE, screen.visibility)
                assertEquals(BuildConfig.OPERATOR_LINE, line.text.toString())
                assertEquals(1, line.lineCount)
                assertTrue("operator line is cut off", line.paint.measureText(BuildConfig.OPERATOR_LINE) <= line.width - line.totalPaddingLeft - line.totalPaddingRight)
                assertEquals("footer is not at the bottom", screen.height, footer.bottom)
                val krotri = BuildConfig.BRAND_PROFILE == "krotri"
                assertEquals(if (krotri) View.VISIBLE else View.GONE, links.visibility)
                if (krotri) assertTrue("links sit above the operator line", links.bottom <= line.top)
            }
        }
    }
}
