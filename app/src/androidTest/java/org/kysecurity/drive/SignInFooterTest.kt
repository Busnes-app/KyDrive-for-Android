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

/** The unlinked screen as drawn: legal links (EULA in Krotri only) above a one-line operator line, at the bottom. */
@RunWith(AndroidJUnit4::class)
class SignInFooterTest {
    private val krotri = BuildConfig.BRAND_PROFILE == "krotri"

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
                assertEquals(View.VISIBLE, links.visibility)
                assertEquals(if (krotri) View.VISIBLE else View.GONE, a.findViewById<View>(R.id.legal_eula).visibility)
                assertTrue("links sit above the operator line", links.bottom <= line.top)
            }
        }
    }

    @Test
    fun narrowScreenAtTheLargestFontWrapsTheWholeLine() {
        LargeFontNarrowScreen().use {
            SessionStore(ApplicationProvider.getApplicationContext()).wipe()
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                InstrumentationRegistry.getInstrumentation().waitForIdleSync()
                scenario.onActivity { a ->
                    val screen = a.findViewById<View>(R.id.link)
                    val footer = a.findViewById<View>(R.id.legal_footer)
                    val links = a.findViewById<View>(R.id.legal_links)
                    val line = a.findViewById<TextView>(R.id.link_operator_line)
                    assertEquals(BuildConfig.OPERATOR_LINE, line.text.toString())
                    // Since the 5 Dec d/b/a line, both brands' lines fit one row once shrunk.
                    assertEquals("operator line rows", 1, line.lineCount)
                    assertWholeOperatorLine(line)
                    // Owner, 4 Dec: "Ky" and "Technologies" never on two lines.
                    assertOnOneRow(line, "Ky\u00a0Technologies")
                    assertAboveNavigationBar(line)
                    assertEquals("footer is not at the bottom", screen.height, footer.bottom)
                    assertTrue("links sit above the operator line", links.bottom <= line.top)
                }
            }
        }
    }
}
