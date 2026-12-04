package org.kysecurity.drive

import android.util.TypedValue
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
                assertEquals(if (krotri) View.VISIBLE else View.GONE, links.visibility)
                if (krotri) assertTrue("links sit above the operator line", links.bottom <= line.top)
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
                    // Krotri's line overflows 360dp even at 8sp with font scale 2, so it wraps once, at 8sp; Ky's shorter line still fits.
                    assertEquals("operator line rows", if (krotri) 2 else 1, line.lineCount)
                    if (krotri) assertEquals(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 8f, a.resources.displayMetrics), line.textSize, 0.5f)
                    assertWholeOperatorLine(line)
                    // Owner, 4 Dec: "busnes.app" and "LLC" never on two lines; nor "Ky" and "Technologies".
                    if (krotri) assertOnOneRow(line, "busnes.app\u00a0LLC")
                    assertOnOneRow(line, "Ky\u00a0Technologies")
                    assertAboveNavigationBar(line)
                    assertEquals("footer is not at the bottom", screen.height, footer.bottom)
                    if (krotri) assertTrue("links sit above the operator line", links.bottom <= line.top)
                }
            }
        }
    }
}
