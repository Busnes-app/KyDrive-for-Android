package org.kysecurity.drive

import android.content.Context
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** Android keeps the ending of a name whose type it is asked for, and numbers a second copy before it. */
@RunWith(AndroidJUnit4::class)
class SaveAsTest {
    @Test
    fun aFileIsSavedAsTheTypeOfItsName() {
        val app = ApplicationProvider.getApplicationContext<Context>()
        for ((name, type) in mapOf(
            "Plan.txt" to "text/plain", "Plan.PDF" to "application/pdf",
            "Plan" to "application/octet-stream", "Plan.unheardof" to "application/octet-stream",
        )) {
            val intent = SaveAs().createIntent(app, name)
            assertEquals(name, type, intent.type)
            assertEquals(name, intent.getStringExtra(Intent.EXTRA_TITLE))
            assertEquals(Intent.ACTION_CREATE_DOCUMENT, intent.action)
        }
    }
}
