package org.kysecurity.drive

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.drive.lock.Lock
import java.io.File

/** An erase takes the PIN, the settings and the outage clock too, on the phone's own storage. */
@RunWith(AndroidJUnit4::class)
class ErasePreferencesTest {
    private val app = ApplicationProvider.getApplicationContext<Context>()

    @Test
    fun anEraseLeavesNoPreferences() {
        Lock.app.setPin("13572468".toCharArray(), Lock.app.entered())
        Settings(app).themeMode = ThemeMode.of(Settings(app).themeMode.key) // stored, and changes nothing on the screen
        app.getSharedPreferences(OUTAGE_PREFS, Context.MODE_PRIVATE).edit().putInt("boot", 1).commit()
        assertTrue(Lock.app.enabled)

        assertTrue(SessionStore(app).wipe())

        assertFalse(Lock.app.enabled)
        // Every file there is, so a new one that the erase doesn't know fails here.
        for (file in File(app.dataDir, "shared_prefs").listFiles().orEmpty().filter { it.name.endsWith(".xml") })
            assertEquals(file.name, emptyMap<String, Any>(), app.getSharedPreferences(file.name.removeSuffix(".xml"), Context.MODE_PRIVATE).all)
    }
}
