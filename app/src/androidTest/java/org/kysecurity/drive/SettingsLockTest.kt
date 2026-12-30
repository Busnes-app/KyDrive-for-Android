package org.kysecurity.drive

import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import android.widget.EditText
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.google.android.material.materialswitch.MaterialSwitch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.drive.lock.Lock

/** Settings shows what the lock holds now, also when that changed behind it. */
@RunWith(AndroidJUnit4::class)
class SettingsLockTest {
    private val store = SessionStore(ApplicationProvider.getApplicationContext<Context>())

    // The lock's settings work only on a linked phone.
    @Before
    fun linked() = store.save(Session("https://drive.example", "kyd_1", "u1", "ana", "Pixel", "signing-1"), linking = true)

    @After
    fun unlinked() {
        Lock.app.disable()
        store.wipe()
    }

    /** As when a fingerprint was added: the unlock screen turns it off while Settings waits behind it. */
    @Test
    fun theFingerprintSwitchFollowsWhenSettingsComesBack() = settings { scenario ->
        scenario.moveToState(Lifecycle.State.CREATED)
        Lock.app.biometric = false
        scenario.moveToState(Lifecycle.State.RESUMED)
        scenario.onActivity { assertFalse(it.fingerprint.isChecked) }
    }

    /** Android puts the old "on" back into the new screen: that is no wish to turn it on, so no PIN is asked for. */
    @Test
    fun aScreenMadeAgainAsksForNothing() = settings { scenario ->
        scenario.onActivity { Lock.app.biometric = false }
        scenario.recreate()
        scenario.onActivity {
            assertFalse(it.fingerprint.isChecked)
            assertEquals("PIN fields", 0, WindowInspector.getGlobalWindowViews().sumOf(::pinFields))
        }
    }

    private fun settings(then: (ActivityScenario<SettingsActivity>) -> Unit) {
        ActivityScenario.launch(SettingsActivity::class.java).use { scenario ->
            // With a screen in front, or the new PIN would lock the app at once.
            scenario.onActivity {
                assertTrue(Lock.app.setPin("13572468".toCharArray(), Lock.app.entered()))
                Lock.app.biometric = true
            }
            scenario.recreate()
            scenario.onActivity { assertTrue(it.fingerprint.isChecked) }
            then(scenario)
        }
    }

    private val SettingsActivity.fingerprint get() = findViewById<MaterialSwitch>(R.id.biometric_switch)

    private fun pinFields(view: View): Int = when (view) {
        is EditText -> 1
        is ViewGroup -> (0 until view.childCount).sumOf { pinFields(view.getChildAt(it)) }
        else -> 0
    }
}
