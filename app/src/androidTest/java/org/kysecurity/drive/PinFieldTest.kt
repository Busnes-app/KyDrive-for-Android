package org.kysecurity.drive

import android.text.method.PasswordTransformationMethod
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import android.widget.EditText
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.drive.lock.Lock

/** Every PIN field on the screen hides its digits, also after the screen is made again. */
@RunWith(AndroidJUnit4::class)
class PinFieldTest {
    @After
    fun noLock() = Lock.app.disable()

    @Test
    fun theUnlockScreenHidesThePin() {
        Lock.app.setPin("13572468".toCharArray(), Lock.app.entered())
        Lock.app.lockNow()
        ActivityScenario.launch(UnlockActivity::class.java).use {
            it.onActivity { hidden(1) }
            it.recreate()
            it.onActivity { hidden(1) }
        }
    }

    @Test
    fun theDialogForTheCurrentPinHidesIt() = dialog(1) { askPin(R.string.lock_turn_off) {} }

    @Test
    fun theDialogForANewPinHidesBoth() = dialog(2) { askNewPin {} }

    private fun dialog(fields: Int, show: SettingsActivity.() -> Unit) {
        ActivityScenario.launch(SettingsActivity::class.java).use {
            it.onActivity { screen -> screen.show(); hidden(fields) }
            it.recreate() // takes the dialog away; the person opens it again
            it.onActivity { screen -> screen.show(); hidden(fields) }
        }
    }

    /** Looks at every window of the app, dialogs too. On the main thread. */
    private fun hidden(expected: Int) {
        val fields = WindowInspector.getGlobalWindowViews().flatMap(::fieldsIn)
        assertEquals(expected, fields.size)
        for (field in fields) {
            field.setText("13572468")
            assertTrue("shown through ${field.transformationMethod}", field.transformationMethod is PasswordTransformationMethod)
            assertTrue("screen readers must know", field.createAccessibilityNodeInfo().isPassword)
            assertEquals("one line", 1, field.maxLines)
        }
    }

    private fun fieldsIn(view: View): List<EditText> = when (view) {
        is EditText -> listOf(view)
        is ViewGroup -> (0 until view.childCount).flatMap { fieldsIn(view.getChildAt(it)) }
        else -> emptyList()
    }
}
