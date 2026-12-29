package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** What keeps readable names and files away from encrypted workspaces, as rules on the source. */
class EncryptedRulesTest {
    private val sources = listOf("main", "krotri").flatMap { File("src/$it/java").walkTopDown().filter { f -> f.extension == "kt" } }
    private fun using(pattern: String) = sources.filter { Regex(pattern).containsMatchIn(it.readText()) }.map { it.name }.sorted()

    @Test
    fun everyDriveKnowsWhatWasSeenAsEncrypted() {
        // Session.drive gives a Drive the marks on disk; Api.probe only reads the workspace list.
        assertEquals(listOf("Api.kt", "Drive.kt", "Session.kt"), using("""(?<!\w)Drive\("""))
        assertTrue("Drive(this, MemoryMarks()).workspaces()" in sources.single { it.name == "Api.kt" }.readText())
        assertEquals("only the probe and the demo forget", listOf("Api.kt", "DemoDrive.kt"), using("""\bMemoryMarks\("""))
    }

    @Test
    fun onlyTheCheckMakesAReadableWorkspace() =
        assertEquals(listOf("DemoDrive.kt", "Drive.kt"), using("""\bPlainWorkspace\.of\("""))

    @Test
    fun theBrowserButtonOpensOnlyTheLinkedServer() {
        val main = sources.single { it.name == "MainActivity.kt" }.readText()
        assertEquals(setOf("s.origin", "\"\$base/api/sso/kysignon/login\""), Regex("""(?<!fun )\bbrowse\(([^)]*)\)""").findAll(main).map { it.groupValues[1] }.toSet())
    }
}
