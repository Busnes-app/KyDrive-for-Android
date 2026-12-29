package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Encrypted copies on disk stay few, and none goes while an app reads it. */
class RecentFilesTest {
    private val closed = mutableListOf<String>()
    private val files = RecentFiles(max = 2) { it.run() }
    private fun add(vararg names: String) = names.forEach { files.add(it) { closed += it } }

    @Test
    fun theOldestGoesFirst() {
        add("a", "b")
        assertEquals(emptyList<String>(), closed)
        add("c", "d")
        assertEquals(listOf("a", "b"), closed)
        assertFalse(files.acquire("a"))
        assertTrue(files.acquire("c"))
    }

    @Test
    fun oneThatIsReadStaysUntilItsLastReaderIsDone() {
        add("a", "b")
        repeat(2) { assertTrue(files.acquire("a")) }
        assertTrue(files.acquire("b"))
        add("c", "d")
        assertEquals("only an idle one goes, and never the newest", listOf("c"), closed)
        files.release("a")
        assertEquals(listOf("c"), closed)
        files.release("a")
        assertEquals(listOf("c", "a"), closed)
        files.release("b")
        assertEquals("two may stay", listOf("c", "a"), closed)
    }

    @Test
    fun theNewestIsNotClosedBeforeAnAppOpensIt() {
        add("a", "b")
        for (name in listOf("a", "b")) assertTrue(files.acquire(name))
        add("c")
        assertEquals(emptyList<String>(), closed)
        assertTrue(files.acquire("c"))
    }

    @Test
    fun aLockClosesAllAndLateReleasesAreHarmless() {
        add("a", "b")
        assertTrue(files.acquire("a"))
        files.clear()
        assertEquals(listOf("a", "b"), closed)
        files.release("a")
        files.drop("b")
        assertFalse(files.acquire("a"))
        assertEquals(listOf("a", "b"), closed)
    }

    @Test
    fun aLockWaitsForNoFileThatIsStillRead() {
        val later = mutableListOf<Runnable>()
        val slow = RecentFiles(max = 2) { later += it }
        slow.add("a") { closed += "a" }
        slow.clear()
        assertFalse("gone at once", slow.acquire("a"))
        assertEquals(emptyList<String>(), closed)
        later.forEach(Runnable::run)
        assertEquals(listOf("a"), closed)
    }

    @Test
    fun aDroppedOneClosesAtOnce() {
        add("a", "b")
        files.drop("a")
        assertEquals(listOf("a"), closed)
        assertTrue(files.acquire("b"))
    }
}
