package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.drive.core.PlainFile
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.VaultVersion

class VaultTreeTest {
    private class TreeVault(private vararg val items: VaultItem) : CheckedVault {
        override val id = "v1"
        override fun list(parent: String): List<VaultItem> = items.filter { it.parent == parent }
        override fun versions(file: String): List<VaultVersion> = emptyList()
        override fun open(file: String, number: Long, manifest: ByteArray, path: String): PlainFile = error("unused")
    }

    private val docs = VaultItem("d1", folder = true, parent = "", live = true, latest = 0, size = null, name = "Documents")
    private val tax = VaultItem("d2", folder = true, parent = "d1", live = true, latest = 0, size = null, name = "Tax 2026")
    private val liveRoot = VaultItem("f1", folder = false, parent = "", live = true, latest = 1, size = 10, name = "README.md")
    private val liveNested = VaultItem("f2", folder = false, parent = "d2", live = true, latest = 2, size = 42, name = "tax-return.pdf")
    private val unreadableLive = VaultItem("f3", folder = false, parent = "d1", live = true, latest = 1, size = 5, name = null)
    private val trashedFile = VaultItem("f4", folder = false, parent = "d1", live = false, latest = 1, size = 9, name = "old-tax.txt")
    private val trashedFolder = VaultItem("d3", folder = true, parent = "d1", live = false, latest = 0, size = null, name = "Archive")
    private val insideTrashedDir = VaultItem("d4", folder = true, parent = "d3", live = true, latest = 0, size = null, name = "Sub")
    private val insideTrashedFile = VaultItem("f5", folder = false, parent = "d4", live = true, latest = 1, size = 7, name = "tax-archive.txt")

    private val vault = TreeVault(docs, tax, liveRoot, liveNested, unreadableLive, trashedFile, trashedFolder, insideTrashedDir, insideTrashedFile)

    @Test
    fun trashCollectsTopLevelTrashedItemsWithOriginalTrailAndDoesNotFlattenInsideTrashedFolders() {
        val hits = vaultTrash(vault, "unreadable")
        assertEquals(setOf("f4", "d3"), hits.map { it.item.id }.toSet())
        for (hit in hits) {
            assertEquals(listOf(VaultTrail("d1", "Documents")), hit.trail)
        }
        assertFalse("children inside a trashed folder stay inside it", hits.any { it.item.id == "f5" || it.item.id == "d4" })
    }

    @Test
    fun trashFolderPathChecksRootInTrashAndNestedChildren() {
        assertTrue(vaultTrashFolderExists(vault, emptyList(), "unreadable"))
        assertTrue(vaultTrashFolderExists(vault, listOf("d3"), "unreadable"))
        assertTrue(vaultTrashFolderExists(vault, listOf("d3", "d4"), "unreadable"))
        assertFalse("live folder is not a trash root", vaultTrashFolderExists(vault, listOf("d1"), "unreadable"))
        assertFalse("missing nested folder", vaultTrashFolderExists(vault, listOf("d3", "missing"), "unreadable"))
        assertFalse("file is not a folder", vaultTrashFolderExists(vault, listOf("f4"), "unreadable"))
    }

    @Test
    fun searchMatchesLiveNamesCaseInsensitivelyWithTrailsAndSkipsTrashedAndUnreadable() {
        val hits = searchVault(vault, "  TAX ", "unreadable")
        assertEquals(listOf("d2", "f2"), hits.map { it.item.id })
        assertEquals(listOf(VaultTrail("d1", "Documents")), hits[0].trail)
        assertEquals(listOf(VaultTrail("d1", "Documents"), VaultTrail("d2", "Tax 2026")), hits[1].trail)
        assertEquals(emptyList<VaultHit>(), searchVault(vault, "   ", "unreadable"))
        assertEquals(emptyList<VaultHit>(), searchVault(vault, "unreadable", "unreadable"))
    }

    @Test
    fun searchCapsResultsAndHandlesCyclesSafely() {
        val loopA = VaultItem("a", folder = true, parent = "", live = true, latest = 0, size = null, name = "match-a")
        val loopB = VaultItem("b", folder = true, parent = "a", live = true, latest = 0, size = null, name = "match-b")
        val cycleBack = VaultItem("a", folder = true, parent = "b", live = true, latest = 0, size = null, name = "match-a")
        val cyclic = TreeVault(loopA, loopB, cycleBack)
        assertEquals(listOf("a", "b"), searchVault(cyclic, "match", "unreadable").map { it.item.id })
        assertEquals(listOf("a"), searchVault(cyclic, "match", "unreadable", limit = 1).map { it.item.id })
    }

    @Test
    fun searchKeepsBestOrderedLimitAndHonorsItemBudget() {
        val many = (1..10).map { i ->
            VaultItem("f$i", folder = false, parent = "", live = true, latest = 1, size = 1, name = "item-%02d.txt".format(11 - i))
        }.toTypedArray()
        val big = TreeVault(*many)
        assertEquals(listOf("item-01.txt", "item-02.txt", "item-03.txt"), searchVault(big, "item", "unreadable", limit = 3).map { it.name })
        assertEquals(listOf("item-08.txt", "item-09.txt", "item-10.txt"), searchVault(big, "item", "unreadable", limit = 10, maxItems = 3).map { it.name })
    }
}
