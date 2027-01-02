package org.kysecurity.drive

import org.kysecurity.drive.core.VaultItem
import java.util.PriorityQueue

/** One ancestor folder on the path from the top of an encrypted workspace. */
internal data class VaultTrail(val id: String, val name: String)

/** An item found by walking a confirmed encrypted workspace, with its ancestor [trail]. */
internal data class VaultHit(val item: VaultItem, val name: String, val trail: List<VaultTrail>)

/** Maximum folder nesting walked in an encrypted workspace. */
private const val MAX_DEPTH = 64

/** Maximum folders visited in one walk so a malformed tree cannot loop or stall. */
private const val MAX_FOLDERS = 10_000

/** Maximum total items inspected in one walk so an oversized workspace bounds CPU and memory. */
internal const val MAX_WALK_ITEMS = 50_000

/** Maximum search results returned from one encrypted workspace. */
internal const val MAX_SEARCH_RESULTS = 200

private val hitOrder: Comparator<VaultHit> = compareBy<VaultHit> { if (it.item.folder) 0 else 1 }
    .thenBy(String.CASE_INSENSITIVE_ORDER) { it.name }
    .thenBy(String.CASE_INSENSITIVE_ORDER) { it.trail.joinToString("/") { t -> t.name } }
    .thenBy { it.item.id }

/**
 * Top-level trashed items across all live folders of [vault], each with the live folder [VaultHit.trail]
 * it was trashed from. Children inside a trashed folder are not flattened here; opening the trashed folder
 * lists them.
 */
internal fun vaultTrash(vault: CheckedVault, unreadable: String, maxItems: Int = MAX_WALK_ITEMS): List<VaultHit> {
    val hits = mutableListOf<VaultHit>()
    walkLive(vault, unreadable, maxItems) { child, trail ->
        if (!child.live) hits += VaultHit(child, child.name ?: unreadable, trail)
    }
    return hits
}

/**
 * Whether [folderPath] (the non-empty folder IDs opened below Trash, outermost first) still exists in [vault]:
 * the first must be a trashed folder reachable from live folders, and each deeper step must be a folder inside
 * the previous one.
 */
internal fun vaultTrashFolderExists(vault: CheckedVault, folderPath: List<String>, unreadable: String): Boolean {
    if (folderPath.isEmpty()) return true
    val root = folderPath.first()
    if (vaultTrash(vault, unreadable).none { it.item.id == root && it.item.folder }) return false
    return folderPath.zipWithNext().all { (up, at) -> vault.list(up).any { it.id == at && it.folder } }
}

/**
 * Searches live items of [vault] on this phone by case-insensitive substring match against [query].
 * Sends nothing over the network. Items whose names cannot be read are skipped. Keeps at most [limit]
 * best-ordered hits in memory (folders before files, then by name, path and ID), walking at most [maxItems] items.
 */
internal fun searchVault(
    vault: CheckedVault,
    query: String,
    unreadable: String,
    limit: Int = MAX_SEARCH_RESULTS,
    maxItems: Int = MAX_WALK_ITEMS,
): List<VaultHit> {
    val needle = query.trim()
    if (needle.isEmpty() || limit <= 0) return emptyList()
    // Max-heap by hitOrder so the worst kept hit sits at the head and memory stays O(limit).
    val best = PriorityQueue(limit + 1, hitOrder.reversed())
    walkLive(vault, unreadable, maxItems) { child, trail ->
        if (child.live && child.name != null && child.name.contains(needle, ignoreCase = true)) {
            val hit = VaultHit(child, child.name, trail)
            if (best.size < limit) {
                best.add(hit)
            } else if (hitOrder.compare(hit, best.peek()) < 0) {
                best.poll()
                best.add(hit)
            }
        }
    }
    return best.sortedWith(hitOrder)
}

/** Breadth-first walk over live folders starting from the root, passing at most [maxItems] distinct items to [visit]. */
private fun walkLive(vault: CheckedVault, unreadable: String, maxItems: Int, visit: (VaultItem, List<VaultTrail>) -> Unit) {
    if (maxItems <= 0) return
    val queue = ArrayDeque<Pair<String, List<VaultTrail>>>()
    val visitedFolders = HashSet<String>()
    val seenItems = HashSet<String>()
    var processed = 0
    visitedFolders.add("")
    queue.addLast("" to emptyList())
    while (queue.isNotEmpty() && processed < maxItems) {
        val (folder, trail) = queue.removeFirst()
        for (child in vault.list(folder)) {
            if (!seenItems.add(child.id)) continue
            if (++processed > maxItems) return
            visit(child, trail)
            if (child.live && child.folder && trail.size < MAX_DEPTH && visitedFolders.size < MAX_FOLDERS && visitedFolders.add(child.id)) {
                queue.addLast(child.id to (trail + VaultTrail(child.id, child.name ?: unreadable)))
            }
        }
    }
}
