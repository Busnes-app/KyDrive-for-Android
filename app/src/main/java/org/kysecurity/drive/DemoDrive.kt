package org.kysecurity.drive

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate
import org.kysecurity.drive.core.Drive
import org.kysecurity.drive.core.FileItem
import org.kysecurity.drive.core.Folder
import org.kysecurity.drive.core.Item
import org.kysecurity.drive.core.Listing
import org.kysecurity.drive.core.MemoryMarks
import org.kysecurity.drive.core.PlainWorkspace
import org.kysecurity.drive.core.ReviewExchangeResult
import org.kysecurity.drive.core.SharedItem
import org.kysecurity.drive.core.Workspace
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger

/** Common operations `MainActivity` performs on either a live server [Drive] or in-memory [DemoDrive]. */
interface DriveBackend {
    fun workspaces(): List<Workspace>
    fun personal(): Workspace
    fun requireReadable()
    fun plain(id: String): PlainWorkspace
    fun list(workspace: PlainWorkspace, parent: String, trashed: Boolean = false): Listing
    fun children(workspace: PlainWorkspace, folder: String): Listing
    fun sharedWithMe(): List<SharedItem>
    fun file(workspace: PlainWorkspace, id: String): FileItem
    fun addFolder(workspace: PlainWorkspace, parent: String, name: String): Folder
    fun renameFile(workspace: PlainWorkspace, f: FileItem, name: String): FileItem
    fun renameFolder(workspace: PlainWorkspace, f: Folder, name: String): Folder
    fun trash(workspace: PlainWorkspace, item: Item, trashed: Boolean)
}

class RealDriveBackend(private val drive: Drive) : DriveBackend {
    override fun workspaces() = drive.workspaces()
    override fun personal() = drive.personal()
    override fun requireReadable() = drive.requireReadable()
    override fun plain(id: String) = drive.plain(id)
    override fun list(workspace: PlainWorkspace, parent: String, trashed: Boolean) = drive.list(workspace, parent, trashed)
    override fun children(workspace: PlainWorkspace, folder: String) = drive.children(workspace, folder)
    override fun sharedWithMe() = drive.sharedWithMe()
    override fun file(workspace: PlainWorkspace, id: String) = drive.file(workspace, id)
    override fun addFolder(workspace: PlainWorkspace, parent: String, name: String) = drive.addFolder(workspace, parent, name)
    override fun renameFile(workspace: PlainWorkspace, f: FileItem, name: String) = drive.renameFile(workspace, f, name)
    override fun renameFolder(workspace: PlainWorkspace, f: Folder, name: String) = drive.renameFolder(workspace, f, name)
    override fun trash(workspace: PlainWorkspace, item: Item, trashed: Boolean) = drive.trash(workspace, item, trashed)
}

/**
 * Offline, in-memory sample drive for "Try demo". Makes zero network calls and writes nothing to
 * disk, Keystore, or preferences. Every screen (My files, nested folders, Trash, Shared workspaces,
 * directly shared items, file actions, Settings) is reachable and interactive in memory.
 */
class DemoDrive(brandName: String = BuildConfig.BRAND_NAME) : DriveBackend {
    private data class FolderEntry(val folder: Folder, val trashed: Boolean = false)
    private data class FileEntry(val file: FileItem, val content: String, val trashed: Boolean = false)

    private val lock = Any()
    private val nextId = AtomicInteger(100)

    private val personalWs = Workspace(id = "demo-ws-personal", name = "My files", kind = "personal", role = "manager", head = 1)
    private val teamWs = Workspace(id = "demo-ws-team", name = "Team", kind = "shared", role = "editor", head = 1)
    private val financeWs = Workspace(id = "demo-ws-finance", name = "Finance", kind = "shared", role = "reader", head = 1)

    private val folders = mutableListOf(
        FolderEntry(Folder("demo-dir-projects", personalWs.id, "", "Projects")),
        FolderEntry(Folder("demo-dir-photos", personalWs.id, "", "Photos")),
        FolderEntry(Folder("demo-dir-finance", financeWs.id, "", "Finance")),
    )

    private val files = mutableListOf(
        FileEntry(
            FileItem("demo-f-budget", personalWs.id, "", "Budget 2026.xlsx", 1, 24_576, "demo-digest-1", "2026-12-04T09:00:00Z"),
            "Sample 2026 quarterly budget summary (offline demo).",
        ),
        FileEntry(
            FileItem("demo-f-notes", personalWs.id, "", "Notes.txt", 1, 512, "demo-digest-2", "2026-12-04T10:15:00Z"),
            "Offline demo notes for $brandName.\nNothing entered in demo mode is uploaded or saved to disk.",
        ),
        FileEntry(
            FileItem("demo-f-welcome", personalWs.id, "", "Welcome to $brandName.md", 1, 1024, "demo-digest-3", "2026-12-04T11:30:00Z"),
            "# Welcome to $brandName\n\nExplore My files, nested folders, Trash, Shared workspaces, and Settings offline.",
        ),
        FileEntry(
            FileItem("demo-f-roadmap", personalWs.id, "demo-dir-projects", "Roadmap.md", 1, 3_200, "demo-digest-4", "2026-12-03T16:40:00Z"),
            "# Q4 Roadmap\n\n- Offline demo mode\n- Review-code pairing\n- Dual-flavour screen gallery",
        ),
        FileEntry(
            FileItem("demo-f-checklist", personalWs.id, "demo-dir-projects", "Release checklist.txt", 1, 890, "demo-digest-5", "2026-12-02T14:20:00Z"),
            "1. Verify dark and light themes\n2. Verify phone and tablet layouts\n3. Run automated tests",
        ),
        FileEntry(
            FileItem("demo-f-photo-note", personalWs.id, "demo-dir-photos", "Whiteboard notes.txt", 1, 640, "demo-digest-6", "2026-12-01T12:00:00Z"),
            "Sample photo-folder item in offline demo mode.",
        ),
        FileEntry(
            FileItem("demo-f-old", personalWs.id, "", "Old draft.docx", 1, 12_800, "demo-digest-7", "2026-11-28T08:00:00Z"),
            "Trashed draft available to restore in demo mode.",
            trashed = true,
        ),
        FileEntry(
            FileItem("demo-f-shared-plan", teamWs.id, "", "Shared plan.pdf", 1, 184_320, "demo-digest-8", "2026-12-03T11:00:00Z"),
            "Shared team launch plan (offline demo).",
        ),
        FileEntry(
            FileItem("demo-f-meeting", teamWs.id, "", "Meeting notes.md", 1, 2_048, "demo-digest-9", "2026-12-04T08:30:00Z"),
            "Weekly sync agenda and follow-ups (offline demo).",
        ),
        FileEntry(
            FileItem("demo-f-q4", financeWs.id, "demo-dir-finance", "Q4 summary.xlsx", 1, 41_984, "demo-digest-10", "2026-12-02T17:45:00Z"),
            "Read-only shared Q4 financial summary (offline demo).",
        ),
        FileEntry(
            FileItem("demo-f-handbook", financeWs.id, "", "Handbook.pdf", 1, 96_256, "demo-digest-11", "2026-11-20T09:00:00Z"),
            "Team handbook shared directly with you (offline demo).",
        ),
    )

    override fun workspaces(): List<Workspace> = listOf(personalWs, teamWs)

    override fun personal(): Workspace = personalWs

    /** Nothing in the demo is encrypted, and nothing leaves the phone. */
    override fun requireReadable() = Unit

    override fun plain(id: String) = PlainWorkspace.of(id, MemoryMarks())

    override fun list(workspace: PlainWorkspace, parent: String, trashed: Boolean): Listing = synchronized(lock) {
        if (trashed) {
            Listing(
                folders = folders.filter { it.folder.workspace == workspace.id && it.trashed }.map { it.folder },
                files = files.filter { it.file.workspace == workspace.id && it.trashed }.map { it.file },
            )
        } else {
            Listing(
                folders = folders.filter { it.folder.workspace == workspace.id && !it.trashed && it.folder.parent == parent }.map { it.folder },
                files = files.filter { it.file.workspace == workspace.id && !it.trashed && it.file.parent == parent }.map { it.file },
            )
        }
    }

    override fun children(workspace: PlainWorkspace, folder: String): Listing = synchronized(lock) {
        Listing(
            folders = folders.filter { !it.trashed && it.folder.parent == folder }.map { it.folder },
            files = files.filter { !it.trashed && it.file.parent == folder }.map { it.file },
        )
    }

    override fun sharedWithMe(): List<SharedItem> = listOf(
        SharedItem("folder", "demo-dir-finance", financeWs.id, financeWs.name, "Finance", "reader"),
        SharedItem("file", "demo-f-handbook", financeWs.id, financeWs.name, "Handbook.pdf", "reader"),
    )

    override fun file(workspace: PlainWorkspace, id: String): FileItem = synchronized(lock) {
        files.first { it.file.id == id }.file
    }

    fun previewText(id: String): String = synchronized(lock) {
        files.firstOrNull { it.file.id == id }?.content ?: "Offline demo preview."
    }

    override fun addFolder(workspace: PlainWorkspace, parent: String, name: String): Folder = synchronized(lock) {
        val created = Folder("demo-dir-${nextId.incrementAndGet()}", workspace.id, parent, name)
        folders += FolderEntry(created)
        created
    }

    fun addDemoFile(workspace: String, parent: String, name: String, size: Long): FileItem = synchronized(lock) {
        val id = "demo-f-${nextId.incrementAndGet()}"
        val created = FileItem(id, workspace, parent, name, 1, size, "demo-$id", Instant.now().toString())
        files += FileEntry(created, "Uploaded in offline demo mode (not persisted).")
        created
    }

    override fun renameFile(workspace: PlainWorkspace, f: FileItem, name: String): FileItem = synchronized(lock) {
        val idx = files.indexOfFirst { it.file.id == f.id }
        val updated = f.copy(name = name, revision = f.revision + 1)
        if (idx >= 0) files[idx] = files[idx].copy(file = updated)
        updated
    }

    override fun renameFolder(workspace: PlainWorkspace, f: Folder, name: String): Folder = synchronized(lock) {
        val idx = folders.indexOfFirst { it.folder.id == f.id }
        val updated = f.copy(name = name)
        if (idx >= 0) folders[idx] = folders[idx].copy(folder = updated)
        updated
    }

    override fun trash(workspace: PlainWorkspace, item: Item, trashed: Boolean) {
        synchronized(lock) {
            when (item) {
                is FileItem -> {
                    val idx = files.indexOfFirst { it.file.id == item.id }
                    if (idx >= 0) files[idx] = files[idx].copy(trashed = trashed)
                }
                is Folder -> {
                    val idx = folders.indexOfFirst { it.folder.id == item.id }
                    if (idx >= 0) folders[idx] = folders[idx].copy(trashed = trashed)
                }
            }
        }
    }
}

/**
 * Process-scoped offline demo state. Never persisted to disk or Keystore, never entered while a
 * real linked session exists, and always exited on wipe or before confirming a real link.
 */
object DemoMode {
    const val DEMO_ACCOUNT = "demo@example.invalid"

    @Volatile
    private var current: DemoDrive? = null

    val active: Boolean get() = current != null

    fun canActivate(hasSession: Boolean): Boolean = !hasSession

    fun enter(context: Context): Boolean {
        if (!canActivate(SessionStore(context).load() != null)) return false
        if (current == null) current = DemoDrive(BuildConfig.BRAND_NAME)
        return true
    }

    fun backend(): DemoDrive? = current

    fun exit() {
        current = null
    }
}

/**
 * Process-scoped observable state for an in-flight review-code exchange so an Activity recreated
 * mid-request immediately re-enables buttons and receives the success or error outcome.
 */
object ReviewExchangeState {
    private val _inFlight = MutableStateFlow(false)
    val inFlight: StateFlow<Boolean> = _inFlight.asStateFlow()

    private val _pendingOutcome = MutableStateFlow<ReviewExchangeResult?>(null)
    val pendingOutcome: StateFlow<ReviewExchangeResult?> = _pendingOutcome.asStateFlow()

    fun tryBegin(): Boolean = _inFlight.compareAndSet(false, true)

    fun finish(outcome: ReviewExchangeResult?) {
        if (outcome != null) _pendingOutcome.value = outcome
        _inFlight.value = false
    }

    fun takeOutcome(): ReviewExchangeResult? = _pendingOutcome.getAndUpdate { null }

    fun reset() {
        _pendingOutcome.value = null
        _inFlight.value = false
    }
}
