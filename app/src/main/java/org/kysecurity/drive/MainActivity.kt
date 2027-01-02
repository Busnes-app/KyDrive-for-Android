package org.kysecurity.drive

import android.app.Dialog
import android.content.ActivityNotFoundException
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.text.format.Formatter
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.withResumed
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.navigation.NavigationBarView
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.snackbar.Snackbar
import com.journeyapps.barcodescanner.ScanContract
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.drive.core.ApiError
import org.kysecurity.drive.core.Drive
import org.kysecurity.drive.core.DamagedMarks
import org.kysecurity.drive.core.Encrypted
import org.kysecurity.drive.core.FileItem
import org.kysecurity.drive.core.Folder
import org.kysecurity.drive.core.Item
import org.kysecurity.drive.core.LinkUri
import org.kysecurity.drive.core.ManualLinkRejection
import org.kysecurity.drive.core.ManualLinkRoute
import org.kysecurity.drive.core.ManualLinkRouter
import org.kysecurity.drive.core.MemoryPins
import org.kysecurity.drive.core.ReviewExchangeResult
import org.kysecurity.drive.core.ReviewFailure
import org.kysecurity.drive.core.ReviewPairing
import org.kysecurity.drive.core.SharedItem
import org.kysecurity.drive.core.SignInFailed
import org.kysecurity.drive.core.SignInProblem
import org.kysecurity.drive.core.TlsPin
import org.kysecurity.drive.core.VaultVersion
import org.kysecurity.drive.core.Verdict
import org.kysecurity.drive.core.isPinMismatch
import org.kysecurity.drive.core.onThisPhone
import org.kysecurity.drive.core.saveTo
import org.kysecurity.drive.core.saveVaultFile
import org.kysecurity.drive.core.Workspace
import org.kysecurity.drive.core.vaultAccount
import org.kysecurity.drive.lock.Lock
import java.io.IOException

class MainActivity : SecureActivity() {
    private lateinit var store: SessionStore
    private var session: Session? = null
    private var demoActive = false
    /** Why access is paused, or null. A paused phone keeps its link and tries again on every load. */
    private var paused: Verdict? = null
    private var linking = false
    /** Why the place on screen shows no files although the server answered: [Encrypted], [DamagedMarks] or null. */
    private var blocked: Exception? = null
    /** What stands in place of the files of an encrypted workspace, or null. */
    private var panel: VaultScreen.Panel? = null
        set(value) {
            if (value !== field) asking?.dismiss()
            field = value
        }

    /** The second question about [panel]. It goes when the panel does: the answer would be to something else. */
    private var asking: Dialog? = null
    /** Whether the place on screen was listed, so that no rows means an empty folder. */
    private var listed = false
    /** The last check's result while it is good. */
    private var kept: KeptScreen? = null
    /** The vault the person agreed to use in place of the one this phone knows. */
    private var instead: String? = null
    private var noted: Say? = null
    private var opening: Dialog? = null
    /** A session-scoped dialog (search or versions); dismissed on pause, destroy, or session change. */
    private var modal: Dialog? = null
    private var versionsJob: Job? = null

    private fun showModal(dialog: Dialog) {
        modal?.dismiss()
        modal = null
        if (isFinishing || isDestroyed || !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) || Lock.app.isLocked()) return
        modal = dialog
        dialog.setOnDismissListener { if (modal === dialog) modal = null }
        dialog.show()
    }

    private fun canActOnSession(token: String): Boolean =
        session?.token == token && paused == null && !Lock.app.isLocked() && lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) && !isFinishing && !isDestroyed

    /**
     * A folder on screen. [workspace] is null for the Shared root; [direct] lists through the
     * folder-children route, for a folder shared with the user outside their workspaces. A [sealed]
     * one is in the account's encrypted workspace, which this app only reads.
     */
    private data class Place(
        val title: String,
        val workspace: Workspace?,
        val folder: String = "",
        val direct: Boolean = false,
        val role: String = workspace?.role.orEmpty(),
        val trash: Boolean = false,
        val sealed: Boolean = false,
        val query: String? = null,
    ) {
        val writable get() = role == "editor" || role == "manager"
    }

    // One back stack per tab; the Files root is resolved (and the personal workspace created)
    // on first load.
    private val stacks = mutableMapOf<Int, MutableList<Place>>()
    private var tab = R.id.nav_files
    private val stack get() = stacks.getOrPut(tab) { mutableListOf() }
    private var loadJob: Job? = null
    private lateinit var adapter: RowAdapter
    private var saving: ((Uri) -> Unit)? = null

    // Registered before STARTED. A null result is a cancelled scan or picker.
    private val scanner = registerForActivityResult(ScanContract()) { result -> result.contents?.let(::scanned) }
    private val picker = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris -> upload(uris) }
    private val saver = registerForActivityResult(SaveAs()) { uri ->
        val save = saving ?: return@registerForActivityResult
        saving = null
        if (uri != null) save(uri)
    }

    private val back = object : OnBackPressedCallback(false) {
        override fun handleOnBackPressed() = up()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        store = SessionStore(this)
        onBackPressedDispatcher.addCallback(this, back)
        for (id in listOf(R.id.settings, R.id.open_settings)) {
            findViewById<View>(id).setOnClickListener { startActivity(Intent(this, SettingsActivity::class.java)) }
        }
        findViewById<View>(R.id.signin_account).setOnClickListener { signIn() }
        findViewById<View>(R.id.enter_code).setOnClickListener { showEnterCodeDialog() }
        findViewById<View>(R.id.scan).setOnClickListener { scanner.launch(SecureCaptureActivity.options()) }
        findViewById<View>(R.id.scan_secondary).setOnClickListener { scanner.launch(SecureCaptureActivity.options()) }
        findViewById<View>(R.id.retry).setOnClickListener { load() }
        findViewById<View>(R.id.open_browser).setOnClickListener { session?.let { s -> browse(s.origin) } }
        findViewById<View>(R.id.panel_yes).setOnClickListener { panel?.yes?.let(::choose) }
        findViewById<View>(R.id.panel_no).setOnClickListener { panel?.no?.let(::choose) }
        findViewById<View>(R.id.try_demo).setOnClickListener { startDemoMode() }
        findViewById<View>(R.id.up).setOnClickListener { up() }
        findViewById<View>(R.id.search).setOnClickListener { search() }
        findViewById<View>(R.id.more).setOnClickListener { more() }
        findViewById<View>(R.id.add).setOnClickListener { add() }
        bindLegalFooter(findViewById(R.id.legal_footer))
        adapter = RowAdapter(::open, ::actions)
        findViewById<RecyclerView>(R.id.list).apply {
            layoutManager = LinearLayoutManager(this@MainActivity)
            adapter = this@MainActivity.adapter
        }
        // The emulator has no camera: screenshot builds take the scanned text as an extra and
        // go through the same parse and confirmation. Compiled out of every other build.
        if (BuildConfig.ALLOW_SCREENSHOTS && savedInstanceState == null) intent.getStringExtra("screenshot_link")?.let(::scanned)
        findViewById<NavigationBarView>(R.id.nav).setOnItemSelectedListener {
            tab = it.itemId
            moved()
            true
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { ReviewExchangeState.inFlight.collect { render() } }
                launch { HostedSignIn.working.drop(1).collect { if (it) render() else refresh() } }
                launch {
                    HostedSignIn.outcome.collect { outcome ->
                        if (outcome != null && !isFinishing && !isDestroyed) HostedSignIn.take()?.let { signInOutcome(it) }
                    }
                }
                launch {
                    ReviewExchangeState.pendingOutcome.collect { outcome ->
                        if (outcome != null && !isFinishing && !isDestroyed) {
                            ReviewExchangeState.takeOutcome()?.let(::deliverReviewOutcome)
                        }
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        placeRail()
        Work.changed = { load() }
        if (linking) return
        // A sign-in that is being finished may have stored its session but not its keys yet.
        if (HostedSignIn.working.value) render() else refresh()
    }

    /** Shows the link this phone holds now. */
    private fun refresh() {
        val loaded = store.load()
        val nowDemo = loaded == null && DemoMode.active
        // The token names the link; what else changes in the session leaves the screen as it is.
        if (loaded?.token != session?.token || nowDemo != demoActive) setSession(loaded, nowDemo) else session = loaded
        // Before anything is drawn, and without waiting for the next request to fail.
        if (paused == null) paused = timeUp()
        render()
        load()
    }

    /** The pause this phone's own clock calls for, whatever the server says or while it says nothing. */
    private fun timeUp(): Verdict? = when {
        session == null -> null
        session?.signInOver(phoneTime(this)) == true -> Verdict.SIGN_IN
        outageClock(this).overdue() -> Verdict.OUTAGE
        else -> null
    }

    override fun onPause() {
        super.onPause()
        Work.changed = null
        versionsJob?.cancel()
        versionsJob = null
        modal?.dismiss()
        modal = null
    }

    override fun onDestroy() {
        super.onDestroy()
        versionsJob?.cancel()
        versionsJob = null
        opening?.dismiss() // its download ends with this screen
        modal?.dismiss()
        modal = null
    }

    // ---- browsing ----

    private var keyAsked = false

    /** A load the server answered: its [place], and the [rows] or why there are none. */
    private class Loaded(val place: Place?, val rows: List<Row>, val blocked: Exception?, val paused: Verdict? = null, val session: Session? = null, val panel: VaultScreen.Panel? = null, val kept: KeptScreen? = null, val note: Say? = null)

    /**
     * A signed-in link has only encrypted files. The server is asked about the sign-in every time; the workspace
     * is checked anew unless [was] is still good. [path] holds the folders on screen, the top one first.
     */
    private fun signedIn(s: Session, forTab: Int, path: List<Place>, was: KeptScreen?, accepted: List<String>, instead: String?): Loaded {
        val asked = phoneTime(this)
        s.api(this).vaultAccount()
        val holds = store.signInConfirmed(s.token, asked)
        val now = store.load()?.takeIf { it.token == s.token }
        if (!holds || store.identity(s) == null) return Loaded(null, emptyList(), null, Verdict.SIGN_IN, now)
        val top = Place(getString(if (forTab == R.id.nav_files) R.string.my_files else R.string.nav_shared), null, sealed = true)
        if (forTab != R.id.nav_files) return Loaded(top, emptyList(), null, session = now, panel = sharedInBrowser)
        val kept = was?.takeIf { it.good(asked) && Vaults.stands(this, it.screen) } ?: KeptScreen(Vaults.personal(this, s, accepted, instead), asked)
        return sealedPlace(top, path, kept, now)
    }

    /** What [kept] shows at the end of [path]. */
    private fun sealedPlace(top: Place, path: List<Place>, kept: KeptScreen, now: Session?): Loaded = when (val screen = kept.screen) {
        is VaultScreen.Panel -> Loaded(top, emptyList(), null, session = now, panel = screen, kept = kept)
        is VaultScreen.Files -> {
            val vault = screen.vault
            val unreadable = getString(R.string.vault_name_unreadable)
            val current = path.lastOrNull()
            when {
                current?.query != null -> {
                    val hits = searchVault(vault, current.query, unreadable)
                    val rows = hits.map { Row.Sealed(it.item, it.name, vault, it.trail.joinToString(" / ") { t -> t.name }, it.trail) }
                    Loaded(top, rows, null, session = now, panel = null, kept = kept, note = screen.note)
                }
                current?.trash == true && current.folder.isEmpty() -> {
                    val hits = vaultTrash(vault, unreadable)
                    val rows = Row.sorted(hits.map { Row.Sealed(it.item, it.name, vault, it.trail.joinToString(" / ") { t -> t.name }, it.trail) })
                    Loaded(top, rows, null, session = now, panel = null, kept = kept, note = screen.note)
                }
                current?.trash == true -> {
                    val trashFolders = path.filter { it.trash && it.folder.isNotEmpty() }.map { it.folder }
                    val there = vaultTrashFolderExists(vault, trashFolders, unreadable)
                    val rows = if (there) vault.list(current.folder) else emptyList()
                    Loaded(
                        top, Row.sorted(rows.map { Row.Sealed(it, it.name ?: unreadable, vault) }), null,
                        session = now, panel = if (there) null else folderGone, kept = kept, note = screen.note,
                    )
                }
                else -> {
                    val there = path.zipWithNext().all { (up, at) -> vault.list(up.folder).any { it.id == at.folder && it.folder && it.live } }
                    val rows = if (there) vault.list(current?.folder.orEmpty()).filter { it.live } else emptyList()
                    Loaded(
                        top, Row.sorted(rows.map { Row.Sealed(it, it.name ?: unreadable, vault) }), null,
                        session = now, panel = if (there) null else folderGone, kept = kept, note = screen.note,
                    )
                }
            }
        }
    }

    private fun backend(s: Session?, demo: Boolean): DriveBackend =
        if (demo) DemoMode.backend() ?: throw IOException("demo ended") else RealDriveBackend(checkNotNull(s).drive(this))

    /**
     * Shows the place on screen. For an encrypted workspace, [again] checks it even if the last result is still
     * good, [first] does what the person just decided, and [accepted] are the restored copies they agreed to.
     */
    private fun load(again: Boolean = false, accepted: List<String> = emptyList(), first: (() -> Unit)? = null) {
        val s = session
        val demo = demoActive
        if (s == null && !demo) return
        val place = stack.lastOrNull()
        val forTab = tab
        val path = stack.toList()
        val was = kept.takeUnless { again }
        val other = instead
        loadJob?.cancel()
        setLoading(true)
        loadJob = lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    // The screenshot server has no hosted sign-in: made-up results of a check, drawn as real ones are.
                    if (BuildConfig.ALLOW_SCREENSHOTS) intent.getStringExtra("screenshot_vault")?.let {
                        return@runCatching sealedPlace(Place(getString(R.string.my_files), null, sealed = true), path, KeptScreen(sampleVaultScreen(it), phoneTime(this@MainActivity)), s)
                    }
                    if (s != null && s.signedIn) {
                        first?.invoke()
                        return@runCatching signedIn(s, forTab, path, was, accepted, other)
                    }
                    val d = backend(s, demo)
                    // A phone linked before pinning learns the server's identity key here, over its pinned leaf.
                    if (s != null && !demo && !keyAsked && s.pin?.identityKey == null) s.api(this@MainActivity).account().also { keyAsked = true }
                    var p = place
                    try {
                        val at = p ?: Place(getString(R.string.my_files), if (forTab == R.id.nav_files) d.personal() else null).also { p = it }
                        Loaded(at, fetch(d, at), null)
                    } catch (e: Encrypted) {
                        Loaded(p, emptyList(), e)
                    } catch (e: DamagedMarks) {
                        Loaded(p, emptyList(), e)
                    }
                }
            }
            setLoading(false)
            if (session != s || demoActive != demo || tab != forTab) return@launch
            result.onSuccess { loaded ->
                loaded.session?.let { session = it }
                outageClock(this@MainActivity).answered()
                paused = loaded.paused ?: timeUp() // the time may have run out while the server answered
                blocked = loaded.blocked
                if (place == null && loaded.place != null) stack += if (forTab == R.id.nav_files) loaded.place else loaded.place.copy(title = getString(R.string.nav_shared))
                panel = loaded.panel
                kept = loaded.kept
                listed = true
                adapter.rows = loaded.rows
                render()
                if (paused == null && loaded.note != null && loaded.note != noted) {
                    MaterialAlertDialogBuilder(this@MainActivity).setMessage(say(loaded.note)).setPositiveButton(R.string.ok, null).show()
                }
                noted = loaded.note
            }.onFailure {
                kept = null // it may be why
                if (s != null) failed(s, it, loading = true)
            }
        }
    }

    private fun say(s: Say): String = getString(s.id, *s.args.toTypedArray())

    /** Does what the person chose on a [panel]. */
    private fun choose(c: Choice) {
        val s = session ?: return
        when (c) {
            Choice.Retry -> answer()
            Choice.Recheck -> sure(R.string.vault_recheck_title, R.string.vault_recheck_body, R.string.vault_recheck) { answer { Vaults.recheck(applicationContext, s) } }
            Choice.SignIn -> signIn()
            Choice.Browser -> browse(s.origin)
            Choice.NotNow -> {
                panel = notOpened
                kept = KeptScreen(notOpened, phoneTime(this))
                render()
            }
            is Choice.OpenReduced -> answer { Vaults.confirmReduced(applicationContext, s, c.vault) }
            is Choice.OpenRestored -> answer(listOf(c.restart))
            is Choice.TrustKey -> answer { Vaults.acceptKey(applicationContext, s, c.change.user, c.change.now) }
            is Choice.Replace -> sure(R.string.vault_other_sure_title, R.string.vault_other_sure, R.string.vault_other_sure_use) {
                instead = c.vault
                answer()
            }
        }
    }

    private fun sure(title: Int, text: Int, yes: Int, then: () -> Unit) {
        val token = session?.token
        val about = panel
        asking?.dismiss()
        asking = MaterialAlertDialogBuilder(this).setTitle(title).setMessage(text).setNegativeButton(R.string.cancel, null)
            .setPositiveButton(yes) { _, _ -> if (session?.token == token && panel === about) then() }.show()
    }

    /** Takes the panel away and checks the workspace again. */
    private fun answer(accepted: List<String> = emptyList(), first: (() -> Unit)? = null) {
        clearPlace()
        kept = null
        render()
        load(again = true, accepted, first)
    }

    /** Nothing of the last place stays on screen. */
    private fun clearPlace() {
        blocked = null
        panel = null
        listed = false
        adapter.rows = emptyList()
    }

    private fun moved() {
        clearPlace()
        render()
        load()
    }

    private fun fetch(d: DriveBackend, p: Place): List<Row> {
        val seen = p.workspace ?: return Row.sorted(
            d.workspaces().also { d.requireReadable() }.filter { it.kind == "shared" }.map { Row.Space(it) } + d.sharedWithMe().map { Row.Direct(it) },
        )
        val ws = d.plain(seen.id)
        val listing = when {
            p.trash -> d.list(ws, "", trashed = true)
            p.direct -> d.children(ws, p.folder)
            else -> d.list(ws, p.folder)
        }
        return Row.sorted(listing.folders.map { Row.Dir(it) } + listing.files.map { Row.Doc(it) })
    }

    private fun open(row: Row) {
        val p = stack.lastOrNull() ?: return
        if (p.trash && !(row is Row.Sealed && row.item.folder)) return actions(row)
        when (row) {
            is Row.Space -> enter(Place(row.workspace.name, row.workspace))
            is Row.Dir -> enter(Place(row.folder.name, p.workspace, row.folder.id, p.direct, p.role))
            is Row.Doc -> view(row.file)
            is Row.Sealed -> if (row.item.folder) {
                if (p.query != null) {
                    val root = stack.firstOrNull() ?: Place(getString(R.string.my_files), null, sealed = true)
                    stack.clear()
                    stack += root
                    for (step in row.trail) stack += Place(step.name, null, step.id, sealed = true)
                    stack += Place(row.name, null, row.item.id, sealed = true)
                    moved()
                } else {
                    enter(Place(row.name, null, row.item.id, trash = p.trash, sealed = true))
                }
            } else {
                view(row, allowTrashed = p.trash)
            }
            is Row.Direct -> {
                val item = row.item
                val ws = Workspace(item.workspace, item.workspaceName, "shared", item.role, 0)
                if (item.kind == "folder") enter(Place(item.name, ws, item.id, direct = true)) else fileThen(item, ::view)
            }
        }
    }

    private fun enter(p: Place) {
        stack += p
        moved()
    }

    private fun up() {
        if (stack.size < 2) return
        stack.removeAt(stack.lastIndex)
        moved()
    }

    /** Opens [f] in another app, streamed from the server; nothing is written to disk. */
    private fun view(f: FileItem) {
        if (demoActive) {
            val preview = DemoMode.backend()?.previewText(f.id) ?: return
            MaterialAlertDialogBuilder(this)
                .setTitle(f.name)
                .setMessage(preview)
                .setPositiveButton(R.string.demo_preview_close, null)
                .show()
            return
        }
        val s = session ?: return
        hand(OpenProvider.uri(this, s, f), f.name)
    }

    /** Any app may offer to open it, as for every file on a phone; the grant reads this one file, and only through [OpenProvider]. */
    private fun hand(uri: Uri, name: String) {
        val intent = Intent(Intent.ACTION_VIEW).setDataAndType(uri, OpenProvider.mimeType(name)).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        try {
            startActivity(intent)
        } catch (_: ActivityNotFoundException) {
            OpenProvider.drop(uri)
            snack(getString(R.string.no_app))
        }
    }

    /**
     * Opens an encrypted file in another app, once all of it is here and checked. What is stored stays
     * encrypted. A cancelled one is no failure and changes nothing.
     */
    private fun view(row: Row.Sealed, version: VaultVersion? = null, allowTrashed: Boolean = false) {
        val s = session ?: return
        val size = version?.size ?: row.item.size ?: return snack(getString(R.string.vault_no_contents))
        val app = applicationContext
        val bar = LinearProgressIndicator(this).apply { isIndeterminate = false }
        var job: Job? = null
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle(getString(R.string.opening, row.name))
            .setMessage(Formatter.formatShortFileSize(this, size))
            .setView(LinearLayout(this).apply { setPadding(48, 16, 48, 0); addView(bar, LinearLayout.LayoutParams(-1, -2)) })
            .setNegativeButton(R.string.cancel) { d, _ -> d.cancel() }
            .setOnCancelListener { job?.cancel() }
            .create()
        dialog.setCanceledOnTouchOutside(false)
        dialog.show()
        opening = dialog
        job = lifecycleScope.launch {
            var file: OpenVaultFile? = null
            try {
                withContext(Dispatchers.IO) {
                    var last = 0
                    file = Vaults.open(app, s, row.vault, row.item, version?.number, allowTrashed) { now ->
                        ensureActive()
                        if (now > last) bar.post { bar.setProgressCompat(now, true) }
                        last = now
                    }
                }
                lifecycle.withResumed { }
                val opened = checkNotNull(file)
                withContext(Dispatchers.IO) { opened.allowed() } // the app may have been away for long
                // It may have been locked, or signed out, meanwhile.
                if (session?.token == s.token && paused == null && !Lock.app.isLocked()) {
                    file = null // the provider closes it from here on
                    hand(OpenProvider.uri(app, s, row.name, opened), row.name)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failed(s, e)
            } finally {
                file?.plain?.close()
                if (!isDestroyed) dialog.dismiss()
            }
        }
    }

    /** Lists the stored versions of an encrypted file so the person can open or save any verified version. */
    private fun showVersions(row: Row.Sealed, allowTrashed: Boolean) {
        val s = session ?: return
        if (!canActOnSession(s.token)) return
        val app = applicationContext
        versionsJob?.cancel()
        versionsJob = lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { Vaults.versions(app, s, row.vault, row.item, allowTrashed) }
            }
            if (!canActOnSession(s.token)) return@launch
            result.onSuccess { listed ->
                val versions = listed.versions
                if (versions.isEmpty()) return@onSuccess snack(getString(R.string.no_versions))
                val updated = row.copy(item = listed.item, vault = listed.vault)
                val labels = versions.map { v ->
                    val size = Formatter.formatShortFileSize(this@MainActivity, v.size)
                    if (v.number == listed.item.latest) getString(R.string.version_current, v.number, size)
                    else getString(R.string.version_item, v.number, size)
                }.toTypedArray()
                showModal(
                    MaterialAlertDialogBuilder(this@MainActivity)
                        .setTitle(getString(R.string.versions_of, row.name))
                        .setItems(labels) { _, i ->
                            if (!canActOnSession(s.token)) return@setItems
                            val chosen = versions[i]
                            showModal(
                                MaterialAlertDialogBuilder(this@MainActivity)
                                    .setTitle(getString(R.string.version_title, chosen.number))
                                    .setItems(arrayOf(getString(R.string.open), getString(R.string.save_to_device))) { _, action ->
                                        if (!canActOnSession(s.token)) return@setItems
                                        if (action == 0) view(updated, chosen, allowTrashed)
                                        else saveAs(row.name) { save(updated, it, chosen, allowTrashed) }
                                    }
                                    .create(),
                            )
                        }
                        .create(),
                )
            }.onFailure {
                if (it is CancellationException) throw it
                failed(s, it)
            }
        }
    }

    /** A directly shared file is listed without its revision and digest; fetch them first. */
    private fun fileThen(item: SharedItem, then: (FileItem) -> Unit) {
        if (demoActive) {
            DemoMode.backend()?.let { then(it.file(it.plain(item.workspace), item.id)) }
            return
        }
        val s = session ?: return
        lifecycleScope.launch {
            withContext(Dispatchers.IO) { runCatching { s.drive(this@MainActivity).let { it.file(it.plain(item.workspace), item.id) } } }
                .onSuccess(then).onFailure { failed(s, it) }
        }
    }

    private fun actions(row: Row) {
        val p = stack.lastOrNull() ?: return
        val choices = mutableListOf<Pair<Int, () -> Unit>>()
        val item: Item? = when (row) {
            is Row.Dir -> row.folder
            is Row.Doc -> row.file
            else -> null
        }
        if (p.trash) {
            if (row is Row.Sealed) {
                choices += R.string.open to { if (row.item.folder) open(row) else view(row, allowTrashed = true) }
                if (!row.item.folder && row.item.size != null) {
                    choices += R.string.save_to_device to { saveAs(row.name) { save(row, it, allowTrashed = true) } }
                    choices += R.string.versions to { showVersions(row, allowTrashed = true) }
                }
            } else if (p.writable && item != null) {
                choices += R.string.restore to { trash(item, false) }
            }
        } else {
            when (row) {
                is Row.Doc -> {
                    choices += R.string.open to { view(row.file) }
                    choices += R.string.save_to_device to { saveAs(row.file) }
                }
                is Row.Sealed -> {
                    choices += R.string.open to { if (row.item.folder) open(row) else view(row, allowTrashed = false) }
                    if (!row.item.folder && row.item.size != null) {
                        choices += R.string.save_to_device to { saveAs(row.name) { save(row, it) } }
                        choices += R.string.versions to { showVersions(row, allowTrashed = false) }
                    }
                }
                is Row.Direct -> {
                    choices += R.string.open to { open(row) }
                    if (row.item.kind == "file") choices += R.string.save_to_device to { fileThen(row.item, ::saveAs) }
                }
                else -> choices += R.string.open to { open(row) }
            }
            if (p.writable && item != null) {
                choices += R.string.rename to { rename(item) }
                choices += R.string.move_to_trash to { trash(item, true) }
            }
        }
        if (choices.isEmpty()) return
        MaterialAlertDialogBuilder(this)
            .setTitle(row.name)
            .setItems(choices.map { getString(it.first) }.toTypedArray()) { _, i -> choices[i].second() }
            .show()
    }

    private fun search() {
        val s = session ?: return
        if (!canActOnSession(s.token)) return
        val p = stack.lastOrNull() ?: return
        if (!p.sealed || p.trash || panel != null) return
        val field = privateText(this, p.query.orEmpty()).apply { hint = getString(R.string.search_hint) }
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle(R.string.search)
            .setView(LinearLayout(this).apply { setPadding(48, 16, 48, 0); addView(field, LinearLayout.LayoutParams(-1, -2)) })
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.search, null)
            .create()
        showModal(dialog)
        dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE)?.setOnClickListener {
            if (!canActOnSession(s.token)) {
                dialog.dismiss()
                return@setOnClickListener
            }
            val query = field.text.toString().trim()
            if (query.isEmpty()) return@setOnClickListener
            dialog.dismiss()
            val next = Place(getString(R.string.search_results, query), null, sealed = true, query = query)
            if (stack.lastOrNull()?.query != null) {
                stack[stack.lastIndex] = next
                moved()
            } else {
                enter(next)
            }
        }
    }

    private fun more() {
        val p = stack.lastOrNull() ?: return
        val choices = mutableListOf<Pair<Int, () -> Unit>>(R.string.refresh to { load(again = true) })
        if (p.workspace != null && !p.trash && !p.direct) {
            choices += R.string.trash to { enter(Place(getString(R.string.trash), p.workspace, trash = true)) }
        } else if (p.sealed && !p.trash && p.query == null && panel == null) {
            choices += R.string.trash to { enter(Place(getString(R.string.trash), null, sealed = true, trash = true)) }
        }
        MaterialAlertDialogBuilder(this)
            .setItems(choices.map { getString(it.first) }.toTypedArray()) { _, i -> choices[i].second() }
            .show()
    }

    private fun add() {
        MaterialAlertDialogBuilder(this)
            .setItems(arrayOf(getString(R.string.upload), getString(R.string.new_folder))) { _, i ->
                if (i == 0) picker.launch(arrayOf("*/*")) else newFolder()
            }
            .show()
    }

    /** Asks for a name the server will take; [done] runs off the main thread. */
    private fun askName(title: Int, value: String, done: (DriveBackend, String) -> Unit) {
        val s = session
        val demo = demoActive
        if (s == null && !demo) return
        val field = privateText(this, value)
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle(title)
            .setView(LinearLayout(this).apply { setPadding(48, 16, 48, 0); addView(field, LinearLayout.LayoutParams(-1, -2)) })
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.ok, null)
            .show()
        dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener {
            val name = field.text.toString().trim()
            if (!Drive.validName(name)) {
                field.error = getString(R.string.bad_name)
                return@setOnClickListener
            }
            dialog.dismiss()
            mutate(s) {
                done(backend(s, demo), name)
            }
        }
    }

    private fun newFolder() {
        val p = stack.lastOrNull() ?: return
        val ws = p.workspace ?: return
        askName(R.string.new_folder, "") { d, name -> d.addFolder(d.plain(ws.id), p.folder, name) }
    }

    private fun rename(item: Item) {
        askName(R.string.rename, item.name) { d, name ->
            val ws = d.plain(item.workspace)
            when (item) {
                is FileItem -> d.renameFile(ws, item, name)
                is Folder -> d.renameFolder(ws, item, name)
            }
        }
    }

    private fun trash(item: Item, trashed: Boolean) {
        val s = session
        val demo = demoActive
        if (s == null && !demo) return
        mutate(s, if (trashed) getString(R.string.moved_to_trash, item.name) else getString(R.string.restored, item.name), undo = if (trashed) ({ trash(item, false) }) else null) {
            val d = backend(s, demo)
            d.trash(d.plain(item.workspace), item, trashed)
        }
    }

    /** Runs a quick change, then reloads. */
    private fun mutate(s: Session?, done: String? = null, undo: (() -> Unit)? = null, block: () -> Unit) {
        lifecycleScope.launch {
            withContext(Dispatchers.IO) { runCatching(block) }
                .onSuccess {
                    load()
                    if (done != null) {
                        val bar = Snackbar.make(findViewById(R.id.title), done, Snackbar.LENGTH_LONG)
                        if (undo != null) bar.setAction(R.string.undo) { undo() }
                        bar.show()
                    }
                }
                .onFailure { if (s != null) failed(s, it) }
        }
    }

    private fun upload(uris: List<Uri>) {
        val p = stack.lastOrNull() ?: return
        val ws = p.workspace ?: return
        if (demoActive) {
            val demo = DemoMode.backend() ?: return
            for (uri in uris) {
                val (name, size) = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use {
                    if (!it.moveToFirst()) null else it.getString(0).orEmpty() to (if (it.isNull(1)) -1L else it.getLong(1))
                } ?: ("" to -1L)
                if (!Drive.validName(name) || size < 0) {
                    snack(getString(R.string.cannot_upload, name.ifEmpty { getString(R.string.this_file) }))
                    continue
                }
                demo.addDemoFile(ws.id, p.folder, name, size)
                snack(getString(R.string.uploaded, name))
            }
            load()
            return
        }
        val s = session ?: return
        val app = applicationContext
        for (uri in uris) {
            val (name, size) = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use {
                if (!it.moveToFirst()) null else it.getString(0).orEmpty() to (if (it.isNull(1)) -1L else it.getLong(1))
            } ?: ("" to -1L)
            if (!Drive.validName(name) || size < 0) {
                snack(getString(R.string.cannot_upload, name.ifEmpty { getString(R.string.this_file) }))
                continue
            }
            snack(getString(R.string.uploading, name))
            val resolver = app.contentResolver
            val refused = { e: Encrypted -> app.getString(if (e.server) R.string.upload_encrypted_server else R.string.upload_encrypted_workspace, name) }
            Work.run(app, s, getString(R.string.uploaded, name), refused) {
                val drive = s.drive(app)
                val to = drive.plain(ws.id) // before the file is even opened
                val input = onThisPhone { resolver.openInputStream(uri) ?: throw IOException("the picker's file is gone") }
                drive.upload(to, p.folder, name, size, null, input)
                answered(app, s) // the upload's last call returned: the server's answer is complete
            }
        }
    }

    private fun saveAs(f: FileItem) {
        if (demoActive) {
            snack(getString(R.string.demo_saved_offline))
            return
        }
        saveAs(f.name) { save(f, it) }
    }

    private fun saveAs(name: String, save: (Uri) -> Unit) {
        saving = save
        saver.launch(name)
    }

    /** Downloads and checks an encrypted file, then decrypts it into the document the person chose. The app's own lock doesn't stop it. */
    private fun save(row: Row.Sealed, uri: Uri, version: VaultVersion? = null, allowTrashed: Boolean = false) {
        val s = session ?: return
        snack(getString(R.string.saving, row.name))
        val app = applicationContext
        val resolver = app.contentResolver
        Work.run(app, s, getString(R.string.saved, row.name)) {
            val file = Vaults.open(app, s, row.vault, row.item, version?.number, allowTrashed) // the picker may have been open for long
            file.plain.use {
                saveVaultFile(
                    it, file::allowed,
                    open = { resolver.openOutputStream(uri, "wt") ?: throw IOException("the chosen place cannot be written") },
                    documentSize = { documentLength(resolver, uri) },
                )
            }
        }
    }

    /** Copies [f] to where the user chose; see [saveTo] for what a failure leaves. */
    private fun save(f: FileItem, uri: Uri) {
        val s = session ?: return
        snack(getString(R.string.saving, f.name))
        val app = applicationContext
        val resolver = app.contentResolver
        Work.run(app, s, getString(R.string.saved, f.name)) {
            val drive = s.drive(app)
            val from = drive.plain(f.workspace)
            saveTo(
                app.cacheDir,
                open = { resolver.openOutputStream(uri, "wt") ?: throw IOException("the chosen place cannot be written") },
                documentSize = { documentLength(resolver, uri) },
                onServerAnswered = { answered(app, s) }, // the download finished: the server's answer is complete
            ) { drive.download(from, f, it) }
        }
    }

    private suspend fun failed(s: Session, e: Throwable, loading: Boolean = false) {
        val (failure, stored) = withContext(Dispatchers.IO) { failure(this@MainActivity, s, e) to store.load() }
        val clock = outageClock(this)
        // A refused request says nothing about the phone, so ask before ending a pause or an outage.
        val accepted = failure.verdict == Verdict.OTHER && (paused != null || clock.running) &&
            withContext(Dispatchers.IO) { runCatching { s.api(this@MainActivity).accepted() }.getOrDefault(false) }
        if (accepted) clock.answered()
        when {
            session?.token != s.token -> return
            // The link ended, here or in a job that met the answer first.
            stored?.token != s.token -> setSession(stored)
            failure.pauses -> paused = failure.verdict
            accepted -> {
                session = stored
                paused = timeUp()
            }
        }
        // Nothing on screen would say why there are no files. A question or a refusal stays instead.
        val inPlace = loading && session?.signedIn == true && paused == null && !listed && (panel == null || panel?.kind == VaultScreen.Kind.TROUBLE)
        if (inPlace) panel = trouble(R.string.vault_trouble, failure.text)
        render()
        if (!inPlace) snack(failure.text)
        if (e is Encrypted || e is DamagedMarks || e is NotShown) load() // the screen says it too
    }

    /**
     * Every change of account goes through here, so nothing the previous one listed stays on
     * screen or pending: not its rows, its folders or a save waiting for a destination.
     */
    private fun setSession(next: Session?, demo: Boolean = false) {
        session = next
        demoActive = demo && next == null
        paused = null
        stacks.clear()
        loadJob?.cancel()
        clearPlace()
        kept = null
        instead = null
        noted = null
        saving = null
        versionsJob?.cancel()
        versionsJob = null
        modal?.dismiss()
        modal = null
        opening?.dismiss()
        opening = null
    }

    // ---- linking ----

    private fun signIn() {
        // A phone linked with a code stays linked that way until it is unlinked.
        if (session?.signedIn == false) openHostedAccountSignIn() else HostedSignIn.start(this)
    }

    private suspend fun signInOutcome(outcome: HostedSignIn.Outcome) {
        if (outcome is HostedSignIn.Outcome.Page) return openSignIn(outcome.url)
        refresh()
        val s = session
        when (outcome) {
            is HostedSignIn.Outcome.Done -> {
                if (s != null) snack(getString(R.string.signin_done, s.user))
                if (outcome.first) offerLock()
            }
            is HostedSignIn.Outcome.Failed -> {
                val e = outcome.error
                when {
                    // A server that doesn't offer it yet: the browser and a code, as before.
                    e is SignInFailed && e.problem == SignInProblem.UNAVAILABLE && s == null -> openHostedAccountSignIn()
                    e is SignInFailed -> signInNotice(getString(R.string.signin_failed_title), signInText(e.problem))
                    s != null -> failed(s, e)
                    else -> snack(linkFailure(e, Uri.parse(BuildConfig.HOSTED_SERVER).host.orEmpty()))
                }
            }
            is HostedSignIn.Outcome.Page -> Unit
        }
    }

    /** Opens the checked page [url] in a listed browser, once Android would bring its answer back here. */
    private fun openSignIn(url: String) {
        if (!Browsers.returnsHere(this, BuildConfig.HOSTED_SERVER)) {
            return signInNotice(branded(R.string.signin_links_title), getString(R.string.signin_links_body)) {
                setPositiveButton(R.string.signin_links_open) { _, _ ->
                    open(Intent(android.provider.Settings.ACTION_APP_OPEN_BY_DEFAULT_SETTINGS, Uri.parse("package:$packageName")))
                }
            }
        }
        val browsers = Browsers.usable(this)
        when (browsers.size) {
            0 -> signInNotice(getString(R.string.signin_failed_title), getString(R.string.signin_no_browser))
            1 -> open(browsers.single().open(url))
            else -> MaterialAlertDialogBuilder(this)
                .setTitle(R.string.signin_browser_title)
                .setItems(browsers.map { it.title }.toTypedArray()) { _, i -> open(browsers[i].open(url)) }
                .show()
        }
    }

    private fun signInNotice(title: String, text: String, more: MaterialAlertDialogBuilder.() -> Unit = {}) {
        MaterialAlertDialogBuilder(this).setTitle(title).setMessage(text).setNegativeButton(R.string.cancel, null).apply(more).show()
    }

    private fun signInText(problem: SignInProblem): String = when (problem) {
        SignInProblem.UNAVAILABLE -> getString(R.string.signin_unavailable)
        SignInProblem.CANCELLED -> getString(R.string.signin_cancelled)
        SignInProblem.EXPIRED -> getString(R.string.signin_expired)
        SignInProblem.OTHER_ACCOUNT -> getString(R.string.link_other_account)
        SignInProblem.TOO_MANY -> getString(R.string.signin_too_many)
        SignInProblem.BUSY -> getString(R.string.signin_busy)
        SignInProblem.REFUSED -> branded(R.string.signin_refused)
        SignInProblem.NO_KEY -> branded(R.string.signin_no_key)
        SignInProblem.WRONG_KEY -> branded(R.string.signin_wrong_key)
        SignInProblem.UPDATE -> branded(R.string.signin_update)
        SignInProblem.FAILED -> getString(R.string.signin_failed)
    }

    private fun openHostedAccountSignIn() {
        val base = BuildConfig.HOSTED_SERVER.trimEnd('/')
        if (base.isEmpty()) return
        if (browse("$base/api/sso/kysignon/login")) snack(getString(R.string.signin_account_opened))
    }

    /** Opens [url] in the browser: the hosted service's sign-in, or the server this phone is linked to. */
    private fun browse(url: String): Boolean = open(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE))

    private fun open(intent: Intent): Boolean = try {
        startActivity(intent)
        true
    } catch (_: ActivityNotFoundException) {
        snack(getString(R.string.no_browser))
        false
    }

    private fun showEnterCodeDialog() {
        val field = privateText(this, "").apply {
            setHint(R.string.enter_pairing_code_hint)
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.enter_pairing_code)
            .setView(LinearLayout(this).apply { setPadding(48, 16, 48, 0); addView(field, LinearLayout.LayoutParams(-1, -2)) })
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.enter_pairing_code_positive) { _, _ ->
                val raw = field.text.toString()
                when (val route = ManualLinkRouter.route(raw, BuildConfig.REVIEW_PAIR_URL, BuildConfig.REVIEW_APP_ORIGIN)) {
                    is ManualLinkRoute.Rejected -> snack(rejectionMessage(route.reason))
                    is ManualLinkRoute.Normal -> confirmLink(route.link)
                    is ManualLinkRoute.Review -> exchangeReviewCode(route)
                }
            }
            .show()
    }

    private fun rejectionMessage(reason: ManualLinkRejection): String = when (reason) {
        ManualLinkRejection.EMPTY -> getString(R.string.review_code_empty)
        ManualLinkRejection.MALFORMED_REVIEW_CODE -> getString(R.string.review_code_malformed)
        ManualLinkRejection.REVIEW_UNAVAILABLE -> getString(R.string.review_code_unavailable)
        ManualLinkRejection.DEMO_ORIGIN_REQUIRES_REVIEW_CODE -> getString(R.string.review_demo_requires_code)
        ManualLinkRejection.INVALID_LINK -> branded(R.string.link_not_a_code)
    }

    private fun exchangeReviewCode(route: ManualLinkRoute.Review) {
        if (!ReviewExchangeState.tryBegin()) return
        Work.launch {
            var outcome: ReviewExchangeResult? = null
            try {
                outcome = ReviewPairing.exchange(route) { origin -> driveApi(origin) }
            } finally {
                ReviewExchangeState.finish(outcome)
            }
        }
    }

    private fun deliverReviewOutcome(outcome: ReviewExchangeResult) {
        when (outcome) {
            is ReviewExchangeResult.Ready -> confirmLink(outcome.link)
            is ReviewExchangeResult.Failed -> snack(
                when (outcome.reason) {
                    ReviewFailure.INVALID_CODE -> getString(R.string.review_code_rejected)
                    ReviewFailure.ORIGIN_MISMATCH -> getString(R.string.review_origin_mismatch)
                    ReviewFailure.INVALID_RESPONSE -> getString(R.string.review_invalid_response)
                    ReviewFailure.UNREACHABLE -> getString(R.string.review_unreachable)
                },
            )
        }
    }

    private fun startDemoMode() {
        if (!DemoMode.enter(this)) return
        setSession(null, demo = true)
        render()
        load()
    }

    private fun scanned(text: String) {
        val link = LinkUri.parse(text) ?: return snack(branded(R.string.link_not_a_code))
        confirmLink(link)
    }

    private fun confirmLink(link: LinkUri) {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.link_confirm_title)
            .setMessage(getString(R.string.link_confirm_body, link.host))
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.link_confirm) { _, _ ->
                DemoMode.exit()
                demoActive = false
                link(link)
            }
            .show()
    }

    private fun link(link: LinkUri) {
        linking = true
        render()
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                var made: DeviceSigningKey? = null
                runCatching {
                    // Goes on with an unfinished wipe, which would take the new key with it. A sign-in may still end meanwhile.
                    val existing = store.load()
                    if (store.unfinished) throw UnfinishedWipe()
                    // The key exists before the code is spent, so the token is never usable unsigned.
                    val key = store.keyForCode { DeviceSigningKey.create().also { made = it }.alias }.let { checkNotNull(made) }
                    // The link's pin when it has one, else the leaf the redemption meets.
                    val pins = MemoryPins(link.pin?.let { TlsPin.first(it, System.currentTimeMillis() / 1000) })
                    val linked = driveApi(link.origin, key = key, pins = pins).redeem(link.code, deviceName(this@MainActivity))
                    val api = driveApi(link.origin, linked.token, key, pins)
                    val account = api.account()
                    if (account.userId != linked.userId) throw IOException("token answered for another account")
                    val pin = pins.current() ?: throw IOException("no TLS leaf to pin")
                    val next = Session(link.origin, linked.token, linked.userId, linked.user, deviceName(this@MainActivity), key.alias, pin)
                    // A signed-out phone keeps its cache only for the same account on the same server.
                    if (existing != null && (existing.origin != next.origin || existing.userId != next.userId)) {
                        runCatching { api.unlink() }
                        DeviceSigningKey.delete(key.alias)
                        return@runCatching null
                    }
                    try {
                        store.linked(existing?.token, next)
                    } catch (e: Exception) {
                        runCatching { api.unlink() }
                        throw e
                    }
                    AccessCheckJob.keep(applicationContext)
                    next
                }.onFailure { made?.let { DeviceSigningKey.delete(it.alias) } }.also { made?.let { store.codeDone(it.alias) } }
            }
            linking = false
            result.onSuccess { next ->
                if (next == null) return@onSuccess snack(getString(R.string.link_other_account))
                setSession(next)
                outageClock(this@MainActivity).answered()
                snack(getString(R.string.link_done, next.user))
                offerLock()
                load()
            }.onFailure {
                snack(linkFailure(it, link.host))
                if (it is LinkChanged) refresh() // shows the link that is there now
            }
            render()
        }
    }

    /** Once, right after linking: the files are on this phone now, so offer to guard them. */
    private fun offerLock() {
        if (Lock.app.enabled) return
        MaterialAlertDialogBuilder(this)
            .setTitle(branded(R.string.lock_offer_title))
            .setMessage(branded(R.string.lock_offer_body))
            .setNegativeButton(R.string.lock_offer_later, null)
            .setPositiveButton(R.string.lock_offer_set) { _, _ -> turnLockOn {} }
            .show()
    }

    private fun linkFailure(e: Throwable, host: String): String = when {
        e is ApiError && e.status == 400 -> getString(R.string.link_expired)
        e is ApiError && e.inactive -> getString(R.string.error_org_inactive)
        e is ApiError && e.clockOff -> getString(R.string.error_clock, host)
        e is ApiError -> branded(R.string.link_refused, e.status)
        e is LinkChanged -> getString(R.string.link_changed)
        e is UnfinishedWipe -> branded(R.string.link_wipe_unfinished)
        e.isPinMismatch() -> getString(R.string.error_pin, host)
        e is javax.net.ssl.SSLException -> getString(R.string.error_certificate, host)
        else -> getString(R.string.error_unreachable, host)
    }

    // ---- screen ----

    private fun setLoading(on: Boolean) {
        findViewById<View>(R.id.loading).visibility = if (on && paused == null && adapter.rows.isEmpty() && findViewById<View>(R.id.encrypted).visibility != View.VISIBLE) View.VISIBLE else View.GONE
    }

    private fun render() {
        val s = session
        val linked = (s != null && paused == null) || demoActive
        val krotri = BuildConfig.HOSTED_SERVER.isNotEmpty()
        val busy = linking || ReviewExchangeState.inFlight.value || HostedSignIn.working.value
        // A stopped organization stops a new link too, and a new link does not set the clock: only trying again is offered.
        val canLink = !linked && !busy && paused != Verdict.INACTIVE && paused != Verdict.CLOCK
        val p = stack.lastOrNull()
        val notice = (blocked ?: if (p?.workspace?.encrypted == true) Encrypted(server = false) else null)?.takeIf { linked }
        fun View.shown(on: Boolean) { visibility = if (on) View.VISIBLE else View.GONE }
        findViewById<View>(R.id.link).shown(!linked)
        findViewById<View>(R.id.nav).shown(linked)
        findViewById<View>(R.id.list).shown(linked && adapter.rows.isNotEmpty())
        findViewById<View>(R.id.signin_account).shown(canLink && krotri)
        findViewById<View>(R.id.enter_code).shown(canLink && krotri && s?.signedIn != true)
        findViewById<View>(R.id.scan).shown(canLink && !krotri)
        findViewById<View>(R.id.scan_secondary).shown(canLink && krotri && s?.signedIn != true)
        findViewById<View>(R.id.try_demo).shown(!linked && krotri && paused == null && !busy)
        findViewById<View>(R.id.retry).shown(paused != null && !busy)
        findViewById<View>(R.id.linking).shown(!linked && busy)
        findViewById<View>(R.id.up).shown(linked && stack.size > 1)
        findViewById<View>(R.id.search).shown(linked && p != null && p.sealed && !p.trash && notice == null && panel == null)
        findViewById<View>(R.id.more).shown(linked && p != null)
        findViewById<View>(R.id.add).shown(linked && p != null && p.workspace != null && p.writable && !p.trash && notice == null)
        back.isEnabled = linked && stack.size > 1
        findViewById<TextView>(R.id.title).text = when {
            !linked -> getString(R.string.brand_name)
            p != null -> p.title
            tab == R.id.nav_files -> getString(R.string.my_files)
            else -> getString(R.string.nav_shared)
        }
        val empty = findViewById<TextView>(R.id.empty)
        empty.shown(linked && notice == null && panel == null && listed && p != null && adapter.rows.isEmpty() && findViewById<View>(R.id.loading).visibility != View.VISIBLE)
        empty.setText(
            when {
                p?.query != null -> R.string.empty_search
                p?.trash == true -> R.string.empty_trash
                p?.workspace == null && p?.sealed != true -> R.string.empty_shared
                else -> R.string.empty_folder
            },
        )
        val about = panel?.takeIf { linked && notice == null }
        findViewById<View>(R.id.encrypted).shown(notice != null || about != null)
        findViewById<TextView>(R.id.encrypted_title).apply {
            shown(about?.title != null)
            about?.title?.let(::setText)
        }
        for ((id, choice) in listOf(R.id.panel_yes to about?.yes, R.id.panel_no to about?.no)) {
            findViewById<Button>(id).apply {
                shown(choice != null)
                choice?.let { setText(it.label) }
            }
        }
        if (about != null) findViewById<TextView>(R.id.encrypted_text).text = about.text.joinToString("\n\n", transform = ::say)
        if (notice != null) findViewById<TextView>(R.id.encrypted_text).text = if (notice is Encrypted) encryptedText(notice) else getString(R.string.marks_damaged)
        findViewById<View>(R.id.open_browser).shown(notice is Encrypted)
        findViewById<View>(R.id.open_settings).shown(notice is DamagedMarks)
        findViewById<TextView>(R.id.link_title).text = when {
            paused == Verdict.OUTAGE -> getString(R.string.link_paused_title)
            paused == Verdict.CLOCK -> getString(R.string.link_clock_title)
            paused == Verdict.INACTIVE -> getString(R.string.link_org_inactive_title)
            paused == Verdict.SIGN_IN -> getString(R.string.link_sign_in_again_title)
            paused != null -> getString(R.string.link_signed_out_title)
            krotri -> branded(R.string.signin_title)
            else -> getString(R.string.link_title)
        }
        findViewById<TextView>(R.id.link_body).text = when {
            paused == Verdict.OUTAGE && s != null -> getString(R.string.link_paused_body, s.host)
            paused == Verdict.CLOCK && s != null -> getString(R.string.link_clock_body, s.host)
            paused == Verdict.INACTIVE -> getString(R.string.link_org_inactive_body)
            paused == Verdict.SIGN_IN -> getString(R.string.link_sign_in_again_body)
            paused != null && s != null -> getString(if (s.signedIn) R.string.link_signed_in_out_body else R.string.link_signed_out_body, s.host)
            krotri -> getString(R.string.signin_body, BuildConfig.ACCOUNT_NAME)
            else -> branded(R.string.link_body)
        }
    }

    private fun placeRail() {
        // Only the wide layout has a shell; the side may have changed in Settings.
        val shell = findViewById<LinearLayout>(R.id.shell) ?: return
        val rail = findViewById<View>(R.id.nav)
        val index = if (Settings(this).railSide == RailSide.LEFT) 0 else shell.childCount - 1
        if (shell.indexOfChild(rail) != index) {
            shell.removeView(rail)
            shell.addView(rail, index)
        }
    }

    private fun snack(text: String) {
        Snackbar.make(findViewById(R.id.title), text, Snackbar.LENGTH_LONG).show()
    }
}

/** Asks where to save the file of a name, as that name's own type: a second copy is then "Plan (1).txt", not "Plan.txt (1)". */
internal class SaveAs : ActivityResultContracts.CreateDocument("application/octet-stream") {
    override fun createIntent(context: Context, input: String): Intent = super.createIntent(context, input).setType(OpenProvider.mimeType(input))
}

/** The chosen document's current byte length, when the provider reports one; null otherwise. */
private fun documentLength(resolver: ContentResolver, uri: Uri): Long? =
    runCatching {
        resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use {
            if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else null
        }
    }.getOrNull()
