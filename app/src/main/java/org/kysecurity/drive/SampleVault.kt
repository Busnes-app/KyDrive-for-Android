package org.kysecurity.drive

import org.kysecurity.drive.core.PlainFile
import org.kysecurity.drive.core.Restart
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.VaultOutcome
import org.kysecurity.drive.core.VaultVersion

/** Made-up files for screenshot builds. Nothing here can be opened. */
private object SampleVault : CheckedVault {
    override val id = "sample"
    private val items = listOf(
        VaultItem("d1", folder = true, parent = "", live = true, latest = 0, size = null, name = "Travel"),
        VaultItem("f1", folder = false, parent = "", live = true, latest = 1, size = 48_200, name = "Budget 2026.xlsx"),
        VaultItem("f2", folder = false, parent = "", live = true, latest = 0, size = null, name = "Draft.docx"),
        VaultItem("f3", folder = false, parent = "d1", live = true, latest = 2, size = 1_310_000, name = "Tickets.pdf"),
    )

    override fun list(parent: String): List<VaultItem> = items.filter { it.parent == parent }
    override fun versions(file: String): List<VaultVersion> = emptyList()
    override fun open(file: String, number: Long, manifest: ByteArray, path: String): PlainFile = error("a sample")
}

/** What a check with the result [name] shows, for `scripts/screenshots.sh`. */
internal fun sampleVaultScreen(name: String): VaultScreen {
    val more = when (name) {
        "first" -> return vaultScreen("sample", VaultOutcome("ok", reduced = true, held = false, full = "", restart = null, change = null, wipe = false), SampleVault, "ana")
        "other" -> return personalScreen("other", "sample", null, "ana", {}) { error("a sample") }
        "shared" -> return sharedInBrowser
        "ack_required" -> Restart("r1", "Ben", 4, 9, announced = true)
        else -> null
    }
    return vaultScreen("sample", VaultOutcome(name, reduced = false, held = false, full = "", restart = more, change = null, wipe = false), SampleVault.takeIf { name == "ok" }, "ana")
}
