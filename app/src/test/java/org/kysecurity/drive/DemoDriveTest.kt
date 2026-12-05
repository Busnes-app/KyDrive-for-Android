package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.drive.core.LinkUri
import org.kysecurity.drive.core.ReviewExchangeResult
import org.kysecurity.drive.core.ReviewFailure

class DemoDriveTest {
    @Test
    fun demoRefusesActivationWhenRealSessionExists() {
        assertTrue(DemoMode.canActivate(hasSession = false))
        assertFalse(DemoMode.canActivate(hasSession = true))
    }

    @Test
    fun demoDriveServesEveryScreenOffline() {
        val drive = DemoDrive("Krotri Drive")

        val personal = drive.personal()
        val root = drive.list(personal.id, "")
        assertTrue(root.folders.any { it.name == "Projects" })
        assertTrue(root.files.any { it.name == "Budget 2026.xlsx" })
        assertTrue(root.files.any { it.name == "Notes.txt" })

        val projects = root.folders.first { it.name == "Projects" }
        val nested = drive.list(personal.id, projects.id)
        assertTrue(nested.files.any { it.name == "Roadmap.md" })

        val trashBefore = drive.list(personal.id, "", trashed = true)
        assertTrue(trashBefore.files.any { it.name == "Old draft.docx" })

        val notes = root.files.first { it.name == "Notes.txt" }
        assertTrue(drive.previewText(notes.id).contains("Krotri Drive"))

        val created = drive.addFolder(personal.id, "", "Trip")
        assertTrue(drive.list(personal.id, "").folders.any { it.id == created.id })

        val renamed = drive.renameFolder(created, "Trips 2026")
        assertEquals("Trips 2026", renamed.name)

        drive.trash(notes, true)
        assertFalse(drive.list(personal.id, "").files.any { it.id == notes.id })
        assertTrue(drive.list(personal.id, "", trashed = true).files.any { it.id == notes.id })
        drive.trash(notes, false)
        assertTrue(drive.list(personal.id, "").files.any { it.id == notes.id })

        val sharedSpaces = drive.workspaces().filter { it.kind == "shared" }
        assertTrue(sharedSpaces.any { it.name == "Team" })
        val teamFiles = drive.list(sharedSpaces.first { it.name == "Team" }.id, "")
        assertTrue(teamFiles.files.any { it.name == "Shared plan.pdf" })

        val sharedItems = drive.sharedWithMe()
        val finance = sharedItems.first { it.name == "Finance" }
        assertTrue(drive.children(finance.id).files.any { it.name == "Q4 summary.xlsx" })
        val handbook = sharedItems.first { it.name == "Handbook.pdf" }
        assertEquals("Handbook.pdf", drive.file(handbook.id).name)
    }

    @Test
    fun reviewExchangeStatePublishesAcrossRecreationAndResets() {
        ReviewExchangeState.reset()
        assertFalse(ReviewExchangeState.inFlight.value)
        assertNull(ReviewExchangeState.pendingOutcome.value)

        assertTrue(ReviewExchangeState.tryBegin())
        assertTrue(ReviewExchangeState.inFlight.value)
        assertFalse(ReviewExchangeState.tryBegin())

        val ready = ReviewExchangeResult.Ready(LinkUri("https://drive.demo.krotri.app", "0123456789abcdef0123456789abcdef0123456789a"))
        ReviewExchangeState.finish(ready)
        assertFalse(ReviewExchangeState.inFlight.value)
        assertEquals(ready, ReviewExchangeState.pendingOutcome.value)
        assertEquals(ready, ReviewExchangeState.takeOutcome())
        assertNull(ReviewExchangeState.takeOutcome())

        ReviewExchangeState.tryBegin()
        ReviewExchangeState.finish(ReviewExchangeResult.Failed(ReviewFailure.INVALID_CODE))
        ReviewExchangeState.reset()
        assertFalse(ReviewExchangeState.inFlight.value)
        assertNull(ReviewExchangeState.pendingOutcome.value)
    }
}
