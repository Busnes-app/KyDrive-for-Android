package org.kysecurity.drive

import org.kysecurity.drive.core.Folder
import org.kysecurity.drive.core.Item

/* The demo's calls as DemoDriveTest wrote them before `PlainWorkspace`. */

internal fun DemoDrive.list(workspace: String, parent: String, trashed: Boolean = false) = list(plain(workspace), parent, trashed)
internal fun DemoDrive.children(folder: String) = children(plain("any"), folder)
internal fun DemoDrive.file(id: String) = file(plain("any"), id)
internal fun DemoDrive.addFolder(workspace: String, parent: String, name: String) = addFolder(plain(workspace), parent, name)
internal fun DemoDrive.renameFolder(f: Folder, name: String) = renameFolder(plain(f.workspace), f, name)
internal fun DemoDrive.trash(item: Item, trashed: Boolean) = trash(plain(item.workspace), item, trashed)
