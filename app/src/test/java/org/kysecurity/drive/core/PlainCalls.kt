package org.kysecurity.drive.core

/*
 * The calls as tests wrote them before [PlainWorkspace], for a workspace the test knows to be
 * readable. They ask nobody, so a test still sees exactly the requests of the call itself.
 */

private fun plain(id: String) = PlainWorkspace.of(id, MemoryMarks())

internal fun Drive(api: Api, pause: (Long) -> Unit = { Thread.sleep(it) }) = Drive(api, MemoryMarks(), pause)
internal fun Drive.list(workspace: String, parent: String, trashed: Boolean = false) = list(plain(workspace), parent, trashed)
internal fun Drive.children(folder: String) = children(plain("any"), folder)
internal fun Drive.file(id: String) = file(plain("any"), id)
internal fun Drive.addFolder(workspace: String, parent: String, name: String) = addFolder(plain(workspace), parent, name)
internal fun Drive.renameFile(f: FileItem, name: String) = renameFile(plain(f.workspace), f, name)
internal fun Drive.renameFolder(f: Folder, name: String) = renameFolder(plain(f.workspace), f, name)
internal fun Drive.trash(item: Item, trashed: Boolean) = trash(plain(item.workspace), item, trashed)
internal fun Drive.download(f: FileItem, out: java.io.OutputStream) = download(plain(f.workspace), f, out)
internal fun Drive.range(f: FileItem, offset: Long, length: Int) = range(plain(f.workspace), f, offset, length)
internal fun Drive.upload(workspace: String, parent: String, name: String, size: Long, mtime: String?, source: java.io.InputStream) =
    upload(plain(workspace), parent, name, size, mtime, source)
