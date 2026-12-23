package org.kysecurity.drive.core

/*
 * The calls as tests wrote them before [PlainWorkspace], for a workspace the test knows to be
 * readable. They ask nobody, so a test still sees exactly the requests of the call itself. Not
 * named `plain`: inside these functions that is [Drive.plain], which asks the server.
 */

private fun readable(id: String) = PlainWorkspace.of(id, MemoryMarks())

internal fun Drive(api: Api, pause: (Long) -> Unit = { Thread.sleep(it) }) = Drive(api, MemoryMarks(), pause)
internal fun Drive.list(workspace: String, parent: String, trashed: Boolean = false) = list(readable(workspace), parent, trashed)
internal fun Drive.children(folder: String) = children(readable("any"), folder)
internal fun Drive.file(id: String) = file(readable("any"), id)
internal fun Drive.addFolder(workspace: String, parent: String, name: String) = addFolder(readable(workspace), parent, name)
internal fun Drive.renameFile(f: FileItem, name: String) = renameFile(readable(f.workspace), f, name)
internal fun Drive.renameFolder(f: Folder, name: String) = renameFolder(readable(f.workspace), f, name)
internal fun Drive.trash(item: Item, trashed: Boolean) = trash(readable(item.workspace), item, trashed)
internal fun Drive.download(f: FileItem, out: java.io.OutputStream) = download(readable(f.workspace), f, out)
internal fun Drive.range(f: FileItem, offset: Long, length: Int) = range(readable(f.workspace), f, offset, length)
internal fun Drive.upload(workspace: String, parent: String, name: String, size: Long, mtime: String?, source: java.io.InputStream) =
    upload(readable(workspace), parent, name, size, mtime, source)
