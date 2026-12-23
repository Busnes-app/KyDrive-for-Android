package org.kysecurity.drive.core

import java.io.IOException

/** What this phone has seen as encrypted on one server: a workspace by its ID, or [SERVER]. */
interface Marks {
    fun has(id: String): Boolean

    /** Marks [id] for as long as the phone is linked. Nothing takes a mark back. */
    fun add(id: String)

    companion object {
        /** The whole server: it stores only encrypted files. */
        const val SERVER = ""
    }
}

/** [Marks] that live as long as the object. The app keeps its own on disk (`SessionStore.marks`). */
class MemoryMarks : Marks {
    private val seen = mutableSetOf<String>()
    override fun has(id: String) = synchronized(seen) { id in seen }
    override fun add(id: String) { synchronized(seen) { seen += id } }
}

/**
 * This app cannot open the workspace, or anything on the [server], because it is encrypted.
 * Not an [java.io.IOException]: it says nothing about the connection and trying again changes nothing.
 */
class Encrypted(val server: Boolean) : RuntimeException(if (server) "the server stores only encrypted files" else "the workspace is encrypted")

/** The kept [Marks] are damaged, so nothing says what is encrypted. Only a new link helps; the server has lost nothing. */
class DamagedMarks : LocalError(IOException("the list of what is encrypted is damaged"))

/** Something is encrypted, and this phone could not store that. It goes on with nothing until it can. */
class UnkeptMark(cause: IOException) : LocalError(cause)

/** Throws [Encrypted] when [id], or the whole server, is marked. */
fun Marks.refuse(id: String) {
    if (has(Marks.SERVER)) throw Encrypted(server = true)
    if (has(id)) throw Encrypted(server = false)
}

/**
 * A workspace whose names and files the server may read. Every call that lists, reads or changes
 * files takes one, so a call that forgot to ask does not compile. [Drive.plain] makes them, from
 * what the server says at that moment and what this phone has seen before.
 */
class PlainWorkspace private constructor(val id: String, private val seen: Marks) {
    /** Asked again before every request: another one may have met the mark meanwhile. */
    internal fun check() = seen.refuse(id)

    internal companion object {
        /** For [Drive.plain] and the offline demo only (EncryptedRulesTest). */
        fun of(id: String, marks: Marks): PlainWorkspace = PlainWorkspace(id, marks).also { it.check() }
    }
}
