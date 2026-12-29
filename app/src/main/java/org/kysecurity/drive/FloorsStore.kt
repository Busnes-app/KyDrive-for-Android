package org.kysecurity.drive

import android.content.Context
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.UUID

/**
 * One account's safety record: the newest state of its workspaces this phone has seen, which a server
 * may never go below. The Go library writes and reads it as a whole (`Floors` in `pkg/vaultmobile`).
 *
 * It is the one thing that stays after a sign-out, an unlink and every erase ([keepsFile], [keepsKey]): a phone that
 * forgot it would accept an old state again. Each account has its own file in [dir], sealed with its own
 * Keystore key, and both are named after a hash, so neither names the account.
 */
internal class FloorsStore(private val dir: File, private val keys: Keys, org: String, user: String) {
    constructor(context: Context, org: String, user: String) : this(context.noBackupFilesDir, AndroidKeys, org, user)

    /** The name of the record's file and of its key. */
    internal val name = PREFIX + sha256("${org.length}:$org$user")
    private val file = File(dir, name)

    /** The first record until it is whole. It becomes [file], so while it is there nothing was ever stored. */
    private val first = File(dir, "$name.first")

    /** Every later record, written in full before it replaces [file]. */
    private val next = File(dir, "$name.tmp")

    /**
     * What [save] last stored, byte for byte, and empty only when nothing ever was. A record that is
     * missing or can't be read is an error: an empty one would make the phone start afresh.
     */
    fun load(): ByteArray = synchronized(LOCK) {
        if (!file.exists()) {
            if (first.exists()) return ByteArray(0)
            if (next.exists() || name in keys.aliases()) throw IOException("this phone's safety record is missing")
            return ByteArray(0)
        }
        next.delete()
        unseal(keys.get(name) ?: throw IOException("the key of this phone's safety record is missing"), file.readBytes())
    }

    /** Replaces the record, whole or not at all, and returns once a power cut can't undo it. */
    fun save(data: ByteArray): Unit = synchronized(LOCK) {
        val started = file.exists()
        if (!started && !first.exists()) {
            load() // a record that went missing is not replaced
            // Before the key: a key without either file means a lost record.
            if (!first.createNewFile()) throw IOException("could not store this phone's safety record")
            dir.syncDirectory()
        }
        val key = keys.get(name) ?: if (started) throw IOException("the key of this phone's safety record is missing") else keys.create(name)
        val new = if (started) next else first
        new.outputStream().use {
            it.write(seal(key, data))
            it.fd.sync()
        }
        if (!new.renameTo(file)) throw IOException("could not store this phone's safety record")
        dir.syncDirectory()
    }

    /**
     * This phone's lasting ID in the account's own record of its devices, a UUID. It stays as long as the
     * safety record, so that a new sign-in is the same device there. It is no secret. One that is damaged
     * is made anew, which costs the account one more place there and lowers nothing.
     */
    fun phoneId(): String = synchronized(LOCK) {
        val stored = File(dir, "$name.id")
        if (stored.exists()) stored.readText().takeIf(UUID_TEXT::matches)?.let { return it }
        UUID.randomUUID().toString().also { replace(stored, it) }
    }

    /**
     * The vault of the account's own workspace as this phone first showed it, or null before that. The server
     * alone says which vault that is, so another one, or none, is not opened unasked. One that can't be
     * read is an error: without it the phone would believe the server again.
     */
    fun knownVault(): String? = synchronized(LOCK) {
        val stored = File(dir, "$name.vault")
        if (!stored.exists()) null else stored.readText().takeIf(UUID_TEXT::matches) ?: throw IOException("this phone's note of its workspace is damaged")
    }

    /** Notes [vault] as the account's own, in place of any earlier one. */
    fun keepVault(vault: String): Unit = synchronized(LOCK) {
        require(UUID_TEXT.matches(vault))
        replace(File(dir, "$name.vault"), vault)
    }

    private fun replace(file: File, text: String) {
        val new = File(dir, "${file.name}.tmp")
        new.outputStream().use {
            it.write(text.toByteArray())
            it.fd.sync()
        }
        if (!new.renameTo(file)) throw IOException("could not store a part of this phone's safety record")
        dir.syncDirectory()
    }

    companion object {
        private val UUID_TEXT = Regex("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
        private const val PREFIX = "floors-"
        private val KEY = Regex("floors-[0-9a-f]{64}")
        private val FILE = Regex("floors-[0-9a-f]{64}(\\.(first|tmp|id|vault))?")
        private val LOCK = Any()

        /** Whether an erase leaves the Keystore key called [alias]. */
        fun keepsKey(alias: String): Boolean = KEY.matches(alias)

        /**
         * Whether an erase leaves [file]: a record, its first write, the [phoneId] or the [knownVault], never a directory. A later
         * write that was interrupted goes while its record is there; without it, it is the sign that the
         * record was lost.
         * Throws when it can't tell.
         */
        fun keepsFile(file: File): Boolean = FILE.matches(file.name) &&
            Files.readAttributes(file.toPath(), BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS).isRegularFile &&
            !(file.name.endsWith(".tmp") && File(file.parentFile, file.name.removeSuffix(".tmp")).exists())

        private fun sha256(s: String) = MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
    }
}
