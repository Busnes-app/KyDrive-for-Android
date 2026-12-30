package org.kysecurity.drive

import org.kysecurity.drive.core.Api
import org.kysecurity.drive.core.DeviceKey
import org.kysecurity.drive.core.PlainFile
import org.kysecurity.drive.core.ServerTrust
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.VaultOutcome
import org.kysecurity.drive.core.VaultVersion

/**
 * One account's encrypted workspaces, with its keys in memory until [close]. The Go library checks everything
 * a server says about them (`src/krotri`); the Ky build has none. Blocking, off the main thread.
 *
 * Each call throws an IOException that `judge` understands when no answer came. That says nothing about a
 * workspace, and no outcome deletes anything by itself.
 */
internal interface VaultClient {
    /**
     * Checks [vault], which the server calls the account's own. Refused unless this account made it. A question
     * until [confirmReduced], also when this phone or the account's record knows it already.
     * [accepted]: the restarts ([org.kysecurity.drive.core.Restart.id]) the person agreed to open past.
     */
    fun checkOwn(vault: String, accepted: List<String>): Checked

    /** The person's word that a member's new key is theirs. */
    fun acceptKey(user: String, fingerprint: String)

    /** The person's word that [vault] is their own workspace. Only this stores who made it and whose keys it has. */
    fun confirmReduced(vault: String)

    /** Forgets this phone's place in the account's record, and nothing a workspace may not fall below. */
    fun recheck()

    /** Tells the account's record this phone's place, after a check that showed a workspace. */
    fun report()

    /** Waits for nothing. Every workspace and file from here refuses afterwards. */
    fun close()

    class Checked(val outcome: VaultOutcome, val vault: CheckedVault?)

    interface Kind {
        fun open(identity: ByteArray, floors: FloorsStore, api: Api, key: DeviceKey, trust: ServerTrust): VaultClient
    }
}

/** A workspace as one check confirmed it. It never changes: a newer state is a new one. */
internal interface CheckedVault {
    val id: String

    /** What is in the folder [parent], "" for the top, by name; also what is in the trash. */
    fun list(parent: String): List<VaultItem>

    /** Newest first. */
    fun versions(file: String): List<VaultVersion>

    /** Compares the encrypted file at [path] with this workspace, whole, and only then opens it. */
    fun open(file: String, number: Long, manifest: ByteArray, path: String): PlainFile
}
