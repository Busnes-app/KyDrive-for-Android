package org.kysecurity.drive

import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.drive.core.Api
import org.kysecurity.drive.core.DeviceKey
import org.kysecurity.drive.core.LocalError
import org.kysecurity.drive.core.PlainFile
import org.kysecurity.drive.core.ServerTrust
import org.kysecurity.drive.core.TransferError
import org.kysecurity.drive.core.VaultError
import org.kysecurity.drive.core.VaultItem
import org.kysecurity.drive.core.VaultKind
import org.kysecurity.drive.core.VaultOutcome
import org.kysecurity.drive.core.VaultVersion
import org.kysecurity.drive.core.checkFailed
import org.kysecurity.drive.gocore.vaultmobile.Account
import org.kysecurity.drive.gocore.vaultmobile.Answer
import org.kysecurity.drive.gocore.vaultmobile.Client
import org.kysecurity.drive.gocore.vaultmobile.Host
import org.kysecurity.drive.gocore.vaultmobile.Vault
import org.kysecurity.drive.gocore.vaultmobile.Vaultmobile
import java.io.IOException
import org.kysecurity.drive.gocore.vaultmobile.File as GoFile

internal val vaultClients: VaultClient.Kind? = object : VaultClient.Kind {
    override fun open(identity: ByteArray, floors: FloorsStore, api: Api, key: DeviceKey, trust: ServerTrust): VaultClient {
        val record = GoFloors(floors)
        val phone = floors.phoneId()
        val account = try {
            Vaultmobile.openAccount(identity, record)
        } catch (e: Exception) {
            throw record.failed?.let { LocalError(it) } ?: VaultError("the account can't be opened", e)
        }
        return try {
            val host = GoHost(api, key)
            GoVaultClient(account, Vaultmobile.newClient(account, host, trust.json(), phone), host, record)
        } catch (e: Exception) {
            account.close()
            throw VaultError("the workspaces can't be opened", e)
        }
    }
}

private class GoVaultClient(private val account: Account, private val go: Client, private val host: GoHost, private val floors: GoFloors) : VaultClient {
    override fun check(vault: String, kind: VaultKind, accepted: List<String>): VaultClient.Checked = asking {
        val checked = go.check(vault, kind.id, JSONArray(accepted).toString().toByteArray())
        VaultClient.Checked(VaultOutcome.parse(checked.outcome()), checked.vault()?.let { GoVault(vault, it) })
    }

    override fun acceptKey(user: String, fingerprint: String) = asking { go.acceptKey(user, fingerprint) }
    override fun confirmReduced(vault: String) = asking { go.confirmReduced(vault) }
    override fun recheck() = asking { go.recheck() }
    override fun report() = asking { go.report() }
    override fun close() = account.close()

    /**
     * gomobile hands over only a message, so the cause is taken from where it arose: this phone's storage, the
     * connection, the server's last answer, or the library's own time limit ([checkFailed]).
     * One call at a time, the report too: they share the place that cause is kept in. [close] waits for none of them.
     */
    private fun <T> asking(ask: () -> T): T = synchronized(host) {
        floors.failed = null
        host.failed = null
        try {
            ask()
        } catch (e: VaultError) {
            throw e
        } catch (e: Exception) {
            throw floors.failed?.let { LocalError(it) } ?: checkFailed(e, host.failed)
        }
    }
}

private class GoVault(override val id: String, private val go: Vault) : CheckedVault {
    override fun list(parent: String): List<VaultItem> = reading { VaultItem.parse(go.list(parent)) }
    override fun versions(file: String): List<VaultVersion> = reading { VaultVersion.parse(go.versions(file)) }

    override fun open(file: String, number: Long, manifest: ByteArray, path: String): PlainFile = try {
        GoPlainFile(go.openFile(file, number, manifest, path))
    } catch (_: Exception) {
        throw TransferError("the file isn't the one the workspace names")
    }
}

private class GoPlainFile(private val go: GoFile) : PlainFile {
    override val size: Long = go.size()

    override fun read(offset: Long, length: Int): ByteArray =
        reading { go.read(offset, length.toLong()) }?.takeIf { it.size == length } ?: throw TransferError("the file ended early")

    override fun close() = go.close()
}

private fun <T> reading(read: () -> T): T = try {
    read()
} catch (e: IOException) {
    throw e
} catch (e: Exception) {
    throw VaultError("the workspace is closed or can't be read", e)
}

/** Sends the Go library's requests with this link's token and signature, and signs with its key. */
internal class GoHost(private val api: Api, private val key: DeviceKey) : Host {
    /** Why the last request brought no success; null after one that did. */
    @Volatile var failed: IOException? = null

    override fun do_(method: String, path: String, headers: ByteArray, body: ByteArray?, limit: Long): Answer {
        val json = JSONObject(headers.toString(Charsets.UTF_8))
        try {
            val answer = api.fetch(method, path, json.keys().asSequence().associateWith(json::getString), body, limit)
            failed = answer.error
            return Answer().apply {
                status = answer.status.toLong()
                retryAfter = answer.retryAfter.toLong()
                setBody(answer.body)
            }
        } catch (e: IOException) {
            failed = e
            throw e
        }
    }

    override fun sign(digest: ByteArray): ByteArray = key.signDigest(digest)

    override fun publicKey(): ByteArray = key.spki
}
