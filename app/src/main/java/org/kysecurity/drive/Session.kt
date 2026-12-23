package org.kysecurity.drive

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import org.json.JSONObject
import org.kysecurity.drive.core.PinStore
import org.kysecurity.drive.core.TlsPin
import org.kysecurity.drive.lock.Lock
import java.io.File
import java.io.IOException
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A linked phone: the server, the device token, the account it belongs to, the alias of its
 * signing key ([DeviceSigningKey]; empty for a phone linked before signing) and its TLS [pin]
 * (null for a phone linked before pinning: its next 2xx answer pins the leaf it came over).
 */
data class Session(val origin: String, val token: String, val userId: String, val user: String, val device: String, val keyAlias: String = "", val pin: TlsPin? = null) {
    val host: String get() = origin.removePrefix("https://")

    /** A key the session names but the Keystore lost signs nothing, and the server refuses the token. */
    fun api(context: Context) = driveApi(origin, token, keyAlias.takeIf { it.isNotEmpty() }?.let { DeviceSigningKey.load(it) }, SessionStore(context).pins(token))
}

/** The app's Keystore entries, as [SessionStore] needs them. */
internal interface Keys {
    /** The session key, or null when there is none. Throws while the Keystore cannot answer. */
    fun get(): SecretKey?
    fun create(): SecretKey
    fun aliases(): List<String>
    fun delete(alias: String)
}

/**
 * Holds the [Session] encrypted under a non-exportable Keystore AES-GCM key, in
 * noBackupFilesDir. The key has no user-authentication requirement: background work needs the
 * token while the app is locked, and the app lock gates the UI instead.
 *
 * Two things delete it: [wipe], for the user's own unlink and the wrong-PIN erase, and [revoke],
 * for a revocation the server confirmed. A session that cannot be read stays where it is.
 */
class SessionStore internal constructor(
    private val dir: File,
    private val caches: List<File>,
    private val keys: Keys,
    /** Ends every file handed to another app. */
    private val closeFiles: () -> Unit,
    /** Forgets the app lock and in-memory state. */
    private val forgetApp: () -> Unit,
) {
    constructor(context: Context) : this(
        context.noBackupFilesDir,
        listOf(context.cacheDir, context.filesDir),
        AndroidKeys,
        OpenProvider::forget,
        {
            DemoMode.exit()
            ReviewExchangeState.reset()
            Lock.forget(context.applicationContext)
        },
    )

    private val file = File(dir, "session")
    private val marker = File(dir, "wiping")

    fun load(): Session? = synchronized(LOCK) { read() }

    private fun read(): Session? {
        if (marker.exists()) wipe()
        if (!file.exists()) return null
        cached?.let { return it }
        // An unreadable session is kept: the Keystore may only be busy, and the next load tries
        // again. If it is really lost, linking again replaces it.
        return runCatching {
            val key = checkNotNull(keys.get())
            val bytes = file.readBytes()
            check(bytes[0] == VERSION)
            val cipher = Cipher.getInstance(TRANSFORM)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 1, IV))
            val json = JSONObject(cipher.doFinal(bytes, 1 + IV, bytes.size - 1 - IV).toString(Charsets.UTF_8))
            val pin = json.optString("pin").takeIf { it.isNotEmpty() }?.let { TlsPin(it, json.optString("identity_key").ifEmpty { null }, json.optLong("pin_issued_at")) }
            Session(json.getString("origin"), json.getString("token"), json.getString("user_id"), json.getString("user"), json.getString("device"), json.optString("key"), pin)
        }.onSuccess { cached = it }.getOrNull()
    }

    /** Stores [s]. Only a new link, [linking], may replace a session key the Keystore can no longer use. */
    fun save(s: Session, linking: Boolean = false): Unit = synchronized(LOCK) {
        val json = JSONObject().put("origin", s.origin).put("token", s.token).put("user_id", s.userId).put("user", s.user).put("device", s.device).put("key", s.keyAlias)
        s.pin?.let { json.put("pin", it.leaf).put("identity_key", it.identityKey.orEmpty()).put("pin_issued_at", it.statementIssuedAt) }
        val cipher = try {
            sealing(keys.get() ?: keys.create())
        } catch (e: InvalidKeyException) {
            if (linking) sealing(keys.create()) else throw e
        } catch (e: UnrecoverableKeyException) {
            if (linking) sealing(keys.create()) else throw e
        }
        val sealed = byteArrayOf(VERSION) + cipher.iv + cipher.doFinal(json.toString().toByteArray())
        val tmp = File(dir, "session.tmp")
        tmp.writeBytes(sealed)
        check(tmp.renameTo(file)) { "could not store the session" }
        cached = s
    }

    private fun sealing(key: SecretKey): Cipher = Cipher.getInstance(TRANSFORM).apply { init(Cipher.ENCRYPT_MODE, key) }

    /**
     * The pin of the session holding [token]. A replace lands only while that session is still
     * stored with the expected pin, under the lock [wipe] takes, so an unlink is never undone.
     */
    fun pins(token: String): PinStore = object : PinStore {
        // A wiped or replaced session sends nothing: null would mean "not pinned yet" and send the token unpinned.
        override fun current() = (load()?.takeIf { it.token == token } ?: throw IOException("the session has ended")).pin

        override fun replace(expected: TlsPin?, new: TlsPin): Boolean = synchronized(LOCK) {
            val s = read()?.takeIf { it.token == token && it.pin == expected }
            s?.let { save(it.copy(pin = new)) }
            s != null
        }
    }

    /**
     * Ends the link after a confirmed revocation, but only while [token]'s session is still the
     * stored one: a late answer about an old link never touches its replacement. Without [wipe]
     * only the session, its key and its signing key go; every other key and file stays.
     */
    fun revoke(token: String, wipe: Boolean): Unit = synchronized(LOCK) {
        val s = read()?.takeIf { it.token == token } ?: return
        if (wipe) return wipe()
        cached = null
        closeFiles()
        // The signing key goes first: if that fails, everything is still there and the next request
        // finds the revocation again. If the file then stays, requests are unsigned and get a plain
        // 401, so access stays paused until the user links again or unlinks. A sealing key left
        // without a file is harmless: the next link reuses or replaces it.
        if (s.keyAlias.isNotEmpty()) keys.delete(s.keyAlias)
        check(file.delete()) { "could not delete the session" }
        runCatching { keys.delete(ALIAS) }
    }

    /**
     * Crypto-shreds everything this app holds: the keys first, which makes the token and anything
     * else under them unreadable at once, then the files. A marker written before anything else
     * makes an interrupted wipe resume on the next [load]. Idempotent; safe when unlinked.
     */
    fun wipe(): Unit = synchronized(LOCK) {
        cached = null
        marker.createNewFile()
        closeFiles()
        forgetApp()
        keys.aliases().forEach(keys::delete)
        caches.forEach { cache -> cache.listFiles()?.forEach { it.deleteRecursively() } }
        dir.listFiles()?.filter { it != marker }?.forEach { it.deleteRecursively() }
        marker.delete()
    }

    internal companion object {
        /** Taken by load, save, wipe, revoke and pin replacement, process-wide. */
        private val LOCK = Any()

        /** The session last read or written, so a request reads its pin without a Keystore decrypt. */
        @Volatile internal var cached: Session? = null

        internal const val ALIAS = "session"
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private const val VERSION: Byte = 1
        private const val IV = 12
    }
}

private object AndroidKeys : Keys {
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun get() = keyStore().getKey(SessionStore.ALIAS, null) as SecretKey?

    override fun aliases(): List<String> = keyStore().aliases().toList()

    override fun delete(alias: String) = keyStore().deleteEntry(alias)

    override fun create(): SecretKey = try {
        generate(strongBox = true)
    } catch (_: StrongBoxUnavailableException) {
        generate(strongBox = false)
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(SessionStore.ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
    }
}
