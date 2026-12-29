package org.kysecurity.drive

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import org.json.JSONObject
import org.kysecurity.drive.core.DamagedMarks
import org.kysecurity.drive.core.Drive
import org.kysecurity.drive.core.Marks
import org.kysecurity.drive.core.PhoneTime
import org.kysecurity.drive.core.PinStore
import org.kysecurity.drive.core.TlsPin
import org.kysecurity.drive.core.UnkeptMark
import org.kysecurity.drive.core.onThisPhone
import org.kysecurity.drive.lock.Lock
import java.io.File
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.UnrecoverableKeyException
import java.util.Base64
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * A linked phone: the server, the device token, the account it belongs to, the alias of its
 * signing key ([DeviceSigningKey]; empty for a phone linked before signing) and its TLS [pin]
 * (null for a phone linked before pinning: its next 2xx answer pins the leaf it came over).
 * [marks]: this phone keeps a list of what is encrypted ([SessionStore.marks]).
 * [org] and [deviceId] belong to a link made by signing in ([SignInFlow]) and are empty for a scanned one.
 * [signInAt]: when that was, or when the server first confirmed it since the phone last started ([SessionStore.signInConfirmed]).
 */
data class Session(val origin: String, val token: String, val userId: String, val user: String, val device: String, val keyAlias: String = "", val pin: TlsPin? = null, val marks: Boolean = false, val org: String = "", val deviceId: String = "", val signInAt: PhoneTime? = null) {
    /** Made by signing in with an account. Such a link only reads, and needs a new sign-in about once a day. */
    val signedIn: Boolean get() = deviceId.isNotEmpty()

    /**
     * Whether this phone's own clock says that the sign-in's time is up. So also after a restart, or with
     * no known start, until the server confirms the sign-in. Pauses access and deletes nothing.
     */
    fun signInOver(now: PhoneTime): Boolean = signedIn && signInAt?.within(SIGN_IN_MS, now) != true

    val host: String get() = origin.removePrefix("https://")

    /** A key the session names but the Keystore lost signs nothing, and the server refuses the token. */
    fun api(context: Context) = driveApi(origin, token, keyAlias.takeIf { it.isNotEmpty() }?.let { DeviceSigningKey.load(it) }, SessionStore(context).pins(token))

    /** The only way the app builds a [Drive]: with what this phone has seen as encrypted. */
    fun drive(context: Context) = Drive(api(context), SessionStore(context).marks(this))
}

/** How long a sign-in with an account lasts at most. The server's limit is the same. */
internal const val SIGN_IN_MS = 24 * 60 * 60 * 1000L

/**
 * Every server of the hosted service, staging too, stores only encrypted files, whatever it answers.
 * Only the store reviewers' demo server holds readable samples.
 */
internal fun alwaysEncrypted(origin: String, review: String = BuildConfig.REVIEW_APP_ORIGIN): Boolean {
    val host = runCatching { java.net.URI(origin).host }.getOrNull()?.lowercase()?.trimEnd('.') ?: return false
    return (host == "krotri.app" || host.endsWith(".krotri.app")) && origin.removeSuffix(":443") != review
}

/** What [SessionStore.revoke] did. */
enum class Ending {
    /** Everything the revocation calls for is gone. */
    DONE,

    /** Something is left; it is tried again on every load. */
    UNFINISHED,

    /** The revocation was about an earlier link, so nothing was touched. */
    OTHER_LINK,
}

/** A new link has to wait: what the last one's end calls for isn't finished ([SessionStore.unfinished]). */
class UnfinishedWipe : IOException("the last wipe is not finished")

/** The phone's link is not the one a new link was to replace ([SessionStore.linked]). */
class LinkChanged : IOException("the link changed meanwhile")

/**
 * A sign-in between its start and its end: the alias of the signing key it offers, the browser half
 * ([BrowserSignIn.save]; null once a link was accepted) and the server's leaf met at the start. It
 * stays until a sign-in succeeds, so that the next try offers the same key: should an answer get
 * lost, the server holds either the session's key or this one.
 */
internal class KeptSignIn(val key: String, val saved: ByteArray? = null, val leaf: String? = null)

/** The app's Keystore entries, as [SessionStore] and [FloorsStore] need them. */
internal interface Keys {
    /** The AES key called [alias], or null when there is none. Throws while the Keystore cannot answer. */
    fun get(alias: String): SecretKey?
    fun create(alias: String): SecretKey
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
    /** Drops the vault keys held in memory, and with them every open workspace. Called under this store's lock. */
    private val closeVaults: () -> Unit,
    /** Forgets the app lock, every other preference and in-memory state. Throws while one of them is left. */
    private val forgetApp: () -> Unit,
) {
    constructor(context: Context) : this(
        context.noBackupFilesDir,
        listOf(context.cacheDir, context.filesDir),
        AndroidKeys,
        OpenProvider::forget,
        Vaults::close,
        {
            DemoMode.exit()
            HostedSignIn.reset()
            ReviewExchangeState.reset()
            val app = context.applicationContext
            val others = listOf(Settings.PREFS, OUTAGE_PREFS).map { app.getSharedPreferences(it, Context.MODE_PRIVATE).edit().clear().commit() }
            check(Lock.forget(app) && others.all { it }) { "could not clear the preferences" }
            File(app.dataDir, "shared_prefs").takeIf { it.exists() }?.syncDirectory() // a power cut must not bring the PIN back
        },
    )

    private val file = File(dir, "session")
    private val marker = File(dir, "wiping")

    /** A confirmed revocation that isn't carried out yet: [digest] of its link's token, and its wipe flag. */
    private val record = File(dir, "revoked")

    /**
     * What was seen as encrypted, a [digest] per line: no server, workspace or name. The last line is
     * the [digest] of the others, so a damaged file stops the caller instead of losing marks.
     */
    private val encrypted = File(dir, "encrypted")
    private val encryptedNext = File(dir, "encrypted.tmp")

    /** The account's vault identity, for the session it names only; and a [KeptSignIn]. Neither opens while the phone is locked. */
    private val identity = File(dir, IDENTITY)
    private val signIn = File(dir, SIGN_IN)

    fun load(): Session? = synchronized(LOCK) { read() }

    /** Whether a wipe has begun and isn't finished. [load] goes on with it. */
    val wiping: Boolean get() = begun || marker.exists()

    /** Whether a revocation could remove something: a link, also one that can't be read now, or the rest of a [wipe]. */
    val removable: Boolean get() = file.exists() || wiping

    /**
     * Whether a new link has to wait: for the rest of a [wipe], or for a confirmed revocation that may be
     * about the stored session. Replacing that one would forget what the revocation calls for. Changes nothing.
     */
    val unfinished: Boolean get() = synchronized(LOCK) {
        if (wiping) return true
        if (!file.exists()) return false
        val revoked = try {
            unrecorded ?: pending() ?: return false
        } catch (_: IOException) {
            return true
        }
        (cached ?: open())?.let { revoked.link == digest(it.token) } ?: true
    }

    private fun read(): Session? {
        if (wiping && !wipe()) return null
        if (!file.exists()) return null
        unrecorded?.let(::record)
        val s = cached ?: open() ?: return null
        // A record that can't be read may be about this link.
        val revoked = try {
            unrecorded ?: pending() ?: return s
        } catch (_: IOException) {
            return null
        }
        if (revoked.link != digest(s.token)) {
            settled() // about an earlier link
            return s
        }
        end(s, revoked.wipe)
        return null
    }

    private fun open(): Session? =
        // An unreadable session is kept: the Keystore may only be busy, and the next load tries
        // again. If it is really lost, linking again replaces it.
        runCatching {
            val json = JSONObject(unseal(checkNotNull(keys.get(ALIAS)), file.readBytes()).toString(Charsets.UTF_8))
            val pin = json.optString("pin").takeIf { it.isNotEmpty() }?.let { TlsPin(it, json.optString("identity_key").ifEmpty { null }, json.optLong("pin_issued_at")) }
            Session(json.getString("origin"), json.getString("token"), json.getString("user_id"), json.getString("user"), json.getString("device"), json.optString("key"), pin, json.optBoolean("marks"), json.optString("org"), json.optString("device_id"), if (json.has("sign_in_boot")) PhoneTime(json.getLong("sign_in_ms"), json.getInt("sign_in_boot")) else null)
        }.onSuccess { cached = it }.getOrNull()

    /** Stores [s]. Only a new link, [linking], may replace a session key the Keystore can no longer use. */
    fun save(session: Session, linking: Boolean = false): Unit = synchronized(LOCK) {
        // The note that a list exists is never lost to a caller that held the session before it was made.
        val s = session.copy(marks = session.marks || encrypted.exists() || encryptedNext.exists() || cached?.let { it.token == session.token && it.marks } == true)
        if (if (linking) unfinished else wiping) throw UnfinishedWipe() // never finished here: it would delete the new link's signing key
        if (linking) dir.syncDirectory() // the marker of an earlier wipe must not come back after a power cut
        val json = JSONObject().put("origin", s.origin).put("token", s.token).put("user_id", s.userId).put("user", s.user).put("device", s.device).put("key", s.keyAlias).put("marks", s.marks).put("org", s.org).put("device_id", s.deviceId)
        s.signInAt?.let { json.put("sign_in_ms", it.elapsedMs).put("sign_in_boot", it.boot) }
        s.pin?.let { json.put("pin", it.leaf).put("identity_key", it.identityKey.orEmpty()).put("pin_issued_at", it.statementIssuedAt) }
        val data = json.toString().toByteArray()
        val sealed = try {
            seal(keys.get(ALIAS) ?: keys.create(ALIAS), data)
        } catch (e: InvalidKeyException) {
            if (linking) seal(keys.create(ALIAS), data) else throw e
        } catch (e: UnrecoverableKeyException) {
            if (linking) seal(keys.create(ALIAS), data) else throw e
        }
        val tmp = File(dir, "session.tmp")
        tmp.writeBytes(sealed)
        check(tmp.renameTo(file)) { "could not store the session" }
        cached = s
    }

    /**
     * Stores [next], which a finished sign-in made, in place of the session holding [expected] (null:
     * there was none). It lands only while that is still so and [next]'s signing key still exists: a
     * wipe or an unlink during the sign-in is never undone. The replaced link's identity goes first, and
     * while it can't be deleted nothing is stored; its signing key goes after, tried again by [sweep].
     */
    fun signedIn(expected: String?, next: Session): Unit = synchronized(LOCK) {
        if (read()?.token != expected || next.keyAlias !in keys.aliases()) throw IOException("the session has ended")
        if (unfinished) throw UnfinishedWipe()
        closeVaults()
        try {
            drop(identity)
        } catch (e: Exception) {
            throw IOException("could not delete the last identity", e)
        }
        save(next, linking = true)
        sweep(next, null)
    }

    /**
     * Stores [next], which a code made, in place of the session holding [expected] (null: there was
     * none that could be read). It lands only while that is still so: one that ended or was replaced
     * meanwhile stays that way, and a key that a wipe took makes no link. What an earlier sign-in left
     * goes first: a link made with a code has no vault identity and waits for no sign-in, and while
     * either can't be deleted nothing is stored. Signing keys go after, tried again by [sweep].
     */
    fun linked(expected: String?, next: Session): Unit = synchronized(LOCK) {
        val old = read()
        if (unfinished) throw UnfinishedWipe()
        if (old?.token != expected || next.keyAlias !in keys.aliases()) throw LinkChanged()
        closeVaults()
        try {
            drop(identity)
            drop(signIn)
        } catch (e: Exception) {
            throw IOException("could not delete the last sign-in", e)
        }
        save(next, linking = true)
        sweep(next, null)
    }

    /**
     * Makes the signing key for a code, with [make], which returns its alias. Until [codeDone] only a
     * [wipe] takes it: the end of another link meanwhile must not leave the new one without its key.
     */
    fun keyForCode(make: () -> String): String = synchronized(LOCK) { make().also { redeeming += it } }

    /** The code of [alias] is redeemed or given up. */
    fun codeDone(alias: String): Unit = synchronized(LOCK) { redeeming -= alias }

    /**
     * The server confirmed the sign-in of the session holding [token], asked at [asked]. True while its
     * time isn't up. After a restart it counts from [asked]; within one start nothing makes it longer.
     */
    fun signInConfirmed(token: String, asked: PhoneTime): Boolean = synchronized(LOCK) {
        val s = read()?.takeIf { it.token == token } ?: throw IOException("the session has ended")
        if (s.signInAt?.boot == asked.boot) return !s.signInOver(asked)
        onThisPhone { save(s.copy(signInAt = asked)) }
        true
    }

    /**
     * Deletes what earlier links of this phone left: every signing key but [s]'s own, the [offered] one
     * and those of codes being redeemed, and without [offered] the finished sign-in too. What fails is
     * tried again by each later step of a sign-in, by the next link and by the end of this one.
     */
    private fun sweep(s: Session, offered: String?) {
        if (offered == null) runCatching { drop(signIn) }
        runCatching { signingKeys() }.getOrDefault(emptyList()).filter { it != s.keyAlias && it != offered && it !in redeeming }.forEach { runCatching { keys.delete(it) } }
    }

    /**
     * The signing key the last unfinished sign-in offered, which the server may hold since: the next one
     * offers it again. Known also while the rest of [keptSignIn] can't be read. Null when there is none.
     */
    internal fun offerable(): String? = synchronized(LOCK) {
        val own = read()?.keyAlias
        offeredKey()?.takeIf { it != own }
    }

    private fun offeredKey(): String? = runCatching { JSONObject(signIn.readText()).getString("key") }.getOrNull()?.takeIf { it.startsWith(DeviceSigningKey.PREFIX) }

    private fun signingKeys() = keys.aliases().filter { it.startsWith(DeviceSigningKey.PREFIX) }

    /** The vault identity of [s]'s sign-in; null when there is none, none that can be read now, or [s] isn't the stored session any more. */
    fun identity(s: Session): ByteArray? = synchronized(LOCK) {
        runCatching {
            check(read()?.token == s.token)
            val json = JSONObject(unseal(checkNotNull(keys.get(IDENTITY)), identity.readBytes()).toString(Charsets.UTF_8))
            check(json.getString("link") == digest(s.token))
            Base64.getDecoder().decode(json.getString("identity"))
        }.getOrNull()
    }

    /** Stores [data] as the identity of the session holding [token], only while that is the stored one. */
    fun saveIdentity(token: String, data: ByteArray): Unit = synchronized(LOCK) {
        val s = read()?.takeIf { it.token == token } ?: throw IOException("the session has ended")
        store(identity, JSONObject().put("link", digest(token)).put("identity", Base64.getEncoder().encodeToString(data)))
        sweep(s, null)
    }

    /** The sign-in this phone waits for or last tried; null when there is none, or none that can be read now. */
    internal fun keptSignIn(): KeptSignIn? = synchronized(LOCK) {
        runCatching {
            val sealed = Base64.getDecoder().decode(JSONObject(signIn.readText()).getString("sealed"))
            val json = JSONObject(unseal(checkNotNull(keys.get(SIGN_IN)), sealed).toString(Charsets.UTF_8))
            KeptSignIn(json.getString("key"), json.optString("saved").ifEmpty { null }?.let(Base64.getDecoder()::decode), json.optString("leaf").ifEmpty { null })
        }.getOrNull()
    }

    /** Stores [kept], unless a wipe took its signing key meanwhile. The key's name, no secret, stays readable without the Keystore. */
    internal fun keepSignIn(kept: KeptSignIn): Unit = synchronized(LOCK) {
        val s = read()
        if (wiping) throw UnfinishedWipe()
        if (kept.key !in keys.aliases()) throw IOException("the sign-in has ended")
        store(signIn, JSONObject().put("key", kept.key).put("saved", kept.saved?.let(Base64.getEncoder()::encodeToString).orEmpty()).put("leaf", kept.leaf.orEmpty())) {
            JSONObject().put("key", kept.key).put("sealed", Base64.getEncoder().encodeToString(it)).toString().toByteArray()
        }
        s?.let { sweep(it, kept.key) }
    }

    /** Replaces [target] whole and for good, under a new Keystore key of the same name. [wrap] makes the file from what is sealed. */
    private fun store(target: File, json: JSONObject, wrap: (ByteArray) -> ByteArray = { it }) {
        val tmp = File(dir, "${target.name}.tmp")
        tmp.outputStream().use {
            it.write(wrap(seal(keys.create(target.name), json.toString().toByteArray())))
            it.fd.sync()
        }
        check(tmp.renameTo(target)) { "could not store ${target.name}" }
        dir.syncDirectory()
    }

    /** Deletes a file of [store], its key first. */
    private fun drop(target: File) {
        keys.delete(target.name)
        for (f in listOf(File(dir, "${target.name}.tmp"), target)) check(f.delete() || !f.exists()) { "could not delete ${target.name}" }
    }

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
     * What this phone has seen as encrypted on [s]'s server. The hosted service is always marked,
     * whatever it answers. A mark survives a new link to the same server and goes with a [wipe]; like
     * [pins], it is added only while [s] is the stored session, so a late answer leaves nothing
     * behind a wipe.
     */
    fun marks(s: Session): Marks = object : Marks {
        private fun line(id: String) = digest("${s.origin}\n$id")

        /** A new list that was being written when the app or the phone stopped counts, and is put in place. */
        private fun seen(): List<String> = when {
            encryptedNext.exists() -> read(encryptedNext).also { onThisPhone(::replace) }
            encrypted.exists() -> read(encrypted)
            this@SessionStore.read()?.marks == true -> throw DamagedMarks() // there was one
            else -> emptyList()
        }

        /**
         * Notes in the session that a list exists, after the list itself: from now on a missing one is
         * damage. When the Keystore cannot do it now, the next mark or save does.
         */
        private fun note(stored: Session?) {
            if (stored != null && !stored.marks) runCatching { save(stored.copy(marks = true)) }
        }

        private fun read(list: File): List<String> {
            val lines = onThisPhone { list.readLines() }
            val marks = lines.dropLast(1)
            if (marks.isEmpty() || lines.last() != digest(marks.joinToString("\n"))) throw DamagedMarks()
            return marks
        }

        private fun replace() {
            if (!encryptedNext.renameTo(encrypted)) throw IOException("could not store what is encrypted")
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) } // a power cut must not undo the rename
        }

        override fun has(id: String): Boolean = synchronized(LOCK) {
            if (id == Marks.SERVER && alwaysEncrypted(s.origin)) return true
            val seen = seen()
            if (unkept.isNotEmpty()) store(seen)
            line(id) in seen()
        }

        override fun add(id: String): Unit = synchronized(LOCK) {
            val seen = seen()
            val stored = this@SessionStore.read()
            if (line(id) !in seen) {
                if (stored?.token != s.token) throw IOException("the session has ended")
                unkept += line(id)
            }
            if (unkept.isNotEmpty()) store(seen)
            note(stored)
        }

        /** Adds what is [unkept] to the list. While that fails, every question about a mark fails too. */
        private fun store(seen: List<String>) {
            val marks = (seen + (unkept - seen.toSet())).joinToString("\n")
            try {
                try {
                    encryptedNext.outputStream().use {
                        it.write("$marks\n${digest(marks)}".toByteArray())
                        it.fd.sync() // a power cut must not leave an empty file behind the rename
                    }
                } catch (e: IOException) {
                    encryptedNext.delete() // a full disk must not look like a damaged list
                    throw e
                }
                replace()
            } catch (e: IOException) {
                throw UnkeptMark(e)
            }
            unkept.clear()
        }
    }

    /**
     * Ends the link after a confirmed revocation, but only while [token]'s session is still the
     * stored one: a late answer about an old link never touches its replacement. Without [wipe]
     * only the session, its key, its signing key and its vault identity go; every other key and file stays.
     *
     * It is recorded first. While anything it calls for is left, [Ending.UNFINISHED], [load] gives
     * no session and tries again, also when the storage couldn't record it.
     */
    fun revoke(token: String, wipe: Boolean): Ending = synchronized(LOCK) {
        if (wiping) return if (wipe()) Ending.DONE else Ending.UNFINISHED
        if (!file.exists()) return Ending.DONE
        val s = cached ?: open()
        if (s != null && s.token != token) return Ending.OTHER_LINK
        // An unreadable session may be this link's: recorded now, judged once it can be read.
        record(Revoked(digest(token), wipe))
        if (s == null) {
            closeFiles()
            closeVaults()
            return Ending.UNFINISHED
        }
        if (end(s, wipe)) Ending.DONE else Ending.UNFINISHED
    }

    /** Deletes what a revocation of [s] calls for; false while something is left. */
    private fun end(s: Session, wipe: Boolean): Boolean {
        if (wipe) return wipe()
        closeFiles()
        closeVaults()
        return runCatching {
            // The signing key goes first: without it, a session file that stays can't be used.
            if (s.keyAlias.isNotEmpty()) keys.delete(s.keyAlias)
            // A sign-in's identity and every other signing key go too, but not that of a code being redeemed.
            drop(identity)
            drop(signIn)
            signingKeys().filter { it !in redeeming }.forEach(keys::delete)
            // The note goes with the session. An empty list says "damaged" to the next link.
            if (s.marks && !encryptedNext.exists()) encrypted.createNewFile()
            check(file.delete()) { "could not delete the session" }
            cached = null
            // A sealing key left without a file is harmless: the next link reuses or replaces it.
            runCatching { keys.delete(ALIAS) }
            settled()
        }.isSuccess
    }

    internal class Revoked(val link: String, val wipe: Boolean)

    /** Puts [r] on the disk for good. Until that works it is held in memory, and every [load] tries again. */
    private fun record(r: Revoked) {
        unrecorded = r
        runCatching {
            val tmp = File(dir, "revoked.tmp")
            tmp.outputStream().use {
                it.write(JSONObject().put("link", r.link).put("wipe", r.wipe).toString().toByteArray())
                it.fd.sync()
            }
            check(tmp.renameTo(record)) { "could not record the revocation" }
            dir.syncDirectory()
        }.onSuccess { unrecorded = null }
    }

    /** The recorded revocation. Throws while the storage can't read it; one that is damaged says nothing. */
    private fun pending(): Revoked? {
        if (!record.exists()) return null
        val text = record.readText()
        return runCatching { JSONObject(text).let { Revoked(it.getString("link"), it.getBoolean("wipe")) } }.getOrNull()
    }

    /** Forgets a revocation that is carried out, or was about another link. */
    private fun settled() {
        unrecorded = null
        record.delete()
    }

    /** Names a link without its token, or a workspace without its ID. */
    private fun digest(token: String) = MessageDigest.getInstance("SHA-256").digest(token.toByteArray()).joinToString("") { "%02x".format(it) }

    /**
     * Crypto-shreds everything this app holds: the keys first, which makes the token and anything
     * else under them unreadable at once, then the files. Idempotent; safe when unlinked.
     *
     * The link, its keys and the app lock are touched only once a marker is on the disk ([mark]), which
     * makes an interrupted wipe resume on the next [load]. A phone that can't store one keeps them, gives
     * no session while the app runs and tries again on every [load].
     *
     * Only the safety records stay, files and keys ([FloorsStore.keepsFile], [FloorsStore.keepsKey]).
     *
     * True once nothing else is left, the PIN and settings included, and the marker is gone for good. Until then [save] refuses a new link.
     */
    fun wipe(): Boolean = synchronized(LOCK) {
        begun = true
        cached = null
        unkept.clear()
        closeFiles()
        closeVaults()
        if (!mark()) return false
        val forgotten = runCatching(forgetApp).isSuccess
        // A PIN that is still stored keeps its key: without it nobody could pass the lock to finish the wipe.
        runCatching(::foreignKeys).getOrDefault(emptyList()).filter { forgotten || it != Lock.PEPPER }.forEach { runCatching { keys.delete(it) } }
        runCatching(::copies).getOrDefault(emptyList()).forEach { it.deleteRecursively() }
        // A file whose kind can't be told now may be a safety record: it stays, and the wipe isn't finished.
        dir.listFiles().orEmpty().filter { runCatching { foreign(it) }.getOrDefault(false) }.forEach { it.deleteRecursively() }
        val done = runCatching {
            check(forgotten && copies().isEmpty() && list(dir).none(::foreign) && foreignKeys().isEmpty())
            (present() + dir).forEach { it.syncDirectory() }
            check(marker.delete())
            dir.syncDirectory() // a marker that came back would erase the next link
            unrecorded = null
        }.isSuccess
        begun = !done
        done
    }

    /**
     * Notes on the disk that a wipe has begun; false when that can't be done. On full storage the copies
     * of files go first, to make room, and then the session itself becomes the note: a rename needs none.
     */
    private fun mark(): Boolean {
        fun note(store: () -> Unit) = runCatching {
            store()
            dir.syncDirectory()
            check(marker.exists())
        }.isSuccess
        if (note { marker.createNewFile() }) return true
        runCatching(::copies).getOrDefault(emptyList()).forEach { it.deleteRecursively() }
        return note { marker.createNewFile() } || note { check(file.renameTo(marker)) }
    }

    /** What is in [folder]. An error is never taken for an empty folder. */
    private fun list(folder: File): List<File> = folder.listFiles()?.toList() ?: throw IOException("could not list this app's files")

    /** The cache folders, but for those that surely don't exist. */
    private fun present() = caches.filterNot { Files.notExists(it.toPath()) }

    private fun copies() = present().flatMap(::list)

    private fun foreign(file: File) = file != marker && !FloorsStore.keepsFile(file)

    private fun foreignKeys() = keys.aliases().filterNot(FloorsStore::keepsKey)

    internal companion object {
        /** Taken by load, save, wipe, revoke and pin replacement, process-wide. */
        private val LOCK = Any()

        /** The session last read or written, so a request reads its pin without a Keystore decrypt. */
        @Volatile internal var cached: Session? = null

        /** Marks met but not stored yet, as lines of the list. They stop every use of files until they are, or this process ends. */
        internal val unkept = mutableSetOf<String>()

        /** A wipe was asked for and isn't finished, also when the storage couldn't note it. */
        @Volatile internal var begun = false

        /** A confirmed revocation the storage couldn't record yet. */
        @Volatile internal var unrecorded: Revoked? = null

        /** Signing keys made for codes that are being redeemed ([keyForCode]). */
        internal val redeeming = mutableSetOf<String>()

        internal const val ALIAS = "session"

        /** Files, and the Keystore keys that seal them. */
        internal const val IDENTITY = "identity"
        internal const val SIGN_IN = "signin"
    }
}

internal object AndroidKeys : Keys {
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun get(alias: String) = keyStore().getKey(alias, null) as SecretKey?

    override fun aliases(): List<String> = keyStore().aliases().toList()

    override fun delete(alias: String) = keyStore().deleteEntry(alias)

    /** The session is small and gets a StrongBox key; a safety record is too large for that slow chip. */
    override fun create(alias: String): SecretKey = try {
        generate(alias, strongBox = alias == SessionStore.ALIAS)
    } catch (_: StrongBoxUnavailableException) {
        generate(alias, strongBox = false)
    }

    private fun generate(alias: String, strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            // Background work needs the session, and never these two.
            .setUnlockedDeviceRequired(alias == SessionStore.IDENTITY || alias == SessionStore.SIGN_IN)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
    }
}
