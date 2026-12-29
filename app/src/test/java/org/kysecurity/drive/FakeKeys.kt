package org.kysecurity.drive

import java.security.KeyStoreException
import java.security.UnrecoverableKeyException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** Stand-in Keystore entries. */
internal class FakeKeys(vararg names: String) : Keys {
    val held = names.associateWith<String, SecretKey?> { null }.toMutableMap()
    var busy = false
    var unusable = false

    /** The Keystore doesn't even say which keys it has. */
    var silent = false

    /** Aliases whose next delete throws once, as a transient Keystore fault would. */
    val failDelete = mutableSetOf<String>()

    fun floors() = held.keys.filter(FloorsStore::keepsKey)

    override fun get(alias: String): SecretKey? = when {
        busy -> throw KeyStoreException("busy")
        unusable -> throw UnrecoverableKeyException("unusable")
        else -> held[alias]
    }
    override fun create(alias: String): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also {
        held[alias] = it
        unusable = false
    }
    override fun aliases() = if (silent) throw KeyStoreException("silent") else held.keys.toList()
    override fun delete(alias: String) {
        if (failDelete.remove(alias)) throw KeyStoreException("cannot delete $alias")
        held.remove(alias)
    }
}
