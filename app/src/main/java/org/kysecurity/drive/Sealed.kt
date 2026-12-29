package org.kysecurity.drive

import java.io.File
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val TRANSFORM = "AES/GCM/NoPadding"
private const val VERSION: Byte = 1
private const val IV = 12

/** Returns once a power cut can't undo what was created, renamed or deleted in this directory. */
internal fun File.syncDirectory() = FileChannel.open(toPath(), StandardOpenOption.READ).use { it.force(true) }

/** [data] under a Keystore AES-GCM [key]: a version byte, the IV and the ciphertext. */
internal fun seal(key: SecretKey, data: ByteArray): ByteArray {
    val cipher = Cipher.getInstance(TRANSFORM).apply { init(Cipher.ENCRYPT_MODE, key) }
    return byteArrayOf(VERSION) + cipher.iv + cipher.doFinal(data)
}

/** What [seal] was given. Throws for anything else, and while the Keystore cannot answer. */
internal fun unseal(key: SecretKey, sealed: ByteArray): ByteArray {
    if (sealed.size <= 1 + IV || sealed[0] != VERSION) throw IOException("not a sealed file")
    val cipher = Cipher.getInstance(TRANSFORM)
    cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, 1, IV))
    return cipher.doFinal(sealed, 1 + IV, sealed.size - 1 - IV)
}
