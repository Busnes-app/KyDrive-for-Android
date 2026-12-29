package org.kysecurity.drive

import org.kysecurity.drive.gocore.vaultmobile.Floors
import java.io.IOException

/** [store] as the Go library reads and writes it. An exception reaches Go as an error, and stays in [failed]. */
internal class GoFloors(private val store: FloorsStore) : Floors {
    @Volatile var failed: IOException? = null

    override fun load(): ByteArray = noting { store.load() }

    override fun save(data: ByteArray) = noting { store.save(data) }

    private fun <T> noting(use: () -> T): T = try {
        use()
    } catch (e: Exception) {
        failed = e as? IOException ?: IOException(e)
        throw e
    }
}
