package org.kysecurity.drive

import org.kysecurity.drive.gocore.vaultmobile.Floors

/** [store] as the Go library reads and writes it. An exception reaches Go as an error. */
internal class GoFloors(private val store: FloorsStore) : Floors {
    override fun load(): ByteArray = store.load()

    override fun save(data: ByteArray) = store.save(data)
}
