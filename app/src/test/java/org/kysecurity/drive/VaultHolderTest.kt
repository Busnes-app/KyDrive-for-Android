package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test
import org.kysecurity.drive.core.VaultError
import org.kysecurity.drive.core.VaultKind
import java.io.IOException

/** The keys of one sign-in never outlive it. */
class VaultHolderTest {
    private val holder = VaultHolder()

    private class Client : VaultClient {
        var closed = 0
        override fun check(vault: String, kind: VaultKind, accepted: List<String>) = error("not asked here")
        override fun acceptKey(user: String, fingerprint: String) = Unit
        override fun confirmReduced(vault: String) = Unit
        override fun recheck() = Unit
        override fun report() = Unit
        override fun close() { closed++ }
    }

    @Test
    fun oneClientServesASignInUntilItEnds() {
        val first = holder.get("a", ::Client) as Client
        assertSame(first, holder.get("a") { error("opened twice") })
        holder.close()
        assertEquals(1, first.closed)
        assertNotSame(first, holder.get("a", ::Client))
    }

    @Test
    fun anotherSignInReplacesTheClient() {
        val first = holder.get("a", ::Client) as Client
        val second = holder.get("b", ::Client) as Client
        assertEquals(1 to 0, first.closed to second.closed)
        assertSame(second, holder.get("b") { error("opened twice") })
    }

    @Test
    fun aClientThatOpenedWhileTheSignInEndedIsNeverUsed() {
        val late = Client()
        assertThrows("no outage", VaultError::class.java) {
            holder.get("a") {
                holder.close()
                late
            }
        }
        assertEquals(1, late.closed)
        assertNotSame(late, holder.get("a", ::Client))
    }

    @Test
    fun ofTwoOpenedAtOnceOneStays() {
        val (first, second) = Client() to Client()
        val used = holder.get("a") {
            holder.get("a") { first }
            second
        }
        assertSame(first, used)
        assertEquals(0 to 1, first.closed to second.closed)
    }

    @Test
    fun aFailedOpeningKeepsNothing() {
        assertThrows(IOException::class.java) { holder.get("a") { throw IOException("no answer") } }
        val next = Client()
        assertSame(next, holder.get("a") { next })
    }
}
