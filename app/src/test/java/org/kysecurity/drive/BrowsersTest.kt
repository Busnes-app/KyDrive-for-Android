package org.kysecurity.drive

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.drive.core.RequestSigning

class BrowsersTest {
    @Test
    fun onlyTheMakersOwnCertificateCounts() {
        val maker = "maker".toByteArray()
        val other = "other".toByteArray()
        val expected = RequestSigning.sha256Hex(maker)
        assertTrue(signedOnlyBy(expected, listOf(maker)))
        assertFalse(signedOnlyBy(expected, listOf(other)))
        assertFalse("a second signer beside it", signedOnlyBy(expected, listOf(maker, other)))
        assertFalse(signedOnlyBy(expected, emptyList()))
    }
}
