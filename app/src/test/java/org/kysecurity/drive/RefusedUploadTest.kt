package org.kysecurity.drive

import org.junit.Assert.assertEquals
import org.junit.Test

class RefusedUploadTest {
    /** The names KyDrive's driveError gives a 413; a server that names none, or a new one, gets both causes. */
    @Test
    fun eachLimitHasItsOwnText() {
        val texts = mapOf(
            "workspace_quota" to R.string.error_quota,
            "file_size_limit" to R.string.error_file_size,
            "upload_session_limit" to R.string.error_upload_sessions,
            "storage_grant_missing" to R.string.error_storage,
            "storage_grant_expired" to R.string.error_storage,
            "storage_grant_exhausted" to R.string.error_storage,
            "" to R.string.error_quota_or_size,
            "chunk_size_limit" to R.string.error_quota_or_size,
        )
        assertEquals(texts, texts.mapValues { refusedUpload(it.key) })
    }
}
