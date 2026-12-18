package org.siros.sdk.keystore

import org.junit.Assert.assertEquals
import org.junit.Test
import org.siros.sdk.credentials.CertificationInfo
import uniffi.siros_wscd_manager.FfiCertificationLevel

class UniFFISignerCertificationTest {
    @Test
    fun `structural attestation never claims an unevaluated certification scheme`() {
        FfiCertificationLevel.entries.forEach { level ->
            assertEquals(
                "Structural level $level carries no scheme evaluation",
                CertificationInfo.None,
                sdkCertificationFor(level),
            )
            assertEquals("none", sdkCertificationFor(level).toJsonValue())
        }
    }
}
