package org.siros.sdk.sample

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Regression guards for secrets that must never be compiled into sample callbacks. */
class SampleSecretHandlingTest {
    @Test
    fun viewModelContainsNoHardcodedPinOrTransactionCodeExtractor() {
        val bytes = checkNotNull(
            checkNotNull(javaClass.classLoader).getResourceAsStream("org/siros/sdk/sample/WalletViewModel.class"),
        ).use { it.readBytes() }.toString(Charsets.ISO_8859_1)

        assertFalse("a repository-known knowledge factor must never return", "test-pin-1234" in bytes)
        assertFalse("transaction codes must come from the user, not the description", "Auto-providing tx_code" in bytes)
        assertFalse("authorization URLs can carry credentials and must not be logged", "Opening browser: " in bytes)
    }

    @Test
    fun credentialTemplatesUseOnlySanitizedPngs() {
        val path = "sample-app/src/main/kotlin/org/siros/sdk/sample/CredentialCard.kt"
        val source = listOf(File(path), File(path.removePrefix("sample-app/")))
            .firstOrNull { it.isFile }?.readText()
        assertTrue("CredentialCard.kt not found", source != null)
        source ?: return
        assertTrue("templates must use the logo SVG guard/rasterizer", "LogoSanitizer.sanitizeBytes" in source)
        assertTrue("remote templates must use bounded public HTTPS", "SafeDocumentFetcher" in source)
        assertFalse("issuer XML must not reach Coil's SVG decoder", "SvgDecoder.Factory" in source)
    }

    @Test
    fun releaseLoggingHasAnExplicitSilentTree() {
        val path = "sample-app/src/main/kotlin/org/siros/sdk/sample/SampleApplication.kt"
        val source = listOf(File(path), File(path.removePrefix("sample-app/")))
            .firstOrNull { it.isFile }?.readText()
        assertTrue("SampleApplication.kt not found", source != null)
        source ?: return
        assertTrue("DebugTree must be conditional", "if (BuildConfig.DEBUG)" in source)
        assertTrue("release must install a redacting/silent tree", "Timber.plant(ReleaseTree)" in source)
        assertTrue(
            "the release tree must suppress every message",
            Regex("ReleaseTree[\\s\\S]*override fun log\\([^)]*\\) = Unit").containsMatchIn(source),
        )
    }
}
