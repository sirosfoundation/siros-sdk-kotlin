package org.siros.sdk.sample

import org.junit.Assert.assertFalse
import org.junit.Test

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
}
