// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import io.mockk.mockk
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.siros.sdk.credentials.CredentialDisclosureGuard
import org.siros.sdk.credentials.NonDisclosurePolicy
import org.siros.sdk.wallet.dcapi.ExpectedOriginsMode

class WalletPolicyOptionsTest {
    private val base = WalletConfig(backendUrl = "https://backend.example")

    private var savedPolicy = CredentialDisclosureGuard.policy

    @Before
    fun save() {
        savedPolicy = CredentialDisclosureGuard.policy
    }

    @After
    fun restore() {
        CredentialDisclosureGuard.policy = savedPolicy
    }

    @Test
    fun theDefaultsReproduceTheWalletConfigDefaults() {
        val applied = WalletPolicyOptions().applyTo(base)
        assertSame(base.nonDisclosurePolicy, applied.nonDisclosurePolicy)
        assertEquals(base.dcApiExpectedOrigins, applied.dcApiExpectedOrigins)
        assertEquals(base.dcApiRequiresSignedRequest, applied.dcApiRequiresSignedRequest)
    }

    @Test
    fun applyToOverridesExactlyWhatItIsGiven() {
        val applied = WalletPolicyOptions(
            nonDisclosure = NonDisclosureMode.NONE,
            expectedOrigins = ExpectedOriginsMode.IF_PRESENT,
            signedRequest = SignedRequestRule.ALWAYS,
        ).applyTo(base)
        assertSame(NonDisclosurePolicy.NONE, applied.nonDisclosurePolicy)
        assertEquals(ExpectedOriginsMode.IF_PRESENT, applied.dcApiExpectedOrigins)
        assertTrue(applied.dcApiRequiresSignedRequest(emptyJsonObjectOf()))
    }

    @Test
    fun aMissingOrDamagedStoredValueFallsBackToThatOneDefault() {
        val chosen = WalletPolicyOptions(
            nonDisclosure = NonDisclosureMode.NONE,
            expectedOrigins = ExpectedOriginsMode.REQUIRED,
            signedRequest = SignedRequestRule.ALWAYS,
        )
        val read = WalletPolicyOptions.fromStored { key -> chosen.toStored()[key] }
        assertEquals(chosen, read)

        // A damaged setting is that one default, not a constructor failure.
        val damaged = WalletPolicyOptions.fromStored { "not-a-mode" }
        assertEquals(WalletPolicyOptions(), damaged)
    }

    private fun emptyJsonObjectOf(): kotlinx.serialization.json.JsonObject = kotlinx.serialization.json.JsonObject(emptyMap())
}
