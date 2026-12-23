// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * H8 (docs/wscd-wia-settings-harmonization.md): the ONE place the wire vocabulary of
 * key-policy methods lives on this side of the FFI. siros-wscd-manager's
 * `KeyPolicy::validate` accepts exactly these strings; the SDK's [AndroidKeystoreSigner.AuthenticationMethod]
 * maps to them; the #187 reconciliation bug was born at exactly this boundary (the
 * weak-class string existed nowhere in the SDK's vocabulary until the biometric window
 * needed it). A change on either side must fail this test and its manager twin in the
 * same PR — the vocabulary is a contract, not a coincidence.
 */
class WscdKeyPolicyVocabularyTest {

    @Test
    fun theWireVocabularyIsExactlyTheManagersAcceptedMethods() {
        // siros-wscd-manager v0.18.1, types.rs KeyPolicy::{BIOMETRIC, BIOMETRIC_WEAK,
        // DEVICE_CREDENTIAL} — the strings the FFI carries and the manager validates.
        assertEquals(
            mapOf(
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC to "biometric",
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK to "biometric_weak",
                AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL to "device_credential",
            ),
            WscdKeyPolicy.wireNames,
        )
    }

    @Test
    fun everyAuthenticationMethodHasAWireName() {
        AndroidKeystoreSigner.AuthenticationMethod.entries.forEach { method ->
            check(method in WscdKeyPolicy.wireNames.keys) {
                "AuthenticationMethod.$method has no wire name — the manager cannot receive it. " +
                    "Add it to the manager's KeyPolicy first (never a local string): the vocabulary " +
                    "is a contract, not a coincidence."
            }
        }
    }

    @Test
    fun theSignersOwnMethodNamesAreTheSameVocabulary() {
        // userAuthenticationName feeds the SCA factors and the attestation
        // readback — a second spelling of the same strings would drift.
        AndroidKeystoreSigner.AuthenticationMethod.entries.forEach { method ->
            assertEquals(
                WscdKeyPolicy.wireNames.getValue(method),
                AndroidKeystoreSigner.userAuthenticationName(method),
            )
        }
    }
}

/** The wire vocabulary, in one place: [AndroidKeystoreSigner.AuthenticationMethod] ↔ the manager's strings. */

