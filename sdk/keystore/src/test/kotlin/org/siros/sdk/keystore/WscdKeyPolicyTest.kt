// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * [WscdKeyPolicy] is the host's whole key-policy decision (siros-wscd-manager #183):
 * every member is the host's choice, the Keystore bakes exactly these in, and the
 * backend's instance-key gate reads them back from the attestation chain. These
 * tests pin the validation (the platform's window-compatible set — the #186 rule
 * that killed the lockscreen PIN pad), the value semantics a settings surface
 * needs (equality by members), and the wire form the manager validates.
 */
class WscdKeyPolicyTest {

    @Test
    fun aPerUsePolicyAcceptsTheStrongClass() {
        val policy = WscdKeyPolicy(
            userAuthenticationMethods = setOf(
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC,
                AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
            ),
            authenticationValiditySeconds = 0,
            unlockedDeviceRequired = true,
        )
        assertEquals(0, policy.authenticationValiditySeconds)
        assertEquals(2, policy.userAuthenticationMethods.size)
        assertTrue(policy.unlockedDeviceRequired)
    }

    @Test
    fun aNegativeValidityWindowIsRefused() {
        try {
            WscdKeyPolicy(emptySet(), authenticationValiditySeconds = -1, unlockedDeviceRequired = true)
            fail("a negative window must be refused")
        } catch (e: IllegalArgumentException) {
            assertEquals("authenticationValiditySeconds must not be negative", e.message)
        }
    }

    @Test
    fun aValidityWindowRefusesStrongBiometric() {
        try {
            WscdKeyPolicy(
                setOf(AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC),
                authenticationValiditySeconds = 30,
                unlockedDeviceRequired = true,
            )
            fail("the platform has no validity window for STRONG biometric keys")
        } catch (e: IllegalArgumentException) {
            assertEquals(
                "a validity window (authenticationValiditySeconds > 0) is incompatible with BIOMETRIC (STRONG) methods",
                e.message,
            )
        }
    }

    @Test
    fun aValidityWindowMustNameWhatOneAuthenticationUnlocks() {
        try {
            WscdKeyPolicy(emptySet(), authenticationValiditySeconds = 30, unlockedDeviceRequired = true)
            fail("a window with no methods would unlock for nobody")
        } catch (e: IllegalArgumentException) {
            assertEquals(
                "a validity window must name what one authentication unlocks (no methods given)",
                e.message,
            )
        }
    }

    @Test
    fun aValidityWindowAcceptsTheWeakClassAndTheDeviceCredential() {
        // The platform's window-compatible set (siros-wscd-manager #186): a
        // class 3 face/fingerprint unlock satisfies the weak class, so the
        // windowed shape prompts with the face once per flow.
        val policy = WscdKeyPolicy(
            userAuthenticationMethods = setOf(
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK,
                AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
            ),
            authenticationValiditySeconds = 30,
            unlockedDeviceRequired = true,
        )
        assertEquals(30, policy.authenticationValiditySeconds)
    }

    @Test
    fun equalityIsByMembersBecauseASettingsSurfaceNeedsIt() {
        val a = WscdKeyPolicy.strictPerUse()
        val b = WscdKeyPolicy(
            userAuthenticationMethods = setOf(
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC,
                AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
            ),
            authenticationValiditySeconds = 0,
            unlockedDeviceRequired = true,
        )
        assertEquals(a, b)
        assertEquals(a.hashCode(), b.hashCode())

        val differentWindow = WscdKeyPolicy.biometricWindow(30)
        assertNotEquals(a, differentWindow)
        assertNotEquals(a.hashCode(), differentWindow.hashCode())

        val relaxedLock = b.let {
            WscdKeyPolicy(it.userAuthenticationMethods, it.authenticationValiditySeconds, false)
        }
        assertNotEquals(b, relaxedLock)

        assertEquals(
            "WscdKeyPolicy(methods=${b.userAuthenticationMethods}, window=0s, unlocked=true)",
            b.toString(),
        )
    }

    @Test
    fun toFfiCarriesExactlyTheMembersTheManagerValidates() {
        val windowed = WscdKeyPolicy.biometricWindow(30).toFfi()
        assertEquals(
            listOf("biometric_weak", "device_credential").sorted(),
            windowed.userAuthenticationMethods.sorted(),
        )
        assertEquals(30u, windowed.authenticationValiditySeconds)
        assertTrue(windowed.unlockedDeviceRequired)

        val strict = WscdKeyPolicy.strictPerUse().toFfi()
        assertEquals(listOf("biometric", "device_credential").sorted(), strict.userAuthenticationMethods.sorted())
        assertEquals(0u, strict.authenticationValiditySeconds)
        assertTrue(strict.unlockedDeviceRequired)
    }

    @Test
    fun thePresetsAreTheTwoDocumentedShapes() {
        val strict = WscdKeyPolicy.strictPerUse()
        assertEquals(
            setOf(
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC,
                AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
            ),
            strict.userAuthenticationMethods,
        )
        assertEquals(0, strict.authenticationValiditySeconds)
        assertTrue(strict.unlockedDeviceRequired)

        val window = WscdKeyPolicy.biometricWindow(120)
        assertEquals(
            setOf(
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK,
                AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
            ),
            window.userAuthenticationMethods,
        )
        assertEquals(120, window.authenticationValiditySeconds)
        assertTrue(window.unlockedDeviceRequired)
    }
}
