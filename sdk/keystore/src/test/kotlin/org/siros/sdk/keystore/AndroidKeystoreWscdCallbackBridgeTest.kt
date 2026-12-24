// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import uniffi.siros_wscd_manager.FfiAlgorithm
import uniffi.siros_wscd_manager.FfiAndroidKeystoreSecurityLevel
import uniffi.siros_wscd_manager.FfiWscdException

/**
 * Exercises [AndroidKeystoreWscdCallbackBridge]'s own mapping/sequencing
 * logic (security-level mapping, StrongBoxUnavailable translation, the
 * sign-with-authentication dance) against a fully in-memory fake backend -
 * no device needed. What cannot be faithfully simulated off-device (that
 * Android's own Keystore refuses to let a Signature sign unless a genuine
 * biometric/device-credential prompt unlocked it) is out of scope here, same
 * as [AndroidKeystoreSignerTest]'s own doc comment explains for that class.
 */
class AndroidKeystoreWscdCallbackBridgeTest {

    private class FakeBackend(
        var strongBoxAvailable: Boolean = true,
        /** Simulates an ordinary (non-[KeystoreException], non-[FfiWscdException]) platform exception, e.g. a raw `android.security.KeyStoreException`. */
        var certificateChainFailsWithPlatformException: Boolean = false,
    ) : AndroidKeyStoreBackend {
        private class Entry(
            val level: AndroidKeystoreSigner.SecurityLevel,
            val methods: Set<AndroidKeystoreSigner.AuthenticationMethod>,
            val keyPair: java.security.KeyPair,
            /** The policy window this entry was generated with (siros-wscd-manager #183). */
            val authenticationValiditySeconds: Int = 0,
        )

        private val entries = linkedMapOf<String, Entry>()
        val deleted = mutableListOf<String>()

        /** When > 0, the next N newSignature calls throw UserNotAuthenticatedException — the windowed-key refusal (#510's shape). */
        var failNewSignatureNTimes: Int = 0

        override fun generate(
            alias: String,
            algorithm: String,
            attestationChallenge: ByteArray?,
            strongBox: Boolean,
            userAuthenticationMethods: Set<AndroidKeystoreSigner.AuthenticationMethod>,
            unlockedDeviceRequired: Boolean,
            authenticationValiditySeconds: Int,
        ): AndroidKeystoreSigner.SecurityLevel {
            if (strongBox && !strongBoxAvailable) throw AndroidKeyStoreBackend.StrongBoxUnavailable()
            val level = if (strongBox) AndroidKeystoreSigner.SecurityLevel.STRONGBOX else AndroidKeystoreSigner.SecurityLevel.TRUSTED_ENVIRONMENT
            val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(EcCurve.fromJwsAlgorithm(algorithm).jcaCurve)) }.generateKeyPair()
            entries[alias] = Entry(level, userAuthenticationMethods, keyPair, authenticationValiditySeconds)
            return level
        }

        override fun certificateChain(alias: String): List<ByteArray> {
            if (certificateChainFailsWithPlatformException) throw IllegalStateException("simulated raw platform failure")
            return emptyList()
        }

        override fun publicKey(alias: String) = entries.getValue(alias).keyPair.public as java.security.interfaces.ECPublicKey

        override fun securityLevel(alias: String): AndroidKeystoreSigner.SecurityLevel = entries.getValue(alias).level

        override fun userAuthenticationMethods(alias: String): Set<AndroidKeystoreSigner.AuthenticationMethod> = entries.getValue(alias).methods

        override fun userAuthenticationValidity(alias: String): Int = entries.getValue(alias).authenticationValiditySeconds

        override fun newSignature(alias: String): Signature {
            // The Keystore refuses a windowed key's use AT initSign time (#510's
            // finding: a try that started after newSignature() never reaches its
            // own catch) — so the refusal is simulated here, before the Signature
            // exists, exactly where the real one throws.
            if (failNewSignatureNTimes > 0) {
                failNewSignatureNTimes--
                throw android.security.keystore.UserNotAuthenticatedException("window closed (fake)")
            }
            return Signature.getInstance(EcCurve.of(publicKey(alias)).jcaSignature).apply { initSign(entries.getValue(alias).keyPair.private) }
        }

        override fun aliases(): List<String> = entries.keys.toList()

        override fun delete(alias: String) {
            entries.remove(alias)
            deleted += alias
        }
    }

    @Test
    fun generate_mapsSecurityLevelsToTheFfiEnum() {
        val backend = FakeBackend(strongBoxAvailable = true)
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)

        assertEquals(
            FfiAndroidKeystoreSecurityLevel.STRONG_BOX,
            bridge.generate("a", FfiAlgorithm.ES256, null, strongBox = true, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u),
        )
        assertEquals(
            FfiAndroidKeystoreSecurityLevel.TRUSTED_EXECUTION,
            bridge.generate("b", FfiAlgorithm.ES256, null, strongBox = false, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u),
        )
    }

    @Test
    fun generate_translatesStrongBoxUnavailableToTheTypedFfiException() {
        val bridge = AndroidKeystoreWscdCallbackBridge(FakeBackend(strongBoxAvailable = false))

        try {
            bridge.generate("a", FfiAlgorithm.ES256, null, strongBox = true, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u)
            fail("expected FfiWscdException.StrongBoxUnavailable")
        } catch (e: FfiWscdException.StrongBoxUnavailable) {
            // expected
        }
    }

    @Test
    fun sign_withNoAuthenticationRequired_producesAVerifiableRawSignature() {
        val backend = FakeBackend()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)
        bridge.generate("a", FfiAlgorithm.ES256, null, strongBox = true, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u)

        val data = "hello".toByteArray()
        val raw = bridge.sign("a", FfiAlgorithm.ES256, data)

        assertEquals(64, raw.size)
        // Verify under the SAME backend's public key, independently of the signing path - proves the raw r||s
        // bridge.sign returns is a real, valid signature, not just "some 64 bytes".
        val der = EcdsaSignatures.let {
            // Re-derive a DER signature is not available publicly; verify via java.security directly using
            // the raw r||s split back into DER, mirroring how a verifier would reconstruct it.
            val r = java.math.BigInteger(1, raw.copyOfRange(0, 32))
            val s = java.math.BigInteger(1, raw.copyOfRange(32, 64))
            derEncode(r, s)
        }
        val verifier = Signature.getInstance("SHA256withECDSA").apply {
            initVerify(backend.publicKey("a"))
            update(data)
        }
        assertTrue("the raw r||s signature must verify under the key's own public half", verifier.verify(der))
    }

    @Test
    fun sign_onAWindowedKey_insideAnOpenWindow_promptsNobody() {
        val backend = FakeBackend()
        var prompts = 0
        val bridge = AndroidKeystoreWscdCallbackBridge(backend, authenticator = { _ ->
            prompts++
            AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL
        })
        bridge.generate(
            "a", FfiAlgorithm.ES256, null,
            strongBox = true,
            userAuthenticationMethods = listOf("device_credential"),
            unlockedDeviceRequired = true,
            authenticationValiditySeconds = 30u,
        )

        val data = "hello".toByteArray()
        val raw = bridge.sign("a", FfiAlgorithm.ES256, data)

        // The whole point of the policy window (#183): a signature inside an open
        // window needs NO ceremony at all — the eight-prompts-per-issuance bug.
        assertEquals(0, prompts)
        assertEquals(64, raw.size)
    }

    @Test
    fun sign_onAWindowedKey_promptsOnlyOnTheKeystoresRefusal_andRetriesWithAFreshSignature() {
        val backend = FakeBackend()
        // The Keystore refuses the key's use at initSign time (#510: the refusal
        // fires before the Signature exists, so the try must cover newSignature).
        backend.failNewSignatureNTimes = 1
        val requests = mutableListOf<UserAuthenticationRequest>()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend, authenticator = { request ->
            requests.add(request)
            AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL
        })
        bridge.generate(
            "a", FfiAlgorithm.ES256, null,
            strongBox = true,
            userAuthenticationMethods = listOf("device_credential"),
            unlockedDeviceRequired = true,
            authenticationValiditySeconds = 30u,
        )

        val data = "hello".toByteArray()
        val raw = bridge.sign("a", FfiAlgorithm.ES256, data)

        // ONE prompt, without a CryptoObject (the platform has no crypto-bound
        // prompt for a windowed key), carrying the key's window and the window's
        // own method set — the weak biometric class is always named (the readback
        // may not carry it; the window's semantics are biometric-OR-credential).
        assertEquals(1, requests.size)
        assertNull("the windowed prompt must not bind a CryptoObject", requests.first().signature)
        assertEquals(30, requests.first().authenticationValiditySeconds)
        assertEquals(
            setOf(
                AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK,
            ),
            requests.first().allowed,
        )
        // The retry used a FRESH Signature: had it reused the half-consumed one,
        // this verification fails (it would have signed data || data).
        val r = java.math.BigInteger(1, raw.copyOfRange(0, 32))
        val s = java.math.BigInteger(1, raw.copyOfRange(32, 64))
        val verifier = Signature.getInstance("SHA256withECDSA").apply {
            initVerify(backend.publicKey("a"))
            update(data)
        }
        assertTrue("the retried signature must verify as exactly one pass over the data", verifier.verify(derEncode(r, s)))
    }

    @Test
    fun sign_withAuthenticationRequiredAndNoAuthenticatorConfigured_throwsAuthRequired() {
        val backend = FakeBackend()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend, authenticator = null)
        bridge.generate(
            "a",
            FfiAlgorithm.ES256,
            null,
            strongBox = true,
            userAuthenticationMethods = listOf("biometric"),
            unlockedDeviceRequired = false,
            authenticationValiditySeconds = 0u,
        )

        try {
            bridge.sign("a", FfiAlgorithm.ES256, "hello".toByteArray())
            fail("expected FfiWscdException.AuthRequired")
        } catch (e: FfiWscdException.AuthRequired) {
            // expected
        }
    }

    @Test
    fun sign_withAuthenticationRequiredAndAConfiguredAuthenticator_succeeds() = runTest {
        val backend = FakeBackend()
        val authenticator = UserAuthenticator { request -> AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC }
        val bridge = AndroidKeystoreWscdCallbackBridge(backend, authenticator)
        bridge.generate(
            "a",
            FfiAlgorithm.ES256,
            null,
            strongBox = true,
            userAuthenticationMethods = listOf("biometric"),
            unlockedDeviceRequired = false,
            authenticationValiditySeconds = 0u,
        )

        val raw = bridge.sign("a", FfiAlgorithm.ES256, "hello".toByteArray())
        assertEquals(64, raw.size)
    }

    @Test
    fun sign_whenTheAuthenticatorItselfFails_throwsAuthCancelledNotTheRawException() {
        val backend = FakeBackend()
        val authenticator = UserAuthenticator { _ -> throw java.io.IOException("sensor offline") }
        val bridge = AndroidKeystoreWscdCallbackBridge(backend, authenticator)
        bridge.generate(
            "a",
            FfiAlgorithm.ES256,
            null,
            strongBox = true,
            userAuthenticationMethods = listOf("biometric"),
            unlockedDeviceRequired = false,
            authenticationValiditySeconds = 0u,
        )

        try {
            bridge.sign("a", FfiAlgorithm.ES256, "hello".toByteArray())
            fail("expected FfiWscdException.AuthCancelled")
        } catch (e: FfiWscdException.AuthCancelled) {
            // The ceremony's own failure is the user's cancellation as far
            // as the manager is concerned — a raw exception must not cross
            // the FFI as an UnexpectedUniFFICallbackError.
            assertTrue(e.message!!.contains("user authentication failed or was cancelled"))
            assertTrue(e.message!!.contains("sensor offline"))
        }
    }

    @Test
    fun sign_whenTheAuthenticatorAnswersAMethodTheKeyDoesNotAllow_throwsAuthCancelled() {
        val backend = FakeBackend()
        val authenticator = UserAuthenticator { _ ->
            AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL
        }
        val bridge = AndroidKeystoreWscdCallbackBridge(backend, authenticator)
        bridge.generate(
            "a",
            FfiAlgorithm.ES256,
            null,
            strongBox = true,
            userAuthenticationMethods = listOf("biometric"),
            unlockedDeviceRequired = false,
            authenticationValiditySeconds = 0u,
        )

        try {
            bridge.sign("a", FfiAlgorithm.ES256, "hello".toByteArray())
            fail("expected FfiWscdException.AuthCancelled")
        } catch (e: FfiWscdException.AuthCancelled) {
            // The key answers for what it was generated with: a ceremony
            // that returns something else is a refusal, never a downgrade.
            assertTrue(e.message!!.contains("does not allow"))
        }
    }

    @Test
    fun publicKeyJwk_returnsAParseableEcJwk() {
        val backend = FakeBackend()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)
        bridge.generate("a", FfiAlgorithm.ES256, null, strongBox = true, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u)

        val jwk = kotlinx.serialization.json.Json.parseToJsonElement(bridge.publicKeyJwk("a")) as kotlinx.serialization.json.JsonObject
        assertEquals("EC", (jwk["kty"] as kotlinx.serialization.json.JsonPrimitive).content)
        assertEquals("P-256", (jwk["crv"] as kotlinx.serialization.json.JsonPrimitive).content)
    }

    @Test
    fun publicKeyJwk_includesAKidMatchingTheJwkThumbprintTheRustPluginComputesFromTheSameJwk() {
        val backend = FakeBackend()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)
        bridge.generate("a", FfiAlgorithm.ES256, null, strongBox = true, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u)

        val jwkJson = bridge.publicKeyJwk("a")
        val jwk = kotlinx.serialization.json.Json.parseToJsonElement(jwkJson) as kotlinx.serialization.json.JsonObject
        val kid = (jwk["kid"] as? kotlinx.serialization.json.JsonPrimitive)?.content
        assertTrue("publicKeyJwk must include a kid, or SirosWallet.extractProofKeyId cannot recover the holder key", !kid.isNullOrEmpty())

        // The Rust plugin (AndroidKeystorePlugin::finish_generate_key) independently derives the key's own kid via
        // jwk_thumbprint, which reads only the canonical crv/kty/x/y members and ignores any kid already present - so
        // the embedded kid must equal the RFC 7638 thumbprint of this exact JWK, computed the same way
        // KeypairIdentity's own thumbprint matching already relies on (nimbus-jose-jwt's JWK.computeThumbprint()).
        val independentThumbprint = com.nimbusds.jose.jwk.JWK.parse(jwkJson).computeThumbprint().toString()
        assertEquals(independentThumbprint, kid)
    }

    @Test
    fun generate_rejectsAnUnsupportedAuthenticationMethodInsteadOfSilentlyDroppingIt() {
        val backend = FakeBackend()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)

        try {
            bridge.generate(
                "a",
                FfiAlgorithm.ES256,
                null,
                strongBox = true,
                userAuthenticationMethods = listOf("some_future_method_this_bridge_does_not_know"),
                unlockedDeviceRequired = false,
                authenticationValiditySeconds = 0u,
            )
            fail("an unrecognized authentication method must be rejected, not silently dropped to an empty (unauthenticated) set")
        } catch (e: FfiWscdException.Plugin) {
            // expected - and, crucially, no key was generated as an unauthenticated fallback:
            assertEquals(emptyList<String>(), bridge.aliases())
        }
    }

    @Test
    fun certificateChain_translatesAnOrdinaryPlatformExceptionToATypedFfiException() {
        val backend = FakeBackend(certificateChainFailsWithPlatformException = true)
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)
        bridge.generate("a", FfiAlgorithm.ES256, null, strongBox = true, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u)

        try {
            bridge.certificateChain("a")
            fail("expected a typed FfiWscdException, not the raw platform exception to escape across the UniFFI callback boundary")
        } catch (e: FfiWscdException.Plugin) {
            // expected - an ordinary IllegalStateException from the backend must not reach UniFFI as an unexpected
            // callback error, bypassing the Rust side's typed cleanup/fallback handling.
        }
    }

    @Test
    fun delete_forwardsToTheBackend() {
        val backend = FakeBackend()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)
        bridge.generate("a", FfiAlgorithm.ES256, null, strongBox = true, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u)

        bridge.delete("a")

        assertEquals(listOf("a"), backend.deleted)
        assertEquals(emptyList<String>(), bridge.aliases())
    }

    /** Minimal DER `SEQUENCE { INTEGER r, INTEGER s }` encoder, for re-verifying [AndroidKeystoreWscdCallbackBridge.sign]'s raw output independently of [EcdsaSignatures]'s own (already separately tested) conversion logic. */
    @Test
    fun anEs384Key_isMadeOnP384_andSignsWithSha384() {
        val backend = FakeBackend()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)
        bridge.generate(
            "a",
            FfiAlgorithm.ES384,
            null,
            strongBox = false,
            userAuthenticationMethods = emptyList(),
            unlockedDeviceRequired = false,
            authenticationValiditySeconds = 0u,
        )
        assertEquals(EcCurve.P384, EcCurve.of(backend.publicKey("a")))

        val data = "hello".toByteArray()
        val raw = bridge.sign("a", FfiAlgorithm.ES384, data)
        assertEquals(96, raw.size)
        val ok = Signature.getInstance("SHA384withECDSA").run {
            initVerify(backend.publicKey("a"))
            update(data)
            verify(EcdsaSignatures.rawToDer(raw, EcCurve.P384))
        }
        assertTrue("the 96-octet r||s must verify with SHA-384 under the P-384 key", ok)
    }

    @Test
    fun strongBoxIsRefusedForEs384_andUnsupportedAlgorithmsAreRefused() {
        val backend = FakeBackend()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)
        for ((algorithm, strongBox) in listOf(
            FfiAlgorithm.ES384 to true,
            FfiAlgorithm.ED_DSA to false,
            FfiAlgorithm.BLS12381_G1_SCHNORR to false,
        )) {
            try {
                bridge.generate("x", algorithm, null, strongBox, emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u)
                fail("$algorithm (strongBox=$strongBox) must be refused")
            } catch (e: FfiWscdException.Plugin) {
                // expected
            }
        }
        assertTrue("nothing was generated", backend.aliases().isEmpty())
    }

    @Test
    fun signRefusesAnAlgorithmThatIsNotTheKeys() {
        val backend = FakeBackend()
        val bridge = AndroidKeystoreWscdCallbackBridge(backend)
        bridge.generate("a", FfiAlgorithm.ES256, null, strongBox = true, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u)
        bridge.generate("b", FfiAlgorithm.ES384, null, strongBox = false, userAuthenticationMethods = emptyList(), unlockedDeviceRequired = false, authenticationValiditySeconds = 0u)
        for ((alias, algorithm) in listOf("a" to FfiAlgorithm.ES384, "b" to FfiAlgorithm.ES256)) {
            try {
                bridge.sign(alias, algorithm, "hello".toByteArray())
                fail("$alias must not sign as $algorithm")
            } catch (e: FfiWscdException.Plugin) {
                // expected
            }
        }
    }

    private fun derEncode(r: java.math.BigInteger, s: java.math.BigInteger): ByteArray {
        fun encodeInt(v: java.math.BigInteger): ByteArray {
            var bytes = v.toByteArray()
            return byteArrayOf(0x02, bytes.size.toByte()) + bytes
        }
        val rEnc = encodeInt(r)
        val sEnc = encodeInt(s)
        val body = rEnc + sEnc
        return byteArrayOf(0x30, body.size.toByte()) + body
    }
}
