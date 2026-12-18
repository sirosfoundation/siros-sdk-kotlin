// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.siros_wscd_manager.FfiAlgorithm
import uniffi.siros_wscd_manager.FfiAndroidKeystoreSecurityLevel
import uniffi.siros_wscd_manager.FfiWscdConfig

/**
 * The siros-wscd-manager Android Keystore callback against the phone's real Keystore: an ES384 key is made on P-384 in
 * the TEE (StrongBox holds P-256 only), and its 96-octet raw signature verifies with SHA-384 - both through the bridge
 * alone and end to end through the released siros-wscd-manager library.
 */
@RunWith(AndroidJUnit4::class)
class AndroidKeystoreWscdCallbackBridgeEs384Test {

    private val backend = SystemAndroidKeyStore()
    private val bridge = AndroidKeystoreWscdCallbackBridge(backend)
    private val alias = "org.siros.sdk.test.wscd-bridge.es384"

    @After
    fun cleanUp() {
        runCatching { backend.delete(alias) }
    }

    @Test
    fun anEs384KeyIsMadeOnP384InTheTee_andItsSignatureVerifiesWithSha384() {
        val level = bridge.generate(
            alias,
            FfiAlgorithm.ES384,
            "challenge".toByteArray(),
            strongBox = false,
            userAuthenticationMethods = emptyList(),
            unlockedDeviceRequired = false,
        )
        assertEquals(FfiAndroidKeystoreSecurityLevel.TRUSTED_EXECUTION, level)
        assertEquals(EcCurve.P384, EcCurve.of(backend.publicKey(alias)))
        assertTrue("an attested key has a certificate chain", bridge.certificateChain(alias).isNotEmpty())

        val data = "siros ES384 on-device".toByteArray()
        val raw = bridge.sign(alias, FfiAlgorithm.ES384, data)
        assertEquals(96, raw.size)
        val ok = Signature.getInstance("SHA384withECDSA").run {
            initVerify(backend.publicKey(alias))
            update(data)
            verify(EcdsaSignatures.rawToDer(raw, EcCurve.P384))
        }
        assertTrue("the raw r||s must verify with SHA-384 under the P-384 key", ok)
    }

    @Test
    fun throughTheWscdManager_anEs384KeyIsGeneratedListedAndSignsWithSha384() = runBlocking {
        val signer = UniFFISigner(
            FfiWscdConfig(defaultPlugin = "android-keystore", softkeyKeysFile = "", allowPlaintextSoftkeyFile = false),
        )
        signer.registerAndroidKeystorePlugin(backend, null)
        val kid = signer.generateKey("ES384")
        try {
            assertEquals("ES384", signer.listKeys().single { it.keyId == kid }.algorithm)
            val jwk = Json.parseToJsonElement(String(signer.exportPublicKey(kid))).jsonObject
            assertEquals("P-384", jwk["crv"]!!.jsonPrimitive.content)
            fun coord(name: String) = BigInteger(1, Base64.getUrlDecoder().decode(jwk[name]!!.jsonPrimitive.content))
            val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp384r1")) }
                .getParameterSpec(ECParameterSpec::class.java)
            val publicKey = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(coord("x"), coord("y")), params))

            val data = "siros ES384 through wscd-manager".toByteArray()
            val raw = signer.sign(kid, data)
            assertEquals(96, raw.size)
            val ok = Signature.getInstance("SHA384withECDSA").run {
                initVerify(publicKey)
                update(data)
                verify(EcdsaSignatures.rawToDer(raw, EcCurve.P384))
            }
            assertTrue("the manager's ES384 signature must verify with SHA-384 under the exported P-384 key", ok)
        } finally {
            signer.deleteKey(kid)
        }
    }
}
