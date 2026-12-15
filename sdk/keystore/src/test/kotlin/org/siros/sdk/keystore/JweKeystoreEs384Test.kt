// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.AESDecrypter
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.SignedJWT
import java.security.Signature
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.siros.sdk.credentials.KeystoreException

/** ES384 (P-384) software holder keys in [JweKeystore], side by side with ES256 ones. */
class JweKeystoreEs384Test {

    private val prfOutput = ByteArray(32) { it.toByte() }
    private val hkdfSalt = ByteArray(32) { (it + 0x10).toByte() }
    private val hkdfInfo = "SIROS Wallet PRF".toByteArray(Charsets.UTF_8)

    private suspend fun unlocked(): JweKeystore =
        JweKeystore().also { it.unlock(prfOutput, ByteArray(0), hkdfSalt, hkdfInfo) }

    private suspend fun publicKey(keystore: JweKeystore, kid: String): ECKey =
        ECKey.parse(keystore.publicKeyJwk(kid)!!.publicKeyJWK.toString())

    @Test
    fun generateKey_makesAKeyOnTheRequestedCurve_andListsItsOwnAlgorithm() = runTest {
        val keystore = unlocked()
        val es256 = keystore.generateKey("ES256")
        val es384 = keystore.generateKey("ES384")

        assertEquals(Curve.P_256, publicKey(keystore, es256).curve)
        assertEquals(Curve.P_384, publicKey(keystore, es384).curve)
        assertEquals(mapOf(es256 to "ES256", es384 to "ES384"), keystore.listKeys().associate { it.keyId to it.algorithm })
    }

    @Test
    fun generateKey_refusesAnAlgorithmItCannotMake() = runTest {
        val keystore = unlocked()
        for (alg in listOf("ES512", "EdDSA", "ML-DSA-44", "")) {
            try {
                keystore.generateKey(alg)
                fail("made a key for $alg")
            } catch (e: KeystoreException) {
                assertEquals("unsupported_algorithm", e.errorCode)
            }
        }
        assertEquals(0, keystore.listKeys().size)
    }

    @Test
    fun signJwsSignature_signsEs384With96ByteRawSignatures() = runTest {
        val keystore = unlocked()
        val kid = keystore.generateKey("ES384")
        val input = "eyJhbGciOiJFUzM4NCJ9.eyJub25jZSI6Im4ifQ".toByteArray(Charsets.US_ASCII)

        val raw = keystore.signJwsSignature(kid, input, "ES384")

        assertEquals(96, raw.size)
        val der = EcdsaSignatures.rawToDer(raw, EcCurve.P384)
        val ok = Signature.getInstance("SHA384withECDSA").run {
            initVerify(publicKey(keystore, kid).toECPublicKey())
            update(input)
            verify(der)
        }
        assertTrue(ok)
    }

    @Test
    fun signJwsSignature_refusesAnAlgorithmThatDoesNotMatchTheKey() = runTest {
        val keystore = unlocked()
        val p384 = keystore.generateKey("ES384")
        val p256 = keystore.generateKey("ES256")
        for ((kid, alg) in listOf(p384 to "ES256", p256 to "ES384", p256 to "EdDSA")) {
            try {
                keystore.signJwsSignature(kid, "a.b".toByteArray(), alg)
                fail("signed $alg with $kid")
            } catch (e: KeystoreException) {
                assertEquals("unsupported_algorithm", e.errorCode)
            }
        }
    }

    @Test
    fun aSigningKeyAsk_honoursTheAskedAlgorithm_notTheDefaultP256Key() = runTest {
        // #492 (wallet-core #270): the engine negotiates the key's algorithm,
        // and the ask carries it. An ES384 ask answers a P-384 key - created
        // when the keystore holds none - never the ES256 default.
        val keystore = unlocked()
        assertEquals("P-256", keystore.publicKeyJwk(null, "ES256", false)!!.publicKeyJWK["crv"]!!.jsonPrimitive.content)

        val es384 = keystore.publicKeyJwk(null, "ES384", false)!!
        assertEquals("P-384", es384.publicKeyJWK["crv"]!!.jsonPrimitive.content)
        // The published key is the key that signs: the pair of asks stays
        // consistent (an unnamed sign ask of the same algorithm resolves it).
        assertEquals(96, keystore.signJwsSignature(es384.keyId, "a.b".toByteArray(), "ES384").size)

        // A named key of another algorithm is refused, never substituted -
        // the proof header the engine builds names the ask's algorithm.
        val p256 = keystore.generateKey("ES256")
        assertEquals(null, keystore.publicKeyJwk(p256, "ES384", false))
        assertEquals(null, keystore.publicKeyJwk("missing", "ES384", false))
        // An algorithm this keystore cannot make is refused like [generateKey]
        // refuses it - thrown, never answered with a key on another curve.
        try {
            keystore.publicKeyJwk(null, "ES512", false)
            fail("answered an ES512 ask")
        } catch (e: KeystoreException) {
            assertEquals("unsupported_algorithm", e.errorCode)
        }
    }

    @Test
    fun aFreshSigningKeyAsk_generatesANewKeyPerAsk() = runTest {
        // The OID4VCI batch rule (SDJWT-10.1): each credential in a batch
        // binds to its OWN key. `fresh` generates one key per ask - two asks
        // never share a key, so the credentials cannot be linked by one.
        val keystore = unlocked()
        val first = keystore.publicKeyJwk(null, "ES384", true)!!
        val second = keystore.publicKeyJwk(null, "ES384", true)!!
        assertNotEquals(first.keyId, second.keyId)
        assertNotEquals(first.publicKeyJWK, second.publicKeyJWK)
        // A fresh key is a real key: the engine's later sign ask with its
        // kid and the asked algorithm signs with it.
        assertEquals(96, keystore.signJwsSignature(first.keyId, "a.b".toByteArray(), "ES384").size)
        assertEquals(96, keystore.signJwsSignature(second.keyId, "a.b".toByteArray(), "ES384").size)
    }

    @Test
    fun jwtsSignedWithAP384Key_nameEs384AndVerify() = runTest {
        val keystore = unlocked()
        val kid = keystore.generateKey("ES384")
        val verifier = ECDSAVerifier(publicKey(keystore, kid))

        val proof = SignedJWT.parse(keystore.generateKeyProof(kid, "openid4vci-proof+jwt", "iss", "aud", emptyMap()))
        val dpop = SignedJWT.parse(keystore.generateDPoPProof(kid, "POST", "https://as.example/token", null, null))
        val presentation = SignedJWT.parse(keystore.signPresentation("n", "https://v.example", emptyList(), kid))

        for (jwt in listOf(proof, dpop, presentation)) {
            assertEquals(JWSAlgorithm.ES384, jwt.header.algorithm)
            assertTrue(jwt.verify(verifier))
        }
    }

    @Test
    fun privatedataRecordsEachKeysOwnAlgorithm_andTheKeysSurviveAReload() = runTest {
        val keystore = unlocked()
        keystore.setCredentialId(byteArrayOf(1))
        val es256 = keystore.generateKey("ES256")
        val es384 = keystore.generateKey("ES384")

        val exported = keystore.exportEncryptedContainer()

        val keypairs = decrypt(exported)["S"]!!.jsonObject["keypairs"] as JsonArray
        val byKid = keypairs.associate {
            val kp = it.jsonObject["keypair"]!!.jsonObject
            kp["kid"]!!.jsonPrimitive.content to kp
        }
        assertEquals("ES256", byKid[es256]!!["alg"]!!.jsonPrimitive.content)
        assertEquals("ES384", byKid[es384]!!["alg"]!!.jsonPrimitive.content)
        assertEquals("P-384", byKid[es384]!!["publicKey"]!!.jsonObject["crv"]!!.jsonPrimitive.content)
        assertEquals("P-384", byKid[es384]!!["privateKey"]!!.jsonObject["crv"]!!.jsonPrimitive.content)

        val reloaded = JweKeystore()
        reloaded.unlock(prfOutput, exported, hkdfSalt, hkdfInfo)
        assertEquals(mapOf(es256 to "ES256", es384 to "ES384"), reloaded.listKeys().associate { it.keyId to it.algorithm })
        assertEquals(96, reloaded.signJwsSignature(es384, "a.b".toByteArray(), "ES384").size)
    }

    /**
     * The P-384 example of the did:key spec (w3c-ccg did-key-spec, "P-384" example): its multicodec prefix is
     * `p384-pub` 0x1201 (varint 0x81 0x24). The JWK coordinates were decoded from that DID's compressed point.
     */
    @Test
    fun computeDidKey_matchesTheDidKeySpecP384Example() {
        val key = ECKey.Builder(
            Curve.P_384,
            Base64URL("CA-iNoHDg1lL8pvX3d1uvExzVfCz7Rn6tW781Ub8K5MrDf2IMPyL0RTDiaLHC1JT"),
            Base64URL("Kpnrn8DkXUD3ge4mFxi-DKr0DYO2KuJdwNBrhzLRtfMa3WFMZBiPKUPfJj8dYNl_"),
        ).build()

        assertEquals(
            "did:key:z82LkvCwHNreneWpsgPEbV3gu1C6NFJEBg4srfJ5gdxEsMGRJUz2sG9FE42shbn2xkZJh54",
            JweKeystore().computeDidKey(key),
        )
    }

    @Test
    fun computeDidKey_p256StillUsesThe0x1200Multicodec() {
        val key = com.nimbusds.jose.jwk.gen.ECKeyGenerator(Curve.P_256).generate()
        assertTrue(JweKeystore().computeDidKey(key).startsWith("did:key:zDn"))
    }

    private fun decrypt(containerBytes: ByteArray): JsonObject {
        val container = EncryptedContainer.parse(containerBytes)
        val prfKeyInfo = container.prfKeys.first { it.hkdfSalt.contentEquals(hkdfSalt) }
        val prfKey = EncryptedContainer.derivePrfKey(prfOutput, prfKeyInfo.hkdfSalt, prfKeyInfo.hkdfInfo)
        val mainKey = EncryptedContainer.unwrapMainKey(prfKey, prfKeyInfo, container.mainKey!!)
        val jwe = JWEObject.parse(container.jwe).apply { decrypt(AESDecrypter(mainKey)) }
        return Json.parseToJsonElement(jwe.payload.toString()).jsonObject
    }
}
