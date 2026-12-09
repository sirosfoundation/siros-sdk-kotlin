// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.siros.sdk.credentials.KeystoreException

class EcdsaSignaturesTest {

    private val halfOrder = EcCurve.P256.order.shiftRight(1)

    private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    private fun derSign(pair: KeyPair, data: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(pair.private)
        update(data)
        sign()
    }

    private fun verifies(pair: KeyPair, data: ByteArray, der: ByteArray): Boolean = Signature.getInstance("SHA256withECDSA").run {
        initVerify(pair.public)
        update(data)
        verify(der)
    }

    private fun s(raw: ByteArray) = BigInteger(1, raw.copyOfRange(32, 64))

    @Test
    fun derToRawLowS_givesA64ByteSignatureThatStillVerifies_andIsAlwaysLowS() {
        val pair = p256()
        repeat(64) { i ->
            val data = "message $i".toByteArray()
            val raw = EcdsaSignatures.derToRawLowS(derSign(pair, data), EcCurve.P256)
            assertEquals(64, raw.size)
            assertTrue("s must be in the lower half", s(raw) <= halfOrder)
            assertTrue(verifies(pair, data, EcdsaSignatures.rawToDer(raw, EcCurve.P256)))
        }
    }

    @Test
    fun derToRawLowS_flipsAHighS() {
        val r = BigInteger.valueOf(7)
        val highS = EcCurve.P256.order - BigInteger.valueOf(5)
        val raw = EcdsaSignatures.derToRawLowS(der(r, highS), EcCurve.P256)
        assertEquals(r, BigInteger(1, raw.copyOfRange(0, 32)))
        assertEquals(BigInteger.valueOf(5), s(raw))
    }

    @Test
    fun derToRawLowS_padsShortScalarsTo32Bytes() {
        val raw = EcdsaSignatures.derToRawLowS(der(BigInteger.ONE, BigInteger.TWO), EcCurve.P256)
        val expected = ByteArray(64).also { it[31] = 1; it[63] = 2 }
        assertArrayEquals(expected, raw)
    }

    @Test
    fun rawToDer_roundTripsThroughDerToRawLowS() {
        val raw = ByteArray(64).also { it[0] = 0x80.toByte(); it[31] = 3; it[63] = 9 } // r needs a 0x00 pad in DER
        assertArrayEquals(raw, EcdsaSignatures.derToRawLowS(EcdsaSignatures.rawToDer(raw, EcCurve.P256), EcCurve.P256))
    }

    @Test
    fun derToRawLowS_refusesMalformedSignatures() {
        val good = der(BigInteger.ONE, BigInteger.TWO)
        val cases = listOf(
            ByteArray(0),
            good.copyOf(good.size - 1), // truncated
            good + byteArrayOf(0), // trailing byte
            byteArrayOf(0x31) + good.copyOfRange(1, good.size), // not a SEQUENCE
            der(BigInteger.ZERO, BigInteger.ONE), // r = 0
            der(BigInteger.ONE, EcCurve.P256.order), // s = n
            byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x81.toByte(), 0x02, 0x01, 0x01), // negative r
        )
        for (bytes in cases) {
            try {
                EcdsaSignatures.derToRawLowS(bytes, EcCurve.P256)
                fail("accepted ${bytes.joinToString("") { "%02x".format(it) }}")
            } catch (e: KeystoreException) {
                assertEquals("invalid_signature", e.errorCode)
            }
        }
    }

    @Test
    fun publicJwk_hasTheP256MembersWith32ByteCoordinates() {
        val key = p256().public as ECPublicKey
        val jwk = Json.parseToJsonElement(EcdsaSignatures.publicJwk(key)).jsonObject
        assertEquals(setOf("kty", "crv", "x", "y"), jwk.keys)
        assertEquals("EC", jwk["kty"]!!.jsonPrimitive.content)
        assertEquals("P-256", jwk["crv"]!!.jsonPrimitive.content)
        val x = Base64.getUrlDecoder().decode(jwk["x"]!!.jsonPrimitive.content)
        val y = Base64.getUrlDecoder().decode(jwk["y"]!!.jsonPrimitive.content)
        assertEquals(32, x.size)
        assertEquals(32, y.size)
        assertEquals(key.w.affineX, BigInteger(1, x))
        assertEquals(key.w.affineY, BigInteger(1, y))
    }

    @Test
    fun publicJwk_includesKidWhenGiven() {
        val key = p256().public as ECPublicKey
        val jwk = Json.parseToJsonElement(EcdsaSignatures.publicJwk(key, kid = "the-key-id")).jsonObject
        assertEquals(setOf("kty", "crv", "x", "y", "kid"), jwk.keys)
        assertEquals("the-key-id", jwk["kid"]!!.jsonPrimitive.content)
    }

    /**
     * Copilot review of this port: a `newAlias` callback can produce any string, not only a clean UUID. Raw string
     * interpolation of `kid` into the JSON would let a quote corrupt the output and a backslash silently change the
     * decoded id (breaking the proof's key binding) - this must round-trip exactly through real JSON parsing.
     */
    @Test
    fun publicJwk_jsonEscapesAnArbitraryKid() {
        val key = p256().public as ECPublicKey
        val tricky = """a"quote\and\backslash"""
        val jwk = Json.parseToJsonElement(EcdsaSignatures.publicJwk(key, kid = tricky)).jsonObject
        assertEquals(tricky, jwk["kid"]!!.jsonPrimitive.content)
    }

    @Test
    fun securityLevels_mapToTheKeyStorageNamesUniFFISignerUses() {
        assertEquals(AndroidKeystoreSigner.SecurityLevel.STRONGBOX, AndroidKeystoreSigner.levelOf(2))
        assertEquals(AndroidKeystoreSigner.SecurityLevel.TRUSTED_ENVIRONMENT, AndroidKeystoreSigner.levelOf(1))
        assertEquals(AndroidKeystoreSigner.SecurityLevel.SOFTWARE, AndroidKeystoreSigner.levelOf(0))
        assertEquals(AndroidKeystoreSigner.SecurityLevel.UNKNOWN, AndroidKeystoreSigner.levelOf(-2))
        assertEquals("hardware", AndroidKeystoreSigner.keyStorageName(AndroidKeystoreSigner.SecurityLevel.STRONGBOX))
        assertEquals("trusted_execution", AndroidKeystoreSigner.keyStorageName(AndroidKeystoreSigner.SecurityLevel.TRUSTED_ENVIRONMENT))
        assertEquals("software", AndroidKeystoreSigner.keyStorageName(AndroidKeystoreSigner.SecurityLevel.SOFTWARE))
        assertEquals("software", AndroidKeystoreSigner.keyStorageName(AndroidKeystoreSigner.SecurityLevel.UNKNOWN))
    }

    // ── P-384: RFC 6979 A.2.6 (NIST P-384, SHA-384) ─────────────────

    private fun rfc6979P384PublicKey(): ECPublicKey {
        val params = (KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp384r1"))
            generateKeyPair()
        }.public as ECPublicKey).params
        val point = java.security.spec.ECPoint(
            BigInteger("EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13", 16),
            BigInteger("8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720", 16),
        )
        return java.security.KeyFactory.getInstance("EC")
            .generatePublic(java.security.spec.ECPublicKeySpec(point, params)) as ECPublicKey
    }

    /** RFC 6979 A.2.6, SHA-384: (message, r, s). Both s values are in the upper half of n. */
    private val rfc6979P384 = listOf(
        Triple(
            "sample",
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
        ),
        Triple(
            "test",
            "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
            "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5",
        ),
    )

    private fun verifiesP384(key: ECPublicKey, message: String, der: ByteArray): Boolean =
        Signature.getInstance("SHA384withECDSA").run {
            initVerify(key)
            update(message.toByteArray(Charsets.US_ASCII))
            verify(der)
        }

    @Test
    fun p384_rfc6979RawSignatures_convertToDerThatVerifies() {
        val key = rfc6979P384PublicKey()
        for ((message, r, s) in rfc6979P384) {
            val raw = fixed48(BigInteger(r, 16)) + fixed48(BigInteger(s, 16))
            assertEquals(96, raw.size)
            assertTrue("RFC 6979 A.2.6 \"$message\"", verifiesP384(key, message, EcdsaSignatures.rawToDer(raw, EcCurve.P384)))
        }
    }

    @Test
    fun p384_derToRawLowS_flipsTheRfc6979HighS_andTheResultStillVerifies() {
        val key = rfc6979P384PublicKey()
        for ((message, rHex, sHex) in rfc6979P384) {
            val r = BigInteger(rHex, 16)
            val s = BigInteger(sHex, 16)
            assertTrue(s > EcCurve.P384.order.shiftRight(1))

            val raw = EcdsaSignatures.derToRawLowS(der(r, s), EcCurve.P384)

            assertEquals(96, raw.size)
            assertEquals(r, BigInteger(1, raw.copyOfRange(0, 48)))
            assertEquals(EcCurve.P384.order - s, BigInteger(1, raw.copyOfRange(48, 96)))
            assertTrue(verifiesP384(key, message, EcdsaSignatures.rawToDer(raw, EcCurve.P384)))
        }
    }

    @Test
    fun p384_signatureIsRefusedAsP256() {
        val (_, r, s) = rfc6979P384.first()
        try {
            EcdsaSignatures.derToRawLowS(der(BigInteger(r, 16), BigInteger(s, 16)), EcCurve.P256)
            fail("a P-384 signature was accepted as P-256")
        } catch (e: KeystoreException) {
            assertEquals("invalid_signature", e.errorCode)
        }
    }

    @Test
    fun publicJwk_ofAP384Key_namesP384With48ByteCoordinates() {
        val key = rfc6979P384PublicKey()
        val jwk = Json.parseToJsonElement(EcdsaSignatures.publicJwk(key)).jsonObject
        assertEquals("P-384", jwk["crv"]!!.jsonPrimitive.content)
        val x = Base64.getUrlDecoder().decode(jwk["x"]!!.jsonPrimitive.content)
        val y = Base64.getUrlDecoder().decode(jwk["y"]!!.jsonPrimitive.content)
        assertEquals(48, x.size)
        assertEquals(48, y.size)
        assertEquals(key.w.affineX, BigInteger(1, x))
        assertEquals(key.w.affineY, BigInteger(1, y))
    }

    @Test
    fun curveOf_refusesACurveItDoesNotSupport() {
        val p521 = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp521r1"))
            generateKeyPair()
        }.public as ECPublicKey
        try {
            EcdsaSignatures.publicJwk(p521)
            fail("a P-521 key was exported")
        } catch (e: KeystoreException) {
            assertEquals("unsupported_algorithm", e.errorCode)
        }
    }

    @Test
    fun curveFromJwsAlgorithm_refusesWhatItDoesNotSupport() {
        assertEquals(EcCurve.P384, EcCurve.fromJwsAlgorithm("ES384"))
        assertEquals(-35L, EcCurve.P384.coseAlgorithm)
        for (alg in listOf("ES512", "EdDSA", "ML-DSA-44", "none")) {
            try {
                EcCurve.fromJwsAlgorithm(alg)
                fail("mapped $alg")
            } catch (e: KeystoreException) {
                assertEquals("unsupported_algorithm", e.errorCode)
            }
        }
    }

    private fun fixed48(v: BigInteger): ByteArray {
        val b = v.toByteArray()
        return if (b.size > 48) b.copyOfRange(b.size - 48, b.size) else ByteArray(48 - b.size) + b
    }

    private fun der(r: BigInteger, s: BigInteger): ByteArray {
        fun int(v: BigInteger): ByteArray {
            val b = v.toByteArray()
            return byteArrayOf(0x02, b.size.toByte()) + b
        }
        val body = int(r) + int(s)
        return byteArrayOf(0x30, body.size.toByte()) + body
    }
}
