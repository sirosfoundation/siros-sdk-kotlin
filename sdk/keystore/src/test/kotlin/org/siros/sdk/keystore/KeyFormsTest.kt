// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import java.util.Base64
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertThrows
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.siros.sdk.credentials.KeystoreException
import org.siros.sdk.credentials.interop.createDidJwk
import uniffi.siros_wscd_manager.FfiKeyForm
import uniffi.siros_wscd_manager.FfiPublicKey

/**
 * The key abstraction over EC, OKP and AKP (#480), pinned to published
 * vectors only: RFC 8037 §A.1/A.2's Ed25519 key, RFC 8032 §7.4's Ed448
 * blank vector and RFC 9964 §A.1's ML-DSA-44 key - and to the
 * wscd-manager FFI's own key-form vocabulary (siros-wscd-manager #178),
 * which feeds it.
 */
class KeyFormsTest {

    /** RFC 8037 §A.1/A.2's Ed25519 key pair, verbatim. */
    private val rfc8037Ed25519Jwk =
        """{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
            "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""

    /**
     * RFC 8032 §7.4's first Ed448 vector ("-----Blank"): the public key
     * of the all-zeros-adjacent seed, 57 octets, hex exactly as the RFC
     * prints it. Ed448 is the curve the old EC-only key handling could
     * not even name (#480).
     */
    private val rfc8032Ed448PublicKeyHex =
        "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778" +
            "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"

    /** RFC 9964 §A.1's ML-DSA-44 key pair, verbatim (the truncated-with-... Figure 1 shape, full pub from Figure 3). */
    private val rfc9964Mldsa44Jwk =
        """{"kid":"T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o","kty":"AKP","alg":"ML-DSA-44",
            "pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ",
            "priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"""

    /** The RFC 8032 §7.4 Ed448 public key as a JWK `x` (base64url, unpadded). */
    private fun ed448X(): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(hexToBytes(rfc8032Ed448PublicKeyHex))

    /** [hex] as bytes - the RFC prints its vectors in hex, a JWK carries base64url. */
    private fun hexToBytes(hex: String): ByteArray = ByteArray(hex.length / 2) { i ->
        ((Character.digit(hex[2 * i], 16) shl 4) + Character.digit(hex[2 * i + 1], 16)).toByte()
    }

    @Test
    fun `an OKP Ed25519 key pair parses to its own form and algorithm`() {
        val key = StoredKeypair.parse(rfc8037Ed25519Jwk)
        assertEquals(KeyForm.OKP, key.form)
        // The fully-specified registry identifier (wmp-core §5.4a), not
        // the legacy polymorphic EdDSA: the variant is the key's own crv.
        assertEquals("Ed25519", key.algorithmName)
        // The public half strips `d` and keeps everything that
        // identifies the key (RFC 8037 §2).
        val public = key.publicJwk()
        assertEquals("""{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}""", public.toString())
        // The thumbprint is RFC 8037 §A.3's published value.
        assertEquals("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", key.thumbprint())
        assertNull(key.keyId)
        assertEquals(key, StoredKeypair.parse(key.privateJwk().toString()))
    }

    @Test
    fun `an OKP Ed448 key pair carries its 57-byte public key and its own name`() {
        // RFC 8032 §7.4's Ed448 vector: 57 octets of public key, `crv`
        // `Ed448` (never a bare x - RFC 8037 §2 makes the curve a
        // REQUIRED member), and the fully-specified algorithm name.
        val jwk = """{"kty":"OKP","crv":"Ed448","x":"${ed448X()}"}"""
        val key = StoredKeypair.parse(jwk)
        assertEquals(KeyForm.OKP, key.form)
        assertEquals("Ed448", key.algorithmName)
        assertEquals(57, Base64.getUrlDecoder().decode(key.publicJwk()["x"]!!.jsonPrimitive.content).size)
        assertEquals(jwk, key.publicJwk().toString())
    }

    @Test
    fun `an OKP agreement curve is refused, never signed`() {
        // RFC 8037 §3.2's X25519 is a key-agreement curve; a stored
        // SIGNING keypair of that form would be a key no algorithm here
        // signs with, and the wscd-manager's own COSE decoder refuses it
        // the same way (siros-wscd-manager #178).
        val e = assertThrows(KeystoreException::class.java) {
            StoredKeypair.parse("""{"kty":"OKP","crv":"X25519","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}""")
        }
        assertEquals("unsupported_algorithm", e.errorCode)
    }

    @Test
    fun `an AKP ML-DSA-44 key pair parses, exports and thumbs to its published kid`() {
        val key = StoredKeypair.parse(rfc9964Mldsa44Jwk)
        assertEquals(KeyForm.AKP, key.form)
        assertEquals("ML-DSA-44", key.algorithmName)
        assertEquals("T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o", key.keyId)
        // 1312 bytes of public key (RFC 9964 §5 Table 1), carried whole
        // - no fixed-size buffers anywhere near it (wmp-core §5.4a).
        assertEquals(1312, Base64.getUrlDecoder().decode(key.publicJwk()["pub"]!!.let { it.jsonPrimitive.content }).size)
        // `priv` MUST NOT survive into the public half (RFC 9964 §3)...
        assertFalse("priv" in key.publicJwk())
        // ...but stays in the private half for the encrypted container.
        assertTrue("priv" in key.privateJwk())
        // RFC 9964 §A.1 publishes this thumbprint as the key's kid.
        assertEquals("T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o", key.thumbprint())
        // A did:jwk derivable from the public half (the AKP member set,
        // RFC 9964 §6) - the identity a DIIP holder binding would use.
        val pub = key.publicJwk()["pub"]!!.jsonPrimitive.content
        assertEquals(
            """{"alg":"ML-DSA-44","kty":"AKP","pub":"$pub"}""",
            encodedJwkOf(createDidJwk(key.publicJwk())),
        )
    }

    @Test
    fun `an AKP key is validated against its own parameter set`() {
        // An `alg` no ML-DSA parameter set names is refused, never read
        // as another set's key (RFC 9964 §5).
        val e1 = assertThrows(KeystoreException::class.java) {
            StoredKeypair.parse("""{"kty":"AKP","alg":"ML-DSA-OO","pub":"AAAA"}""")
        }
        assertEquals("unsupported_algorithm", e1.errorCode)
        // A `pub` at any size but the parameter set's (1312 for
        // ML-DSA-44) is refused.
        val e2 = assertThrows(KeystoreException::class.java) {
            StoredKeypair.parse("""{"kty":"AKP","alg":"ML-DSA-44","pub":"AAAA"}""")
        }
        assertEquals("unsupported_algorithm", e2.errorCode)
        // `priv` is the 32-byte seed (RFC 9964 §4), nothing else - with
        // a pub at the parameter set's own 1312 bytes, so the refusal is
        // the priv's and only the priv's.
        val e3 = assertThrows(KeystoreException::class.java) {
            StoredKeypair.parse(
                """{"kty":"AKP","alg":"ML-DSA-44","priv":"AAAA","pub":"${Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(1312))}"}""",
            )
        }
        assertEquals("unsupported_algorithm", e3.errorCode)
        // A missing `pub` is not an AKP key at all.
        val e4 = assertThrows(KeystoreException::class.java) {
            StoredKeypair.parse("""{"kty":"AKP","alg":"ML-DSA-44"}""")
        }
        assertEquals("unsupported_algorithm", e4.errorCode)
    }

    @Test
    fun `an EC key on a curve this module does not sign is refused`() {
        // P-521 parses as an EC JWK; EcCurve names only P-256/P-384, and
        // a key stored under an algorithm it does not sign would be a
        // key misidentified by its own container entry.
        val e = assertThrows(KeystoreException::class.java) {
            StoredKeypair.parse(
                """{"kty":"EC","crv":"P-521","x":"AAAA","y":"AAAA"}""",
            )
        }
        assertEquals("unsupported_algorithm", e.errorCode)
    }

    @Test
    fun `a JWK of an unknown key type is refused, never reshaped`() {
        for (jwk in listOf(
            """{"kty":"RSA","e":"AQAB","n":"AAAA"}""",
            """{"kty":"NEWKTY","p":"aa"}""",
            """{"x":"aa"}""",
        )) {
            val e = assertThrows(KeystoreException::class.java) { StoredKeypair.parse(jwk) }
            assertEquals("unsupported_algorithm", e.errorCode)
        }
    }

    @Test
    fun `withKeyId renames without re-forming`() {
        val key = StoredKeypair.parse(rfc8037Ed25519Jwk).withKeyId("kid-1")
        assertEquals("kid-1", key.keyId)
        assertEquals(KeyForm.OKP, key.form)
        assertEquals("Ed25519", key.algorithmName)
        assertTrue("kid" in key.publicJwk())
        // The with-kid key round-trips through its own private JWK.
        assertEquals(key, StoredKeypair.parse(key.privateJwk().toString()))
    }

    @Test
    fun `the wscd-manager FFI key form feeds the abstraction with no mapping table`() {
        // FfiKeyForm and KeyForm are the same three forms by construction
        // (siros-wscd-manager #178).
        assertEquals(KeyForm.EC2, KeyForm.of(FfiKeyForm.EC2))
        assertEquals(KeyForm.OKP, KeyForm.of(FfiKeyForm.OKP))
        assertEquals(KeyForm.AKP, KeyForm.of(FfiKeyForm.AKP))

        // A wscd-decoded COSE key (decodeCosePublicKey's answer) rebuilds
        // its JWK from the variant fields alone - the fields ARE the JWK
        // members under their registered names, so there is no mapping
        // table to get wrong - and validates through the same parse
        // path. The Ed448 COSE shape: kty 1, crv 7, x at -2 (RFC 8037
        // §3.1, RFC 9053 §13.2).
        val ed448 = StoredKeypair.fromFfi(
            FfiPublicKey.Okp(crv = "Ed448", x = Base64.getUrlDecoder().decode(ed448X())),
        )
        assertEquals(KeyForm.OKP, ed448.form)
        assertEquals("Ed448", ed448.algorithmName)
        assertEquals("""{"kty":"OKP","crv":"Ed448","x":"${ed448X()}"}""", ed448.publicJwk().toString())

        // The AKP COSE shape (kty 7, alg -48, pub at -1, RFC 9964
        // §8.1): RFC 9964 §A.1's key again, arriving as its raw bytes -
        // and thumbing to the same published kid.
        val akp = StoredKeypair.fromFfi(
            FfiPublicKey.Akp(
                alg = "ML-DSA-44",
                pub = Base64.getUrlDecoder().decode(
                    Json.parseToJsonElement(rfc9964Mldsa44Jwk).jsonObject["pub"]!!.jsonPrimitive.content,
                ),
            ),
        )
        assertEquals(KeyForm.AKP, akp.form)
        assertEquals("ML-DSA-44", akp.algorithmName)
        assertEquals("T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o", akp.thumbprint())

        // An EC2 form this module cannot sign (a fido2 BBS key's curve)
        // is refused by the same validation the parse path applies -
        // the FFI carried it faithfully; the refusal is this module's.
        val e = assertThrows(KeystoreException::class.java) {
            StoredKeypair.fromFfi(
                FfiPublicKey.Ec2(crv = "BLS12381G1", x = ByteArray(48), y = ByteArray(48)),
            )
        }
        assertEquals("unsupported_algorithm", e.errorCode)
    }

    /** The canonical JWK a `did:jwk` encodes. */
    private fun encodedJwkOf(did: String): String =
        String(Base64.getUrlDecoder().decode(did.removePrefix("did:jwk:")), Charsets.UTF_8)
}
