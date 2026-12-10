// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.siros.sdk.credentials.KeystoreException
import org.siros.sdk.credentials.interop.createDidJwk

/**
 * Keys beyond ECKey (#480) through [JweKeystore]: an OKP (Ed25519) and
 * an AKP (ML-DSA-44) key pair - published vectors only (RFC 8037 §A.1's
 * Ed25519 key, RFC 9964 §A.1's ML-DSA-44 key) - folded in the way a
 * WSCD signer's exportable keys are, surviving the encrypted container
 * round trip and answering every identity surface (JWK export,
 * thumbprint, did:jwk), while the signing paths that need an EC key
 * refuse cleanly instead of crashing the EC-only `ECKey` map this
 * class used to keep.
 */
class JweKeystoreGenericKeysTest {

    private val prfOutput = ByteArray(32) { it.toByte() }
    private val hkdfSalt = ByteArray(32) { (it + 0x10).toByte() }
    private val hkdfInfo = "SIROS Wallet PRF".toByteArray(Charsets.UTF_8)

    /** RFC 8037 §A.1/A.2's Ed25519 key pair, verbatim. */
    private val ed25519PrivateJwk =
        """{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
            "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""

    /** RFC 9964 §A.1's ML-DSA-44 key pair, verbatim (kid = the published thumbprint). */
    private val mldsa44PrivateJwk =
        """{"kid":"T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o","kty":"AKP","alg":"ML-DSA-44",
            "pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ",
            "priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"""

    private suspend fun unlocked(): JweKeystore =
        JweKeystore().also { it.unlock(prfOutput, ByteArray(0), hkdfSalt, hkdfInfo) }

    @Test
    fun `okp and akp keys survive the container round trip with their own identities`() = runTest {
        val keystore = unlocked()
        keystore.generateKey("ES256")
        keystore.importKeypairJwk("ed-kid", ed25519PrivateJwk)
        keystore.importKeypairJwk("akp-kid", mldsa44PrivateJwk)
        val container = keystore.exportEncryptedContainer()

        val reloaded = JweKeystore().also {
            it.unlock(prfOutput, container, hkdfSalt, hkdfInfo)
        }
        val listed = reloaded.listKeys().associate { it.keyId to it.algorithm }
        assertEquals(3, listed.size)
        assertEquals(1, listed.count { it.value == "ES256" })
        assertEquals("Ed25519", listed["ed-kid"])
        assertEquals("ML-DSA-44", listed["akp-kid"])

        // The public JWK of each form, exported back exactly: the OKP
        // key's x and the AKP key's alg/pub (its RFC 9964 §A.1 kid
        // thumbprint - one-to-one, what #479's kty-only fallback
        // destroyed).
        val ed = reloaded.publicKeyJwk("ed-kid")!!
        assertEquals("OKP", ed.publicKeyJWK["kty"]!!.jsonPrimitive.content)
        assertEquals("Ed25519", ed.publicKeyJWK["crv"]!!.jsonPrimitive.content)
        assertTrue("d" !in ed.publicKeyJWK)
        val akp = reloaded.publicKeyJwk("akp-kid")!!
        assertEquals("AKP", akp.publicKeyJWK["kty"]!!.jsonPrimitive.content)
        assertEquals("ML-DSA-44", akp.publicKeyJWK["alg"]!!.jsonPrimitive.content)
        assertTrue("priv" !in akp.publicKeyJWK)

        // A credential naming either key by thumbprint still finds it,
        // and a did:jwk is derivable for both forms.
        assertTrue(keypairMatchesKid("not-the-kid", ed.publicKeyJWK, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"))
        assertTrue(keypairMatchesKid("not-the-kid", akp.publicKeyJWK, "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"))
        assertNotNull(createDidJwk(ed.publicKeyJWK))
        assertNotNull(createDidJwk(akp.publicKeyJWK))
    }

    @Test
    fun `the signing paths refuse a non-EC key cleanly, never answer another`() = runTest {
        val keystore = unlocked()
        keystore.importKeypairJwk("ed-kid", ed25519PrivateJwk)
        keystore.importKeypairJwk("akp-kid", mldsa44PrivateJwk)

        for (kid in listOf("ed-kid", "akp-kid")) {
            for (asked in listOf("ES256", "EdDSA", "Ed25519", "ML-DSA-44")) {
                // This software keystore signs ECDSA only: a key of
                // another form it holds is refused with the typed error,
                // not a ClassCastException from the EC-only map, and
                // never answered with a different key's signature.
                try {
                    keystore.signJwsSignature(kid, "input".toByteArray(), asked)
                    org.junit.Assert.fail("signed with $kid for $asked")
                } catch (e: KeystoreException) {
                    assertEquals("unsupported_algorithm", e.errorCode)
                }
            }
        }
        // sign() has the same refusal.
        try {
            keystore.sign("akp-kid", "payload".toByteArray(), "ML-DSA-44")
            org.junit.Assert.fail("signed with the AKP key")
        } catch (e: KeystoreException) {
            assertEquals("unsupported_algorithm", e.errorCode)
        }
    }

    @Test
    fun `an EC key signs alongside the folded-in non-EC keys`() = runTest {
        val keystore = unlocked()
        keystore.importKeypairJwk("ed-kid", ed25519PrivateJwk)
        val es256 = keystore.generateKey("ES256")

        // The unnamed proof key is the EC key - the one this keystore can
        // sign - not the first entry in the map (which is the OKP key).
        val published = keystore.publicKeyJwk(null)!!
        assertEquals("EC", published.publicKeyJWK["kty"]!!.jsonPrimitive.content)

        val signature = keystore.signJwsSignature(es256, "input".toByteArray(), "ES256")
        assertEquals(64, signature.size)
    }

    @Test
    fun `a credential bound to a non-EC key by thumbprint is refused at signing, not at lookup`() = runTest {
        val keystore = unlocked()
        keystore.importKeypairJwk("akp-kid", mldsa44PrivateJwk)
        // The credential's cnf.kkt names the AKP key's published kid;
        // the lookup succeeds (the key IS held), the signing is the
        // honest refusal - the layers say different things for good
        // reasons: storage identifies, signing serves what it can.
        val kid = "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"
        try {
            keystore.signPresentation("nonce", "audience", emptyList(), kid)
            org.junit.Assert.fail("signed a presentation with the AKP key")
        } catch (e: KeystoreException) {
            assertEquals("unsupported_algorithm", e.errorCode)
        }
    }
}
