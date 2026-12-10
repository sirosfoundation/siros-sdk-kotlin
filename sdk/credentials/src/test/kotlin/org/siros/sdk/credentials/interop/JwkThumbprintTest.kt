// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.credentials.interop

import com.nimbusds.jose.jwk.JWK
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertThrows
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The ONE JWK thumbprint helper (#480), pinned to published vectors
 * only: RFC 7638 §3.1's RSA example, RFC 8037 §A.3's OKP Ed25519 key and
 * RFC 9964 §A.1's AKP ML-DSA-44 key (its published `kid` IS the
 * thumbprint). The member table must agree with wallet-core's
 * `rfc7638_thumbprint` (#353), go-wmp's `proof.JWKThumbprint` (#81),
 * wmp-js's `jwkThumbprint` (#64) and siros-wscd-manager's
 * `jwk_thumbprint` (#176): a key's kid is the same bytes on every side
 * of a handshake.
 */
class JwkThumbprintTest {

    /** RFC 7638 §3.1's RSA public key, verbatim. */
    private val rfc7638RsaJwk = Json.parseToJsonElement(
        """{"kty":"RSA",
            "n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e":"AQAB","alg":"RS256","kid":"2011-04-29"}""",
    ).jsonObject

    /** RFC 8037 §A.1/A.2's Ed25519 key, verbatim (the public half). */
    private val rfc8037OkpJwk = Json.parseToJsonElement(
        """{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}""",
    ).jsonObject

    /** RFC 9964 §A.1's ML-DSA-44 key, verbatim (pub only; the full JWK lives in DidTest's fixture). */
    private val rfc9964AkpJwk = Json.parseToJsonElement(
        """{"kty":"AKP","alg":"ML-DSA-44",
            "pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ"}""",
    ).jsonObject

    @Test
    fun `the RSA thumbprint is RFC 7638 section 3_1's published value`() {
        // RFC 7638 §3.1's worked example, end to end: e/kty/n only, in
        // that order, nothing else - the alg and kid of the source JWK
        // must not leak into the digest.
        assertEquals("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", jwkThumbprint(rfc7638RsaJwk))
    }

    @Test
    fun `the OKP thumbprint is RFC 8037 section A_3's published value`() {
        // RFC 8037 §2: crv, kty, x - the curve is a REQUIRED member of
        // the hash input as of the JWK itself, so an Ed25519 key can
        // never collide with the same octets on another curve.
        assertEquals("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", jwkThumbprint(rfc8037OkpJwk))
    }

    @Test
    fun `the AKP thumbprint is RFC 9964 section A_1's published kid`() {
        // RFC 9964 §6: alg, kty, pub - `alg` leads (unlike every other
        // key type) because an AKP public key is raw bytes whose meaning
        // only the algorithm fixes. The RFC's own example publishes this
        // thumbprint as the key's kid.
        assertEquals("T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o", jwkThumbprint(rfc9964AkpJwk))
    }

    @Test
    fun `optional members and member order never change the thumbprint`() {
        // RFC 7638 §3.2.2: the thumbprint is of the members required to
        // REPRESENT the key - bookkeeping and presentation are not part
        // of it, whatever order the source JWK carried them in.
        val reorderedOkp = Json.parseToJsonElement(
            """{"use":"sig","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"k","kty":"OKP","crv":"Ed25519"}""",
        ).jsonObject
        assertEquals(jwkThumbprint(rfc8037OkpJwk), jwkThumbprint(reorderedOkp))

        val noisyRsa = Json.parseToJsonElement(
            """{"kid":"2011-04-29","e":"AQAB","kty":"RSA","alg":"RS256",
                "n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}""",
        ).jsonObject
        assertEquals(jwkThumbprint(rfc7638RsaJwk), jwkThumbprint(noisyRsa))
    }

    @Test
    fun `a private JWK thumbs to the same value as its public half`() {
        // RFC 7638 §3.2.1: the thumbprint of a private key is the
        // thumbprint of the public key. The OKP private key is RFC 8037
        // §A.1's own example (d + x).
        val okpPrivate = Json.parseToJsonElement(
            """{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
                "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}""",
        ).jsonObject
        assertEquals(jwkThumbprint(rfc8037OkpJwk), jwkThumbprint(okpPrivate))

        val akpPrivate = Json.parseToJsonElement(
            """{"kty":"AKP","alg":"ML-DSA-44","priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "pub":${rfc9964AkpJwk["pub"]!!.jsonPrimitive.content.let { "\"$it\"" }}}""",
        ).jsonObject
        assertEquals(jwkThumbprint(rfc9964AkpJwk), jwkThumbprint(akpPrivate))
    }

    @Test
    fun `the Nimbus overload agrees with the JsonObject form and with Nimbus itself`() {
        // One table: a caller holding a Nimbus JWK and a caller holding
        // the same key as JSON thumb to the same bytes - and for the
        // types Nimbus knows (EC/RSA/OKP/oct), that is also Nimbus's own
        // computeThumbprint, the independent oracle here.
        for (jwk in listOf(rfc7638RsaJwk, rfc8037OkpJwk)) {
            val parsed = JWK.parse(jwk.toString())
            assertEquals(jwkThumbprint(jwk), jwkThumbprint(parsed))
            assertEquals(parsed.computeThumbprint().toString(), jwkThumbprint(jwk))
        }
        // Nimbus cannot parse an AKP JWK at all (RFC 9964's kty
        // postdates it) - the helper extends over it, which is the point.
        assertThrows(java.text.ParseException::class.java) { JWK.parse(rfc9964AkpJwk.toString()) }
        assertEquals("T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o", jwkThumbprint(rfc9964AkpJwk))
    }

    @Test
    fun `the string overload parses and the refusals are total`() {
        // The JSON-string overload is the same helper over the same
        // table...
        assertEquals(
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
            jwkThumbprint("""{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""),
        )
        // ...and a JWK that is not an object, of a key type with no
        // member set, or missing one of its type's members, has NO
        // thumbprint - never one over the members that remain
        // (RFC 7638 §3.2, the #479 rule generalized to every type).
        assertThrows(IllegalStateException::class.java) { jwkThumbprint("[1,2]") }
        assertThrows(IllegalStateException::class.java) { jwkThumbprint("""{"kty":"NEWKTY","p":"aa"}""") }
        assertThrows(IllegalStateException::class.java) { jwkThumbprint("""{"kty":"OKP","crv":"Ed25519"}""") }
        assertThrows(IllegalStateException::class.java) { jwkThumbprint("""{"kty":"AKP","alg":"ML-DSA-44"}""") }
        assertThrows(IllegalStateException::class.java) { jwkThumbprint("""{"kty":"RSA","e":"AQAB"}""") }
    }
}
