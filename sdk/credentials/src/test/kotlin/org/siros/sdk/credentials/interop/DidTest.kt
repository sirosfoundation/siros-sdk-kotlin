package org.siros.sdk.credentials.interop

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class DidTest {

    private val p256Jwk = Json.parseToJsonElement(
        """{"kty":"EC","crv":"P-256",
            "x":"acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0",
            "y":"_KcyLj9vWMptnmKtm46GqDz8wf74I5LKgrl2GzH3nSE"}""",
    ) as JsonObject

    /**
     * RFC 9964 §A.1's ML-DSA-44 JWK (Figure 3), verbatim: the all-zeros
     * seed under `priv`, and the published `kid`
     * `T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o` - which IS the
     * key's RFC 7638 thumbprint (§6), the value the thumbprint tests
     * pin. Published vectors only; never a value from a local run.
     */
    internal val mldsa44Jwk = Json.parseToJsonElement(
        """
        {"kid":"T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o","kty":"AKP","alg":"ML-DSA-44",
        "pub":"unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ",
        "priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
        """,
    ) as JsonObject

    // ── did:jwk ─────────────────────────────────────────────────────

    @Test
    fun `a did jwk round-trips back to the key it was built from`() {
        val did = createDidJwk(p256Jwk)
        assertTrue(did.startsWith("did:jwk:"))

        val resolution = resolveDidJwk(did)
        val document = resolution.documentOrNull
        assertNotNull("did:jwk resolves offline", document)
        assertEquals(did, document!!.id)

        val key = document.findPublicKey("$did#0", DidRelationship.AUTHENTICATION)
        assertNotNull(key)
        assertEquals(
            p256Jwk["x"]!!.jsonPrimitive.content,
            key!!["x"]!!.jsonPrimitive.content,
        )
    }

    @Test
    fun `the only verification method of a did jwk is hash zero`() {
        val did = createDidJwk(p256Jwk)
        assertEquals("$did#0", didJwkKeyId(did))
        val document = resolveDidJwk(did).documentOrNull!!
        assertEquals(listOf("$did#0"), document.authentication)
        assertEquals(listOf("$did#0"), document.assertionMethod)
    }

    @Test
    fun `WebCrypto bookkeeping and private material never reach the identifier`() {
        // A key exported by WebCrypto carries `ext`/`key_ops`, and a private
        // key carries `d`. Including either would make the same key produce
        // two different DIDs - or publish the private key.
        val noisy = Json.parseToJsonElement(
            """{"kty":"EC","crv":"P-256",
                "x":"acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0",
                "y":"_KcyLj9vWMptnmKtm46GqDz8wf74I5LKgrl2GzH3nSE",
                "d":"secret","ext":true,"key_ops":["sign"]}""",
        ) as JsonObject
        assertEquals(createDidJwk(p256Jwk), createDidJwk(noisy))

        val encoded = createDidJwk(noisy).removePrefix("did:jwk:")
        val decoded = String(Base64.getUrlDecoder().decode(encoded), Charsets.UTF_8)
        assertTrue("no private key material in the DID", !decoded.contains("\"d\""))
        assertTrue(!decoded.contains("key_ops"))
    }

    @Test
    fun `optional JWK members do not change the identifier`() {
        // A key that also carries `alg`, `use` or a `kid` is the same key, and
        // must get the same DID - otherwise one client's did:jwk stops
        // matching another's for the same key pair in the shared container.
        val annotated = Json.parseToJsonElement(
            """{"kty":"EC","crv":"P-256",
                "x":"acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0",
                "y":"_KcyLj9vWMptnmKtm46GqDz8wf74I5LKgrl2GzH3nSE",
                "alg":"ES256","use":"sig","kid":"whatever"}""",
        ) as JsonObject
        assertEquals(createDidJwk(p256Jwk), createDidJwk(annotated))
    }

    @Test
    fun `the identifier holds exactly the thumbprint members`() {
        // RFC 7638's required set for the key type, so the mapping from key to
        // DID is one-to-one.
        val encoded = createDidJwk(p256Jwk).removePrefix("did:jwk:")
        val decoded = String(Base64.getUrlDecoder().decode(encoded), Charsets.UTF_8)
        assertEquals(
            """{"crv":"P-256","kty":"EC","x":"${p256Jwk["x"]!!.jsonPrimitive.content}","y":"${p256Jwk["y"]!!.jsonPrimitive.content}"}""",
            decoded,
        )
    }

    @Test
    fun `member order does not change the identifier`() {
        val reordered = Json.parseToJsonElement(
            """{"y":"_KcyLj9vWMptnmKtm46GqDz8wf74I5LKgrl2GzH3nSE",
                "x":"acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0",
                "crv":"P-256","kty":"EC"}""",
        ) as JsonObject
        assertEquals(createDidJwk(p256Jwk), createDidJwk(reordered))
    }

    /** The canonical JWK a `did:jwk` encodes. */
    private fun encodedJwkOf(did: String): String =
        String(Base64.getUrlDecoder().decode(did.removePrefix("did:jwk:")), Charsets.UTF_8)

    @Test
    fun `an AKP key gets the DID of its own alg, kty and pub members`() {
        // RFC 9964 §A.1's ML-DSA-44 worked example - the same key the
        // thumbprint tests pin the published kid of. AKP's member set is
        // alg, kty, pub (RFC 9964 §6, that lexicographic order - `alg`
        // leads because an AKP public key is raw bytes whose meaning
        // only the algorithm fixes), resolving the #479-era refusal: a
        // set exists now, so the DID identifies the key instead of
        // colliding every ML-DSA key onto did:jwk:eyJrdHkiOiJBS1AifQ.
        val mldsa44 = createDidJwk(mldsa44Jwk)
        assertEquals(
            """{"alg":"ML-DSA-44","kty":"AKP","pub":"${mldsa44Jwk["pub"]!!.jsonPrimitive.content}"}""",
            encodedJwkOf(mldsa44),
        )
        // Bookkeeping and private members never reach the identifier.
        val noisy = Json.parseToJsonElement(
            """{"kty":"AKP","alg":"ML-DSA-44","pub":"${mldsa44Jwk["pub"]!!.jsonPrimitive.content}",
                "kid":"some thumbprint","ext":true,"priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""",
        ) as JsonObject
        assertEquals(mldsa44, createDidJwk(noisy))
    }

    @Test
    fun `an AKP key missing a member is refused rather than given a degraded DID`() {
        // RFC 9964 §3: `alg` and `pub` are both REQUIRED. A canonical
        // form over the members that remain would not identify a key -
        // the same one-to-one rule that refuses unknown key types.
        assertThrows(IllegalStateException::class.java) {
            createDidJwk("""{"kty":"AKP","pub":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""")
        }
        assertThrows(IllegalStateException::class.java) {
            createDidJwk("""{"kty":"AKP","alg":"ML-DSA-44"}""")
        }
        // A member of a known set that is not a string (a JWK member is
        // text; a number here is malformed input) is refused too.
        assertThrows(IllegalStateException::class.java) {
            createDidJwk("""{"kty":"AKP","alg":"ML-DSA-44","pub":42}""")
        }
    }

    @Test
    fun `any other key type without a member set is refused too, kty or no kty`() {
        // The rule is about the member set, not about AKP specifically: a
        // kty this SDK cannot canonicalize must refuse rather than degrade to
        // a kty-only DID that collides with every other key of that type.
        assertThrows(IllegalStateException::class.java) {
            createDidJwk("""{"kty":"NEWKTY","p":"aa","q":"bb"}""")
        }
        assertThrows(IllegalStateException::class.java) {
            createDidJwk("""{"x":"aa"}""")
        }
    }

    @Test
    fun `OKP, RSA and oct keys keep their own thumbprint members`() {
        // The refusal is only for key types with no defined set; the four
        // this SDK knows still produce DIDs that identify the key.
        val okp = createDidJwk("""{"kty":"OKP","crv":"Ed25519","x":"okp-x","use":"sig"}""")
        assertEquals("""{"crv":"Ed25519","kty":"OKP","x":"okp-x"}""", encodedJwkOf(okp))

        val rsa = createDidJwk("""{"kty":"RSA","e":"AQAB","n":"rsa-n","key_ops":["verify"]}""")
        assertEquals("""{"e":"AQAB","kty":"RSA","n":"rsa-n"}""", encodedJwkOf(rsa))

        val oct = createDidJwk("""{"kty":"oct","k":"oct-k","alg":"HS256"}""")
        assertEquals("""{"k":"oct-k","kty":"oct"}""", encodedJwkOf(oct))
    }

    @Test
    fun `two different EC keys produce two different DIDs`() {
        // The mapping from key to DID is one-to-one; that is the whole point
        // of the member sets, and what the kty-only fallback destroyed for
        // unknown key types (#479).
        val otherEc = Json.parseToJsonElement(
            """{"kty":"EC","crv":"P-256",
                "x":"Mn0A6V4nOt0XPsW0EiSq6cUJCsc8B7nGxqDwV-InUAs",
                "y":"K4S9d3cLfvvrsc4p5lJB8t6ffcBi2DD4bvpWBfY5TAs"}""",
        ) as JsonObject
        assertNotEquals(createDidJwk(p256Jwk), createDidJwk(otherEc))
    }

    @Test
    fun `a malformed did jwk fails rather than resolving to nothing`() {
        assertTrue(resolveDidJwk("did:jwk:not-base64url!!") is DidResolution.Failed)
        assertTrue(resolveDidJwk("did:web:example.com") is DidResolution.Failed)
    }

    // ── delegated resolution ────────────────────────────────────────
    //
    // Everything that is not did:jwk is a trust decision - which document is
    // authoritative for an identifier - and belongs to go-trust, reached
    // through the backend. These tests pin that the SDK delegates rather than
    // fetching, because fetching is exactly the bug.

    @Test
    fun `a did web is resolved through the delegate, not fetched`() = runBlocking {
        var asked: String? = null
        val resolver = DidResolver(delegate = { did ->
            asked = did
            Json.parseToJsonElement(
                """
                {
                  "id": "did:web:issuer.example",
                  "verificationMethod": [{
                    "id": "did:web:issuer.example#key-1",
                    "type": "JsonWebKey2020",
                    "controller": "did:web:issuer.example",
                    "publicKeyJwk": {"kty":"EC","crv":"P-256","x":"aa","y":"bb"}
                  }],
                  "assertionMethod": ["did:web:issuer.example#key-1"]
                }
                """.trimIndent(),
            ) as JsonObject
        })
        val document = resolver.resolve("did:web:issuer.example").documentOrNull
        assertEquals("did:web:issuer.example", asked)
        val key = document!!.findPublicKey("did:web:issuer.example#key-1", DidRelationship.ASSERTION_METHOD)
        assertEquals("aa", key!!["x"]!!.jsonPrimitive.content)
    }

    @Test
    fun `a wallet with no resolution authority does not resolve a did web itself`() = runBlocking {
        // Failing is the point: the alternative is the SDK deciding which host
        // to believe, which is go-trust's decision, not the wallet's.
        val resolver = DidResolver(delegate = null)
        val result = resolver.resolve("did:web:example.com")
        assertTrue(result is DidResolution.Failed)
    }

    @Test
    fun `a document naming a different subject is rejected`() = runBlocking {
        // Whoever returned it, it is not this DID's document.
        val resolver = DidResolver(delegate = {
            Json.parseToJsonElement("""{"id":"did:web:evil.example"}""") as JsonObject
        })
        assertTrue(resolver.resolve("did:web:example.com") is DidResolution.Failed)
    }

    @Test
    fun `a delegate that cannot resolve is a failure, not an empty document`() = runBlocking {
        val resolver = DidResolver(delegate = { null })
        assertTrue(resolver.resolve("did:web:example.com") is DidResolution.Failed)
    }

    @Test
    fun `did jwk never reaches the delegate`() = runBlocking {
        // It resolves offline: the key is the identifier, so a round trip
        // would add a dependency and a failure mode for a known answer.
        var called = false
        val resolver = DidResolver(delegate = { called = true; null })
        val did = createDidJwk(p256Jwk)
        assertNotNull(resolver.resolve(did).documentOrNull)
        assertFalse("did:jwk must not be delegated", called)
    }

    @Test
    fun `did webvh is delegated like any other network method`() = runBlocking {
        // A DIIP v6 Future Direction. The SDK does not special-case it: go-trust
        // either resolves it or does not.
        var asked: String? = null
        val resolver = DidResolver(profile = DiipProfile.V6, delegate = { asked = it; null })
        resolver.resolve("did:webvh:scid:example.com")
        assertEquals("did:webvh:scid:example.com", asked)
        assertTrue(DidMethod.WEBVH in DidResolver(profile = DiipProfile.V6).requiredMethods)
    }

    // ── documents and cnf ───────────────────────────────────────────

    @Test
    fun `an inline verification method is registered as well as a referenced one`() {
        val document = parseDidDocument(
            Json.parseToJsonElement(
                """
                {
                  "id": "did:web:x.example",
                  "authentication": [{
                    "id": "#inline",
                    "type": "JsonWebKey2020",
                    "publicKeyJwk": {"kty":"EC","crv":"P-256","x":"cc","y":"dd"}
                  }]
                }
                """.trimIndent(),
            ) as JsonObject,
        )
        // A relative fragment is resolved against the document's own id.
        val key = document.findPublicKey("did:web:x.example#inline", DidRelationship.AUTHENTICATION)
        assertEquals("cc", key!!["x"]!!.jsonPrimitive.content)
    }

    @Test
    fun `a kid is matched by fragment when it is not the full DID URL`() {
        val did = createDidJwk(p256Jwk)
        val document = resolveDidJwk(did).documentOrNull!!
        assertNotNull(document.findPublicKey("#0", DidRelationship.AUTHENTICATION))
    }

    @Test
    fun `cnf kid wins over cnf jwk, and an absent binding is null`() {
        val thumbprint = { _: JsonObject -> "THUMB" }
        assertEquals(
            "did:jwk:abc#0",
            resolveCnfKid(
                Json.parseToJsonElement("""{"kid":"did:jwk:abc#0","jwk":{"kty":"EC"}}""") as JsonObject,
                thumbprint,
            ),
        )
        assertEquals(
            "THUMB",
            resolveCnfKid(Json.parseToJsonElement("""{"jwk":{"kty":"EC"}}""") as JsonObject, thumbprint),
        )
        assertNull(resolveCnfKid(null, thumbprint))
        assertNull(resolveCnfKid(Json.parseToJsonElement("{}") as JsonObject, thumbprint))
    }

    @Test
    fun `a DID's method is read from the identifier`() {
        assertEquals(DidMethod.JWK, DidMethod.of("did:jwk:abc"))
        assertEquals(DidMethod.WEB, DidMethod.of("did:web:example.com"))
        assertEquals(DidMethod.WEBVH, DidMethod.of("did:webvh:scid:example.com"))
        assertNull(DidMethod.of("https://example.com"))
        assertNull(DidMethod.of("did:unknown:x"))
    }

    @Test
    fun `a method name is read even when this SDK does not know it`() {
        assertEquals("unknown", DidMethod.methodName("did:unknown:x"))
        assertEquals("ebsi", DidMethod.methodName("did:ebsi:zABC"))
        assertNull(DidMethod.methodName("https://example.com"))
        // `did:<method>:<id>` - neither half may be missing.
        assertNull(DidMethod.methodName("did:web"))
        assertNull(DidMethod.methodName("did:web:"))
        assertNull(DidMethod.methodName("did::x"))
    }

    @Test
    fun `a method this SDK does not know is still go-trust's to resolve`() = runBlocking {
        // Enumerating methods here would make the SDK the authority on which
        // of them exist. It is not: go-trust is, and a method it learns about
        // must not need an SDK release.
        var asked: String? = null
        val resolver = DidResolver(delegate = { did -> asked = did; null })
        resolver.resolve("did:ebsi:zABC")
        assertEquals("did:ebsi:zABC", asked)
    }

    @Test
    fun `something that is not a DID is not delegated`() = runBlocking {
        var asked: String? = null
        val resolver = DidResolver(delegate = { did -> asked = did; null })
        val result = resolver.resolve("https://issuer.example")
        assertNull(asked)
        assertTrue(result is DidResolution.Failed)
    }
    @Test
    fun `a document with several keys and no kid is ambiguous rather than the first one`() {
        // Taking the first would make verification depend on document order:
        // a token signed by the issuer's other assertion key would be
        // rejected, and a key it never signed with could be accepted.
        val document = parseDidDocument(
            Json.parseToJsonElement(
                """
                {
                  "id": "did:web:issuer.example",
                  "verificationMethod": [
                    {"id":"did:web:issuer.example#a","type":"JsonWebKey2020","controller":"did:web:issuer.example",
                     "publicKeyJwk":{"kty":"EC","crv":"P-256","x":"aa","y":"bb"}},
                    {"id":"did:web:issuer.example#b","type":"JsonWebKey2020","controller":"did:web:issuer.example",
                     "publicKeyJwk":{"kty":"EC","crv":"P-256","x":"cc","y":"dd"}}
                  ],
                  "assertionMethod": ["did:web:issuer.example#a","did:web:issuer.example#b"]
                }
                """.trimIndent(),
            ) as JsonObject,
        )
        assertNull(document.findPublicKey(kid = null, relationship = DidRelationship.ASSERTION_METHOD))
        // Naming one resolves it.
        assertEquals(
            "aa",
            document.findPublicKey("did:web:issuer.example#a", DidRelationship.ASSERTION_METHOD)
                ?.get("x")?.jsonPrimitive?.content,
        )
    }

    @Test
    fun `a sole key still resolves without a kid`() {
        val did = createDidJwk(p256Jwk)
        assertNotNull(
            resolveDidJwk(did).documentOrNull
                ?.findPublicKey(kid = null, relationship = DidRelationship.AUTHENTICATION),
        )
    }
}
