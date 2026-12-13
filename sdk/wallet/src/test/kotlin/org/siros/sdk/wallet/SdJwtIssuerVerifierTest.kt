package org.siros.sdk.wallet

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.security.MessageDigest
import java.util.Base64

class SdJwtIssuerVerifierTest {
    private val issuer = "https://issuer.example"
    private val vct = "urn:example:pid"
    private val issuerKey = ECKeyGenerator(Curve.P_256).keyID("issuer-1").generate()

    private fun disclosure(name: String = "given_name", value: String = "Alice"): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString("""["salt","$name","$value"]""".toByteArray())

    private fun digest(segment: String): String = Base64.getUrlEncoder().withoutPadding().encodeToString(
        MessageDigest.getInstance("SHA-256").digest(segment.toByteArray(Charsets.US_ASCII)),
    )

    private fun credential(
        disclosure: String,
        signingKey: ECKey = issuerKey,
        issuer: String = this.issuer,
        vct: String = this.vct,
    ): String {
        val claims = JWTClaimsSet.Builder()
            .issuer(issuer)
            .claim("vct", vct)
            .claim("_sd", listOf(digest(disclosure)))
            .claim("_sd_alg", "sha-256")
            .build()
        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(JOSEObjectType("dc+sd-jwt"))
            .keyID(signingKey.keyID)
            .jwk(signingKey.toPublicJWK())
            .build()
        val jwt = SignedJWT(header, claims).also { it.sign(ECDSASigner(signingKey)) }
        return "${jwt.serialize()}~$disclosure~"
    }

    private fun verifier() = SdJwtIssuerVerifier { _, _ -> issuerKey.toPublicJWK() }

    @Test
    fun `valid issuer signature and bound disclosure are accepted`() = runTest {
        val raw = credential(disclosure())
        assertNull(verifier().refusal(raw, issuer, vct))
    }

    @Test
    fun `forged SD-JWT is refused even when it carries its own header key`() = runTest {
        val attacker = ECKeyGenerator(Curve.P_256).keyID("attacker").generate()
        val raw = credential(disclosure(), signingKey = attacker)
        assertNotNull(verifier().refusal(raw, issuer, vct))
    }

    @Test
    fun `issuer and type must match the authorised completion`() = runTest {
        val raw = credential(disclosure())
        assertNotNull(verifier().refusal(raw, "https://attacker.example", vct))
        assertNotNull(verifier().refusal(raw, issuer, "urn:example:other"))
        assertNotNull(verifier().refusal(raw, issuer, null))
    }

    @Test
    fun `altered or unbound disclosure is refused before storage`() = runTest {
        val original = disclosure()
        val raw = credential(original)
        val altered = disclosure(value = "Mallory")
        assertNotNull(verifier().refusal(raw.replace(original, altered), issuer, vct))
        assertNotNull(verifier().refusal("$raw$original~", issuer, vct))
    }
}
