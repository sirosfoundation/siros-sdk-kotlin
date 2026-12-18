package org.siros.sdk.wallet.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import java.util.stream.Stream
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.siros.sdk.wallet.dcapi.DCAPIRequestException
import org.siros.sdk.wallet.dcapi.DCAPIRequestParser
import org.siros.sdk.wallet.dcapi.DCAPIRequestRefused

/** Fuzzes the browser/verifier-controlled DC-API envelope and its signed JWS/JAR request (#488). */
class DCAPIRequestFuzzTest {
    companion object {
        private fun envelope(data: String, protocol: String = "openid4vp-v1-signed"): String =
            """{"requests":[{"protocol":${JsonPrimitive(protocol)},"data":$data}]}"""

        private val validUnsigned = envelope(
            """{"nonce":"n","response_mode":"dc_api","dcql_query":{"credentials":[]}}""",
            protocol = "openid4vp-v1-unsigned",
        )

        private val validSigned: String = ECKeyGenerator(Curve.P_256).generate().let { key ->
            val jwt = SignedJWT(
                JWSHeader.Builder(JWSAlgorithm.ES256).jwk(key.toPublicJWK()).build(),
                JWTClaimsSet.Builder().claim("nonce", "n").claim("response_mode", "dc_api.jwt").build(),
            ).also { it.sign(ECDSASigner(key)) }
            envelope("""{"request":${JsonPrimitive(jwt.serialize())}}""")
        }

        @JvmStatic
        fun requests(): Stream<Arguments> = listOf(
            validUnsigned,
            validSigned,
            envelope("""{"request":"a.b.c"}"""),
            envelope("""{"request":""}"""),
            envelope("""{"nonce":"n"}""", protocol = "openid4vp-v1-unsigned"),
            """{"requests":[]}""",
            """{"requests":[{"protocol":"openid4vp-v1-signed"}]}""",
            "not json",
            "",
        ).map { Arguments.of(it.toByteArray(Charsets.UTF_8)) }.stream()
    }

    @MethodSource("requests")
    @FuzzTest(maxDuration = "90s")
    fun parse_neverLeaksUnexpectedThrowables(data: ByteArray) {
        try {
            DCAPIRequestParser.parse(String(data, Charsets.UTF_8))
        } catch (e: Exception) {
            assertTrue(
                e is DCAPIRequestException || e is DCAPIRequestRefused || e is IllegalArgumentException,
            ) { "${e.javaClass.name} leaked out of the DC-API parser: ${e.message}" }
        }
    }
}
