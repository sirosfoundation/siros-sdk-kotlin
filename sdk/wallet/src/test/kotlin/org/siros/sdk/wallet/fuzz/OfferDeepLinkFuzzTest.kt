package org.siros.sdk.wallet.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import java.util.stream.Stream
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.siros.sdk.wallet.classifyDeepLink
import org.siros.sdk.wallet.resolveIssuanceStart

/** Fuzzes issuer/verifier-controlled offer and deep-link parsing without doing any IO (#488). */
class OfferDeepLinkFuzzTest {
    companion object {
        @JvmStatic
        fun uris(): Stream<Arguments> = listOf(
            "openid-credential-offer://?credential_offer=%7B%7D",
            "openid-credential-offer:?credential_offer=%7B%7D",
            "haip-vci://issuer?credential_offer_uri=https%3A%2F%2Fissuer.example%2Foffer",
            "https://issuer.example/offer",
            "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Frequest",
            "siros-sample://callback?code=c&state=s&iss=https%3A%2F%2Fissuer.example",
            "siros-sample://callback?credential_offer=%7B%7D",
            "wmp://invite?data=abc",
            "https://engine.example/wmp/invite#abc",
            "https://example/?credential_offer=%",
            "not a uri",
            "",
        ).map { Arguments.of(it.toByteArray(Charsets.UTF_8)) }.stream()
    }

    private fun check(input: ByteArray, parse: (String) -> Any?) {
        try {
            parse(String(input, Charsets.UTF_8))
        } catch (e: Exception) {
            // Bad percent-encoding is the parser's one ordinary unchecked refusal.
            assertTrue(e is IllegalArgumentException) {
                "${e.javaClass.name} leaked out of offer/deep-link parsing: ${e.message}"
            }
        }
    }

    @MethodSource("uris")
    @FuzzTest(maxDuration = "90s")
    fun classify_neverLeaksUnexpectedThrowables(data: ByteArray) {
        check(data) { classifyDeepLink(it, "siros-sample") }
    }

    @MethodSource("uris")
    @FuzzTest(maxDuration = "90s")
    fun resolveOffer_neverLeaksUnexpectedThrowables(data: ByteArray) {
        check(data) { resolveIssuanceStart(it) }
    }
}
