// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.verifier.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import java.util.Base64
import java.util.stream.Stream
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.siros.sdk.verifier.mdoc.proximity.MdocEngagementParseException
import org.siros.sdk.verifier.mdoc.proximity.MdocQrEngagementParser

/**
 * Coverage-guided fuzz target for the `mdoc:` QR engagement parser - the
 * verifier-side ingestion of an untrusted QR string (ISO 18013-5 §8.1.2.1
 * DeviceEngagement, unpadded-base64url URI). QR-sourced, attacker-shaped by
 * definition.
 *
 * Property: every input either parses or is refused with
 * `MdocEngagementParseException` - the parser's documented refusal channel,
 * which wraps every malformed-shape rejection. Any other throwable leaking
 * out is a finding.
 *
 * The seed is the official worked-example DeviceEngagement from ISO 18013-5
 * Annex D.33 (the same fixture `MdocQrEngagementParserTest` pins), so
 * coverage-guided mutation starts from the real wire format. Input is raw
 * bytes (Jazzer's recommended form; typed String seeds drag a null case in
 * that Kotlin's null-check turns into a finding) decoded as UTF-8 with
 * replacement - the same decoding a QR scanner produces from malformed
 * payloads.
 *
 * Regression mode replays the seeds + checked-in crash inputs during plain
 * `./gradlew test`; `JAZZER_FUZZ=1` switches to live fuzzing (fuzz.yml).
 */
class MdocQrEngagementFuzzTest {

    companion object {
        /** ISO 18013-5 Annex D.33 worked-example DeviceEngagement (CBOR), hex. */
        private const val OFFICIAL_D33_COSE_KEY =
            "a4010220012158205a88d182bce5f42efa59943f33359d2e8a968ff289d93e5fa444b624343167fe" +
                "225820b16e8cf858ddc7690407ba61d4c338237a8cfcf3de6aa672fc60a557aa32fc67"
        private const val OFFICIAL_D33_DEVICE_ENGAGEMENT = "a20063312e30018201d818584b$OFFICIAL_D33_COSE_KEY"

        @JvmStatic
        fun engagementUris(): Stream<Arguments> {
            val canonical =
                "mdoc:" + Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(hex(OFFICIAL_D33_DEVICE_ENGAGEMENT))
            return listOf(
                canonical,
                canonical.dropLast(4),
                "mdoc:",
                "mdoc:!!!",
                "",
                "https://not-an-mdoc-uri",
            ).map { Arguments.of(it.toByteArray(Charsets.UTF_8)) }.stream()
        }

        fun hex(text: String): ByteArray {
            require(text.length % 2 == 0) { "odd hex length" }
            return ByteArray(text.length / 2) { i ->
                ((Character.digit(text[i * 2], 16) shl 4) + Character.digit(text[i * 2 + 1], 16)).toByte()
            }
        }
    }

    @MethodSource("engagementUris")
    @FuzzTest(maxDuration = "90s")
    fun parse_neverLeaksUnexpectedThrowables(data: ByteArray) {
        val mdocUri = String(data, Charsets.UTF_8)
        try {
            MdocQrEngagementParser.parse(mdocUri)
        } catch (e: MdocEngagementParseException) {
            // The documented refusal channel - exactly what a malformed
            // engagement must produce, and the only acceptable escape.
        } catch (e: Exception) {
            assertTrue(false) { "${e.javaClass.name} leaked out of the QR engagement parser: ${e.message}" }
        }
    }
}
