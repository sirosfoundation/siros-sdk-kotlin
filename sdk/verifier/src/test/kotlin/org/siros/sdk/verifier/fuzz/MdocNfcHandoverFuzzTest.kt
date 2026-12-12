// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.verifier.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import java.util.Base64
import java.util.stream.Stream
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.siros.sdk.verifier.mdoc.proximity.ndef.MdocNfcHandoverParseException
import org.siros.sdk.verifier.mdoc.proximity.ndef.MdocNfcHandoverParser

/**
 * Coverage-guided fuzz target for the NFC Handover Select parser - the
 * verifier-side ingestion of raw NDEF bytes read off an NFC Type 4 tag during
 * proximity engagement (ISO 18013-5 §7.1). Tap-sourced, attacker-shaped by
 * definition.
 *
 * Property: every input either parses or is refused with
 * `MdocNfcHandoverParseException` - the parser's documented refusal channel.
 * Any other throwable leaking out is a finding.
 *
 * Seeds are a hand-assembled minimal Handover Select NDEF message (the `Hs`
 * well-known record + the `iso.org:18013:deviceengagement` external record
 * carrying the official Annex D.33 DeviceEngagement, base64url-encoded as the
 * parser's public validator requires) plus its truncations - coverage-guided
 * mutation explores the record walk from there.
 *
 * Regression mode replays the seeds + checked-in crash inputs during plain
 * `./gradlew test`; `JAZZER_FUZZ=1` switches to live fuzzing (fuzz.yml).
 */
class MdocNfcHandoverFuzzTest {

    companion object {
        /** ISO 18013-5 Annex D.33 worked-example DeviceEngagement (CBOR), hex. */
        private const val OFFICIAL_D33_COSE_KEY =
            "a4010220012158205a88d182bce5f42efa59943f33359d2e8a968ff289d93e5fa444b624343167fe" +
                "225820b16e8cf858ddc7690407ba61d4c338237a8cfcf3de6aa672fc60a557aa32fc67"
        private const val OFFICIAL_D33_DEVICE_ENGAGEMENT = "a20063312e30018201d818584b$OFFICIAL_D33_COSE_KEY"

        private const val HANDOVER_SELECT_TYPE = "Hs"
        private const val DEVICE_ENGAGEMENT_TYPE = "iso.org:18013:deviceengagement"

        @JvmStatic
        fun handoverSelectShaped(): Stream<Arguments> {
            val engagementPayload =
                Base64.getUrlEncoder().withoutPadding().encodeToString(hex(OFFICIAL_D33_DEVICE_ENGAGEMENT))
                    .toByteArray(Charsets.UTF_8)

            // NDEF record: [flags/tnf, typeLength, payloadLength(1B short record), type, payload]
            fun ndefRecord(tnf: Int, type: ByteArray, payload: ByteArray): ByteArray {
                val short = payload.size <= 255
                return byteArrayOf(
                    (0xC0 or tnf).toByte(),
                    type.size.toByte(),
                ) + (if (short) byteArrayOf(payload.size.toByte()) else ByteArray(0)) + type + payload
            }

            val hsRecord = byteArrayOf(
                (0xD1).toByte(), 0x02, 0x01, 'H'.code.toByte(), 's'.code.toByte(), 0x13,
            )
            val engagementRecord = ndefRecord(0x06, DEVICE_ENGAGEMENT_TYPE.toByteArray(Charsets.UTF_8), engagementPayload)
            val message = hsRecord + engagementRecord
            return listOf(
                message,
                message.copyOfRange(0, message.size - 1),
                hsRecord,
                ByteArray(0),
            ).map { Arguments.of(it) }.stream()
        }

        fun hex(text: String): ByteArray {
            require(text.length % 2 == 0) { "odd hex length" }
            return ByteArray(text.length / 2) { i ->
                ((Character.digit(text[i * 2], 16) shl 4) + Character.digit(text[i * 2 + 1], 16)).toByte()
            }
        }
    }

    @MethodSource("handoverSelectShaped")
    @FuzzTest(maxDuration = "90s")
    fun parse_neverLeaksUnexpectedThrowables(handoverSelectBytes: ByteArray) {
        try {
            MdocNfcHandoverParser.parse(handoverSelectBytes)
        } catch (e: MdocNfcHandoverParseException) {
            // The documented refusal channel - the only acceptable escape.
        } catch (e: Exception) {
            assertTrue(false) { "${e.javaClass.name} leaked out of the NFC handover parser: ${e.message}" }
        }
    }
}
