// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import com.upokecenter.cbor.CBORException
import java.util.stream.Stream
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.siros.sdk.keystore.mdoc.DeviceRequestParser

/**
 * Coverage-guided fuzz target for the ISO 18013-5 §8.3.2 `DeviceRequest`
 * parser - the holder-side ingestion of the reader's request, decrypted from
 * an incoming proximity `SessionEstablishment`/`SessionData` message. Reader-
 * produced bytes, attacker-shaped by definition.
 *
 * Property: every input either parses or is refused by a parse-level exception
 * (`CBORException` / `IllegalArgumentException` - the parser's documented
 * refusal channel, one per malformed shape it checks). Any other throwable
 * leaking out is a finding.
 *
 * Regression mode replays the seeds below + checked-in crash inputs during
 * plain `./gradlew test`; `JAZZER_FUZZ=1` switches to live fuzzing (fuzz.yml).
 */
class DeviceRequestParserFuzzTest {

    companion object {
        /**
         * Seed: a real captured `DeviceRequest` (the worked fixture from
         * `DeviceRequestParserTest` - the shape `session/deliver` produces on
         * the wire) plus its truncated prefix, so mutation starts from deep
         * coverage instead of from zero.
         */
        @JvmStatic
        fun deviceRequestShaped(): Stream<Arguments> {
            val real = hex(
                "a26776657273696f6e63312e306b646f63526571756573747381a26c6974656d73526571" +
                "75657374d8185893a267646f6354797065756f72672e69736f2e31383031332e352e312e" +
                "6d444c6a6e616d65537061636573a1716f72672e69736f2e31383031332e352e31a66b66" +
                "616d696c795f6e616d65f56f646f63756d656e745f6e756d626572f57264726976696e67" +
                "5f70726976696c65676573f56a69737375655f64617465f56b6578706972795f64617465" +
                "f568706f727472616974f46a726561646572417574688443a10126a118215901b7308201" +
                "b330820158a00302010202147552715f6add323d4934a1ba175dc945755d8b50300a0608" +
                "2a8648ce3d04030230163114301206035504030c0b72656164657220726f6f74301e170d" +
                "3230313030313030303030305a170d3233313233313030303030305a3011310f300d0603" +
                "5504030c067265616465723059301306072a8648ce3d020106082a8648ce3d0301070342" +
                "0004f8912ee0f912b6be683ba2fa0121b2630e601b2b628dff3b44f6394eaa9abdbcc214" +
                "9d29d6ff1a3e091135177e5c3d9c57f3bf839761eed02c64dd82ae1d3bbfa38188308185" +
                "301c0603551d1f041530133011a00fa00d820b6578616d706c652e636f6d301d0603551d" +
                "0e04160414f2dfc4acafc5f30b464fada20bfcd533af5e07f5301f0603551d2304183016" +
                "8014cfb7a881baea5f32b6fb91cc29590c50dfac416e300e0603551d0f0101ff04040302" +
                "078030150603551d250101ff040b3009060728818c5d050106300a06082a8648ce3d0403" +
                "020349003046022100fb9ea3b686fd7ea2f0234858ff8328b4efef6a1ef71ec4aae4e307" +
                "206f9214930221009b94f0d739dfa84cca29efed529dd4838acfd8b6bee212dc6320c46f" +
                "eb839a35f658401f3400069063c189138bdcd2f631427c589424113fc9ec26cebcacacfc" +
                "db9695d28e99953becabc4e30ab4efacc839a81f9159933d192527ee91b449bb7f80bf" 
            )
            return listOf(real, real.copyOfRange(0, real.size / 2), ByteArray(0))
                .map { Arguments.of(it) }.stream()
        }

        fun hex(text: String): ByteArray {
            require(text.length % 2 == 0) { "odd hex length" }
            return ByteArray(text.length / 2) { i ->
                ((Character.digit(text[i * 2], 16) shl 4) + Character.digit(text[i * 2 + 1], 16)).toByte()
            }
        }
    }

    @MethodSource("deviceRequestShaped")
    @FuzzTest(maxDuration = "90s")
    fun parse_neverLeaksUnexpectedThrowables(bytes: ByteArray) {
        try {
            DeviceRequestParser.parse(bytes)
        } catch (e: Exception) {
            assertTrue(
                e is CBORException || e is IllegalArgumentException,
            ) { "${e.javaClass.name} leaked out of the DeviceRequest parser for fuzz input: ${e.message}" }
        }
    }
}
