// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.stream.Stream
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.siros.sdk.credentials.KeystoreException
import org.siros.sdk.keystore.EcCurve
import org.siros.sdk.keystore.EcdsaSignatures

/**
 * Coverage-guided companion to `EcdsaSignaturesFuzzTest` (the fixed-seed
 * in-repo fuzz loop): the DER parser must refuse anything that is not the
 * strict DER of an in-range (r, s) pair with `invalid_signature`, and must
 * never leak any other throwable. Where the fixed-seed test pins the
 * accept/re-encode semantics with hand-rolled mutations, this target lets
 * Jazzer's coverage feedback steer byte-level mutations against the same
 * property for as long as the fuzz budget allows (fuzz.yml).
 *
 * Regression mode replays the seeds below + checked-in crash inputs during
 * plain `./gradlew test`; `JAZZER_FUZZ=1` switches to live fuzzing.
 */
class EcdsaSignaturesGuidedFuzzTest {

    companion object {
        /** A real ES256 signature (mutating from a valid DER is where the interesting cases live) and its parts. */
        @JvmStatic
        fun realSignatureShaped(): Stream<Arguments> {
            val pair = KeyPairGenerator.getInstance("EC").run {
                initialize(ECGenParameterSpec("secp256r1"))
                generateKeyPair()
            }
            val der = Signature.getInstance("SHA256withECDSA").run {
                initSign(pair.private)
                update("siros fuzz seed".toByteArray())
                sign()
            }
            return listOf(der, der.copyOfRange(0, der.size - 1), ByteArray(0))
                .map { Arguments.of(it) }.stream()
        }
    }

    @MethodSource("realSignatureShaped")
    @FuzzTest(maxDuration = "90s")
    fun derToRawLowS_refusesCleanlyOrProducesCanonicalRaw(der: ByteArray) {
        val raw = try {
            EcdsaSignatures.derToRawLowS(der, EcCurve.P256)
        } catch (e: KeystoreException) {
            assertEquals("invalid_signature", e.errorCode) {
                "refused with the wrong error code: ${e.errorCode}"
            }
            return
        }
        // Accepted: must be exactly 64 canonical bytes, 0 < r < n, 0 < s <= n/2.
        assertEquals(64, raw.size)
        val r = BigInteger(1, raw.copyOfRange(0, 32))
        val s = BigInteger(1, raw.copyOfRange(32, 64))
        val order = EcCurve.P256.order
        assertTrue(r.signum() > 0 && r < order) { "r out of range for input ${der.joinToString("") { "%02x".format(it) }}" }
        assertTrue(s.signum() > 0 && s <= order.shiftRight(1)) { "s not low-S canonical" }
    }
}
