// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import java.util.stream.Stream
import kotlinx.serialization.SerializationException
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.siros.sdk.transport.wmp.WmpCodec

/**
 * Coverage-guided fuzz target for the WMP wire codec (JSON-RPC 2.0 over
 * WebSocket/SSE - bytes that arrive from the network, so attacker-shaped by
 * definition).
 *
 * Property: every input either decodes or is refused by a codec-level
 * exception (`SerializationException` / `IllegalArgumentException`). Any
 * other throwable that leaks out (including `Error`s - stack overflow,
 * out-of-memory) is a finding; Jazzer fails the test on it and records the
 * input in `src/test/resources/.../Inputs/`, where regression mode replays it
 * forever.
 *
 * Runs in two modes: regression (the default, during plain `./gradlew test` -
 * replays the seeds below + any checked-in crash inputs) and fuzzing
 * (`JAZZER_FUZZ=1`, see fuzz.yml - live coverage-guided mutation).
 */
class WmpCodecFuzzTest {

    companion object {
        /** Seed shapes from the WMP wire: a request, a notification, a response, and degenerate near-misses. */
        @JvmStatic
        fun wmpWire(): Stream<Arguments> = listOf(
            """{"jsonrpc":"2.0","method":"session/provision","id":"of_1","params":{"handle":"wmph_x"}}""",
            """{"jsonrpc":"2.0","method":"session/provision","params":{}}""",
            """{"jsonrpc":"2.0","result":{"ok":true},"id":"of_1"}""",
            """{"jsonrpc":"2.0","error":{"code":-31005,"message":"no negotiated messaging"},"id":"of_1"}""",
            """{"jsonrpc":"1.0","method":"x","id":null}""",
            """{"jsonrpc":"2.0","method":"x","params":{"nested":{"deep":[1,2,3]}}}""",
            """[]""",
            "",
            "not json at all",
        ).map { Arguments.of(it.toByteArray(Charsets.UTF_8)) }.stream()
    }

    /** The codec's sanctioned refusals - anything else escaping is a finding. */
    private fun refuseOnly(e: Throwable) {
        assertTrue(
            e is SerializationException || e is IllegalArgumentException,
        ) { "${e.javaClass.name} leaked out of the codec for fuzz input: ${e.message}" }
    }

    @MethodSource("wmpWire")
    @FuzzTest(maxDuration = "90s")
    fun decodeMessage_neverLeaksUnexpectedThrowables(data: ByteArray) {
        try {
            WmpCodec().decodeMessage(data)
        } catch (e: Exception) {
            refuseOnly(e)
        }
    }

    @MethodSource("wmpWire")
    @FuzzTest(maxDuration = "90s")
    fun decodeRequest_neverLeaksUnexpectedThrowables(data: ByteArray) {
        try {
            WmpCodec().decodeRequest(data)
        } catch (e: Exception) {
            refuseOnly(e)
        }
    }

    @MethodSource("wmpWire")
    @FuzzTest(maxDuration = "90s")
    fun decodeResponse_neverLeaksUnexpectedThrowables(data: ByteArray) {
        try {
            WmpCodec().decodeResponse(data)
        } catch (e: Exception) {
            refuseOnly(e)
        }
    }
}
