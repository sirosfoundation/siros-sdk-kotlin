// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import java.util.stream.Stream
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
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
        private val inlineShapes = listOf(
            """{"jsonrpc":"2.0","method":"session/provision","id":"of_1","params":{"handle":"wmph_x"}}""",
            """{"jsonrpc":"2.0","method":"session/provision","params":{}}""",
            """{"jsonrpc":"2.0","result":{"ok":true},"id":"of_1"}""",
            """{"jsonrpc":"2.0","error":{"code":-31005,"message":"no negotiated messaging"},"id":"of_1"}""",
            """{"jsonrpc":"1.0","method":"x","id":null}""",
            """{"jsonrpc":"2.0","method":"x","params":{"nested":{"deep":[1,2,3]}}}""",
            """[]""",
            "",
            "not json at all",
        )

        /** Every JSON-RPC object anywhere in BOTH full wmp-vector resources (inputs and expected replies). */
        @JvmStatic
        fun wmpWire(): Stream<Arguments> {
            val vectorShapes = linkedSetOf<String>()
            listOf("errors.json", "flow-lifecycle.json").forEach { name ->
                val text = requireNotNull(WmpCodecFuzzTest::class.java.getResourceAsStream("/wmp-vectors/$name")) {
                    "Missing full wmp-vector corpus $name"
                }.bufferedReader().use { it.readText() }
                collectJsonRpcObjects(Json.parseToJsonElement(text), vectorShapes)
            }
            return (inlineShapes + vectorShapes).map { Arguments.of(it.toByteArray(Charsets.UTF_8)) }.stream()
        }

        private fun collectJsonRpcObjects(element: JsonElement, out: MutableSet<String>) {
            when (element) {
                is JsonObject -> {
                    if ((element["jsonrpc"] as? JsonPrimitive)?.content == "2.0") out += element.toString()
                    element.values.forEach { collectJsonRpcObjects(it, out) }
                }
                is JsonArray -> element.forEach { collectJsonRpcObjects(it, out) }
                else -> Unit
            }
        }
    }

    @org.junit.jupiter.api.Test
    fun fullWmpVectorsAreLoadedAsSeedCorpora() {
        val seeds = wmpWire().toList()
        assertTrue(seeds.size > 20) { "Expected both complete vector files, got only ${seeds.size} seeds" }
        val wire = seeds.map { String(it.get()[0] as ByteArray, Charsets.UTF_8) }
        assertTrue(wire.any { "msg-err-001" in it })
        assertTrue(wire.any { "flow-001" in it })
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
