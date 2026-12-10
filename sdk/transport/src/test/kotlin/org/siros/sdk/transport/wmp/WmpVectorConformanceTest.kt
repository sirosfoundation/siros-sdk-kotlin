// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.wmp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.siros.sdk.transport.wmp.openid4x.MatchFlowResult
import org.siros.sdk.transport.wmp.openid4x.MatchResultException
import org.siros.sdk.transport.wmp.openid4x.SelectCredentials
import org.siros.sdk.transport.wmp.openid4x.SelectCredentialsException

/**
 * The shared WMP test vectors this SDK consumes (WMP OpenID4x profile
 * Sections 3.2.3.1, 3.3.2/3.3.3 and WMP Core Section 5.1), run exactly as the
 * spec's own harness (wmp `tests/test_vectors.py`) judges them: a
 * `must_refuse` vector must be refused by the SDK's validator, every other
 * consumed vector must pass. The vector files are VERBATIM copies of
 * sirosfoundation/wmp's `vectors/` — see `wmp-vectors/PROVENANCE.txt`; they
 * are never edited here, so a vector this suite fails on is a real
 * divergence from the protocol, not a fixture drift.
 */
class WmpVectorConformanceTest {

    private val json = Json { ignoreUnknownKeys = true }

    private fun vectors(name: String): List<JsonObject> {
        val stream = javaClass.classLoader!!.getResourceAsStream("wmp-vectors/$name")
            ?: throw IllegalStateException("wmp-vectors/$name not found on the test classpath")
        val text = stream.readBytes().toString(Charsets.UTF_8)
        return (json.parseToJsonElement(text) as JsonArray).map { it.jsonObject }
    }

    // ---- match flow results (openid4x 3.3.2, 3.3.3; spec #30 and #102) ----

    /** A vector's `input`: one message for most, a step list for the multi-step ones (e.g. `flow-match-satisfiable`). */
    private fun messagesOf(vector: JsonObject): List<JsonObject> {
        val input = vector["input"] ?: return emptyList()
        return when (input) {
            is JsonObject -> listOf(input)
            // A step list: the steps' messages, in order.
            is JsonArray -> input.mapNotNull { step ->
                ((step as? JsonObject)?.get("message") as? JsonObject)
            }
            else -> emptyList()
        }
    }

    /** The result of the `wmp.flow.complete` a vector ends its flow with, if it has one. */
    private fun completedResultOf(vector: JsonObject): JsonObject? =
        messagesOf(vector).lastOrNull { it["method"]?.jsonPrimitive?.content == "wmp.flow.complete" }
            ?.get("params")?.let { it as? JsonObject }?.get("result")?.let { it as? JsonObject }

    @Test
    fun everyMatchResultVectorPassesOrIsRefusedAsTheVectorSays() {
        val matchVectors = vectors("flow-lifecycle.json").filter { it["id"]!!.jsonPrimitive.content.startsWith("flow-match-") }
        assertTrue("the bundled vectors carry the match results", matchVectors.size >= 10)
        var refused = 0
        for (vector in matchVectors) {
            val id = vector["id"]!!.jsonPrimitive.content
            val result = completedResultOf(vector)
                ?: throw AssertionError("$id: the vector completes no match flow")
            if (vector["must_refuse"] != null) {
                refused++
                try {
                    MatchFlowResult.validate(result)
                    fail("$id: the vector must be refused")
                } catch (expected: MatchResultException) {
                    // The message names a member or rule, never a value from the result.
                }
            } else {
                MatchFlowResult.validate(result)
            }
        }
        assertTrue("the match-refusal vectors are all here", refused >= 10)
    }

    // ---- select_credentials action params (openid4x 3.2.3.1; spec #102) ----

    @Test
    fun everySelectCredentialsVectorPassesOrIsRefusedAsTheVectorSays() {
        val selectionVectors =
            vectors("flow-lifecycle.json").filter { it["id"]!!.jsonPrimitive.content.startsWith("flow-select-credentials-") }
        assertTrue("the bundled vectors carry the select_credentials cases", selectionVectors.size >= 10)
        var refused = 0
        var accepted = 0
        for (vector in selectionVectors) {
            val id = vector["id"]!!.jsonPrimitive.content
            val params = vector["input"]!!.jsonObject["params"]!!.jsonObject["params"] as? JsonObject
            if (vector["must_refuse"] != null) {
                refused++
                try {
                    SelectCredentials.validate(params)
                    fail("$id: the vector must be refused")
                } catch (expected: SelectCredentialsException) {
                }
            } else {
                val decision = SelectCredentials.validate(params)
                accepted++
                if (id.endsWith("-decline")) {
                    assertEquals("the decline consents to nothing", false, decision.consent)
                } else {
                    assertEquals("the consent names the verifier's own query id", true, decision.consent)
                    assertEquals(listOf(SelectCredentials.Selection("pid")), decision.selections)
                }
            }
        }
        assertTrue("the refusal vectors are all here (selection_handle among them)", refused >= 9)
        assertTrue("the consenting shapes are accepted", accepted >= 2)
    }

    @Test
    fun theRefusedSelectionHandleVectorNamesTheRemovedMember() {
        val vector = vectors("flow-lifecycle.json")
            .first { it["id"]!!.jsonPrimitive.content == "flow-select-credentials-refused-selection-handle" }
        // The selection carries the member spec #102 removed: an unknown member
        // of the {query_id} closed set, refused whatever form it arrives in.
        val selection = vector["input"]!!.jsonObject["params"]!!.jsonObject["params"]!!
            .jsonObject["selections"]!!.jsonArray.single().jsonObject
        assertNotNull("the vector's selection carries a selection_handle", selection["selection_handle"])
        try {
            SelectCredentials.validate(vector["input"]!!.jsonObject["params"]!!.jsonObject["params"] as JsonObject)
            fail("the removed member must be refused")
        } catch (expected: SelectCredentialsException) {
        }
    }

    // ---- the deliver errors (WMP Core 5.1; spec #29) ----

    @Test
    fun aDeliverToAnOrchestratorThatNegotiatedNoMessagingIs31005Not31008() {
        val vector = vectors("errors.json")
            .first { it["id"]!!.jsonPrimitive.content == "error-deliver-to-orchestrator-no-participant" }
        val error = vector["expected_error"]!!.jsonObject["error"]!!.jsonObject
        assertEquals("the new error shape from the responder", -31005, error["code"]!!.jsonPrimitive.content.toInt())
        assertEquals(
            "the unsupported member names the capability",
            "messaging",
            error["data"]!!.jsonObject["unsupported"]!!.jsonPrimitive.content,
        )
        // The client recognizes it apart from -31008 (Core Section 5.1).
        val refusal = WmpDeliverErrors.classify(
            JsonRpcError(
                code = error["code"]!!.jsonPrimitive.content.toInt(),
                message = error["message"]!!.jsonPrimitive.content,
                data = error["data"],
            ),
        )
        assertEquals(WmpDeliverRefusal.MessagingNotSupported, refusal)
    }

    @Test
    fun aDeliverToASessionThatNegotiatedMessagingAndHasNoRecipientIs31008() {
        val vector = vectors("errors.json")
            .first { it["id"]!!.jsonPrimitive.content == "error-deliver-to-orchestrator-no-recipient" }
        val error = vector["expected_error"]!!.jsonObject["error"]!!.jsonObject
        assertEquals(-31008, error["code"]!!.jsonPrimitive.content.toInt())
        val refusal = WmpDeliverErrors.classify(
            JsonRpcError(
                code = error["code"]!!.jsonPrimitive.content.toInt(),
                message = error["message"]!!.jsonPrimitive.content,
            ),
        )
        assertEquals(WmpDeliverRefusal.NoRecipient, refusal)
    }

    @Test
    fun aDeliveredAnswerCarriesNoRefusal() {
        assertEquals(null, WmpDeliverErrors.classify(null))
    }
}
