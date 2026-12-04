// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.engine

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The engine wire's class invariant: NO message the SDK sends ever
 * carries a null-valued member. The engine's contract is
 * member-absent, never member-null — a backend parser is entitled to
 * treat a present null as malformed, and go-wallet-backend's RFC 9207
 * issuer check (validateAuthorizationIssuerJSON) does, for exactly one
 * member: the 0.26.2/0.26.3 regression (the flow_start-rejection
 * report, 2026-12-04) sent `"state": null, "iss": null` on every FIRST
 * flow_start and every issuance failed before the browser opened,
 * INVALID_MESSAGE "Invalid flow_start format" with no flow id.
 *
 * This test encodes EVERY client-to-server message type with the
 * production encoder config, in the worst case (every optional field
 * left at its null default), and walks the whole JSON tree: no null
 * anywhere. Any new nullable field on an engine message joins this
 * suite's list, and the invariant holds before the wire ever changes.
 */
class EngineWireNeverNullTest {

    /** The production encoder's config (WalletEngineSession's). */
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    /** The deepest null hunt: no JsonNull anywhere in the tree. */
    private fun assertNoNulls(wire: JsonElement, path: String) {
        when (wire) {
            is JsonObject -> wire.forEach { (name, value) -> assertNoNulls(value, "$path.$name") }
            is kotlinx.serialization.json.JsonArray ->
                wire.forEachIndexed { at, value -> assertNoNulls(value, "$path[$at]") }
            is JsonNull -> throw AssertionError("a null member on the engine wire at $path")
            else -> {}
        }
    }

    private fun <M> assertNoNullMembers(
        serializer: kotlinx.serialization.KSerializer<M>,
        message: M,
        description: String,
    ) {
        val encoded = json.encodeToString(serializer, message)
        assertNoNulls(json.parseToJsonElement(encoded).jsonObject, description)
        assertTrue(encoded.isNotBlank())
    }

    @Test
    fun the_handshake_never_carries_a_null_member() {
        assertNoNullMembers(HandshakeMessage.serializer(), HandshakeMessage(appToken = "app-token-1"), "handshake")
    }

    @Test
    fun the_first_flow_start_never_carries_a_null_member() {
        // The worst case of the 0.26.2 regression: every optional field
        // left at its null default — the exact message the sample app
        // sent on every issuance's first step.
        assertNoNullMembers(
            FlowStartMessage.serializer(),
            FlowStartMessage(
                protocol = "oid4vci",
                credentialOfferUri = "https://issuer.example.com/offer.json",
            ),
            "flow_start (first)",
        )
    }

    @Test
    fun the_stateless_resume_never_carries_a_null_member() {
        assertNoNullMembers(
            FlowStartMessage.serializer(),
            FlowStartMessage(
                protocol = "oid4vci",
                authCode = "auth-code-xyz",
                state = "state-from-url",
                iss = "https://issuer.example.com-as",
                codeVerifier = "verifier-abc",
                authorizationContext = "ctx-jwt-signed-transaction",
            ),
            "flow_start (resume)",
        )
    }

    @Test
    fun the_flow_action_never_carries_a_null_member() {
        assertNoNullMembers(
            FlowActionMessage.serializer(),
            FlowActionMessage(flowId = "flow-1", action = "consent_response"),
            "flow_action",
        )
    }

    @Test
    fun the_sign_response_never_carries_a_null_member() {
        assertNoNullMembers(
            SignResponseMessage.serializer(),
            SignResponseMessage(flowId = "flow-1", vpToken = "the-signed-payload"),
            "sign_response",
        )
    }

    @Test
    fun the_match_response_never_carries_a_null_member() {
        assertNoNullMembers(
            MatchResponseMessage.serializer(),
            MatchResponseMessage(flowId = "flow-1", matches = emptyList()),
            "match_response",
        )
    }
}
