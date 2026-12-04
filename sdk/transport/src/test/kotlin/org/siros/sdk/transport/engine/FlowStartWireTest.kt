// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.engine

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The flow_start on the wire, field by field — the guard for the
 * 0.26.2/0.26.3 regression (the flow_start-rejection report,
 * 2026-12-04): the encoder's `encodeDefaults = true` with the
 * `explicitNulls` default wrote the new null fields out, so every
 * issuance's FIRST flow_start carried `"state": null, "iss": null`,
 * and go-wallet-backend's RFC 9207 issuer parse
 * (validateAuthorizationIssuerJSON) rejected the null iss — every
 * issuance failed before the browser opened, INVALID_MESSAGE
 * "Invalid flow_start format" with no flow id.
 *
 * The 0.26.2 test verified the resume through a MOCKED engine — the
 * arguments were checked but no message was ever serialized, which is
 * why the null-writing got through. This test encodes the real message
 * with the production encoder config and reads the JSON back.
 */
class FlowStartWireTest {

    /** The production encoder's config (WalletEngineSession's). */
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    @Test
    fun the_first_flow_start_carries_no_state_and_no_iss_keys() {
        val encoded = json.encodeToString(
            FlowStartMessage(
                protocol = "oid4vci",
                credentialOfferUri = "https://issuer.example.com/offer.json",
            ),
        )
        val wire = json.parseToJsonElement(encoded).jsonObject
        assertTrue(wire.keys.containsAll(setOf("type", "protocol", "credential_offer_uri")))
        // The regression's exact shape: the null defaults MUST NOT be
        // written. The backend rejects a present-but-null iss while
        // parsing, before any flow exists.
        assertFalse("the first flow_start writes no state key: $wire", wire.containsKey("state"))
        assertFalse("the first flow_start writes no iss key: $wire", wire.containsKey("iss"))
    }

    @Test
    fun the_stateless_resume_carries_both_with_the_redirects_real_values() {
        val encoded = json.encodeToString(
            FlowStartMessage(
                protocol = "oid4vci",
                authCode = "auth-code-xyz",
                state = "state-from-url",
                iss = "https://issuer.example.com-as",
            ),
        )
        val wire: JsonObject = json.parseToJsonElement(encoded).jsonObject
        // The resume MUST carry both (the 3-Dec state-mismatch fix): the
        // backend compares the state against the original transaction's
        // and requires the iss when the AS demands it.
        assertEquals("state-from-url", wire["state"]?.jsonPrimitive?.content)
        assertEquals("https://issuer.example.com-as", wire["iss"]?.jsonPrimitive?.content)
    }
}
