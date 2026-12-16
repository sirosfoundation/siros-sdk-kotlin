// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

package org.siros.sdk.transport.wmp

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import org.siros.sdk.transport.wmp.openid4x.EngineAttestationParams
import org.siros.sdk.transport.wmp.openid4x.EngineAttestationResult
import org.siros.sdk.transport.wmp.openid4x.EngineConsentParams
import org.siros.sdk.transport.wmp.openid4x.EngineDpopProofParams
import org.siros.sdk.transport.wmp.openid4x.EngineDpopProofResult
import org.siros.sdk.transport.wmp.openid4x.EngineVpParams
import org.siros.sdk.transport.wmp.openid4x.EngineVpResult
import kotlinx.serialization.json.JsonObject
import org.siros.sdk.transport.wmp.openid4x.EngineSigningKeyResult
import org.siros.sdk.transport.wmp.openid4x.MatchResult
import uniffi.engine_adapter_sdk.AttestationParams
import uniffi.engine_adapter_sdk.DpopProofParams

/**
 * [UniFfiEngineAskHost] - the LOCAL carrier's ask pass-through - driven pure JVM:
 * the FFI records arrive CONSTRUCTED (only the engine's own callback path needs the
 * native library), so the host's marshalling runs - and is coverage-counted - wherever
 * the tests run, no `WALLET_CORE_NATIVE` needed (unlike [WmpUniFFITransportTest]).
 *
 * Wallet-core v0.19.0 (#404/#405): the engine-adapter-sdk records carry the NEGOTIATED
 * algorithms, and the pass-through threads them into the typed asks #494 introduced -
 * the "reads null until the bindings regenerate" deferral ended with this pin.
 */
class UniFfiEngineAskHostTest {

    /** Records the typed asks; answers fixed payloads (the pass-through is the unit under test). */
    private class RecordingHandler : WmpEngineAskHandler {
        val dpopAsks = mutableListOf<Pair<String, EngineDpopProofParams>>()
        val attestationAsks = mutableListOf<Pair<String, EngineAttestationParams>>()

        override suspend fun requestDpopProof(flowId: String, params: EngineDpopProofParams): EngineDpopProofResult {
            dpopAsks += flowId to params
            return EngineDpopProofResult(proof = "proof")
        }

        override suspend fun requestAttestation(flowId: String, params: EngineAttestationParams): EngineAttestationResult {
            attestationAsks += flowId to params
            return EngineAttestationResult(wia = "wia", pop = "pop")
        }

        // The asks this test never makes: minimal answering stubs.
        override suspend fun requestSign(flowId: String, toSign: ByteArray, keyId: String?, algorithm: String): ByteArray =
            error("unused")
        override suspend fun requestSigningKey(flowId: String, keyId: String?, algorithm: String, fresh: Boolean): EngineSigningKeyResult =
            error("unused")
        override suspend fun requestMatch(flowId: String, params: JsonObject?): MatchResult = error("unused")
        override suspend fun requestConsent(flowId: String, params: EngineConsentParams): Boolean = error("unused")
        override suspend fun requestTxCode(flowId: String): String = error("unused")
        override suspend fun openAuthorization(flowId: String, url: String) = error("unused")
        override suspend fun requestVp(flowId: String, params: EngineVpParams): EngineVpResult = error("unused")
    }

    @Test
    fun dpopAskCarriesTheNegotiatedAlgorithmsToTheTypedAsk() = runBlocking {
        val handler = RecordingHandler()
        val host = UniFfiEngineAskHost(handler)

        val result = host.requestDpopProof(
            DpopProofParams(
                flowId = "p-1",
                keyId = "dpop-1",
                htm = "POST",
                htu = "https://as.example/token",
                accessToken = "",
                nonce = "",
                algorithms = listOf("ES384", "ES256"),
            ),
        )

        assertEquals("proof", result.proof)
        val ask = handler.dpopAsks.single()
        assertEquals("p-1", ask.first)
        assertEquals(listOf("ES384", "ES256"), ask.second.algorithms)
    }

    @Test
    fun dpopAskForwardsAnEmptyListUnsubstituted() = runBlocking {
        // Empty = unconstrained (an AS that publishes no list): the pass-through
        // forwards the EMPTY list itself, never swaps in null - the typed ask
        // reads both as unconstrained, and the engine's own answer path (#494)
        // keys off the difference between "listed and refused" and "unlisted".
        val handler = RecordingHandler()
        val host = UniFfiEngineAskHost(handler)

        host.requestDpopProof(
            DpopProofParams(
                flowId = "p-2",
                keyId = null,
                htm = "GET",
                htu = "https://rs.example/thing",
                accessToken = "at",
                nonce = "n",
                algorithms = emptyList(),
            ),
        )

        val ask = handler.dpopAsks.single()
        assertEquals(emptyList<String>(), ask.second.algorithms)
    }

    @Test
    fun attestationAskCarriesThePopAlgorithmsToTheTypedAsk() = runBlocking {
        val handler = RecordingHandler()
        val host = UniFfiEngineAskHost(handler)

        val result = host.requestAttestation(
            AttestationParams(
                flowId = "p-3",
                audience = "https://as.example",
                clientId = "wallet-1",
                challenge = "challenge",
                algorithms = listOf("ES256"),
            ),
        )

        assertEquals("wia", result.wia)
        assertEquals("pop", result.pop)
        val ask = handler.attestationAsks.single()
        assertEquals("p-3", ask.first)
        assertEquals(listOf("ES256"), ask.second.algorithms)
    }
}