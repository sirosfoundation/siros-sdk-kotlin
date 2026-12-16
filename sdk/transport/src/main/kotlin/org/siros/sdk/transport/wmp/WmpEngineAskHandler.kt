// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

package org.siros.sdk.transport.wmp

import kotlinx.serialization.json.JsonObject
import org.siros.sdk.transport.wmp.openid4x.EngineAttestationParams
import org.siros.sdk.transport.wmp.openid4x.EngineAttestationResult
import org.siros.sdk.transport.wmp.openid4x.EngineAvailableCredential
import org.siros.sdk.transport.wmp.openid4x.EngineConsentParams
import org.siros.sdk.transport.wmp.openid4x.EngineDecryptCredentialResponseParams
import org.siros.sdk.transport.wmp.openid4x.EngineDecryptCredentialResponseResult
import org.siros.sdk.transport.wmp.openid4x.EngineDpopProofParams
import org.siros.sdk.transport.wmp.openid4x.EngineDpopProofResult
import org.siros.sdk.transport.wmp.openid4x.EngineResponseEncryptionKeyParams
import org.siros.sdk.transport.wmp.openid4x.EngineResponseEncryptionKeyResult
import org.siros.sdk.transport.wmp.openid4x.EngineSignParams
import org.siros.sdk.transport.wmp.openid4x.EngineSigningKeyResult
import org.siros.sdk.transport.wmp.openid4x.EngineVpParams
import org.siros.sdk.transport.wmp.openid4x.EngineVpResult
import org.siros.sdk.transport.wmp.openid4x.MatchResult

/**
 * The SDK-level port for the LOCAL engine's asks - the one seam the wallet's
 * handlers plug into for the in-process engine (docs/engine-switching.md: "the
 * SDK's `Host` is the native UI").
 *
 * The ask VOCABULARY is the engine's own (engine-ports' `Host`), the same one
 * the REMOTE engine bridges onto the wire as typed child flows - so a wallet
 * implements its asks ONCE:
 *
 * - remote (HTTP_SSE): the asks arrive as `wmp.flow.start` children and are
 *   answered through the [org.siros.sdk.transport.wmp.openid4x.OpenID4xProfile]
 *   callbacks;
 * - local (LOCAL): the asks arrive through this port - the app hands the
 *   engine a [uniffi.engine_adapter_sdk.Host] built from it
 *   ([UniFfiEngineAskHost]) when it constructs [WmpUniFFITransport].
 *
 * The carrier differs; the handlers behind it are the same wallet code.
 *
 * A null/absent answer is the same "unavailable" the engine defines per ask
 * (no key, no DPoP proof, no attestation); [requestCredentialSelection]'s
 * null is the engine-ports default REFUSAL. A thrown exception is a generic
 * refusal (the flow fails closed) - exactly what a `wmp.flow.error` on a
 * remote ask means.
 */
interface WmpEngineAskHandler {

    /** The bare `sign` ask: sign the raw bytes with the named key (null = the wallet's default proof key). */
    suspend fun requestSign(flowId: String, toSign: ByteArray, keyId: String?, algorithm: String): ByteArray

    /**
     * The `signing_key` ask: the named key's public JWK, or null for "no such key".
     *
     * [algorithm] is the JWS algorithm the engine negotiated (`ES256`/P-256 or
     * `ES384`/P-384): the answered key MUST sign with it - a key of another
     * algorithm is a refusal (null), never an answer, whatever the engine
     * does with a proof header naming a key that cannot produce the flow's
     * signature. [fresh] is the OID4VCI batch rule (each credential in a
     * batch binds to its own key, so the same key across credentials would
     * make them linkable): the answer is a freshly generated key per ask,
     * never a previously returned one.
     */
    suspend fun requestSigningKey(
        flowId: String,
        keyId: String?,
        algorithm: String,
        fresh: Boolean,
    ): EngineSigningKeyResult

    /**
     * The `match` ask: the wallet's DCQL match. The payload is the profile-shaped
     * object (the `dcql_query` member among others) so one matcher serves both carriers.
     */
    suspend fun requestMatch(flowId: String, params: JsonObject?): MatchResult

    /** The `consent` ask: the user's YES/NO. `false` is the decline path, never an error. */
    suspend fun requestConsent(flowId: String, params: EngineConsentParams): Boolean

    /** The `tx_code` ask: the transaction code the user entered. */
    suspend fun requestTxCode(flowId: String): String

    /** The `authorization` ask: hand the user to the URL (open the browser). */
    suspend fun openAuthorization(flowId: String, url: String)

    /** The `presentation` ask: build and sign the VP token, or answer the structured refusal. */
    suspend fun requestVp(flowId: String, params: EngineVpParams): EngineVpResult

    /** The `dpop_proof` ask: the client-held DPoP proof, or null for "unavailable" (the engine falls back). */
    suspend fun requestDpopProof(flowId: String, params: EngineDpopProofParams): EngineDpopProofResult

    /** The `attestation` ask: the WIA + PoP pair, or nulls for "no attestation". */
    suspend fun requestAttestation(flowId: String, params: EngineAttestationParams): EngineAttestationResult

    /**
     * The credential-selection ask: the configuration id the user chose, or null to
     * refuse (the engine-ports default: the flow fails closed rather than guessing).
     */
    suspend fun requestCredentialSelection(flowId: String, available: List<EngineAvailableCredential>): String? = null

    /**
     * Issue #59 (wallet-core): the `response_encryption_key` ask — generate a fresh
     * P-256 pair for the credential request's encryption offer and answer with the
     * PUBLIC JWK. The wallet holds the private half; the issuer's JWE comes back
     * through [requestDecryptCredentialResponse]. Returning null (the default)
     * keeps the engine-held legacy pair — the engine falls back on the refusal.
     */
    suspend fun requestResponseEncryptionKey(
        flowId: String,
        params: EngineResponseEncryptionKeyParams,
    ): EngineResponseEncryptionKeyResult? = null

    /**
     * Issue #59 (wallet-core): the `decrypt_credential_response` ask — open the
     * engine-relayed JWE with the wallet-held private half of the pair
     * [requestResponseEncryptionKey] generated. Returning null (the default)
     * keeps the engine's in-process decrypt — the engine falls back on the
     * refusal.
     */
    suspend fun requestDecryptCredentialResponse(
        flowId: String,
        params: EngineDecryptCredentialResponseParams,
    ): EngineDecryptCredentialResponseResult? = null

    /**
     * The engine's progress relay (the local carrier has no SSE stream for the wallet's
     * own UI - the Host port is the only channel). Non-suspending: the engine calls it
     * synchronously and expects nothing back.
     */
    fun onProgress(flowId: String, step: String, detail: String?) {}
}

/**
 * [uniffi.engine_adapter_sdk.Host] over a [WmpEngineAskHandler]: the class the
 * app hands `WmpUniFFITransport` in LOCAL mode, so the wallet's ask handlers
 * answer the in-process engine exactly as they answer the remote one.
 */
class UniFfiEngineAskHost(
    private val handler: WmpEngineAskHandler,
) : uniffi.engine_adapter_sdk.Host {

    private val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }

    override suspend fun requestSign(params: uniffi.engine_adapter_sdk.SignParams): uniffi.engine_adapter_sdk.SignResult =
        uniffi.engine_adapter_sdk.SignResult(
            signature = handler.requestSign(params.flowId, params.toSign, params.keyId, params.algorithm),
        )

    override suspend fun requestMatch(params: uniffi.engine_adapter_sdk.MatchParams): uniffi.engine_adapter_sdk.MatchResult {
        // The profile-shaped payload: the wallet's one matcher reads `dcql_query`
        // (and the verifier members, informational) whatever the carrier.
        val payload = kotlinx.serialization.json.buildJsonObject {
            params.dcqlQuery?.let { raw ->
                put(
                    "dcql_query",
                    try {
                        json.parseToJsonElement(raw)
                    } catch (e: Exception) {
                        // A query the wallet cannot read is one it cannot match:
                        // an explicit null (the "offer every credential" branch),
                        // never a crash on the engine's callback thread.
                        kotlinx.serialization.json.JsonNull
                    },
                )
            }
            put("scope", kotlinx.serialization.json.JsonPrimitive(params.scope))
            put(
                "verifier",
                kotlinx.serialization.json.buildJsonObject {
                    put("name", kotlinx.serialization.json.JsonPrimitive(params.verifier.name))
                    put("client_id", kotlinx.serialization.json.JsonPrimitive(params.verifier.clientId))
                    put("trusted", kotlinx.serialization.json.JsonPrimitive(params.verifier.trusted))
                    // The DOMAIN extracted from the client_id (the engine's
                    // VerifierInfo.domain): a consent UI's human-facing label
                    // when the metadata carried no client_name - the raw
                    // x509_hash/did identifier belongs in a details view, not
                    // the title sentence (found on-device: the dialog read
                    // "x509_hash:… is asking you to share").
                    if (params.verifier.domain.isNotBlank()) {
                        put("domain", kotlinx.serialization.json.JsonPrimitive(params.verifier.domain))
                    }
                    params.verifier.framework.takeIf { it.isNotBlank() }
                        ?.let { put("framework", kotlinx.serialization.json.JsonPrimitive(it)) }
                    params.verifier.reason.takeIf { it.isNotBlank() }
                        ?.let { put("reason", kotlinx.serialization.json.JsonPrimitive(it)) }
                },
            )
            put(
                "transaction_data",
                kotlinx.serialization.json.buildJsonArray {
                    params.transactionData.forEach { add(kotlinx.serialization.json.JsonPrimitive(it)) }
                },
            )
        }
        val result = handler.requestMatch(params.flowId, payload)
        // wmp #102: `handle` is gone from the engine's MatchResult (the
        // selection the wallet returned IS the answer; nothing echoes back).
        return uniffi.engine_adapter_sdk.MatchResult(
            selections = result.matches.map { m ->
                uniffi.engine_adapter_sdk.VpSelection(
                    credentialQueryId = m.credentialQueryId ?: "",
                    credentialId = m.credentialId,
                    disclosedClaims = m.disclosedClaims ?: emptyList(),
                )
            },
        )
    }

    override suspend fun requestVp(params: uniffi.engine_adapter_sdk.VpParams): uniffi.engine_adapter_sdk.VpResult {
        val result = handler.requestVp(
            params.flowId,
            org.siros.sdk.transport.wmp.openid4x.EngineVpParams(
                flowId = params.flowId,
                audience = params.audience,
                nonce = params.nonce,
                selections = params.selections.map {
                    org.siros.sdk.transport.wmp.openid4x.EngineVpSelection(
                        credentialQueryId = it.credentialQueryId,
                        credentialId = it.credentialId,
                        disclosedClaims = it.disclosedClaims,
                    )
                },
                responseUri = params.responseUri,
                verifierJwkThumbprint = params.verifierJwkThumbprint,
                transactionData = params.transactionData,
                // wmp #102: the engine retired `selection_handle` (the wallet
                // answers from the selection IT recorded for the parent flow),
                // and v0.18.5's bindings carry the retirement - nothing to
                // pass through any more.
            ),
        )
        return uniffi.engine_adapter_sdk.VpResult(
            vpToken = result.vpToken ?: "",
            refusal = result.refusalCode?.let {
                uniffi.engine_adapter_sdk.SignRefusal(code = it)
            },
        )
    }

    override suspend fun requestDpopProof(params: uniffi.engine_adapter_sdk.DpopProofParams): uniffi.engine_adapter_sdk.DpopProofResult =
        uniffi.engine_adapter_sdk.DpopProofResult(
            proof = handler.requestDpopProof(
                params.flowId,
                // v0.19.0's DpopProofParams carries the negotiated
                // algorithms (wallet-core #404/#405 — the field #494's
                // typed ask threaded ahead of the bindings): the list
                // passes through now, so the wallet's DPoP key check
                // sees the engine's negotiation in local mode too.
                // Empty = unconstrained, same as null (a legacy engine,
                // an AS that publishes no list).
                org.siros.sdk.transport.wmp.openid4x.EngineDpopProofParams(
                    flowId = params.flowId,
                    keyId = params.keyId,
                    htm = params.htm,
                    htu = params.htu,
                    accessToken = params.accessToken,
                    nonce = params.nonce,
                    algorithms = params.algorithms,
                ),
            ).proof ?: "",
        )

    override suspend fun requestConsent(params: uniffi.engine_adapter_sdk.ConsentParams): uniffi.engine_adapter_sdk.ConsentResult =
        uniffi.engine_adapter_sdk.ConsentResult(
            consented = handler.requestConsent(
                params.flowId,
                // v0.18.5's ConsentParams carries the VERIFIED verifier this
                // disclosure is for; the SDK's consent ask keeps the wallet's
                // own trust context (the match ask's `verifier` member, the
                // same engine data one step earlier) as the consent UI's
                // subject, so the member is not re-threaded here.
                org.siros.sdk.transport.wmp.openid4x.EngineConsentParams(
                    flowId = params.flowId,
                    purpose = params.purpose,
                    requestedClaims = params.requestedClaims,
                    transactionData = params.transactionData,
                ),
            ),
        )

    override suspend fun requestTxCode(flowId: String): String = handler.requestTxCode(flowId)

    override suspend fun openAuthorization(flowId: String, url: String) = handler.openAuthorization(flowId, url)

    override suspend fun requestSigningKey(params: uniffi.engine_adapter_sdk.SigningKeyParams): uniffi.engine_adapter_sdk.SigningKeyResult =
        uniffi.engine_adapter_sdk.SigningKeyResult(
            // The ask's own algorithm and freshness travel with it (#270):
            // the engine negotiated ES384 and marks the batch-issuance asks
            // fresh, and the wallet honours both - a P-256 default key is
            // never answered to an ES384 ask, and a fresh ask never reuses
            // a key a previous credential already binds to.
            jwk = handler.requestSigningKey(params.flowId, params.keyId, params.algorithm, params.fresh)?.jwk?.toString()
                // The JWK travels as a JSON string over UniFFI; "no key" is the empty string.
                ?: "",
        )

    override suspend fun requestAttestation(params: uniffi.engine_adapter_sdk.AttestationParams): uniffi.engine_adapter_sdk.AttestationResult {
        val result = handler.requestAttestation(
            params.flowId,
            // v0.19.0's AttestationParams carries the negotiated PoP
            // algorithms (wallet-core #404/#405 — the field #494's typed
            // ask threaded ahead of the bindings): the list passes
            // through now, so the wallet's PoP pair check sees the
            // engine's negotiation in local mode too. Empty =
            // unconstrained, same as null.
            org.siros.sdk.transport.wmp.openid4x.EngineAttestationParams(
                flowId = params.flowId,
                audience = params.audience,
                clientId = params.clientId,
                challenge = params.challenge,
                algorithms = params.algorithms,
            ),
        )
        return uniffi.engine_adapter_sdk.AttestationResult(
            wia = result.wia ?: "",
            pop = result.pop ?: "",
        )
    }

    override suspend fun requestCredentialSelection(
        params: uniffi.engine_adapter_sdk.CredentialSelectionParams,
    ): uniffi.engine_adapter_sdk.CredentialSelectionResult {
        val chosen = handler.requestCredentialSelection(
            params.flowId,
            params.available.map {
                org.siros.sdk.transport.wmp.openid4x.EngineAvailableCredential(
                    id = it.id,
                    display = it.display,
                    format = it.format,
                    vct = it.vct,
                )
            },
        ) ?: throw uniffi.engine_adapter_sdk.SdkException.Cannot("credential selection is not supported by this wallet")
        // The one-element set: this handler's ask is single-credential (the
        // user's pick); the multi-selection shape rides the same answer.
        return uniffi.engine_adapter_sdk.CredentialSelectionResult(
            credentialConfigurationId = chosen,
            credentialConfigurationIds = listOf(chosen),
        )
    }

    override suspend fun requestResponseEncryptionKey(
        params: uniffi.engine_adapter_sdk.ResponseEncryptionKeyParams,
    ): uniffi.engine_adapter_sdk.ResponseEncryptionKeyResult {
        // Issue #59: the null answer (the handler's default) maps to the
        // engine-ports refusal — negotiate_with_host falls back to the
        // engine-held ephemeral pair. A JsonObject answer's wire form is a
        // JSON string (the uniffi-Record text shape).
        val result = handler.requestResponseEncryptionKey(
            params.flowId,
            org.siros.sdk.transport.wmp.openid4x.EngineResponseEncryptionKeyParams(
                flowId = params.flowId,
                credentialConfigurationId = params.credentialConfigurationId,
                alg = params.alg,
                enc = params.enc,
                // Spec #32 (WMP OpenID4x §3.1.5.1, since the v0.18.5
                // bindings): the engine says whether the pair is required.
                required = params.required,
            ),
        ) ?: throw uniffi.engine_adapter_sdk.SdkException.Cannot(
            "response-encryption keys are engine-held on this wallet",
        )
        return uniffi.engine_adapter_sdk.ResponseEncryptionKeyResult(
            publicJwk = result.publicJwk.toString(),
        )
    }

    override suspend fun requestDecryptCredentialResponse(
        params: uniffi.engine_adapter_sdk.DecryptCredentialResponseParams,
    ): uniffi.engine_adapter_sdk.DecryptCredentialResponseResult {
        val result = handler.requestDecryptCredentialResponse(
            params.flowId,
            org.siros.sdk.transport.wmp.openid4x.EngineDecryptCredentialResponseParams(
                flowId = params.flowId,
                credentialConfigurationId = params.credentialConfigurationId,
                deferred = params.deferred,
                jwe = params.jwe,
            ),
        ) ?: throw uniffi.engine_adapter_sdk.SdkException.Cannot(
            "credential responses are engine-decrypted on this wallet",
        )
        return uniffi.engine_adapter_sdk.DecryptCredentialResponseResult(
            response = result.response.toString(),
        )
    }

    override fun progress(flowId: String, step: String, detail: String?) = handler.onProgress(flowId, step, detail)
}
