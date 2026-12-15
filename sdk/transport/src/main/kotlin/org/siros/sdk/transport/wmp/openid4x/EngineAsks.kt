// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

package org.siros.sdk.transport.wmp.openid4x

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

//
// siros-wallet-core's typed asks — the child flows the Rust engine starts on
// the wallet (engine-ports' `Host` vocabulary, bridged by the server's
// `RemoteHost` as `<parent>::<type>::<seq>` child flows). Field-for-field
// mirrors of the serde structs in siros-wallet-core's
// crates/engine-ports/src/lib.rs: the same member names, the same null vs
// absent shapes, so a profile answers them without a translation layer.
//
// These are a SECOND ask dialect beside go-wmp's (the `sign` sub-flow with
// its `action` member, and `match`): the LEGACY_WS mode speaks go-wmp's
// dialect against the Go engine, and the HTTP_SSE / LOCAL modes speak these
// against siros-wallet-core. The profile distinguishes them by shape, not by
// configuration: go-wmp always sends a `sign` ask carrying `action` (and a
// `match` ask carrying `parent_flow_id`), and the Rust engine never does —
// its sign-family asks are one flow type each, so no ask of one dialect can
// be mistaken for the other's.
//

/**
 * The bare `sign` ask (engine-ports `SignParams`): one raw signature over
 * the bytes the engine could not sign itself — an OID4VCI JWT proof's
 * `header.payload`, an RFC 7523 client assertion, or an engine-held DPoP
 * proof's htu/htm body. The engine built the bytes; the KEY never left the
 * wallet ([keyId] names it, the wallet resolves it).
 *
 * [toSign] is `Vec<u8>` on the wire: a JSON array of byte values.
 */
@Serializable
data class EngineSignParams(
    /** The PARENT flow's id (the ask rides a `<parent>::sign::<n>` child). */
    @SerialName("flow_id") val flowId: String? = null,
    /** The raw to-be-signed bytes. */
    @SerialName("to_sign") val toSign: List<Int> = emptyList(),
    /** The wallet key to sign with (the renewal's reissuance kid, or the client key); null = the default proof key. */
    @SerialName("key_id") val keyId: String? = null,
    /** The JWS algorithm the engine wants ("ES256" today). */
    val algorithm: String? = null,
) {
    /** [toSign] as bytes. */
    val toSignBytes: ByteArray get() = ByteArray(toSign.size) { toSign[it].toByte() }
}

/**
 * The `signing_key` ask (engine-ports `SigningKeyParams`): the PUBLIC JWK of
 * a named wallet key, so the engine can build a proof header (or an RFC 7523
 * assertion) that names it. Answered with `{"jwk": …}`; an empty answer
 * means "no such key" and the engine proceeds with a bare header.
 */
@Serializable
data class EngineSigningKeyParams(
    @SerialName("flow_id") val flowId: String? = null,
    /** The key to publish; null = the wallet's default proof key. */
    @SerialName("key_id") val keyId: String? = null,
    /**
     * The JWS algorithm the key must sign with (wallet-core #270): `ES256`
     * (P-256) or `ES384` (P-384) — the algorithm the engine negotiated from
     * what the peer advertised. A key of another algorithm must NOT be
     * answered (the proof header would name a key that cannot produce the
     * signature the flow expects); the wallet refuses instead. Null on the
     * pre-ES384 asks, where the wallet's own default decided.
     */
    val algorithm: String? = null,
    /**
     * Whether the answer must be a FRESH key (wallet-core #270, the OID4VCI
     * batch rule: each credential in a batch binds to its own key —
     * SDJWT-10.1 — so the same key across credentials would make them
     * linkable). Default false (the ask predating the member).
     */
    val fresh: Boolean = false,
)

/** The answer to an [EngineSigningKeyParams]: the public JWK, or null for "no key". */
data class EngineSigningKeyResult(
    val jwk: JsonObject? = null,
)

/**
 * Issue #59 (wallet-core): the `response_encryption_key` ask — the HOST
 * generates the P-256 pair for one credential request's encryption offer
 * and answers with the PUBLIC JWK only. The private half stays on the
 * wallet; the issuer's encrypted response opens through the
 * [EngineDecryptCredentialResponseParams] ask. Refusing (null handler)
 * keeps the engine-held legacy path.
 */
@Serializable
data class EngineResponseEncryptionKeyParams(
    @SerialName("flow_id") val flowId: String? = null,
    /** The configuration this key encrypts the response of (#558's pairing). */
    @SerialName("credential_configuration_id") val credentialConfigurationId: String = "",
    /** The negotiated key-agreement algorithm (§7.3 — the engine resolved it). */
    @SerialName("alg") val alg: String = "",
    /** The negotiated content-encryption method. */
    @SerialName("enc") val enc: String = "",
    /**
     * Whether the client may decline the key (WMP OpenID4x §3.1.5.1, spec
     * #32): true when the issuer requires encryption, or when the
     * configuration's `auxiliary_data_supported.to_wallet` lists a Secret
     * Values type (Credential Auxiliary Data §7.1). Default true — the
     * pre-§3.1.5.1 asks carried no member, and an ask at all meant the pair
     * was required.
     */
    @SerialName("required") val required: Boolean = true,
)

/** The answer to an [EngineResponseEncryptionKeyParams]: the public JWK of the wallet-held pair. */
data class EngineResponseEncryptionKeyResult(
    val publicJwk: JsonObject,
)

/**
 * Issue #59 (wallet-core): the `decrypt_credential_response` ask — the
 * engine relays the issuer's JWE (compact, five dot-separated parts) and
 * the HOST opens it with the private half of its held pair. The plaintext
 * response JSON travels back; the engine parses it, nothing else.
 */
@Serializable
data class EngineDecryptCredentialResponseParams(
    @SerialName("flow_id") val flowId: String? = null,
    /** The configuration this response is for (#558's pairing). */
    @SerialName("credential_configuration_id") val credentialConfigurationId: String = "",
    /** True when the JWE answers a Deferred Credential Request (the Go engine's shape). */
    @SerialName("deferred") val deferred: Boolean = false,
    /** The compact JWE the issuer answered. */
    @SerialName("jwe") val jwe: String = "",
)

/** The answer to an [EngineDecryptCredentialResponseParams]: the plaintext response JSON. */
data class EngineDecryptCredentialResponseResult(
    val response: JsonObject,
)

/**
 * The `consent` ask (engine-ports `ConsentParams`): the engine asks the
 * wallet's USER whether this presentation may proceed — the OID4VP
 * consent-check, with the purpose (scope) and the claims the query would
 * disclose. Answered with `{"consented": true|false}`; `false` is the decline
 * path (the verifier is told `access_denied`), never a flow error.
 */
@Serializable
data class EngineConsentParams(
    @SerialName("flow_id") val flowId: String? = null,
    /** The scope the verifier asked for. */
    val purpose: String? = null,
    /** The claims the query would disclose. */
    @SerialName("requested_claims") val requestedClaims: List<String> = emptyList(),
    /** The raw base64url transaction_data entries the presentation would bind. */
    @SerialName("transaction_data") val transactionData: List<String> = emptyList(),
)

/**
 * The `authorization` ask (ports' `open_authorization`): the engine has built
 * an OAuth authorization URL; the wallet opens the browser (or however the
 * app hands the user over) and answers the ask with ANY result — the engine
 * ignores it, it only waits for the hand-over. The authorization's own answer
 * comes back later as an `authorize` flow action on the PARENT flow, after
 * the redirect.
 */
@Serializable
data class EngineAuthorizationParams(
    @SerialName("flow_id") val flowId: String? = null,
    /** The URL to hand the user to. */
    val url: String? = null,
)

/** One credential the wallet selected to present (engine-ports `VpSelection`). */
@Serializable
data class EngineVpSelection(
    /** The DCQL query id this selection answers; "" when the request was scope-based. */
    @SerialName("credential_query_id") val credentialQueryId: String? = null,
    /** The wallet's own credential id. */
    @SerialName("credential_id") val credentialId: String,
    /** The claim names to disclose; absent = the whole credential. */
    @SerialName("disclosed_claims") val disclosedClaims: List<String>? = null,
)

/**
 * The `presentation` ask (engine-ports `VpParams`): build and sign the
 * VP token for the selections the wallet itself reported in its `match`
 * answer. Answered with [EngineVpResult]: the `vp_token` (newline-separated
 * tokens), or a structured refusal — `SIGN_REFUSED` (the user declined at the
 * sign stage) or `UNSUPPORTED_TRANSACTION_DATA` — which the engine relays to
 * the verifier as `access_denied` / `invalid_transaction_data`. Never a flow
 * error: the engine reads any `wmp.flow.error` on an ask as a generic
 * refusal, and the verifier must learn WHICH it was.
 */
@Serializable
data class EngineVpParams(
    @SerialName("flow_id") val flowId: String? = null,
    /** The verifier's client_id (redirect_uri fallback). */
    val audience: String? = null,
    /** The request's nonce. */
    val nonce: String? = null,
    /** The wallet's own `match` answer, relayed back. */
    val selections: List<EngineVpSelection> = emptyList(),
    /** The verifier's response_uri (the mdoc session transcript input). */
    @SerialName("response_uri") val responseUri: String? = null,
    /** The direct_post.jwt handover thumbprint; "" when the request was plain. */
    @SerialName("verifier_jwk_thumbprint") val verifierJwkThumbprint: String? = null,
    /** Raw base64url transaction_data entries, hashed into the KB-JWT. */
    @SerialName("transaction_data") val transactionData: List<String> = emptyList(),
    // `selection_handle` is gone (wmp #102, wallet-core v0.18.5 carries its
    // side of the retirement): the wallet answers from the selection IT
    // recorded for the parent flow, and the engine no longer echoes a handle.
    /**
     * The request as the engine verified it (wallet-core #33, v0.2.4): the
     * wallet's ZK policy gate reads `signed` AND
     * `signature_verification == "verified"` from it, and the JARM
     * audience is its certificate-authenticated `client_id` — never the
     * ask's `audience`. Absent for a request the engine did not verify;
     * the gate then refuses, which is the correct answer. A field-for-field
     * mirror of engine-ports' `VpVerifiedRequest`.
     */
    @SerialName("verified_request") val verifiedRequest: org.siros.sdk.transport.VerifiedRequest? = null,
    /**
     * The verifier's response encryption parameters (wallet-core #33,
     * v0.2.4): the JWK for direct_post.jwt's JARM, with the wrapping and
     * content algorithms. The wallet's ZK gate requires its presence (the
     * "encrypted response" leg); the ENGINE wraps the answer itself (the
     * flow's `response::submit_response` builds the JARM with the same
     * verifier key), so the dialect's answer stays the `vp_token` — the
     * wallet never builds the JWE on this ask.
     */
    @SerialName("response_encryption") val responseEncryption: org.siros.sdk.transport.ResponseEncryptionRequest? = null,
)

/**
 * The answer to an [EngineVpParams]: the signed `vp_token` (newline-separated
 * tokens, or a pre-formed JSON object which passes through unchanged), or a
 * structured [refusalCode] which the engine relays as the verifier-facing
 * error. Exactly one of the two.
 */
data class EngineVpResult(
    val vpToken: String? = null,
    /** `SIGN_REFUSED` or `UNSUPPORTED_TRANSACTION_DATA`. */
    val refusalCode: String? = null,
) {
    init {
        require((vpToken == null) != (refusalCode == null)) {
            "A presentation answer carries exactly one of vp_token or a refusal"
        }
    }

    companion object {
        /** The user declined at the sign stage: the verifier is answered `access_denied`. */
        const val SIGN_REFUSED = "SIGN_REFUSED"

        /** The transaction_data entries are not supported: the verifier is answered `invalid_transaction_data`. */
        const val UNSUPPORTED_TRANSACTION_DATA = "UNSUPPORTED_TRANSACTION_DATA"
    }
}

/**
 * The `dpop_proof` ask (engine-ports `DpopProofParams`): a DPoP proof for a
 * request the engine is about to send, signed by the CLIENT-held key
 * ([keyId]). Answered with the `dpop+jwt` proof; an EMPTY answer is a legal
 * "no client-held key" and the engine falls back to its own ephemeral key.
 */
@Serializable
data class EngineDpopProofParams(
    @SerialName("flow_id") val flowId: String? = null,
    /** The client-held DPoP key to sign with; null = the wallet's default DPoP key. */
    @SerialName("key_id") val keyId: String? = null,
    /** The HTTP method of the request the proof covers. */
    val htm: String? = null,
    /** The URI of the request the proof covers. */
    val htu: String? = null,
    /** The access token the `ath` claim hashes; "" when the request carries none. */
    @SerialName("access_token") val accessToken: String? = null,
    /** A server-issued DPoP nonce; "" when the server sent none. */
    val nonce: String? = null,
    /**
     * The JWS algorithms the proof may use (RFC 9449 §5.1): the intersection of the
     * authorization server's `dpop_signing_alg_values_supported` and the wallet's
     * preference, most preferred first. Null/empty: unconstrained (a legacy engine,
     * an AS that publishes no list) — the key signs as before. A key that signs
     * none of them answers "unavailable" (the empty proof), never a proof the AS
     * would reject (wallet-core #404).
     */
    val algorithms: List<String>? = null,
)

/** The answer to an [EngineDpopProofParams]: the proof, or null for "unavailable" (the engine falls back). */
data class EngineDpopProofResult(
    val proof: String? = null,
)

/**
 * The `attestation` ask (engine-ports `AttestationParams`): the OAuth client
 * attestation (a WIA and its PoP) for the authorization server [audience].
 * Answered with both JWTs; an empty answer is a legal "no attestation" and
 * the flow proceeds without one.
 */
@Serializable
data class EngineAttestationParams(
    @SerialName("flow_id") val flowId: String? = null,
    /** The AS the attestation is presented to (its token endpoint). */
    val audience: String? = null,
    /** The WIA's `sub` / the PoP's `iss` (the flow's client_id). */
    @SerialName("client_id") val clientId: String? = null,
    /** The AS's attestation challenge when it advertised one; "" otherwise. */
    val challenge: String? = null,
    /**
     * The JWS algorithms the PoP may use: the intersection of the authorization
     * server's `client_attestation_pop_signing_alg_values_supported`
     * (draft-ietf-oauth-attestation-based-client-auth §5.1) and the wallet's
     * preference, most preferred first. Null/empty: unconstrained, as above. A key
     * that signs none of them omits the attestation entirely (best-effort), never a
     * PoP the AS would reject (wallet-core #404).
     */
    val algorithms: List<String>? = null,
)

/** The answer to an [EngineAttestationParams]: the WIA and PoP JWTs; nulls = "no attestation". */
data class EngineAttestationResult(
    val wia: String? = null,
    val pop: String? = null,
)

/** The refusal codes a tx_code ask refusal may carry (a generic refusal on the wire; local logging only). */
object EngineAskRefusal {
    const val SIGN_REFUSED = EngineVpResult.SIGN_REFUSED
    const val UNSUPPORTED_TRANSACTION_DATA = EngineVpResult.UNSUPPORTED_TRANSACTION_DATA
}

/**
 * One credential a multi-configuration offer offers (engine-ports'
 * `AvailableCredential`): the shape a credential-selection ask would carry.
 */
@Serializable
data class EngineAvailableCredential(
    /** The credential configuration id choosing this one selects. */
    val id: String,
    /** The issuer's display name for it, when it advertised one. */
    val display: String? = null,
    /** The credential's format. */
    val format: String = "",
    /** The credential's type (its `vct`). */
    val vct: String = "",
)
