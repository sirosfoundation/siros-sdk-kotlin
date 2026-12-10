package org.siros.sdk.transport.wmp

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** WMP metadata envelope present in every request/response. */
@Serializable
data class WmpMeta(
    val version: String = WMP_VERSION,
    @SerialName("session_id") val sessionId: String? = null,
    val sender: String? = null,
    val timestamp: String? = null,
    @SerialName("trace_id") val traceId: String? = null,
    val encrypted: Boolean? = null,
) {
    companion object {
        const val WMP_VERSION = "0.1"
    }
}

/** JSON-RPC 2.0 request. */
@Serializable
data class JsonRpcRequest(
    val jsonrpc: String = "2.0",
    val id: String? = null,
    val method: String,
    val params: JsonObject? = null,
)

/** JSON-RPC 2.0 response. */
@Serializable
data class JsonRpcResponse(
    val jsonrpc: String = "2.0",
    val id: String? = null,
    val result: JsonObject? = null,
    val error: JsonRpcError? = null,
)

@Serializable
data class JsonRpcError(
    val code: Int,
    val message: String,
    val data: JsonElement? = null,
)

/** WMP session creation parameters. */
@Serializable
data class SessionCreateParams(
    val wmp: WmpMeta,
    val participants: List<String>? = null,
    @SerialName("capabilities_offered") val capabilitiesOffered: JsonObject? = null,
    val security: JsonObject? = null,
    /**
     * The session's requested TTL (wmp-core §4.4: OPTIONAL — the server
     * MAY cap it, and its own default applies when omitted).
     *
     * NEVER-encoded at its default ([null]) — the codec's `encodeDefaults`
     * is true, so a null would serialize as `"ttl": null` on every create,
     * and an engine whose field is a plain `Int` (no explicit-null
     * acceptance) refuses the whole params. The same lesson as
     * [invitationNonce]'s null handling, one field over.
     *
     * The null default is deliberate: an EXPLICIT short ttl overrides the
     * engine's own default (the reference engine's rule: the named ttl
     * wins, capped at its max) — the SDK naming 3600 reaped a live join
     * session at one hour against an engine defaulting to 7 days, and the
     * group vanished from the wallet on the next restart (found live on
     * the Pixel, golden-fox, 2026-11-25). Null = the deployment's policy
     * decides; a caller that wants a bounded session names one.
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    val ttl: Int? = null,
    val auth: SessionAuth? = null,
    /**
     * The invitation this create consumes (issue #77): the engine's
     * single-use nonce — validated (expiry, signature) and consumed by
     * the session create itself.
     *
     * NEVER-encoded at its default ([null]): the codec's `encodeDefaults`
     * is true, so a null here would serialize as
     * `"invitation_nonce": null` on EVERY create — and an engine whose
     * field is a plain `String` (no explicit-null acceptance, the
     * drop-in parity rule the member pre-dates) refuses the whole
     * params: "Session creation failed: Invalid params", every login
     * (found live: the v0.2.34 GDC engine, 2026-11-20 00:13).
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("invitation_nonce") val invitationNonce: String? = null,
)

@Serializable
data class SessionAuth(
    val type: String,
    val token: String,
)

/** WMP session creation result. */
@Serializable
data class SessionCreateResult(
    val wmp: WmpMeta,
    val capabilities: JsonObject? = null,
    val security: JsonObject? = null,
    val challenge: String? = null,
    @SerialName("resumption_token") val resumptionToken: String? = null,
)

/** WMP session resume parameters. */
@Serializable
data class SessionResumeParams(
    val wmp: WmpMeta,
    @SerialName("session_id") val sessionId: String,
    @SerialName("resumption_token") val resumptionToken: String,
    @SerialName("last_received_id") val lastReceivedId: String? = null,
)

/** WMP session resume result. */
@Serializable
data class SessionResumeResult(
    val wmp: WmpMeta,
    val resumed: Boolean,
    @SerialName("resumption_token") val resumptionToken: String? = null,
    @SerialName("missed_messages") val missedMessages: Int? = null,
)

/** WMP session close parameters. */
@Serializable
data class SessionCloseParams(
    val wmp: WmpMeta,
    val reason: String? = null,
)

// ---------------------------------------------------------------------------
// WMP Method Constants
// ---------------------------------------------------------------------------

object WmpMethods {
    const val SESSION_CREATE = "wmp.session.create"
    const val SESSION_RESUME = "wmp.session.resume"
    const val SESSION_CLOSE = "wmp.session.close"
    const val SESSION_AUTHENTICATE = "wmp.session.authenticate"

    const val FLOW_START = "wmp.flow.start"
    const val FLOW_PROGRESS = "wmp.flow.progress"
    const val FLOW_ACTION = "wmp.flow.action"
    const val FLOW_COMPLETE = "wmp.flow.complete"
    const val FLOW_ERROR = "wmp.flow.error"
    const val FLOW_CANCEL = "wmp.flow.cancel"

    const val MESSAGE_DELIVER = "wmp.message.deliver"
    const val MESSAGE_ACK = "wmp.message.ack"
    const val MESSAGE_POLL = "wmp.message.poll"

    const val CAPABILITY_UPDATE = "wmp.capability.update"

    const val RESOLVE = "wmp.resolve"

    const val CREDENTIAL_NOTIFICATION = "wmp.credential.notification"
}

/**
 * The error codes of WMP Core Section 3.8 (the table the whole protocol
 * shares; the names follow wmp-core's own). The JSON-RPC block is the
 * standard's; the WMP block is the protocol's ONE application range,
 * -31000 to -31099 (base and `wmp` profile — an implementation MUST NOT
 * invent codes of its own outside it, as the -32000-series constants here
 * once did).
 *
 * `-31021` is RESERVED (Core Section 3.8: "Not assigned. Reserved; an
 * implementation MUST NOT use it for another meaning"): no constant is
 * defined for it here and none may ever be — do not add one.
 */
object WmpErrorCodes {
    // JSON-RPC 2.0 (Core Section 3.8's table starts with the standard's codes).
    const val PARSE_ERROR = -32700
    const val INVALID_REQUEST = -32600
    const val METHOD_NOT_FOUND = -32601
    const val INVALID_PARAMS = -32602
    const val INTERNAL_ERROR = -32603

    // WMP Core Section 3.8: the -31000 to -31099 range, member for member.
    // -31021 is deliberately absent: it is reserved and MUST NOT be used.

    /** Referenced session does not exist. */
    const val SESSION_NOT_FOUND = -31000

    /** Session has expired. */
    const val SESSION_EXPIRED = -31001

    /** Sender not authorized for this operation. */
    const val NOT_AUTHORIZED = -31002

    /** Operation requires MLS encryption. */
    const val ENCRYPTION_REQUIRED = -31003

    /** MLS protocol error (details in `data`). */
    const val MLS_ERROR = -31004

    /**
     * Requested capability not available (Core Section 3.8.1): the one error
     * for "the other side asked for something this session does not offer" —
     * an unnegotiated capability, an unknown flow type (a start's
     * `data` is `{"unsupported": "<flow_type>"}`), a deliver to a responder
     * that negotiated no `messaging` (`data` `{"unsupported": "messaging"}`,
     * Core Section 5.1) or a relay requirement that cannot be met.
     */
    const val CAPABILITY_NOT_SUPPORTED = -31005

    /** Structured flow error (details in `data`; see Core Section 6.2.1). */
    const val FLOW_ERROR = -31006

    /** Too many requests. */
    const val RATE_LIMITED = -31007

    /** Referenced participant not in session. */
    const val PARTICIPANT_NOT_FOUND = -31008

    /** Operation requires evidence generation (evidence profile). */
    const val EVIDENCE_REQUIRED = -31009

    /** Non-repudiation signature verification failed. */
    const val SIGNATURE_INVALID = -31010

    /** Trusted timestamp verification failed or self-asserted timestamp outside clock skew tolerance (Core Section 8.5). */
    const val TIMESTAMP_INVALID = -31011

    /** Identity assertion verification failed (diagnostic `data` in response — Core Section 5.6.2). */
    const val IDENTITY_ASSERTION_INVALID = -31012

    /** No compatible protocol version (Core Section 2.2). */
    const val VERSION_NOT_SUPPORTED = -31013

    /** Offline message queue for recipient is full; sender SHOULD retry later. */
    const val QUEUE_FULL = -31014

    /** Delegate authorization invalid, expired, or not permitted by ERDS policy. */
    const val DELEGATION_INVALID = -31015

    /** Requested consignment mode not supported by the recipient's ERDS. */
    const val CONSIGNMENT_MODE_UNSUPPORTED = -31016

    /** Requested recipient assurance level cannot be met. */
    const val ASSURANCE_LEVEL_UNSUPPORTED = -31017

    /** One or more applicable policies cannot be enforced. */
    const val POLICY_UNSUPPORTED = -31018

    /** Decrypted plaintext does not match the sender's `plaintext_hash` commitment (Core Section 5.2.1). */
    const val PLAINTEXT_HASH_MISMATCH = -31019

    /** The issuer of an OID4VCI offer is not registered to issue the credential configurations it offers (OpenID4x Section 3.1.6). */
    const val ISSUER_NOT_ENTITLED = -31020

    // (-31021 is reserved: not assigned, never defined, never used.)

    /** The MLS group named by `group_id` is unknown to the relay, or the sender is not a member of it (Core Section 3.8.0). */
    const val GROUP_NOT_FOUND = -31022
}

// ---------------------------------------------------------------------------
// Flow Types
// ---------------------------------------------------------------------------

/** Parameters for wmp.flow.start. */
@Serializable
data class FlowStartParams(
    val wmp: WmpMeta,
    @SerialName("flow_id") val flowId: String,
    @SerialName("flow_type") val flowType: String,
    val params: JsonObject? = null,
)

/** Result for wmp.flow.start. */
@Serializable
data class FlowStartResult(
    val wmp: WmpMeta? = null,
    @SerialName("flow_id") val flowId: String,
    @SerialName("flow_type") val flowType: String,
)

/** Parameters for wmp.flow.progress (notification). */
@Serializable
data class FlowProgressParams(
    val wmp: WmpMeta? = null,
    @SerialName("flow_id") val flowId: String,
    val step: String,
    val payload: JsonObject? = null,
)

/** Parameters for wmp.flow.action (request). */
@Serializable
data class FlowActionParams(
    val wmp: WmpMeta? = null,
    @SerialName("flow_id") val flowId: String,
    val action: String,
    val params: JsonObject? = null,
)

/** Result for wmp.flow.action. */
@Serializable
data class FlowActionResult(
    val wmp: WmpMeta? = null,
    @SerialName("flow_id") val flowId: String,
    val accepted: Boolean = true,
)

/** Parameters for wmp.flow.complete (notification). */
@Serializable
data class FlowCompleteParams(
    val wmp: WmpMeta? = null,
    @SerialName("flow_id") val flowId: String,
    val result: JsonObject? = null,
)

/**
 * The `code` of a `wmp.flow.error`. It is an integer on the wire (go-wmp `FlowErrorParams.Code int`; the engine
 * sends `-31006` and friends), so a strict decode into a `String` threw and every engine flow error was dropped
 * before reaching a handler. Either form is read here and kept as its text; a numeric text is written back as a
 * JSON number, which is what the engine decodes.
 */
internal object FlowErrorCodeSerializer : KSerializer<String?> {
    override val descriptor: SerialDescriptor = JsonElement.serializer().descriptor

    override fun deserialize(decoder: Decoder): String? {
        val element = (decoder as? JsonDecoder ?: throw SerializationException("flow error codes decode from JSON only"))
            .decodeJsonElement()
        return (element as? JsonPrimitive)?.takeIf { it !is JsonNull }?.content
    }

    override fun serialize(encoder: Encoder, value: String?) {
        val json = encoder as? JsonEncoder ?: throw SerializationException("flow error codes encode to JSON only")
        json.encodeJsonElement(
            when {
                value == null -> JsonNull
                value.toIntOrNull() != null -> JsonPrimitive(value.toInt())
                else -> JsonPrimitive(value)
            },
        )
    }
}

/** Parameters for wmp.flow.error (notification). */
@Serializable
data class FlowErrorParams(
    val wmp: WmpMeta? = null,
    @SerialName("flow_id") val flowId: String,
    @Serializable(with = FlowErrorCodeSerializer::class) val code: String? = null,
    val message: String? = null,
    val data: JsonElement? = null,
)

/** Parameters for wmp.flow.cancel. */
@Serializable
data class FlowCancelParams(
    val wmp: WmpMeta? = null,
    @SerialName("flow_id") val flowId: String,
    val reason: String? = null,
)

/** Parameters for wmp.resolve. */
@Serializable
data class ResolveParams(
    val wmp: WmpMeta? = null,
    val type: String,
    val identifier: String,
    val params: JsonObject? = null,
)

/** Result for wmp.resolve. */
@Serializable
data class ResolveResult(
    val wmp: WmpMeta? = null,
    val type: String,
    val data: JsonObject? = null,
)
