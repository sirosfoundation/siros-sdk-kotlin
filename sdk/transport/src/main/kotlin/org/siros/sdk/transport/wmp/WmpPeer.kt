// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

package org.siros.sdk.transport.wmp

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import org.siros.sdk.transport.wmp.openid4x.OID4FlowTypes
import timber.log.Timber

/**
 * WMP Peer — the central dispatch node for the Wallet Messaging Protocol.
 *
 * Wraps a [WmpSession] and adds profile-based routing for flows, methods,
 * and resolve requests. Profiles are registered via [use] before connecting.
 *
 * Usage:
 * ```kotlin
 * val peer = WmpPeer(session)
 * peer.use(OpenID4xProfile(config))
 * peer.connect(authToken)
 *
 * peer.flowEvents().collect { event ->
 *     when (event) {
 *         is FlowEvent.Progress -> handleProgress(event)
 *         is FlowEvent.Complete -> handleComplete(event)
 *         ...
 *     }
 * }
 * ```
 */
class WmpPeer(
    private val session: WmpSession,
    private val onAuthenticationRefused: (() -> Unit)? = null,
) : WmpPeerContext {

    private val authenticationRefusalSignalled = java.util.concurrent.atomic.AtomicBoolean(false)

    private fun signalAuthenticationRefusalIfNeeded(error: JsonRpcError?) {
        if (error == null) return
        val message = error.message
        if (!message.contains("Not authorized", ignoreCase = true)) return
        if (authenticationRefusalSignalled.compareAndSet(false, true)) onAuthenticationRefused?.invoke()
    }

    private fun signalAuthenticationRefusalIfNeeded(error: WmpSessionException) {
        val message = error.message.orEmpty()
        val refused = message.contains("Not authorized", ignoreCase = true) ||
            Regex("HTTP POST failed: (401|403)\\b").containsMatchIn(message)
        if (refused && authenticationRefusalSignalled.compareAndSet(false, true)) onAuthenticationRefused?.invoke()
    }

    /** The current session's id, when one is live (the join invitation's group name, issue #77). */
    val currentSessionId: String?
        get() = session.currentSessionId

    /** The current session's negotiated capabilities, when one is live. */
    val currentCapabilities: JsonObject?
        get() = session.currentCapabilities

    /** The latest resumption token (rotated on every resume), for persistence. */
    val currentResumptionToken: String?
        get() = session.currentResumptionToken

    /** Restore a persisted session after an app restart and resume it. */
    suspend fun resume(sessionId: String, resumptionToken: String) {
        session.resumeWith(sessionId, resumptionToken)
        startDispatch()
    }

    private val registry = WmpRegistry()
    override val codec: WmpCodec get() = session.codec

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val _flowEvents = MutableSharedFlow<FlowEvent>(extraBufferCapacity = 64)

    /**
     * Every incoming `wmp.message.deliver` notification's params, live
     * (issue #77): the SSE ping — the MESSAGE BODY does not ride the ping,
     * it lands in the recipient session's mailbox (`wmp.message.poll`
     * pulls it, [org.siros.sdk.wallet.SirosWallet.pollGroupMessages] does).
     * Emitted from the dispatch loop (the single collector of the
     * session's notification channel — a second collector there would
     * steal pings).
     */
    private val _messageDeliveries = MutableSharedFlow<JsonObject>(extraBufferCapacity = 64)

    /** The live deliver pings ([_messageDeliveries]'s public read). */
    fun messageDeliveries(): Flow<JsonObject> = _messageDeliveries

    /** Observable stream of flow lifecycle events dispatched by profiles. */
    fun flowEvents(): Flow<FlowEvent> = _flowEvents

    /** Session state. */
    val state: StateFlow<WmpSessionState> get() = session.state

    // ---- Profile registration ----

    /**
     * Register a [WmpProfile]. The profile may also implement
     * [WmpFlowHandler], [WmpMethodHandler], or [WmpResolveHandler]
     * for automatic dispatch routing.
     *
     * Must be called before [connect].
     */
    fun use(profile: WmpProfile) {
        registry.register(profile)
        profile.init(this)
    }

    // ---- Lifecycle ----

    /**
     * Recreates the session (issue #77): a fresh `wmp.session.create` —
     * optionally consuming an invitation's single-use nonce (the engine
     * validates it expiry-and-signature, `-31002` on any failure).
     * [WmpSession.recreate]'s public bridge (the session itself is
     * private).
     */
    suspend fun recreateSession(invitationNonce: String? = null) {
        session.recreate(invitationNonce)
    }

    /** Connect and create a WMP session. Starts the dispatch loop. */
    suspend fun connect(
        authToken: String,
        sender: String? = null,
        capabilitiesOffered: JsonObject? = null,
    ) {
        session.create(authToken, sender, capabilitiesOffered)
        startDispatch()
    }

    /**
     * Connect consuming an invitation's single-use nonce (issue #77, the
     * invite's OWN backend): the engine's session bootstrap validates the
     * nonce (expiry, signature — every failure `-31002`) and answers the
     * session the invitation names — the wallet lands IN the inviter's
     * group. For a backend the wallet was never connected to: this FIRST
     * create consumes the nonce (a plain [connect] would burn a nonce-less
     * session first, and [recreateSession] a second one after).
     */
    suspend fun connectWithInvitation(
        authToken: String,
        invitationNonce: String,
        capabilitiesOffered: JsonObject? = null,
    ) {
        session.create(authToken, null, capabilitiesOffered, invitationNonce)
        startDispatch()
    }

    /** Close the session and stop dispatching. */
    suspend fun close(reason: String = "complete") {
        try {
            session.close(reason)
        } finally {
            // Stopping local work never depends on the server having been told: a failed close still cancels the dispatch loop
            // and stops what a profile runs of its own (sub-flow answers).
            scope.cancel()
            registry.profiles().forEach {
                try {
                    (it as? AutoCloseable)?.close()
                } catch (e: Exception) {
                    Timber.w("Closing a WMP profile failed (${e.javaClass.simpleName})")
                }
            }
        }
    }

    // ---- PeerContext (outgoing) ----

    /**
     * One JSON-RPC notification to the engine (issue #77's message
     * surface): `wmp.message.deliver`/`ack` ride here. [notify]'s public
     * bridge (the override is the profile's PeerContext surface).
     */
    suspend fun send(method: String, params: JsonObject?) {
        notify(method, params)
    }

    override suspend fun notify(method: String, params: JsonObject?) {
        session.sendNotification(method, params)
        // A flow this peer finishes itself (a sub-flow it answered) never gets an inbound complete/error to
        // clear its tracked type, so clear it here.
        if (method == WmpMethods.FLOW_COMPLETE || method == WmpMethods.FLOW_ERROR) {
            (params?.get("flow_id") as? JsonPrimitive)?.content?.let { forgetFlowType(it) }
        }
    }

    override fun forgetFlow(flowId: String) = forgetFlowType(flowId)

    override suspend fun notifyIf(method: String, params: JsonObject?, wanted: () -> Boolean): Boolean {
        val sent = session.sendNotificationIf(method, params, wanted)
        if (sent && (method == WmpMethods.FLOW_COMPLETE || method == WmpMethods.FLOW_ERROR)) {
            (params?.get("flow_id") as? JsonPrimitive)?.content?.let { forgetFlowType(it) }
        }
        return sent
    }

    override suspend fun call(method: String, params: JsonObject?): JsonRpcResponse {
        val response = try {
            session.sendRequest(method, params)
        } catch (e: WmpSessionException) {
            signalAuthenticationRefusalIfNeeded(e)
            throw e
        }
        // A revoked session is an authentication refusal, not a flow timeout. Surface it at the
        // session boundary immediately; the wallet maps this to REAUTH_REQUIRED (#399).
        signalAuthenticationRefusalIfNeeded(response.error)
        return response
    }

    // ---- Flow convenience methods ----

    /** Start a flow via wmp.flow.start. */
    suspend fun startFlow(flowType: String, flowId: String, params: JsonObject? = null): FlowStartResult {
        try {
            return performStart(flowType, flowId, params)
        } catch (e: WmpSessionException) {
            // The session-loss self-heal (#48, wallet-core#48): a flow start
            // that names a session the engine no longer honours - swept by a
            // restart, or expired while the wallet sat in the background -
            // answers "Session not found" / "Session expired" instead of
            // running. The transport-disconnect recovery never fires when no
            // disconnect was observed (the wallet foregrounded straight into
            // a scan), so the refusal IS the first notice. A fresh session
            // (the engine session is stateless from the wallet's side) and
            // one retry; anything else re-raises.
            if (session.isSessionGone(e.message)) {
                Timber.i("flow.start for $flowId answered session loss (${e.message}); recreating the session and retrying once")
                session.recreate()
                return performStart(flowType, flowId, params)
            }
            // The severed-connection retry (#417): a transport-level
            // failure - the request timeout firing on a POST that hung on
            // the engine machine's dead pooled connection (a routine
            // redeploy), or the socket error that finally surfaced - means
            // the start NEVER REACHED THE ENGINE: the flow id is unused
            // server-side, so replaying it is safe. The cancelled call has
            // already evicted the dead connection; the retry rides a fresh
            // one, reaches the new machine, and the #48 recovery above
            // closes the loop from there. A session-loss error is NOT a
            // transport error (it arrived - the connection was alive), so
            // the two retries never stack on one failure.
            if (e.cause is java.io.IOException) {
                // #417's severed connection, and #447's recovery: the SSE
                // stream is the engine's OTHER connection to the same
                // machine — when the POST's connection died, the stream
                // usually died with it. The bare retry rode a fresh POST
                // connection but left the stream dead: the engine's asks
                // went nowhere and the flow orphaned anyway (found live,
                // the Cleverbase Echo E2E round: every retry answered
                // "flow_id in use — re-attaching" and the wallet sat at
                // "contacting verifier" forever). Recover the stream first
                // — teardown, resume (the token rotation), reopen — THEN
                // the fresh POST. A session-loss error is NOT a transport
                // error (it arrived - the connection was alive), so the
                // two retries never stack on one failure.
                Timber.w("flow.start for $flowId failed on the transport (${e.message}); reconnecting the stream before the retry")
                session.recoverTransport()
                return performStart(flowType, flowId, params)
            }
            throw e
        } catch (e: WmpTimeoutException) {
            // #417's timeout, #447's recovery: the request timeout on a
            // POST that hung on the severed connection means the start
            // never reached the engine, the flow id is unused server-side,
            // and the cancelled call has evicted the dead pooled
            // connection. But the POST is only HALF the transport: the
            // engine's asks and the completion ride the SSE stream, the
            // other connection to the same machine, and a retry on the
            // still-dead stream orphans the flow exactly like the first
            // attempt did — the asks go nowhere, the POST times out
            // again, the retry answers "flow_id in use" against a flow
            // whose asks the wallet will never see. Force the stream's
            // recovery before the retry (teardown → resume, the token
            // rotation → reopen), and if the fresh POST also times out (a
            // genuinely slow-but-live flow), the rethrow below surfaces
            // it.
            Timber.w("flow.start for $flowId timed out on the transport; reconnecting the stream before the retry")
            session.recoverTransport()
            return performStart(flowType, flowId, params)
        }
    }

    /** The flow start itself, without the session-loss recovery. */
    private suspend fun performStart(flowType: String, flowId: String, params: JsonObject? = null): FlowStartResult {
        val reqParams = codec.encodeParams(
            FlowStartParams(
                wmp = WmpMeta(),
                flowId = flowId,
                flowType = flowType,
                params = params,
            )
        )
        // Tracked BEFORE the call: the engine answers a wallet-initiated
        // flow.start only AFTER the flow has run (the completion races the
        // response and used to LOSE — the type was unknown, the completion
        // was silently dropped, the wallet hung on "contacting verifier").
        // The wallet chose this id itself; nothing about the type needs the
        // response. A start that fails forgets again below.
        trackFlowType(flowId, flowType, params)
        val response = call(WmpMethods.FLOW_START, reqParams)
        if (response.error != null) {
            // A transport-level retry (OkHttp re-sends a POST whose keep-alive
            // broke mid-response) re-starts an idempotent flow start: the
            // FIRST attempt succeeded server-side (its asks already stream),
            // the retry's flow id - the wallet's own choice, presented again -
            // collides. "flow_id in use" on the wallet's OWN id is the retry
            // arriving second, not a refusal: the flow is running. Found
            // driving the GDC issuance (the frame-8/frame-14 duplicate).
            val reason = (response.error.data as? JsonObject)?.get("reason")?.let { r -> (r as? JsonPrimitive)?.contentOrNull }
            if (reason == "flow_id in use") {
                // The wallet's OWN id, running server-side (issue #62,
                // wallet-core#62): the transport-level retry - OkHttp
                // re-sending a POST whose keep-alive broke mid-response, or
                // #417's severed-connection retry after a 30s timeout -
                // lands second. The FIRST start reached the engine and is
                // running: the asks stream, the completion arrives, the
                // flow is alive. The historic branch logged "the flow is
                // running" and then fell through to `missing result`
                // below - the engine answered an ERROR, there IS no
                // result - and the throw left the wallet's issuance state
                // set up with no flow to complete it: the spinner stuck
                // on "initializing..." until a hard restart, every
                // routine redeploy. Re-attach instead: synthesize the
                // start result for the wallet's own tracked id (the type
                // was tracked before the call, the id is the wallet's
                // choice) and let the running flow's asks and completion
                // drive on as if the first start's response had arrived.
                Timber.i("flow.start for $flowId answered 'flow_id in use' - a retried start of this wallet's own flow id; the flow is running; re-attaching")
                return FlowStartResult(
                    wmp = null,
                    flowId = flowId,
                    flowType = flowType,
                )
            } else {
                // The engine's data.reason carries the WHY (the family's
                // own refusal text - an unparseable offer, an unreachable
                // issuer, a trust refusal); the bare message is the code.
                // Both belong in the exception: a "Flow error" alone sent
                // us logcat-diving with nothing to find (found driving the
                // GDC diploma issuance on the local engine).
                // The flow never started: no completion will arrive for it.
                forgetFlowType(flowId)
                throw WmpSessionException(
                    "flow.start failed: ${response.error.message}" +
                        (reason?.let { " ($it)" } ?: ""),
                )
            }
        }
        val result = codec.json.decodeFromJsonElement(
            FlowStartResult.serializer(),
            response.result ?: run {
                forgetFlowType(flowId)
                throw WmpSessionException("flow.start: missing result")
            },
        )
        return result
    }

    /** Send a flow action via wmp.flow.action. */
    suspend fun sendFlowAction(flowId: String, action: String, params: JsonObject? = null): FlowActionResult {
        val reqParams = codec.encodeParams(
            FlowActionParams(
                wmp = WmpMeta(),
                flowId = flowId,
                action = action,
                params = params,
            )
        )
        val response = call(WmpMethods.FLOW_ACTION, reqParams)
        if (response.error != null) {
            val reason = (response.error.data as? JsonObject)?.get("reason")?.let { (it as? JsonPrimitive)?.contentOrNull }
            throw WmpSessionException("flow.action failed: ${response.error.message}" + (reason?.let { " (reason: $it)" } ?: ""))
        }
        return codec.json.decodeFromJsonElement(
            FlowActionResult.serializer(),
            response.result ?: throw WmpSessionException("flow.action: missing result"),
        )
    }

    /** Send a flow cancel notification. */
    suspend fun cancelFlow(flowId: String, reason: String? = null) {
        // Work the flow's handler started stops before the flow's state is released.
        registry.flowHandler(lookupFlowType(flowId))?.flowEnded(flowId)
        val params = codec.encodeParams(
            FlowCancelParams(wmp = WmpMeta(), flowId = flowId, reason = reason)
        )
        notify(WmpMethods.FLOW_CANCEL, params)
        forgetFlowType(flowId)
    }

    /** Send a credential notification. */
    suspend fun sendCredentialNotification(
        flowId: String,
        notificationId: String,
        event: String,
        eventDescription: String? = null,
    ) {
        val params = buildJsonObject {
            put("wmp", codec.json.encodeToJsonElement(WmpMeta.serializer(), WmpMeta()))
            put("flow_id", JsonPrimitive(flowId))
            put("notification_id", JsonPrimitive(notificationId))
            put("event", JsonPrimitive(event))
            eventDescription?.let {
                put("event_description", JsonPrimitive(it))
            }
        }
        notify(WmpMethods.CREDENTIAL_NOTIFICATION, params)
    }

    // ---- Dispatch loop ----

    private fun startDispatch() {
        scope.launch {
            session.notifications().collect { msg ->
                try {
                    dispatch(msg)
                } catch (e: Exception) {
                    Timber.e("WmpPeer dispatch error for ${msg.method} (${e.javaClass.simpleName})")
                }
            }
        }
    }

    /** A frame's flow_id member, for the dispatch bisect logs (null when absent). */
    private fun p2FlowId(params: kotlinx.serialization.json.JsonObject?): String? =
        (params?.get("flow_id") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull

    private suspend fun dispatch(msg: JsonRpcRequest) {
        val params = msg.params

        Timber.d("WmpPeer dispatch: ${msg.method} id=${msg.id}")
        when (msg.method) {
            // Issue #77: the mailbox ping — the body rides the recipient's
            // mailbox (the poll pulls it). No flow state, no handler: the
            // raw params reach the message surface.
            WmpMethods.MESSAGE_DELIVER -> params?.let { _messageDeliveries.emit(it) }
            WmpMethods.FLOW_PROGRESS -> {
                val p = decodeParams<FlowProgressParams>(params)
                val handler = registry.flowHandler(lookupFlowType(p.flowId))
                if (handler != null) {
                    handler.handleProgress(p)
                }
                _flowEvents.emit(FlowEvent.Progress(p.flowId, p.step, p.payload))
            }

            WmpMethods.FLOW_COMPLETE -> {
                Timber.d("WmpPeer: FLOW_COMPLETE arrived for ${p2FlowId(params)}")
                val p = decodeParams<FlowCompleteParams>(params)
                val recordedType = recordedFlowType(p.flowId)
                // A match flow's result is validated against the match-result
                // closed set (OpenID4x Section 3.3.2, 3.3.3) — selected by the
                // flow type RECORDED for this flow id, never by members of the
                // result (spec #30): a completion of any other type that
                // happens to carry `satisfiable` is delivered untouched, and a
                // match completion that omits `satisfiable` is refused like
                // any other. The wallet itself ANSWERS the engine's match
                // sub-flows, so this fires for a match flow THIS peer started
                // (the client role) or one the engine wrongly completes.
                if (recordedType == OID4FlowTypes.MATCH) {
                    val violation = try {
                        org.siros.sdk.transport.wmp.openid4x.MatchFlowResult.validate(
                            p.result,
                            matchQueryIdsByFlow.remove(p.flowId),
                        )
                        null
                    } catch (e: org.siros.sdk.transport.wmp.openid4x.MatchResultException) {
                        e
                    }
                    if (violation != null) {
                        // A non-conforming completion is not delivered: the flow ends as failed, with a
                        // synthesized wmp.flow.error that carries neither the result nor the violation text.
                        Timber.w("WmpPeer: refused a non-conforming match result for ${p.flowId} (a member outside the closed set)")
                        forgetFlowType(p.flowId)
                        val synthesized = FlowErrorParams(
                            wmp = p.wmp,
                            flowId = p.flowId,
                            code = WmpErrorCodes.INVALID_PARAMS.toString(),
                            message = "Non-conforming flow result",
                        )
                        registry.flowHandler(OID4FlowTypes.MATCH)?.handleError(synthesized)
                        _flowEvents.emit(FlowEvent.Error(p.flowId, synthesized.code, synthesized.message))
                        return
                    }
                }
                val handler = registry.flowHandler(lookupFlowType(p.flowId))
                Timber.d("WmpPeer: FLOW_COMPLETE decoded for ${p.flowId} (type=${lookupFlowType(p.flowId)}, handler=${handler != null})")
                if (handler != null) {
                    handler.handleComplete(p)
                }
                forgetFlowType(p.flowId)
                _flowEvents.emit(FlowEvent.Complete(p.flowId, p.result))
            }

            WmpMethods.FLOW_ERROR -> {
                val p = decodeParams<FlowErrorParams>(params)
                val handler = registry.flowHandler(lookupFlowType(p.flowId))
                if (handler != null) {
                    handler.handleError(p)
                }
                forgetFlowType(p.flowId)
                _flowEvents.emit(FlowEvent.Error(p.flowId, p.code, p.message))
            }

            WmpMethods.FLOW_START -> {
                val p = decodeParams<FlowStartParams>(params)
                val handler = registry.flowHandler(p.flowType)
                if (handler != null) {
                    trackFlowType(p.flowId, p.flowType, p.params)
                    val result = try {
                        val r = handler.startFlow(p)
                        Timber.d("WmpPeer: FLOW_START ${p.flowType} flow=${p.flowId} startFlow returned")
                        r
                    } catch (e: FlowStartRefusedException) {
                        // The handler refuses the request itself: an error response, nothing started, nothing tracked.
                        forgetFlowType(p.flowId)
                        if (msg.id != null) {
                            session.sendErrorResponse(msg.id, WmpErrorCodes.FLOW_ERROR, e.message ?: "flow start refused")
                        }
                        return
                    }
                    if (msg.id != null) {
                        session.sendResponse(msg.id, codec.encodeParams(result))
                    }
                } else if (msg.id != null) {
                    // Core Section 3.8.1 item 2: an unknown flow type is an
                    // unsupported capability — the receiver MUST NOT answer
                    // -32602 or -31006, and the `data` names the flow type as
                    // sent (`{"unsupported": "<flow_type>"}`).
                    session.sendErrorResponse(
                        msg.id,
                        WmpErrorCodes.CAPABILITY_NOT_SUPPORTED,
                        "Capability not supported",
                        buildJsonObject {
                            put("unsupported", kotlinx.serialization.json.JsonPrimitive(p.flowType))
                        },
                    )
                }
                _flowEvents.emit(FlowEvent.Started(p.flowId, p.flowType, p.params))
            }

            WmpMethods.FLOW_ACTION -> {
                val p = decodeParams<FlowActionParams>(params)
                val handler = registry.flowHandler(lookupFlowType(p.flowId))
                if (handler != null) {
                    val result = handler.handleAction(p)
                    if (msg.id != null) {
                        session.sendResponse(msg.id, codec.encodeParams(result))
                    }
                } else if (msg.id != null) {
                    // No active handler for the flow id: the flow was never
                    // started here or has already ended (a restart lost the
                    // tracking). Invalid params, as the reference peers
                    // answer it (wmp-js: `{"reason": "flow has ended"}`) —
                    // the WMP range has no "flow not found" code, and this
                    // is not a capability question.
                    session.sendErrorResponse(
                        msg.id,
                        WmpErrorCodes.INVALID_PARAMS,
                        "Invalid params",
                        buildJsonObject {
                            put("reason", kotlinx.serialization.json.JsonPrimitive("flow has ended"))
                        },
                    )
                }
                _flowEvents.emit(FlowEvent.Action(p.flowId, p.action, p.params))
            }

            WmpMethods.FLOW_CANCEL -> {
                val p = decodeParams<FlowCancelParams>(params)
                val handler = registry.flowHandler(lookupFlowType(p.flowId))
                if (handler != null) {
                    handler.handleCancel(p)
                }
                forgetFlowType(p.flowId)
                _flowEvents.emit(FlowEvent.Cancelled(p.flowId, p.reason))
            }

            WmpMethods.RESOLVE -> {
                val p = decodeParams<ResolveParams>(params)
                val handler = registry.resolveHandler(p.type)
                if (handler != null) {
                    val result = handler.handleResolve(p)
                    if (msg.id != null) {
                        session.sendResponse(msg.id, codec.encodeParams(result))
                    }
                } else if (msg.id != null) {
                    // No resolve handler for the type: method not found, as
                    // the reference peers answer it (the WMP range has no
                    // resolve-error code of its own).
                    session.sendErrorResponse(
                        msg.id,
                        WmpErrorCodes.METHOD_NOT_FOUND,
                        "Method not found: ${msg.method}",
                    )
                }
            }

            else -> {
                // Check for custom method handlers
                val handler = registry.methodHandler(msg.method)
                if (handler != null) {
                    val result = handler.handleMethod(msg.method, params)
                    if (msg.id != null) {
                        session.sendResponse(msg.id, result)
                    }
                } else {
                    if (msg.id != null) {
                        session.sendErrorResponse(
                            msg.id,
                            WmpErrorCodes.METHOD_NOT_FOUND,
                            "Unknown method: ${msg.method}",
                        )
                    }
                    Timber.w("Unhandled WMP method: ${msg.method}")
                }
            }
        }
    }

    private inline fun <reified T> decodeParams(params: JsonObject?): T {
        requireNotNull(params) { "Missing params" }
        return codec.json.decodeFromJsonElement(kotlinx.serialization.serializer<T>(), params)
    }

    // ---- Flow type tracking ----

    private val flowTypeMap = java.util.concurrent.ConcurrentHashMap<String, String>()

    /**
     * The `id` values of the verifier's DCQL query of every tracked `match`
     * flow, keyed by flow id: the context a match completion's
     * `satisfiable_query_ids` is checked against (OpenID4x Section 3.3.2 —
     * the client, which started the flow, holds the query). Cleared with the
     * flow's type on every terminal frame.
     */
    private val matchQueryIdsByFlow = java.util.concurrent.ConcurrentHashMap<String, Set<String>>()

    private fun trackFlowType(flowId: String, flowType: String, params: JsonObject? = null) {
        Timber.d("WmpPeer track: $flowId -> $flowType")
        flowTypeMap[flowId] = flowType
        if (flowType == OID4FlowTypes.MATCH) {
            matchQueryIdsByFlow[flowId] = org.siros.sdk.transport.wmp.openid4x.dcqlQueryIds(params?.get("dcql_query") as? JsonObject)
        }
    }

    /** The flow type this peer recorded for [flowId], or null when it holds none (never sniffed from a frame). */
    private fun recordedFlowType(flowId: String): String? = flowTypeMap[flowId]

    private fun lookupFlowType(flowId: String): String {
        return flowTypeMap[flowId] ?: "unknown"
    }

    private fun forgetFlowType(flowId: String) {
        Timber.d("WmpPeer forget: $flowId (was ${flowTypeMap[flowId] ?: "unknown"})")
        flowTypeMap.remove(flowId)
        matchQueryIdsByFlow.remove(flowId)
    }
}

/**
 * Flow lifecycle events emitted by [WmpPeer.flowEvents].
 * Consumers observe these to drive UI and business logic.
 */
sealed class FlowEvent {
    data class Started(val flowId: String, val flowType: String, val params: JsonObject?) : FlowEvent()
    data class Progress(val flowId: String, val step: String, val payload: JsonObject?) : FlowEvent()
    data class Action(val flowId: String, val action: String, val params: JsonObject?) : FlowEvent()
    data class Complete(val flowId: String, val result: JsonObject?) : FlowEvent()
    data class Error(val flowId: String, val code: String?, val message: String?) : FlowEvent()
    data class Cancelled(val flowId: String, val reason: String?) : FlowEvent()
}
