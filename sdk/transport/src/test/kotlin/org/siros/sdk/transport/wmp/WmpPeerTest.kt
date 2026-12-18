package org.siros.sdk.transport.wmp

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WmpPeerTest {

    private val codec = WmpCodec()

    companion object {
        private const val TEST_SESSION_ID = "session-123"
        private const val TEST_RESUMPTION_TOKEN = "resume-abc"
        private const val TEST_TIMEOUT_MS = 5_000L
    }

    // ---------------------------------------------------------------------------
    // Minimal stub profile
    // ---------------------------------------------------------------------------

    private class StubProfile(
        override val name: String = "stub",
        override val capabilities: List<String> = emptyList(),
        val handledFlowTypes: List<String> = listOf("test-flow"),
    ) : WmpProfile, WmpFlowHandler {
        override val flowTypes get() = handledFlowTypes

        @Volatile var lastStartParams: FlowStartParams? = null
        @Volatile var lastActionParams: FlowActionParams? = null
        @Volatile var lastProgressParams: FlowProgressParams? = null
        @Volatile var lastCompleteParams: FlowCompleteParams? = null
        @Volatile var lastErrorParams: FlowErrorParams? = null
        @Volatile var lastCancelParams: FlowCancelParams? = null

        override fun init(ctx: WmpPeerContext) {}

        override suspend fun startFlow(params: FlowStartParams): FlowStartResult {
            lastStartParams = params
            return FlowStartResult(flowId = params.flowId, flowType = params.flowType)
        }

        override suspend fun handleAction(params: FlowActionParams): FlowActionResult {
            lastActionParams = params
            return FlowActionResult(flowId = params.flowId)
        }

        override suspend fun handleProgress(params: FlowProgressParams) { lastProgressParams = params }
        override suspend fun handleComplete(params: FlowCompleteParams) { lastCompleteParams = params }
        override suspend fun handleError(params: FlowErrorParams) { lastErrorParams = params }
        override suspend fun handleCancel(params: FlowCancelParams) { lastCancelParams = params }
    }

    private class StubResolveProfile(
        override val resolveTypes: List<String> = listOf("did"),
    ) : WmpProfile, WmpResolveHandler {
        override val name: String = "stub-resolve"
        override val capabilities: List<String> = emptyList()

        @Volatile var lastResolveParams: ResolveParams? = null

        override fun init(ctx: WmpPeerContext) {}

        override suspend fun handleResolve(params: ResolveParams): ResolveResult {
            lastResolveParams = params
            return ResolveResult(type = params.type)
        }
    }

    // ---------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------

    private fun createSuccessResponse(requestId: String): String =
        """{"jsonrpc":"2.0","id":"$requestId","result":{"wmp":{"version":"0.1","session_id":"$TEST_SESSION_ID"},"resumption_token":"$TEST_RESUMPTION_TOKEN"}}"""

    private suspend fun CoroutineScope.setupConnectedPeer(transport: FakeTransport, peer: WmpPeer) {
        val connectJob = launch { peer.connect("token") }
        withTimeout(TEST_TIMEOUT_MS) { while (transport.sentMessages.isEmpty()) delay(10) }
        val createReq = codec.decodeRequest(transport.sentMessages.last())
        transport.receiveFromServer(createSuccessResponse(createReq.id!!).toByteArray())
        connectJob.join()
    }

    // ---------------------------------------------------------------------------
    // Tests
    // ---------------------------------------------------------------------------

    @Test
    fun anAuthenticationRefusalSignalsReauthOnceInsteadOfBecomingAFlowTimeout() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        var refusals = 0
        val peer = WmpPeer(session, onAuthenticationRefused = { refusals++ })
        setupConnectedPeer(transport, peer)

        repeat(2) {
            val previousRequests = transport.sentMessages.size
            val call = async { peer.call("wmp.message.poll", null) }
            withTimeout(TEST_TIMEOUT_MS) { while (transport.sentMessages.size <= previousRequests) delay(10) }
            val request = codec.decodeRequest(transport.sentMessages.last())
            transport.receiveFromServer(
                """{"jsonrpc":"2.0","id":"${request.id}","error":{"code":-31002,"message":"Not authorized"}}"""
                    .toByteArray(),
            )
            assertEquals(-31002, call.await().error?.code)
        }

        assertEquals("one cut-off is one re-authentication signal", 1, refusals)
        peer.close()
    }

    @Test
    fun anHttpAuthenticationFailureAlsoSignalsReauth() = runBlocking {
        val transport = object : org.siros.sdk.transport.Transport {
            private val delegate = FakeTransport()
            override val state = delegate.state
            override suspend fun connect() = delegate.connect()
            override suspend fun onSessionCreated(sessionId: String) = delegate.onSessionCreated(sessionId)
            override suspend fun send(message: ByteArray) {
                throw WmpSessionException("HTTP POST failed: 401 Unauthorized")
            }
            override fun incoming() = delegate.incoming()
            override suspend fun disconnect() = delegate.disconnect()
        }
        var refusals = 0
        val peer = WmpPeer(WmpSession(transport), onAuthenticationRefused = { refusals++ })

        val thrown = runCatching { peer.call("wmp.message.poll", null) }.exceptionOrNull()

        assertTrue(thrown is WmpSessionException)
        assertEquals(1, refusals)
    }

    @Test
    fun inboundFlowProgressDispatchesToHandlerAndEmitsEvent() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        val profile = StubProfile()
        peer.use(profile)

        setupConnectedPeer(transport, peer)

        val eventDeferred = async { peer.flowEvents().first { it is FlowEvent.Progress } }
        yield() // Let the async coroutine subscribe to the SharedFlow before sending

        // Server sends a progress notification for a known flow; first seed the flow type map
        // by sending a flow.start first so the flow type is known
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.start","params":{"wmp":{"version":"0.1"},"flow_id":"f1","flow_type":"test-flow"}}"""
                .toByteArray()
        )

        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.progress","params":{"wmp":{"version":"0.1"},"flow_id":"f1","step":"processing"}}"""
                .toByteArray()
        )

        val event = withTimeout(TEST_TIMEOUT_MS) { eventDeferred.await() } as FlowEvent.Progress
        assertEquals("f1", event.flowId)
        assertEquals("processing", event.step)
        assertNotNull(profile.lastProgressParams)

        peer.close()
    }

    @Test
    fun inboundFlowStartRequestSendsResponse() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        peer.use(StubProfile())

        setupConnectedPeer(transport, peer)

        val sentBefore = transport.sentMessages.size

        // Server sends a wmp.flow.start *request* (has id)
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","id":"req-1","method":"wmp.flow.start","params":{"wmp":{"version":"0.1"},"flow_id":"f2","flow_type":"test-flow"}}"""
                .toByteArray()
        )

        withTimeout(TEST_TIMEOUT_MS) {
            while (transport.sentMessages.size <= sentBefore) delay(10)
        }

        // The last sent message should be a JSON-RPC response with id "req-1"
        val responseMsg = transport.sentMessages.last().toString(Charsets.UTF_8)
        assertTrue("Expected JSON-RPC response with id", responseMsg.contains("\"id\":\"req-1\""))
        assertTrue("Expected result field", responseMsg.contains("\"result\""))

        peer.close()
    }

    @Test
    fun inboundFlowActionRequestSendsResponse() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        // First seed the flow type map
        val stubProfile = StubProfile()
        peer.use(stubProfile)

        setupConnectedPeer(transport, peer)

        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.start","params":{"wmp":{"version":"0.1"},"flow_id":"f3","flow_type":"test-flow"}}"""
                .toByteArray()
        )
        withTimeout(TEST_TIMEOUT_MS) { while (stubProfile.lastStartParams == null) delay(10) }

        val sentBefore = transport.sentMessages.size

        // Server sends a wmp.flow.action *request* (has id)
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","id":"req-2","method":"wmp.flow.action","params":{"wmp":{"version":"0.1"},"flow_id":"f3","action":"confirm"}}"""
                .toByteArray()
        )

        withTimeout(TEST_TIMEOUT_MS) {
            while (transport.sentMessages.size <= sentBefore) delay(10)
        }

        val responseMsg = transport.sentMessages.last().toString(Charsets.UTF_8)
        assertTrue("Expected JSON-RPC response with id", responseMsg.contains("\"id\":\"req-2\""))
        assertTrue("Expected result field", responseMsg.contains("\"result\""))

        peer.close()
    }

    @Test
    fun flowTypeMapClearedOnComplete() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        val profile = StubProfile()
        peer.use(profile)

        setupConnectedPeer(transport, peer)

        // Start flow
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.start","params":{"wmp":{"version":"0.1"},"flow_id":"f4","flow_type":"test-flow"}}"""
                .toByteArray()
        )
        withTimeout(TEST_TIMEOUT_MS) { while (profile.lastStartParams == null) delay(10) }

        // Complete flow
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.complete","params":{"wmp":{"version":"0.1"},"flow_id":"f4"}}"""
                .toByteArray()
        )

        withTimeout(TEST_TIMEOUT_MS) {
            while (profile.lastCompleteParams == null) delay(10)
        }

        assertNotNull(profile.lastCompleteParams)
        assertEquals("f4", profile.lastCompleteParams!!.flowId)

        // After complete, progress for same flow should NOT dispatch to handler (unknown type).
        // Subscribe to flowEvents to confirm dispatch completed without calling the handler.
        profile.lastProgressParams = null
        val progressEventDeferred = async {
            peer.flowEvents().first { it is FlowEvent.Progress && (it as FlowEvent.Progress).flowId == "f4" }
        }
        yield() // Let the async coroutine subscribe before sending
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.progress","params":{"wmp":{"version":"0.1"},"flow_id":"f4","step":"late"}}"""
                .toByteArray()
        )
        withTimeout(TEST_TIMEOUT_MS) { progressEventDeferred.await() }
        // Handler should NOT have been called since flow type was forgotten
        // (lookupFlowType returns 'unknown', no handler registered for 'unknown')
        assertNull(profile.lastProgressParams)

        peer.close()
    }

    @Test
    fun flowTypeMapClearedOnError() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        val profile = StubProfile()
        peer.use(profile)

        setupConnectedPeer(transport, peer)

        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.start","params":{"wmp":{"version":"0.1"},"flow_id":"f5","flow_type":"test-flow"}}"""
                .toByteArray()
        )
        withTimeout(TEST_TIMEOUT_MS) { while (profile.lastStartParams == null) delay(10) }

        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.error","params":{"wmp":{"version":"0.1"},"flow_id":"f5","code":"ERR","message":"failed"}}"""
                .toByteArray()
        )

        withTimeout(TEST_TIMEOUT_MS) {
            while (profile.lastErrorParams == null) delay(10)
        }

        assertEquals("f5", profile.lastErrorParams!!.flowId)
        assertEquals("ERR", profile.lastErrorParams!!.code)

        peer.close()
    }

    @Test
    fun flowEventsEmittedForAllLifecycleSteps() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        peer.use(StubProfile())

        setupConnectedPeer(transport, peer)

        val events = mutableListOf<FlowEvent>()
        val collectJob = launch { peer.flowEvents().collect { events.add(it) } }
        yield() // Let the launch coroutine subscribe before sending

        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.start","params":{"wmp":{"version":"0.1"},"flow_id":"f6","flow_type":"test-flow"}}"""
                .toByteArray()
        )
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.progress","params":{"wmp":{"version":"0.1"},"flow_id":"f6","step":"step1"}}"""
                .toByteArray()
        )
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.complete","params":{"wmp":{"version":"0.1"},"flow_id":"f6"}}"""
                .toByteArray()
        )

        withTimeout(TEST_TIMEOUT_MS) {
            while (events.size < 3) delay(10)
        }

        assertTrue(events[0] is FlowEvent.Started)
        assertTrue(events[1] is FlowEvent.Progress)
        assertTrue(events[2] is FlowEvent.Complete)

        collectJob.cancel()
        peer.close()
    }

    @Test
    fun clientInitiatedStartFlowTracksFlowTypeForSubsequentProgress() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        val profile = StubProfile()
        peer.use(profile)

        setupConnectedPeer(transport, peer)

        // Client initiates the flow (outgoing request); server responds with success
        val startJob = launch { peer.startFlow("test-flow", "fc1") }
        withTimeout(TEST_TIMEOUT_MS) {
            // Wait for the flow.start request to be sent
            while (transport.sentMessages.size < 2) delay(10)
        }
        val flowStartReq = codec.decodeRequest(transport.sentMessages.last())
        // Server acknowledges the flow start
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","id":"${flowStartReq.id}","result":{"flow_id":"fc1","flow_type":"test-flow"}}"""
                .toByteArray()
        )
        startJob.join()

        // Server now sends progress for the client-initiated flow
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.progress","params":{"wmp":{"version":"0.1"},"flow_id":"fc1","step":"processing"}}"""
                .toByteArray()
        )

        withTimeout(TEST_TIMEOUT_MS) { while (profile.lastProgressParams == null) delay(10) }

        assertNotNull("Handler should be called for client-initiated flow", profile.lastProgressParams)
        assertEquals("fc1", profile.lastProgressParams!!.flowId)

        peer.close()
    }

    @Test
    fun clientCancelFlowCleansUpFlowTypeTracking() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        val profile = StubProfile()
        peer.use(profile)

        setupConnectedPeer(transport, peer)

        // Seed the flow type map via a server-initiated flow.start
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.start","params":{"wmp":{"version":"0.1"},"flow_id":"fc2","flow_type":"test-flow"}}"""
                .toByteArray()
        )
        withTimeout(TEST_TIMEOUT_MS) { while (profile.lastStartParams == null) delay(10) }

        // Client cancels the flow; flow type should be removed from tracking
        peer.cancelFlow("fc2", "user cancelled")

        // Progress after cancel should NOT dispatch to handler (flow type was forgotten).
        // Subscribe to flowEvents first so we can wait for the dispatch to complete.
        profile.lastProgressParams = null
        val progressEventDeferred = async {
            peer.flowEvents().first { it is FlowEvent.Progress && (it as FlowEvent.Progress).flowId == "fc2" }
        }
        yield() // Let the async coroutine subscribe before sending
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.progress","params":{"wmp":{"version":"0.1"},"flow_id":"fc2","step":"late"}}"""
                .toByteArray()
        )
        withTimeout(TEST_TIMEOUT_MS) { progressEventDeferred.await() }

        assertNull("Flow handler should not receive progress after client cancel", profile.lastProgressParams)
        peer.close()
    }

    @Test
    fun inboundFlowStartUnknownTypeRespondsWithError() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        // No profile registered for "unknown-flow"
        peer.use(StubProfile(handledFlowTypes = listOf("test-flow")))

        setupConnectedPeer(transport, peer)

        val sentBefore = transport.sentMessages.size

        transport.receiveFromServer(
            """{"jsonrpc":"2.0","id":"err-1","method":"wmp.flow.start","params":{"wmp":{"version":"0.1"},"flow_id":"unknown-flow-id","flow_type":"unknown-flow"}}"""
                .toByteArray()
        )

        withTimeout(TEST_TIMEOUT_MS) {
            while (transport.sentMessages.size <= sentBefore) delay(10)
        }

        val responseMsg = transport.sentMessages.last().toString(Charsets.UTF_8)
        assertTrue("Expected error response for unregistered flow type", responseMsg.contains("\"error\""))
        assertTrue("Expected request id in error response", responseMsg.contains("\"id\":\"err-1\""))

        peer.close()
    }

    @Test
    fun inboundResolveRequestDispatchesToResolveHandler() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        val resolveProfile = StubResolveProfile()
        peer.use(resolveProfile)

        setupConnectedPeer(transport, peer)

        val sentBefore = transport.sentMessages.size

        transport.receiveFromServer(
            """{"jsonrpc":"2.0","id":"res-1","method":"wmp.resolve","params":{"type":"did","identifier":"did:example:123"}}"""
                .toByteArray()
        )

        // Wait for the handler to be called (runs on IO dispatcher)
        withTimeout(TEST_TIMEOUT_MS) {
            while (resolveProfile.lastResolveParams == null) delay(10)
        }

        assertEquals("did", resolveProfile.lastResolveParams!!.type)
        assertEquals("did:example:123", resolveProfile.lastResolveParams!!.identifier)

        // Wait for the response to be sent
        withTimeout(TEST_TIMEOUT_MS) {
            while (transport.sentMessages.size <= sentBefore) delay(10)
        }

        val responseMsg = transport.sentMessages.last().toString(Charsets.UTF_8)
        assertTrue("Expected JSON-RPC response with id", responseMsg.contains("\"id\":\"res-1\""))
        assertTrue("Expected result field", responseMsg.contains("\"result\""))
        // encodeDefaults=true serializes null error as "error":null; check there's no actual error object
        assertFalse("Should not contain an error object", responseMsg.contains("\"error\":{"))

        peer.close()
    }

    @Test
    fun inboundResolveRequestUnknownTypeRespondsWithError() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        peer.use(StubResolveProfile(resolveTypes = listOf("did")))

        setupConnectedPeer(transport, peer)

        val sentBefore = transport.sentMessages.size

        transport.receiveFromServer(
            """{"jsonrpc":"2.0","id":"res-2","method":"wmp.resolve","params":{"type":"unknown","identifier":"foo"}}"""
                .toByteArray()
        )

        withTimeout(TEST_TIMEOUT_MS) {
            while (transport.sentMessages.size <= sentBefore) delay(10)
        }

        val responseMsg = transport.sentMessages.last().toString(Charsets.UTF_8)
        assertTrue("Expected error response for unsupported resolve type", responseMsg.contains("\"error\""))
        assertTrue("Expected request id", responseMsg.contains("\"id\":\"res-2\""))

        peer.close()
    }

    @Test
    fun notifyIfChecksWantedOnceAtSendTimeIndependentlyOfAnInflightSend() = runBlocking {
        val release = kotlinx.coroutines.CompletableDeferred<Unit>()
        val holding = kotlinx.coroutines.CompletableDeferred<Unit>()
        val sent = java.util.concurrent.CopyOnWriteArrayList<String>()
        val transport = object : org.siros.sdk.transport.Transport {
            override val state = kotlinx.coroutines.flow.MutableStateFlow(org.siros.sdk.transport.TransportState.CONNECTED)
            override suspend fun connect() {}
            override suspend fun send(message: ByteArray) {
                if (sent.isEmpty()) { holding.complete(Unit); release.await() }
                sent.add(String(message))
            }
            override fun incoming() = kotlinx.coroutines.flow.emptyFlow<ByteArray>()
            override suspend fun disconnect() {}
        }
        val peer = WmpPeer(WmpSession(transport))
        val first = launch { peer.notify("test.first", null) }
        withTimeout(TEST_TIMEOUT_MS) { holding.await() }

        // The send mutex is gone (the drive-found deadlock): the wanted
        // check is once, at send time — a skip does not wait for the
        // in-flight send to finish.
        val wanted = java.util.concurrent.atomic.AtomicBoolean(false)
        assertFalse("not wanted at send time", peer.notifyIf("test.skipped", null) { wanted.get() })

        // A check that passes can be stale by the time the POST lands —
        // accepted (the receiver re-checks).
        wanted.set(true)
        val queued = async { peer.notifyIf("test.second", null) { wanted.get() } }
        delay(100) // the second POST is in flight
        wanted.set(false)
        release.complete(Unit)
        first.join()

        assertTrue("the check passed at send time; the in-flight flip is accepted", withTimeout(TEST_TIMEOUT_MS) { queued.await() })
        assertEquals("first and second sent; the skipped one never was", 2, sent.size)
        assertTrue(sent.none { it.contains("test.skipped") })
    }

    /**
     * wallet-core #62: a transport-level retry of a start whose FIRST
     * attempt reached the engine (OkHttp re-sending a POST whose keep-alive
     * broke mid-response, or #417's severed-connection retry after the 30s
     * timeout) answers `flow_id in use` for the wallet's OWN flow id - the
     * retry landing second while the first runs. The historic branch logged
     * "the flow is running" and then fell through to `missing result`: the
     * engine answered an ERROR, there was no result, and the throw left the
     * wallet's issuance state set up with no flow to complete it - the
     * spinner stuck on "initializing..." until a hard restart, every routine
     * redeploy (the 2026-11-19 09:30 capture: timeout -> fresh-connection
     * retry -> `flow_id in use` -> `missing result` -> stuck). The start
     * re-attaches instead: the tracked id and type are the wallet's own
     * choice, the running flow's asks and completion drive on as if the
     * first start's response had arrived.
     */
    @Test
    fun aRetriedStartOfTheWalletsOwnFlowIdReAttachesInsteadOfRefusing() = runBlocking {
        val transport = FakeTransport()
        val session = WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS))
        val peer = WmpPeer(session)
        peer.use(StubProfile())

        setupConnectedPeer(transport, peer)

        // The engine answers the retried start: the error, not a result.
        val start = async { peer.startFlow(flowType = "oid4vci", flowId = "f-retry-1") }
        withTimeout(TEST_TIMEOUT_MS) {
            while (transport.sentMessages.size < 2) delay(10)
        }
        val startReq = codec.decodeRequest(transport.sentMessages.last())
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","id":"${startReq.id}","error":{"code":-31005,"message":"flow_id in use","data":{"reason":"flow_id in use"}}}"""
                .toByteArray()
        )

        // The re-attach: the start RETURNS (the flow is running), and the
        // returned result names the wallet's own id and type.
        val result = withTimeout(TEST_TIMEOUT_MS) { start.await() }
        assertEquals("f-retry-1", result.flowId)
        assertEquals("oid4vci", result.flowType)

        peer.close()
    }
}
