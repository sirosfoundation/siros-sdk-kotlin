// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The client-side validation of a `match` flow's completion (WMP OpenID4x
 * profile Sections 3.3.2/3.3.3, spec #30): the check is chosen by the flow
 * type the peer RECORDED for the flow id — never by the presence of
 * `satisfiable` in the result — and a non-conforming completion is not
 * delivered: the flow ends as failed with a synthesized `wmp.flow.error`
 * (-32602) that carries neither the result nor the violation text. Also the
 * §3.8.1 rule an unknown flow type is answered with: -31005
 * `{"unsupported": "<flow_type>"}`.
 */
class WmpPeerMatchResultValidationTest {

    private val codec = WmpCodec()

    companion object {
        private const val TEST_SESSION_ID = "session-match"
        private const val TEST_RESUMPTION_TOKEN = "resume-match"
        private const val TEST_TIMEOUT_MS = 5_000L
    }

    private class RecordingProfile(
        override val flowTypes: List<String> = listOf("match", "test-flow"),
    ) : WmpProfile, WmpFlowHandler {
        override val name = "recording"
        override val capabilities: List<String> = emptyList()

        @Volatile var lastCompleteParams: FlowCompleteParams? = null
        @Volatile var lastErrorParams: FlowErrorParams? = null

        override fun init(ctx: WmpPeerContext) {}

        override suspend fun startFlow(params: FlowStartParams): FlowStartResult =
            FlowStartResult(flowId = params.flowId, flowType = params.flowType)

        override suspend fun handleAction(params: FlowActionParams): FlowActionResult =
            FlowActionResult(flowId = params.flowId)

        override suspend fun handleProgress(params: FlowProgressParams) {}
        override suspend fun handleComplete(params: FlowCompleteParams) { lastCompleteParams = params }
        override suspend fun handleError(params: FlowErrorParams) { lastErrorParams = params }
        override suspend fun handleCancel(params: FlowCancelParams) {}
        override fun flowEnded(flowId: String) {}
    }

    private fun createSuccessResponse(requestId: String): String =
        """{"jsonrpc":"2.0","id":"$requestId","result":{"wmp":{"version":"0.1","session_id":"$TEST_SESSION_ID"},"resumption_token":"$TEST_RESUMPTION_TOKEN"}}"""

    private suspend fun CoroutineScope.setupConnectedPeer(transport: FakeTransport, peer: WmpPeer) {
        val connectJob = launch { peer.connect("token") }
        withTimeout(TEST_TIMEOUT_MS) { while (transport.sentMessages.isEmpty()) delay(10) }
        val createReq = codec.decodeRequest(transport.sentMessages.last())
        transport.receiveFromServer(createSuccessResponse(createReq.id!!).toByteArray())
        connectJob.join()
    }

    private fun completeFrame(flowId: String, result: String): ByteArray =
        """{"jsonrpc":"2.0","method":"wmp.flow.complete","params":{"wmp":{"version":"0.1","session_id":"$TEST_SESSION_ID"},"flow_id":"$flowId","result":$result}}"""
            .toByteArray()

    private suspend fun CoroutineScope.recordMatchFlow(transport: FakeTransport) {
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.start","params":{"wmp":{"version":"0.1","session_id":"$TEST_SESSION_ID"},"flow_id":"f-match","flow_type":"match","params":{"dcql_query":{"credentials":[{"id":"pid"}]}}}}"""
                .toByteArray()
        )
        delay(50)
    }

    @Test
    fun aConformingMatchResultIsDelivered() = runBlocking {
        val transport = FakeTransport()
        val peer = WmpPeer(WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS)))
        val profile = RecordingProfile()
        peer.use(profile)
        setupConnectedPeer(transport, peer)

        val eventDeferred = async { peer.flowEvents().first { it is FlowEvent.Complete || it is FlowEvent.Error } }
        yield()

        recordMatchFlow(transport)
        transport.receiveFromServer(completeFrame("f-match", """{"satisfiable": true, "satisfiable_query_ids": ["pid"]}"""))

        val event = withTimeout(TEST_TIMEOUT_MS) { eventDeferred.await() }
        assertTrue("the conforming result is delivered", event is FlowEvent.Complete)
        assertEquals("f-match", (event as FlowEvent.Complete).flowId)
        assertNotNull("the handler saw the completion", profile.lastCompleteParams)
        assertNull("no error was synthesized", profile.lastErrorParams)

        peer.close()
    }

    @Test
    fun aMatchResultThatSmugglesAMemberIsNotDeliveredAndEndsTheFlowAsFailed() = runBlocking {
        val transport = FakeTransport()
        val peer = WmpPeer(WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS)))
        val profile = RecordingProfile()
        peer.use(profile)
        setupConnectedPeer(transport, peer)

        val eventDeferred = async { peer.flowEvents().first { it is FlowEvent.Complete || it is FlowEvent.Error } }
        yield()

        recordMatchFlow(transport)
        // The selection_handle spec #102 removed: a member outside the closed
        // set, refused whatever form it arrives in.
        transport.receiveFromServer(
            completeFrame("f-match", """{"satisfiable": true, "selection_handle": "Zm9yLXRoZS13YWxsZXQtb25seQ"}"""),
        )

        val event = withTimeout(TEST_TIMEOUT_MS) { eventDeferred.await() }
        assertTrue("the non-conforming result is not delivered as a completion", event is FlowEvent.Error)
        assertEquals("the synthesized refusal is invalid params (-32602)", "-32602", (event as FlowEvent.Error).code)
        assertEquals("Non-conforming flow result", event.message)
        assertNull("the handler never saw the completion", profile.lastCompleteParams)
        val synthesized = profile.lastErrorParams
        assertNotNull("the flow ends as failed for the handler too", synthesized)
        assertEquals("-32602", synthesized!!.code)

        peer.close()
    }

    @Test
    fun theCheckIsChosenByTheRecordedFlowTypeNeverByThePresenceOfSatisfiable() = runBlocking {
        val transport = FakeTransport()
        val peer = WmpPeer(WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS)))
        val profile = RecordingProfile()
        peer.use(profile)
        setupConnectedPeer(transport, peer)

        val eventDeferred = async { peer.flowEvents().first { it is FlowEvent.Complete || it is FlowEvent.Error } }
        yield()

        // A NON-match flow, whose result carries `satisfiable` plus members the
        // match rules would refuse: the presence of the member selects nothing
        // (spec #30) - the completion of a "test-flow" is delivered untouched.
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","method":"wmp.flow.start","params":{"wmp":{"version":"0.1","session_id":"$TEST_SESSION_ID"},"flow_id":"f-other","flow_type":"test-flow"}}"""
                .toByteArray()
        )
        delay(50)
        transport.receiveFromServer(
            completeFrame("f-other", """{"satisfiable": true, "selection_handle": "Zm9yLXRoZS13YWxsZXQtb25seQ", "anything": "goes"}"""),
        )

        val event = withTimeout(TEST_TIMEOUT_MS) { eventDeferred.await() }
        assertTrue("a non-match completion is not judged by the match rules", event is FlowEvent.Complete)
        assertNotNull(profile.lastCompleteParams)

        peer.close()
    }

    @Test
    fun aMatchResultNamingAQueryIdTheRequestDoesNotHaveIsRefused() = runBlocking {
        val transport = FakeTransport()
        val peer = WmpPeer(WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS)))
        val profile = RecordingProfile()
        peer.use(profile)
        setupConnectedPeer(transport, peer)

        val eventDeferred = async { peer.flowEvents().first { it is FlowEvent.Complete || it is FlowEvent.Error } }
        yield()

        // The start's dcql_query names "pid"; the result names "other".
        recordMatchFlow(transport)
        transport.receiveFromServer(completeFrame("f-match", """{"satisfiable": true, "satisfiable_query_ids": ["other"]}"""))

        val event = withTimeout(TEST_TIMEOUT_MS) { eventDeferred.await() }
        assertTrue(event is FlowEvent.Error)
        assertNull(profile.lastCompleteParams)

        peer.close()
    }

    @Test
    fun anUnknownFlowTypeIsAnUnsupportedCapabilityWithTheFlowTypeInData() = runBlocking {
        val transport = FakeTransport()
        val peer = WmpPeer(WmpSession(transport, config = WmpSessionConfig(requestTimeoutMs = TEST_TIMEOUT_MS)))
        peer.use(RecordingProfile())
        setupConnectedPeer(transport, peer)

        // Core Section 3.8.1 item 2: an unknown flow type MUST NOT be answered
        // -32602 or -31006 - the data names the flow type as sent.
        transport.receiveFromServer(
            """{"jsonrpc":"2.0","id":"start-1","method":"wmp.flow.start","params":{"wmp":{"version":"0.1","session_id":"$TEST_SESSION_ID"},"flow_id":"f-x","flow_type":"no-such-flow","params":{}}}"""
                .toByteArray()
        )
        withTimeout(TEST_TIMEOUT_MS) { while (transport.sentMessages.size < 2) delay(10) }
        // Skip the session.create frame: read the LAST sent message (the error response).
        val answer = transport.sentMessages.last().toString(Charsets.UTF_8)
        assertTrue("answered -31005, not -32602/-31006", answer.contains(""""code":-31005"""))
        assertTrue("the data names the flow type", answer.contains(""""unsupported":"no-such-flow"""))

        peer.close()
    }
}
