package org.siros.sdk.sample

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class FlowStartDeadlineTest {
    @Test
    fun `an unanswered flow start reaches a terminal timeout state`() = runTest {
        var timeouts = 0
        val deadline = FlowStartDeadline(this, timeoutMs = 90_000L) { timeouts++ }

        deadline.arm()
        advanceTimeBy(89_999L)
        runCurrent()
        assertEquals(0, timeouts)
        advanceTimeBy(1L)
        runCurrent()

        assertEquals(1, timeouts)
        assertEquals("The issuer did not respond in time. Please try again.", flowStartTimeoutMessage(FlowParty.ISSUER))
        assertEquals("The verifier reported: refused", namedFlowError(FlowParty.VERIFIER, "refused"))
    }

    @Test
    fun `progress clears the deadline and rearming does not reuse an old timer`() = runTest {
        var timeouts = 0
        val deadline = FlowStartDeadline(this, timeoutMs = 100L) { timeouts++ }

        deadline.arm()
        advanceTimeBy(99L)
        deadline.clear()
        advanceTimeBy(1_000L)
        runCurrent()
        assertEquals(0, timeouts)

        deadline.arm()
        advanceTimeBy(99L)
        deadline.arm()
        advanceTimeBy(99L)
        runCurrent()
        assertEquals(0, timeouts)
        advanceTimeBy(1L)
        runCurrent()
        assertEquals(1, timeouts)
    }
}
