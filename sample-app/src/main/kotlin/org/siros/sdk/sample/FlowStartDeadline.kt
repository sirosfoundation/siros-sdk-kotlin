package org.siros.sdk.sample

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** The remote party whose response (or refusal) a flow is waiting for. */
internal enum class FlowParty(val displayName: String) {
    ISSUER("issuer"),
    VERIFIER("verifier"),
    INVITER("inviter"),
    UNKNOWN("issuer or verifier"),
}

internal fun namedFlowError(party: FlowParty, message: String): String =
    "The ${party.displayName} reported: $message"

internal fun flowStartTimeoutMessage(party: FlowParty): String =
    "The ${party.displayName} did not respond in time. Please try again."

/**
 * Bounds the startup interval that otherwise has no UI state of its own. Arming again restarts the
 * deadline; [clear] is idempotent. The callback runs in [scope] exactly once per elapsed deadline.
 */
internal class FlowStartDeadline(
    private val scope: CoroutineScope,
    private val timeoutMs: Long = FLOW_START_TIMEOUT_MS,
    private val onTimeout: () -> Unit,
) {
    private var job: Job? = null

    fun arm() {
        clear()
        job = scope.launch {
            delay(timeoutMs)
            onTimeout()
        }
    }

    fun clear() {
        job?.cancel()
        job = null
    }
}

internal const val FLOW_START_TIMEOUT_MS = 90_000L
