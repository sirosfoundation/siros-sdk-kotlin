// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.wmp

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Why the responder refused a `wmp.message.deliver` request (WMP Core
 * Section 5.1, after spec #29) — the two facts a caller shows differently,
 * and everything else. In every case the message was NOT delivered: the
 * responder neither handed it to its flow engine nor acknowledged it.
 */
sealed class WmpDeliverRefusal {
    /**
     * `-31005` (Capability not supported) with `data`
     * `{"unsupported": "messaging"}` (Core Sections 5.1 and 3.8.1): the
     * session did not negotiate `messaging` — an orchestrator-only
     * responder (a wallet backend in a `tls` session with the wallet as
     * the only participant) runs flows and routes no messages at all.
     */
    data object MessagingNotSupported : WmpDeliverRefusal()

    /**
     * `-31008` (Participant not found): the session negotiated `messaging`
     * but holds no participant the message can be delivered to.
     */
    data object NoRecipient : WmpDeliverRefusal()

    /** Any other refusal (Core Section 3.8's table): [code] and [message] as answered. */
    class Other(val code: Int, val message: String) : WmpDeliverRefusal()
}

/**
 * Recognizes the deliver errors of WMP Core Section 5.1 (spec #29) in the
 * error response to a `wmp.message.deliver` REQUEST: the new error shape
 * from the responder, `-31005 {"unsupported": "messaging"}` for a session
 * that negotiated no `messaging`, apart from `-31008` for one that
 * negotiated it and has no recipient.
 */
object WmpDeliverErrors {

    /** The `unsupported` member a `-31005` answer names `messaging` by (Core Section 3.8.1). */
    const val UNSUPPORTED_MESSAGING = "messaging"

    /**
     * Classifies [error], the error of the response to a deliver request:
     * null when the response carries none (the message was accepted).
     */
    fun classify(error: JsonRpcError?): WmpDeliverRefusal? {
        if (error == null) return null
        if (error.code == WmpErrorCodes.CAPABILITY_NOT_SUPPORTED) {
            val unsupported = (error.data as? JsonObject)
                ?.get("unsupported")?.let { it as? JsonPrimitive }?.contentOrNull
            if (unsupported == UNSUPPORTED_MESSAGING) return WmpDeliverRefusal.MessagingNotSupported
        }
        if (error.code == WmpErrorCodes.PARTICIPANT_NOT_FOUND) return WmpDeliverRefusal.NoRecipient
        return WmpDeliverRefusal.Other(error.code, error.message)
    }
}
