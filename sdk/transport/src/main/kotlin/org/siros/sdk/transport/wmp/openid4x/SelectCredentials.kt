// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.wmp.openid4x

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/**
 * The `select_credentials` action params are not fit to travel (WMP OpenID4x
 * profile Section 3.2.3.1, schema/methods/select-credentials-params.json,
 * after spec #102): raised by [validateSelectCredentialsParams] and
 * [buildSelectCredentials] on the first violation. The message names a member
 * or a rule, never a value — a refusal must not echo what it refused.
 */
class SelectCredentialsException(message: String) :
    Exception("non-conforming select_credentials params: $message")

/**
 * The `select_credentials` consent action (WMP OpenID4x profile Section
 * 3.2.3.1), the wallet's answer naming which of the verifier's own query ids
 * the user consented to answer.
 *
 * The params are a closed set: `consent` and `selections` of `{query_id}` —
 * one element per consented query and NOTHING else (the schema's
 * `additionalProperties: false`). Nothing that identifies a credential, a
 * claim or the user can ride along, so the orchestrator learns only that the
 * user consented and for which of the verifier's own query ids. Unknown
 * members are REFUSED here, unlike elsewhere in WMP (Core Section 9.5):
 * ignoring a member would still have received it. That includes the
 * `selection_handle` of earlier drafts — spec #102 removed it (the wallet
 * keys its record of the user's selection on the `oid4vp` flow's `flow_id`,
 * so a selection carries no handle of its own), so a stray one is an unknown
 * member of the closed set, refused whatever form it arrives in (the
 * `flow-select-credentials-refused-selection-handle` vector).
 *
 * Mirrors wmp-js `consent.ts` and go-wmp `select_credentials.go` member for
 * member.
 */
object SelectCredentials {

    /** The action's name on the wire (profile Section 3.2.3.1: `select_credentials`, never `consent`). */
    const val ACTION = "select_credentials"

    /** One consented credential query: the verifier's own `query_id`, and nothing else. */
    data class Selection(val queryId: String) {
        /** The wire form: `{query_id}` and nothing else. */
        fun toJson(): JsonObject = buildJsonObject { put("query_id", queryId) }
    }

    /** A validated action: the user's decision, and (when they consented) one [Selection] per consented query. */
    data class Decision(val consent: Boolean, val selections: List<Selection> = emptyList())

    /**
     * The ids of the verifier's credential queries this wallet was asked to
     * answer (a DCQL query's `credentials[].id`, or a Presentation Exchange
     * request's `input_descriptors[].id`). When known, every selection's
     * [queryId][Selection.queryId] must be one; a verifier's own ids are the
     * one thing the orchestrator, which holds the request, checks better than
     * the form alone.
     */
    data class Context(val queryIds: Collection<String>? = null)

    /**
     * True for a well-formed `query_id` (profile Section 3.2.3.1 form: 1 to 256
     * CODE POINTS — not UTF-16 units — no ASCII or Unicode whitespace, no C0
     * or C1 controls, no zero-width or byte-order-mark characters — the form
     * of the schema's pattern). [value] may be anything: a non-string is
     * never a query id.
     */
    fun isQueryId(value: Any?): Boolean {
        val p = (value as? JsonPrimitive)?.takeIf { it !is JsonNull && it.isString } ?: return false
        var n = 0
        var i = 0
        val text = p.content
        while (i < text.length) {
            val cp = text.codePointAt(i)
            // The forbidden ranges of the schema pattern, member for member with wmp-js's consent.ts.
            if (cp in 0x0000..0x0020 || cp in 0x007f..0x00a0 || cp == 0x1680 ||
                cp in 0x2000..0x200b || cp in 0x2028..0x202f || cp in 0x205f..0x2060 ||
                cp == 0x3000 || cp == 0xfeff
            ) {
                return false
            }
            i += Character.charCount(cp)
            n++
        }
        return n in 1..256
    }

    /**
     * Checks the `params` of a `select_credentials` action against the closed
     * set of profile Section 3.2.3.1 and returns them as a [Decision].
     *
     * @throws SelectCredentialsException on the first violation: a member
     *   outside the closed set (a selection is `{query_id}` and nothing
     *   else — a `selection_handle`, a `credential_id`, `disclosed_claims`,
     *   a `vct`, a `format` or any other name included), a wrong type, a
     *   malformed `query_id`, a `query_id` that is repeated (or not one of
     *   [ctx]'s query ids), selections present when consent is false, or
     *   absent/empty when it is true. Never echoes a value.
     */
    fun validate(params: JsonObject?, ctx: Context = Context()): Decision {
        if (params == null) throw SelectCredentialsException("params is not an object")
        for (key in params.keys) {
            if (key != "consent" && key != "selections") {
                throw SelectCredentialsException("params carries a member outside the closed set")
            }
        }
        val consent = (params["consent"] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull
            ?: throw SelectCredentialsException("consent is not a boolean")
        val sel = params["selections"]
        if (sel != null && sel !is JsonArray) throw SelectCredentialsException("selections is not an array")
        val selections = (sel as? JsonArray)
        if (!consent) {
            if (!selections.isNullOrEmpty()) {
                throw SelectCredentialsException("selections present although consent is false")
            }
            return Decision(consent = false)
        }
        if (selections == null || selections.isEmpty()) {
            throw SelectCredentialsException("selections absent or empty although consent is true")
        }
        val seen = HashSet<String>()
        val out = ArrayList<Selection>(selections.size)
        for ((i, element) in selections.withIndex()) {
            val s = element as? JsonObject ?: throw SelectCredentialsException("selections[$i] is not an object")
            for (key in s.keys) {
                if (key != "query_id") {
                    throw SelectCredentialsException("selections[$i] carries a member outside the closed set")
                }
            }
            if (!isQueryId(s["query_id"])) {
                throw SelectCredentialsException("selections[$i].query_id is missing or malformed")
            }
            val queryId = s["query_id"]!!.jsonPrimitive.content
            if (!seen.add(queryId)) throw SelectCredentialsException("query_id repeated")
            if (ctx.queryIds != null && queryId !in ctx.queryIds!!) {
                throw SelectCredentialsException("selections[$i].query_id is not an id of the request")
            }
            out += Selection(queryId)
        }
        return Decision(consent = true, selections = out)
    }

    /**
     * Builds the `params` of a `select_credentials` action after validating
     * them (profile Section 3.2.3.1): the user declined (`consent: false`) or
     * consents to [queryIds] — one `{query_id}` per consented query and
     * nothing else. The wallet keys its record of this decision on the
     * `oid4vp` flow id; the `sign_presentation` that follows names that flow
     * in `parent_flow_id` and carries no selection of its own (profile
     * Section 3.2.5 after spec #102).
     *
     * @throws SelectCredentialsException as [validate]'s: an empty consent
     *   (the schema requires at least one selection when consent is true) or
     *   a query id that is not one of [ctx]'s.
     */
    fun build(consent: Boolean, queryIds: List<String> = emptyList(), ctx: Context = Context()): JsonObject {
        val params = if (consent) {
            buildJsonObject {
                put("consent", true)
                put("selections", buildJsonArray { queryIds.forEach { add(Selection(it).toJson()) } })
            }
        } else {
            buildJsonObject { put("consent", false) }
        }
        validate(params, ctx)
        return params
    }
}
