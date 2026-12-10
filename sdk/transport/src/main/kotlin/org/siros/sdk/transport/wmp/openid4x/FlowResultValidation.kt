// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.wmp.openid4x

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull

/**
 * A match flow's `wmp.flow.complete` result is not fit to travel (WMP OpenID4x
 * profile Sections 3.3.2 and 3.3.3, after spec #102 and spec #30): raised by
 * [MatchFlowResult.validate] on the first violation. The message names a
 * member or a rule, never a value — a refusal must not echo what it refused.
 */
class MatchResultException(message: String) :
    Exception("non-conforming match result: $message")

/**
 * The result of a `match` flow (WMP OpenID4x profile Section 3.3.2): the
 * closed set of THREE members — `satisfiable`, `satisfiable_query_ids` and
 * `code`, and nothing else. It holds no credential data: no claim value or
 * name, no disclosure, no credential identifier, `vct`, `doctype`, format,
 * issuer or free text can ride along (Section 3.3.3), so the orchestrator
 * learns whether the wallet can satisfy the query, for which of its own query
 * ids, and nothing else.
 *
 * The `selection_handle` of earlier drafts is gone (spec #102): a result that
 * carries it — well-formed or not — is refused as a member outside the closed
 * set.
 *
 * Mirrors go-wmp `openid4x.MatchResult` and wmp-js `validateMatchResult`
 * member for member.
 */
@Serializable
data class MatchFlowResult(
    /** `true` if the wallet can satisfy the query, including its `credential_sets`; REQUIRED. */
    val satisfiable: Boolean,
    /** The `id` values of the query's credential queries the wallet can satisfy; OPTIONAL, unique. */
    @SerialName("satisfiable_query_ids") val satisfiableQueryIds: List<String>? = null,
    /** `no_match`, `insufficient` or `error`: REQUIRED when [satisfiable] is false, absent when true. */
    val code: String? = null,
) {
    companion object {
        /** The whole set of members a match result may carry (profile Section 3.3.2). */
        private val CLOSED_SET = setOf("satisfiable", "satisfiable_query_ids", "code")

        /** The whole set of [code] values (profile Section 3.3.2). */
        val CODES = setOf("no_match", "insufficient", "error")

        /**
         * Validates the `result` of a `wmp.flow.complete` for a flow of type
         * `match` against the closed set of profile Section 3.3.2 and returns
         * it typed. The CALLER selects this check by the flow type it recorded
         * for the `flow_id` when the flow started, never by members of the
         * result (Section 3.3.3 and spec #30): a result that omits
         * `satisfiable` is refused like any other, and no other flow type's
         * result is judged by these rules.
         *
         * @param queryIds the `id` values of the verifier's DCQL query when
         *   known ([dcqlQueryIds] of the start's `dcql_query`); every
         *   [satisfiableQueryIds] element must then be one of them.
         * @throws MatchResultException on the first violation: a member
         *   outside the closed set (the removed `selection_handle`, a claim,
         *   a credential id, a `vct`, free text — anything), `satisfiable`
         *   missing or not a boolean, `code` present although `satisfiable`
         *   is true or absent when it is false or not one of [CODES],
         *   `satisfiable_query_ids` not an array of unique strings or holding
         *   an id that is not one of [queryIds]. Never echoes a value.
         */
        fun validate(result: JsonObject?, queryIds: Collection<String>? = null): MatchFlowResult {
            if (result == null) throw MatchResultException("match result is not an object")
            for (key in result.keys) {
                if (key !in CLOSED_SET) throw MatchResultException("match result carries a member outside the closed set")
            }
            val satisfiable = (result["satisfiable"] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull
                ?: throw MatchResultException("satisfiable is not a boolean")
            val code = result["code"]
            if (code != null) {
                if (code !is JsonPrimitive || code.isString.not() || code.contentOrNull !in CODES) {
                    throw MatchResultException("code is not one of no_match, insufficient, error")
                }
            }
            if (satisfiable && code != null) throw MatchResultException("code present although satisfiable is true")
            if (!satisfiable && code == null) throw MatchResultException("code absent although satisfiable is false")
            val idsElement = result["satisfiable_query_ids"]
            if (idsElement != null && idsElement !is JsonArray) {
                throw MatchResultException("satisfiable_query_ids is not an array of strings")
            }
            val ids = (idsElement as? JsonArray)?.map { element ->
                (element as? JsonPrimitive)?.takeIf { it !is JsonNull && it.isString }?.contentOrNull
                    ?: throw MatchResultException("satisfiable_query_ids is not an array of strings")
            }
            if (ids != null) {
                val seen = HashSet<String>()
                for (id in ids) {
                    if (!seen.add(id)) throw MatchResultException("satisfiable_query_ids repeats an element")
                    if (queryIds != null && id !in queryIds) {
                        throw MatchResultException("satisfiable_query_ids has an element that is not an id of the query")
                    }
                }
            }
            return MatchFlowResult(
                satisfiable = satisfiable,
                satisfiableQueryIds = ids,
                code = (code as? JsonPrimitive)?.contentOrNull,
            )
        }
    }
}

/**
 * The `id` of each credential query of a DCQL query: what a `match` flow's
 * start carries in its `dcql_query` (`{"credentials": [{"id": …}, …]}`), and
 * the one context a client needs to check every `satisfiable_query_ids`
 * element against (profile Section 3.3.2 — the orchestrator holds the query).
 * Entries without a string `id` are not credential queries and are skipped.
 */
fun dcqlQueryIds(query: JsonObject?): Set<String> {
    val credentials = (query?.get("credentials") as? JsonArray) ?: return emptySet()
    return credentials.mapNotNull { entry ->
        (entry as? JsonObject)?.get("id")?.let { id ->
            (id as? JsonPrimitive)?.takeIf { it !is JsonNull && it.isString }?.contentOrNull
        }
    }.toSet()
}
