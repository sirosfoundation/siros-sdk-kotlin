// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.wmp.openid4x

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The `match` flow result's closed set (WMP OpenID4x profile Sections 3.3.2
 * and 3.3.3): THREE members — `satisfiable`, `satisfiable_query_ids`,
 * `code` — and nothing else. Mirrors go-wmp `match_test.go` and wmp-js
 * `completion.test.ts` case for case, including the `selection_handle` spec
 * #102 removed, refused in every form it was ever sent in, and the
 * flow-type-keyed selection itself (spec #30: a result that omits
 * `satisfiable` is refused like any other — never judged by its members).
 */
class FlowResultValidationTest {

    // The handle of earlier drafts (22 base64url characters, the form the
    // removed member was sent in).
    private val removedHandle = "Zm9yLXRoZS13YWxsZXQtb25seQ"

    private fun result(json: String): JsonObject =
        Json.parseToJsonElement(json) as JsonObject

    private fun ok(json: String, queryIds: Collection<String>? = null): MatchFlowResult =
        MatchFlowResult.validate(result(json), queryIds)

    private fun bad(json: String, queryIds: Collection<String>? = null, name: String = json) {
        try {
            MatchFlowResult.validate(result(json), queryIds)
            fail("$name: expected a refusal")
        } catch (expected: MatchResultException) {
            // The message names a member or rule, never a value from the result.
            assertTrue("the refusal echoes a value", !expected.message!!.contains("SECRET"))
        }
    }

    @Test
    fun acceptsTheThreeMembers() {
        assertEquals(
            MatchFlowResult(satisfiable = true, satisfiableQueryIds = listOf("pid")),
            ok("""{"satisfiable": true, "satisfiable_query_ids": ["pid"]}""", queryIds = listOf("pid")),
        )
        assertEquals(
            MatchFlowResult(satisfiable = false, satisfiableQueryIds = listOf("pid"), code = "insufficient"),
            ok("""{"satisfiable": false, "code": "insufficient", "satisfiable_query_ids": ["pid"]}"""),
        )
        assertEquals(MatchFlowResult(satisfiable = true), ok("""{"satisfiable": true}"""))
    }

    @Test
    fun refusesTheSelectionHandleSpec102RemovedInEveryFormItWasEverSentIn() {
        // A closed set of three members (profile 3.3.2 after spec #102): the
        // handle of earlier drafts is an unknown member now, well-formed or not.
        bad("""{"satisfiable": true, "selection_handle": "$removedHandle"}""")
        bad("""{"satisfiable": true, "selection_handle": "AAAAAAAAAAAAAAAAAAAAAA"}""")
        bad("""{"satisfiable": true, "selection_handle": 5}""")
        bad("""{"satisfiable": true, "selection_handle": null}""")
    }

    @Test
    fun refusesEverythingElse() {
        // The shape rules (go-wmp match_test.go's table, member for member).
        bad("""{"satisfiable": "true"}""")
        bad("""{"satisfiable": 1}""")
        bad("""{"satisfiable": null}""")
        bad("""{}""") // satisfiable is required: the closed set is never judged by its members (spec #30)
        bad("""{"satisfiable_query_ids": ["pid"]}""")
        bad("""{"satisfiable": true, "satisfiable_query_ids": "pid"}""")
        bad("""{"satisfiable": true, "satisfiable_query_ids": [1]}""")
        bad("""{"satisfiable": true, "satisfiable_query_ids": [null]}""")
        bad("""{"satisfiable": true, "satisfiable_query_ids": ["pid", "pid"]}""")
        bad("""{"satisfiable": true, "satisfiable_query_ids": ["other"]}""", queryIds = listOf("pid"))
        bad("""{"satisfiable": false}""")
        // go-wmp's "insufficient" case: a partial match is a VALID answer.
        ok("""{"satisfiable": false, "code": "no_match", "satisfiable_query_ids": ["pid"]}""", queryIds = listOf("pid"))
        bad("""{"satisfiable": false, "code": "made_up"}""")
        bad("""{"satisfiable": false, "code": 5}""")
        bad("""{"satisfiable": true, "code": "no_match"}""")
        // The three codes are all legal for an unsatisfiable answer (go-wmp's table).
        ok("""{"satisfiable": false, "code": "error"}""")
        ok("""{"satisfiable": false, "code": "insufficient"}""")
    }

    @Test
    fun theSatisfiableQueryIdsAreCheckedAgainstTheQueryWhenKnown() {
        val ids = listOf("pid", "mdl")
        assertEquals(
            MatchFlowResult(satisfiable = true, satisfiableQueryIds = listOf("pid", "mdl")),
            ok("""{"satisfiable": true, "satisfiable_query_ids": ["pid", "mdl"]}""", queryIds = ids),
        )
        bad("""{"satisfiable": true, "satisfiable_query_ids": ["pid", "other"]}""", queryIds = ids)
        // Without the query's ids, the form is all that is checked (the caller
        // that holds the query checks membership - profile 3.3.2).
        ok("""{"satisfiable": true, "satisfiable_query_ids": ["other"]}""")
    }

    @Test
    fun noCredentialDataRidesAlong() {
        // The vectors' smuggles (profile 3.3.3): claim values, claim names,
        // disclosures, credential bodies, ids, formats, issuers and free text
        // are all members outside the closed set.
        for (json in listOf(
            """{"satisfiable": true, "satisfiable_query_ids": ["pid"], "SECRET": "given_name=Alice"}""",
            """{"satisfiable": true, "claim_names": ["given_name"]}""",
            """{"satisfiable": true, "disclosures": ["SECRET-DISCLOSURE"]}""",
            """{"satisfiable": true, "credential": "SECRET-CREDENTIAL"}""",
            """{"satisfiable": true, "matches": [{"credential_id": "7", "vct": "urn:pid", "format": "dc+sd-jwt"}]}""",
            """{"satisfiable": true, "credential_id": "7"}""",
            """{"satisfiable": true, "vct": "urn:eudi:pid:1"}""",
            """{"satisfiable": true, "format": "dc+sd-jwt"}""",
            """{"satisfiable": true, "issuer": "did:web:issuer.example.com"}""",
            """{"satisfiable": true, "reason": "the wallet matched 3 credentials"}""",
            """{"satisfiable": true, "x_extension": 1}""",
        )) {
            bad(json)
        }
    }

    @Test
    fun aMissingResultIsRefused() {
        // A match completion without a result is refused too (the flow type the
        // caller recorded selects this check, so there is no result it accepts).
        try {
            MatchFlowResult.validate(null)
            fail("expected a refusal")
        } catch (expected: MatchResultException) {
        }
    }

    @Test
    fun dcqlQueryIdsReadsTheCredentialQueries() {
        assertEquals(
            setOf("pid", "mdl"),
            dcqlQueryIds(result("""{"credentials": [{"id": "pid"}, {"id": "mdl"}, {"no": "id"}, "x"]}""")),
        )
        assertEquals(emptySet<String>(), dcqlQueryIds(result("""{"credentials": "not-an-array"}""")))
        assertEquals(emptySet<String>(), dcqlQueryIds(null))
        assertEquals(emptySet<String>(), dcqlQueryIds(result("""{}""")))
    }
}
