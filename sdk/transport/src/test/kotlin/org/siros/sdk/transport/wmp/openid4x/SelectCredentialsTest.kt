// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.wmp.openid4x

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The `select_credentials` closed set (WMP OpenID4x profile Section 3.2.3.1,
 * after spec #102): `consent` and `selections` of `{query_id}` — and nothing
 * else. Mirrors wmp-js `consent.test.ts` case for case, including the
 * `selection_handle` the spec removed, refused in every form it was ever
 * sent in (the `flow-select-credentials-refused-selection-handle` vector).
 */
class SelectCredentialsTest {

    // The selection_handle of earlier drafts, the member spec #102 removed from
    // the protocol: it is an unknown member of the closed set now, whatever form
    // it was ever sent in.
    private val removedHandle = "Zm9yLXRoZS13YWxsZXQtb25seQ"

    private fun sel(extra: Map<String, kotlinx.serialization.json.JsonElement> = emptyMap()): JsonObject =
        buildJsonObject {
            put("query_id", "pid")
            extra.forEach { (k, v) -> put(k, v) }
        }

    private fun obj(json: String): JsonObject? =
        Json.parseToJsonElement(json).let { it as? JsonObject }

    private fun ok(params: String, ctx: SelectCredentials.Context = SelectCredentials.Context()) =
        SelectCredentials.validate(obj(params), ctx)

    private fun bad(params: String, ctx: SelectCredentials.Context = SelectCredentials.Context(), name: String = params) {
        try {
            SelectCredentials.validate(obj(params), ctx)
            fail("$name: expected a refusal")
        } catch (expected: SelectCredentialsException) {
            // The message names a member or rule, never a value from the params.
            assertFalse("the refusal echoes a value", expected.message!!.contains("SECRET"))
        }
    }

    @Test
    fun acceptsConsentWithSelectionsAndADecline() {
        assertEquals(
            SelectCredentials.Decision(consent = true, selections = listOf(SelectCredentials.Selection("pid"))),
            ok("""{"consent": true, "selections": [{"query_id": "pid"}]}"""),
        )
        assertEquals(
            SelectCredentials.Decision(
                consent = true,
                selections = listOf(SelectCredentials.Selection("pid"), SelectCredentials.Selection("mdl")),
            ),
            ok("""{"consent": true, "selections": [{"query_id": "pid"}, {"query_id": "mdl"}]}"""),
        )
        assertEquals(SelectCredentials.Decision(consent = false), ok("""{"consent": false}"""))
        assertEquals(SelectCredentials.Decision(consent = false), ok("""{"consent": false, "selections": []}"""))
    }

    @Test
    fun isAClosedSet_noCredentialIdClaimsVctFormatOrFreeText() {
        for (extra in listOf(
            """"credential_id": "c"""",
            """"disclosed_claims": ["a"]""",
            """"vct": "x"""",
            """"format": "dc+sd-jwt"""",
            """"claims": {"a": "b"}""",
            """"label": "free"""",
            """"x": 1""",
        )) {
            bad("""{"consent": true, "selections": [{"query_id": "pid", $extra}]}""")
        }
        bad("""{"consent": true, "selections": [{"query_id": "pid"}], "credentials": []}""")
        bad("""{"consent": true, "selections": [{"credential_id": "c", "disclosed_claims": ["a"]}]}""") // the old shape
        bad("""{"consent": false, "note": "x"}""")
    }

    @Test
    fun refusesTheSelectionHandleSpec102RemovedInEveryFormItWasEverSentIn() {
        // A well-formed one, a malformed one, one alone, one not a string, one
        // null: all are members outside the {query_id} closed set (profile 3.2.3.1).
        bad("""{"consent": true, "selections": [{"query_id": "pid", "selection_handle": "$removedHandle"}]}""")
        bad("""{"consent": true, "selections": [{"query_id": "pid", "selection_handle": "short"}]}""")
        bad("""{"consent": true, "selections": [{"query_id": "pid", "selection_handle": 7}]}""")
        bad("""{"consent": true, "selections": [{"query_id": "pid", "selection_handle": null}]}""")
        bad("""{"consent": true, "selections": [{"selection_handle": "$removedHandle"}]}""")
    }

    @Test
    fun appliesTheShapeRules() {
        bad("""{"selections": [{"query_id": "pid"}]}""")
        bad("""{"consent": "true", "selections": [{"query_id": "pid"}]}""")
        bad("""{"consent": true}""")
        bad("""{"consent": true, "selections": []}""")
        bad("""{"consent": true, "selections": "x"}""")
        bad("""{"consent": false, "selections": [{"query_id": "pid"}]}""")
        bad("""{"consent": true, "selections": [{}]}""")
        bad("""{"consent": true, "selections": [null]}""")
        bad("""null""")
        bad("""[]""")
        bad("""{"consent": true, "selections": "x"}""")
    }

    @Test
    fun checksTheQueryIdForm() {
        // No ASCII or Unicode whitespace, no controls, no zero-width or BOM characters;
        // 1 to 256 code points (the schema pattern's form, member for member with wmp-js).
        // The control characters are JSON-escaped: a raw newline would make the
        // JSON itself malformed before the query id was ever judged.
        val forbidden = listOf(
            "my pid!", "a".repeat(257), "", " pid", "a b",
            "a\u00a0b", // no-break space
            "a\u1680b", // ogham space mark
            "a\u2000b", // en quad
            "a\u200bb", // zero-width space
            "a\u2028b", // line separator
            "a\u3000b", // ideographic space
            "a\ufeffb", // byte-order mark
        )
        for (q in forbidden) {
            bad("""{"consent": true, "selections": [{"query_id": "$q"}]}""", name = "query_id " + q.map { it.code })
        }
        bad("""{"consent": true, "selections": [{"query_id": "pid\n"}]}""")
        bad("""{"consent": true, "selections": [{"query_id": "pid\r"}]}""")
        bad("""{"consent": true, "selections": [{"query_id": "pid\t"}]}""")
        // Not strings at all: a number and a null are never query ids.
        bad("""{"consent": true, "selections": [{"query_id": 5}]}""")
        bad("""{"consent": true, "selections": [{"query_id": null}]}""")
        ok("""{"consent": true, "selections": [{"query_id": "id_card.1:\u00e5"}]}""")
        ok("""{"consent": true, "selections": [{"query_id": "${"a".repeat(256)}"}]}""")
        // 256 code points, 512 UTF-16 units: the bound is code points.
        ok("""{"consent": true, "selections": [{"query_id": "${"😀".repeat(256)}"}]}""")
        bad("""{"consent": true, "selections": [{"query_id": "${"😀".repeat(257)}"}]}""")
    }

    @Test
    fun requiresDistinctQueryIds() {
        bad("""{"consent": true, "selections": [{"query_id": "pid"}, {"query_id": "pid"}]}""")
    }

    @Test
    fun checksTheRequestsQueryIdsWhenGiven() {
        val ctx = SelectCredentials.Context(queryIds = listOf("pid", "mdl"))
        ok("""{"consent": true, "selections": [{"query_id": "pid"}]}""", ctx)
        bad("""{"consent": true, "selections": [{"query_id": "other"}]}""", SelectCredentials.Context(queryIds = listOf("pid")))
    }

    @Test
    fun neverEchoesAValueInTheError() {
        try {
            SelectCredentials.validate(
                obj("""{"consent": true, "selections": [{"query_id": "pid", "credential_id": "SECRET-CRED", "vct": "SECRET-VCT"}]}"""),
            )
            fail("expected a refusal")
        } catch (e: SelectCredentialsException) {
            assertFalse(e.message!!.contains("SECRET"))
        }
    }

    @Test
    fun buildsTheClosedShape_oneQueryIdPerConsentedQuery() {
        assertEquals(
            """{"consent":true,"selections":[{"query_id":"pid"},{"query_id":"mdl"}]}""",
            SelectCredentials.build(consent = true, queryIds = listOf("pid", "mdl")).toString(),
        )
        assertEquals("""{"consent":false}""", SelectCredentials.build(consent = false).toString())
        try {
            SelectCredentials.build(consent = true, queryIds = emptyList())
            fail("an empty consent must be refused")
        } catch (expected: SelectCredentialsException) {
        }
        try {
            SelectCredentials.build(consent = true, queryIds = listOf("nope"), ctx = SelectCredentials.Context(queryIds = listOf("pid")))
            fail("a query id the request does not have must be refused")
        } catch (expected: SelectCredentialsException) {
        }
    }

    @Test
    fun isQueryId() {
        assertTrue(SelectCredentials.isQueryId(obj("""{"q": "pid"}""")!!["q"]))
        assertFalse(SelectCredentials.isQueryId(obj("""{"q": "p id"}""")!!["q"]))
        assertFalse(SelectCredentials.isQueryId(buildJsonObject { put("q", 5) }["q"]))
        assertFalse(SelectCredentials.isQueryId(null))
    }
}
