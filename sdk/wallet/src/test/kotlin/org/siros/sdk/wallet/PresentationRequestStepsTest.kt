// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlinx.serialization.json.JsonObject
import org.siros.sdk.credentials.CircuitZkFunction
import org.siros.sdk.credentials.CircuitZkPlan
import org.siros.sdk.credentials.CredentialMatcher
import org.siros.sdk.credentials.StoredCredential

/** How many consent steps a request needs: a request that discloses no claims is one step, anything else is unchanged. */
class PresentationRequestStepsTest {
    private val cred = StoredCredential(id = 1L, format = "mso_mdoc", raw = "r", batchId = 1L, instanceId = 0)

    private fun result(queryId: String, format: String?, claims: List<List<String>>) =
        CredentialMatcher.MatchResult(queryId = queryId, format = format, candidates = listOf(cred), requestedClaims = claims)

    private fun request(
        vararg results: CredentialMatcher.MatchResult,
        satisfiableOptions: List<CredentialMatcher.SatisfiableOption> = emptyList(),
        credentialSets: List<CredentialMatcher.CredentialSetQuery>? = null,
    ) = PresentationRequest(
        verifierName = "v",
        matchResults = results.toList(),
        candidates = listOf(cred),
        satisfiableOptions = satisfiableOptions,
        credentialSets = credentialSets,
    )

    @Test
    fun anyRequestThatCanDiscloseDataKeepsAllItsSteps() {
        // A claim-listing query: preview + one selection per query + summary.
        val withClaims = request(result("q", "mso_mdoc", listOf(listOf("org.iso.18013.5.1", "family_name"))))
        assertFalse(withClaims.disclosesNoClaims)
        assertEquals(3, withClaims.consentStepCount)
        // A query without claims in another format may ask for the whole credential: NOT skipped.
        val wholeCredential = request(result("q", "dc+sd-jwt", emptyList()))
        assertFalse(wholeCredential.disclosesNoClaims)
        assertEquals(3, wholeCredential.consentStepCount)
        // An empty request is not "discloses nothing".
        assertFalse(request().disclosesNoClaims)
        assertEquals(2, request().consentStepCount)
    }


    private fun unmatched(queryId: String) =
        CredentialMatcher.MatchResult(queryId = queryId, format = "mso_mdoc", candidates = emptyList(), requestedClaims = listOf(listOf("ns", "given_name")))

    @Test
    fun aQueryTheWalletCouldNotMatchGetsNoStepAndNoCard() {
        // gdc: one dcql_query with five alternatives (mdl, photoid, pid_1_5, pid_1_8, pid_mdoc) asking for the same claims;
        // the wallet holds only pid_1_8. The stepper must not iterate the four others.
        val matched = result("pid_1_8", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val r = request(unmatched("mdl"), unmatched("photoid"), unmatched("pid_1_5"), matched, unmatched("pid_mdoc"))
        assertEquals(listOf("pid_1_8"), r.consentMatchResults.map { it.queryId })
        // preview + one claim step + summary
        assertEquals(3, r.consentStepCount)
        // five listed alternatives remain visible to the matcher's consumers
        assertEquals(5, r.matchResults.size)
    }

    @Test
    fun noMatchAtAllIsPreviewAndSummaryOnly() {
        assertEquals(2, request(unmatched("a"), unmatched("b")).consentStepCount)
    }

    // ── credential_sets alternatives: exclusiveChoiceGroups / activeConsentMatchResults ──
    //
    // Bug found live (gdc e2e, nym_auth): one required credential_sets entry, five
    // single-credential alternatives (mdl, photoid, pid_1_5, pid_1_8, pid_mdoc_id) -
    // "present exactly one, your choice". The wallet held credentials for three of
    // them (pid_1_8, pid_mdoc, pid_mdoc_id). consentMatchResults (above) already
    // drops the two the wallet could not match at all, but did nothing about the
    // three that DID match: the consent screen showed all three as independent,
    // freely-checkable claim-selection steps, so the user selected claims from all
    // three and sent them in one presentation - a union across alternatives the
    // verifier never asked for and declared mutually exclusive.

    private fun option(optionIndex: Int, vararg queryIds: String, credentialSetIndex: Int = 0) =
        CredentialMatcher.SatisfiableOption(credentialSetIndex = credentialSetIndex, optionIndex = optionIndex, queryIds = queryIds.toList())

    @Test
    fun exclusiveChoiceGroupsIsEmptyWithoutAmbiguity() {
        // No credential_sets at all - satisfiableOptions is never populated.
        assertTrue(request(result("q", "mso_mdoc", listOf(listOf("ns", "x")))).exclusiveChoiceGroups.isEmpty())

        // The gdc scenario where only ONE of the five alternatives matched at all
        // (the companion test above): nothing to choose between.
        val matched = result("pid_1_8", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val r = request(
            unmatched("mdl"), unmatched("photoid"), unmatched("pid_1_5"), matched, unmatched("pid_mdoc"),
            satisfiableOptions = listOf(option(3, "pid_1_8")),
        )
        assertTrue(r.exclusiveChoiceGroups.isEmpty())
    }

    @Test
    fun exclusiveChoiceGroupsFindsTheAmbiguousCredentialSet() {
        // The actual bug: three of the five alternatives are each individually satisfiable.
        val a = result("pid_1_8", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val b = result("pid_mdoc", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val c = result("pid_mdoc_id", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val r = request(
            unmatched("mdl"), unmatched("photoid"), a, b, c,
            satisfiableOptions = listOf(option(3, "pid_1_8"), option(4, "pid_mdoc"), option(5, "pid_mdoc_id")),
        )

        val groups = r.exclusiveChoiceGroups
        assertEquals(1, groups.size)
        assertEquals(0, groups[0].credentialSetIndex)
        assertEquals(setOf("pid_1_8", "pid_mdoc", "pid_mdoc_id"), groups[0].options.flatMap { it.queryIds }.toSet())
    }

    private fun credentialSet(vararg options: List<String>, required: Boolean = true) =
        CredentialMatcher.CredentialSetQuery(options = options.toList(), required = required)

    @Test
    fun activeConsentMatchResultsExcludesEveryAlternativeUntilOneIsChosen() {
        val a = result("pid_1_8", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val b = result("pid_mdoc", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val c = result("pid_mdoc_id", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val r = request(
            a, b, c,
            satisfiableOptions = listOf(option(3, "pid_1_8"), option(4, "pid_mdoc"), option(5, "pid_mdoc_id")),
            credentialSets = listOf(credentialSet(listOf("pid_1_8"), listOf("pid_mdoc"), listOf("pid_mdoc_id"))),
        )

        // Nothing chosen yet: the bug this closes is exactly "every alternative is
        // active at once" - the fix must make that none, not all three.
        assertTrue(r.activeConsentMatchResults(emptyMap()).isEmpty())

        // Choosing pid_mdoc yields exactly that one query - never a union with the
        // other two, whatever they individually matched.
        assertEquals(listOf("pid_mdoc"), r.activeConsentMatchResults(mapOf(0 to 4)).map { it.queryId })
        assertEquals(listOf("pid_1_8"), r.activeConsentMatchResults(mapOf(0 to 3)).map { it.queryId })
    }

    @Test
    fun activeConsentMatchResultsLeavesQueriesOutsideAnyAmbiguousSetAlone() {
        // An ambiguous set next to an ordinary, unconstrained query: the unrelated
        // query is part of every presentation regardless of the choice above.
        val a = result("pid_1_8", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val b = result("pid_mdoc", "mso_mdoc", listOf(listOf("ns", "given_name")))
        val unrelated = result("other", "dc+sd-jwt", listOf(listOf("x")))
        val r = request(
            a, b, unrelated,
            satisfiableOptions = listOf(option(0, "pid_1_8"), option(1, "pid_mdoc")),
            credentialSets = listOf(credentialSet(listOf("pid_1_8"), listOf("pid_mdoc"))),
        )

        assertEquals(setOf("other"), r.activeConsentMatchResults(emptyMap()).map { it.queryId }.toSet())
        assertEquals(setOf("pid_1_8", "other"), r.activeConsentMatchResults(mapOf(0 to 0)).map { it.queryId }.toSet())
    }

    // ── Regression tests for a Copilot review on #353: two multi-element-option edge cases ──
    // not hit by nym_auth's own single-element-option query, but real gaps in the general
    // mechanism the first version of activeConsentMatchResults (above) got wrong.

    @Test
    fun activeConsentMatchResultsKeepsASharedQueryAcrossMultiElementAlternatives() {
        // credential_sets options [[a,b],[a,c]]: "a" is a member of BOTH alternatives. The
        // earlier (buggy) implementation excluded every query id appearing in any NON-chosen
        // option - so choosing [a,b] still excluded "a" too, because "a" also appears in the
        // other, non-chosen option [a,c], leaving an incomplete presentation (just "b").
        val a = result("a", "mso_mdoc", listOf(listOf("ns", "x")))
        val b = result("b", "mso_mdoc", listOf(listOf("ns", "y")))
        val c = result("c", "mso_mdoc", listOf(listOf("ns", "z")))
        val r = request(
            a, b, c,
            satisfiableOptions = listOf(option(0, "a", "b"), option(1, "a", "c")),
            credentialSets = listOf(credentialSet(listOf("a", "b"), listOf("a", "c"))),
        )

        assertEquals(1, r.exclusiveChoiceGroups.size)
        // Choosing [a,b] (option 0): both a and b are active, "a" is NOT dropped.
        assertEquals(setOf("a", "b"), r.activeConsentMatchResults(mapOf(0 to 0)).map { it.queryId }.toSet())
        // Choosing [a,c] (option 1): both a and c are active, "b" plays no part.
        assertEquals(setOf("a", "c"), r.activeConsentMatchResults(mapOf(0 to 1)).map { it.queryId }.toSet())
    }

    @Test
    fun activeConsentMatchResultsNeverIncludesAQueryFromAnUnsatisfiableOption() {
        // credential_sets options [[a],[b,c]], but only "a" and "b" matched (not "c"): option
        // [b,c] can never be satisfied (findSatisfiableOptions requires every member to have a
        // candidate), so only [a] is satisfiable - not ambiguous, nothing to choose. The earlier
        // (buggy) implementation's early return (`if (groups.isEmpty()) return consentMatchResults`)
        // skipped filtering entirely whenever nothing in the WHOLE request was ambiguous, so "b" -
        // which does have its own candidate and so is in consentMatchResults - leaked straight
        // through even though its only credential_sets option is unsatisfiable.
        val a = result("a", "mso_mdoc", listOf(listOf("ns", "x")))
        val b = result("b", "mso_mdoc", listOf(listOf("ns", "y")))
        val r = request(
            a, b, unmatched("c"),
            satisfiableOptions = listOf(option(0, "a")),
            credentialSets = listOf(credentialSet(listOf("a"), listOf("b", "c"))),
        )

        assertTrue("only one option is satisfiable - nothing to choose", r.exclusiveChoiceGroups.isEmpty())
        assertEquals(listOf("a"), r.activeConsentMatchResults(emptyMap()).map { it.queryId })
    }

    // ── Regression test for a second Copilot review on #353's follow-up fix ──

    @Test
    fun exclusiveChoiceGroupsAndActiveConsentMatchResultsAgreeWhenAnOptionGoesStaleAfterSatisfiableOptionsWasComputed() {
        // [[a],[b]], both reported satisfiable when satisfiableOptions was computed, but "a" has
        // since lost its only candidate (e.g. a circuit_zk predicate check run AFTER matching -
        // see exclusiveChoiceGroups's doc comment). exclusiveChoiceGroups correctly drops "a" and
        // reports no ambiguity (nothing to choose: "b" is the only survivor) -
        // activeConsentMatchResults MUST agree: the earlier (buggy) implementation grouped the
        // RAW, pre-recheck satisfiableOptions directly, so it still saw two options for this set,
        // found no entry in chosenOptionIndex (nothing chose one, because exclusiveChoiceGroups
        // never asked the UI to), and so activated neither - silently excluding the surviving "b"
        // instead of activating it automatically.
        val b = result("b", "mso_mdoc", listOf(listOf("ns", "x")))
        val r = request(
            unmatched("a"), b,
            satisfiableOptions = listOf(option(0, "a"), option(1, "b")),
            credentialSets = listOf(credentialSet(listOf("a"), listOf("b"))),
        )

        assertTrue("only b survived - nothing to choose", r.exclusiveChoiceGroups.isEmpty())
        assertEquals(listOf("b"), r.activeConsentMatchResults(emptyMap()).map { it.queryId })
    }
}
