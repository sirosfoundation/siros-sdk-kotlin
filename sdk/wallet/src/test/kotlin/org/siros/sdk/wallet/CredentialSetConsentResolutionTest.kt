// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.siros.sdk.credentials.CredentialMatcher
import org.siros.sdk.credentials.StoredCredential

/**
 * Regression tests for a Copilot review on #353 (the credential_sets exclusivity fix):
 * downstream of [PresentationRequest.activeConsentMatchResults], the SirosWallet.kt handlers that
 * actually build the consent payload / zkp_req proof selection only receive bare credential ids
 * (`onCredentialSelectionRequired: List<Long>`), never which DCQL query each one was chosen to
 * answer - so they used to re-derive it with a naive "first query in list order that lists this
 * id as a candidate" scan, which can attribute the WRONG alternative's claims (or circuit_zk plan)
 * to a selected credential, or wrongly refuse a perfectly valid choice. These three functions
 * replace that scan.
 */
class CredentialSetConsentResolutionTest {
    private fun cred(id: Long) = StoredCredential(id = id, format = "mso_mdoc", raw = "r-$id", batchId = id, instanceId = 0)

    private fun result(queryId: String, claims: List<List<String>>, vararg candidateIds: Long) =
        CredentialMatcher.MatchResult(queryId = queryId, format = "mso_mdoc", candidates = candidateIds.map { cred(it) }, requestedClaims = claims)

    private fun option(optionIndex: Int, vararg queryIds: String, credentialSetIndex: Int = 0) =
        CredentialMatcher.SatisfiableOption(credentialSetIndex = credentialSetIndex, optionIndex = optionIndex, queryIds = queryIds.toList())

    private fun credentialSet(vararg options: List<String>, required: Boolean = true) =
        CredentialMatcher.CredentialSetQuery(options = options.toList(), required = required)

    // ── credentialSetChoiceIsValid ──
    // allQueryIds defaults to resolvedQueryIds in most of these - the tests that care about the
    // DIFFERENCE between the two (an unconstrained query the selection never answered at all) are
    // their own, separate cases below.

    @Test
    fun noCredentialSetsValidatesOnlyWhenEveryQueryIsAnswered() {
        assertTrue(credentialSetChoiceIsValid(null, emptyList(), emptySet(), emptySet()))
        assertTrue(credentialSetChoiceIsValid(emptyList(), emptyList(), setOf("whatever"), setOf("whatever")))
    }

    @Test
    fun exactlyOneWholeOptionIsValid() {
        val sets = listOf(credentialSet(listOf("a"), listOf("b")))
        val options = listOf(option(0, "a"), option(1, "b"))
        assertTrue(credentialSetChoiceIsValid(sets, options, setOf("a"), setOf("a")))
        assertTrue(credentialSetChoiceIsValid(sets, options, setOf("b"), setOf("b")))
    }

    @Test
    fun aPartialMultiElementOptionIsInvalid() {
        // [[a,b]]: answering only "a" is not "the option [a,b]" - a multi-credential
        // alternative must be answered whole or not at all.
        val sets = listOf(credentialSet(listOf("a", "b")))
        val options = listOf(option(0, "a", "b"))
        assertTrue(credentialSetChoiceIsValid(sets, options, setOf("a", "b"), setOf("a", "b")))
        assertTrue("a partial answer must be refused", !credentialSetChoiceIsValid(sets, options, setOf("a", "b"), setOf("a")))
    }

    @Test
    fun answeringMoreThanOneOptionAtOnceIsInvalid() {
        // The union-across-alternatives bug this whole mechanism exists to close, re-checked
        // server-side: [[a],[b]], answering BOTH a and b at once is never a single valid choice.
        val sets = listOf(credentialSet(listOf("a"), listOf("b")))
        val options = listOf(option(0, "a"), option(1, "b"))
        assertTrue(!credentialSetChoiceIsValid(sets, options, setOf("a", "b"), setOf("a", "b")))
    }

    @Test
    fun aRequiredSetWithNothingAnsweredIsInvalid_optionalIsFine() {
        val required = listOf(credentialSet(listOf("a"), listOf("b"), required = true))
        assertTrue(!credentialSetChoiceIsValid(required, emptyList(), setOf("a", "b"), emptySet()))
        val optional = listOf(credentialSet(listOf("a"), listOf("b"), required = false))
        assertTrue(credentialSetChoiceIsValid(optional, emptyList(), setOf("a", "b"), emptySet()))
    }

    @Test
    fun anUnconstrainedQueryMissingFromTheSelectionFailsClosed() {
        // A fresh Copilot review, round 5, finding 1: without credential_sets (or a query simply
        // outside any of its entries), every query is mandatory - exactly as it always was before
        // this mechanism existed. "a" matched credential 1, "b" matched credential 2; answering
        // only "a" must be refused, not silently accepted as if "b" was never asked for.
        assertTrue(!credentialSetChoiceIsValid(null, emptyList(), setOf("a", "b"), setOf("a")))
        assertTrue(credentialSetChoiceIsValid(null, emptyList(), setOf("a", "b"), setOf("a", "b")))
    }

    @Test
    fun anUnconstrainedQueryIsRequiredEvenAlongsideAnUnrelatedCredentialSet() {
        // "c" is outside the one credential_sets entry entirely (not a member of ANY of its
        // options) - it stays mandatory regardless of how that entry resolves.
        val sets = listOf(credentialSet(listOf("a"), listOf("b")))
        val options = listOf(option(0, "a"), option(1, "b"))
        assertTrue(!credentialSetChoiceIsValid(sets, options, setOf("a", "c"), setOf("a")))
        assertTrue(credentialSetChoiceIsValid(sets, options, setOf("a", "c"), setOf("a", "c")))
    }

    @Test
    fun aQueryIdSharedByTwoIndependentCredentialSetsDoesNotLeakBetweenThem() {
        // A fresh Copilot review, round 5, finding 2 (a multi-set interaction nym_auth's own single
        // credential_sets entry never exercises): set 0 is [[a],[b,c]], set 1 is a separate,
        // independent [[b]] - "b" is a nominal member of BOTH. Credentials match "a" and "b" but
        // not "c": set 0's only satisfiable option is "a" alone, set 1's only option is "b". The
        // first version of this check computed, per set, "resolvedQueryIds ∩ this set's own member
        // ids" - for set 0 that intersection is {a,b} (b leaking in because it's ALSO a member of
        // set 0's own, unsatisfied [b,c] option), which matches NEITHER of set 0's options even
        // though "a" alone is the exactly-right answer. Checking "does exactly one of THIS set's
        // options have every one of ITS OWN query ids present" instead tolerates "b" being present
        // for set 1's unrelated reasons without it disqualifying set 0's real, correct answer "a".
        val sets = listOf(
            credentialSet(listOf("a"), listOf("b", "c")),
            credentialSet(listOf("b")),
        )
        val options = listOf(
            option(0, "a", credentialSetIndex = 0),
            // option 1 ([b,c]) of set 0 is not satisfiable (no candidate for "c") - never reported.
            option(0, "b", credentialSetIndex = 1),
        )
        assertTrue(credentialSetChoiceIsValid(sets, options, setOf("a", "b"), setOf("a", "b")))
    }

    @Test
    fun aQueryIdSharedByTwoIndependentCredentialSetsStillCatchesAGenuineUnionWithinOneOfThem() {
        // Same shared-id shape as above, but this time set 0's OWN two alternatives are both fully
        // present at once ("a" AND "b"+"c") - a real union-of-alternatives for set 0, which must
        // still be refused: tolerating the cross-set overlap above must never widen into tolerating
        // an actual union bug within a single set.
        val sets = listOf(
            credentialSet(listOf("a"), listOf("b", "c")),
            credentialSet(listOf("b")),
        )
        val options = listOf(
            option(0, "a", credentialSetIndex = 0),
            option(1, "b", "c", credentialSetIndex = 0),
            option(0, "b", credentialSetIndex = 1),
        )
        assertTrue(!credentialSetChoiceIsValid(sets, options, setOf("a", "b", "c"), setOf("a", "b", "c")))
    }

    // ── resolveActiveQueryPerCredential ──

    @Test
    fun distinctCredentialsResolveTrivially() {
        val qa = result("a", listOf(listOf("ns", "x")), 1L)
        val qb = result("b", listOf(listOf("ns", "y")), 2L)
        val resolved = resolveActiveQueryPerCredential(listOf(qa, qb), listOf(1L, 2L))
        assertEquals(mapOf(1L to qa, 2L to qb), resolved)
    }

    @Test
    fun oneCredentialAnsweringTwoEquivalentQueriesResolvesToEither() {
        // Same claims requested by both - a physical credential legitimately disclosed under two
        // query ids at once (or proving two circuit_zk functions off one credential).
        val qa = result("a", listOf(listOf("ns", "x")), 9L)
        val qb = result("b", listOf(listOf("ns", "x")), 9L)
        val resolved = resolveActiveQueryPerCredential(listOf(qa, qb), listOf(9L))
        assertEquals(mapOf(9L to qa), resolved) // "first" of the equivalent answers - either is correct
    }

    @Test
    fun oneCredentialAnsweringTwoQueriesWithDifferentClaimsFailsClosed() {
        // Copilot #353, finding 1: the SAME stored credential is a candidate of two active
        // (both genuinely chosen) queries that ask for DIFFERENT claims. Nothing here knows which
        // claim set the consent screen actually showed for this credential - must refuse, never
        // silently pick one (the old `matchResults.firstOrNull{...}` scan would have picked
        // whichever query happened to come first in list order).
        val qa = result("a", listOf(listOf("ns", "given_name")), 9L)
        val qb = result("b", listOf(listOf("ns", "birth_date")), 9L)
        assertNull(resolveActiveQueryPerCredential(listOf(qa, qb), listOf(9L)))
    }

    @Test
    fun aSelectedIdNoActiveQueryClaimsFailsClosed() {
        val qa = result("a", listOf(listOf("ns", "x")), 1L)
        assertNull(resolveActiveQueryPerCredential(listOf(qa), listOf(404L)))
    }

}
