package org.siros.sdk.sample

import org.junit.Assert.assertEquals
import org.junit.Test
import org.siros.sdk.credentials.CredentialMatcher
import org.siros.sdk.credentials.StoredCredential
import org.siros.sdk.wallet.PresentationRequest

class PresentationConsentSelectionTest {
    @Test
    fun `deselected claim is absent from the final consent answer`() {
        val givenName = listOf("given_name")
        val birthDate = listOf("birth_date")
        val credential = StoredCredential(id = 7L, format = "dc+sd-jwt", raw = "raw", batchId = 1L, instanceId = 0)
        val result = CredentialMatcher.MatchResult(
            queryId = "pid",
            format = "dc+sd-jwt",
            candidates = listOf(credential),
            requestedClaims = listOf(givenName, birthDate),
        )
        val selections = mapOf(
            claimSelectionKey("pid", givenName) to true,
            claimSelectionKey("pid", birthDate) to false,
        )

        val answer = finalConsentSelections(listOf(result), listOf(result to listOf(credential)), selections).single()

        assertEquals(7L, answer.credentialId)
        assertEquals("pid", answer.queryId)
        assertEquals(setOf(givenName), answer.claimPaths)
    }

    @Test
    fun `independently required query stays in overview instead of only an unselected option`() {
        val credential = StoredCredential(id = 7L, format = "dc+sd-jwt", raw = "raw", batchId = 1L, instanceId = 0)
        fun result(queryId: String) = CredentialMatcher.MatchResult(
            queryId = queryId,
            format = "dc+sd-jwt",
            candidates = listOf(credential),
            requestedClaims = emptyList(),
        )
        fun option(set: Int, index: Int, vararg queryIds: String) = CredentialMatcher.SatisfiableOption(
            credentialSetIndex = set,
            optionIndex = index,
            queryIds = queryIds.toList(),
        )
        val request = PresentationRequest(
            verifierName = "verifier",
            matchResults = listOf(result("a"), result("b"), result("c")),
            candidates = listOf(credential),
            credentialSets = listOf(
                CredentialMatcher.CredentialSetQuery(options = listOf(listOf("a", "b"), listOf("c"))),
                CredentialMatcher.CredentialSetQuery(options = listOf(listOf("a"))),
            ),
            satisfiableOptions = listOf(
                option(0, 0, "a", "b"),
                option(0, 1, "c"),
                option(1, 0, "a"),
            ),
        )

        val independentlyActive = request.activeConsentMatchResults(emptyMap()).map { it.queryId }.toSet()
        assertEquals(setOf("a"), independentlyActive)
        assertEquals(setOf("b", "c"), ambiguousQueryIds(request.exclusiveChoiceGroups, independentlyActive))
        assertEquals(setOf("a", "c"), request.activeConsentMatchResults(mapOf(0 to 1)).map { it.queryId }.toSet())
    }

    @Test
    fun `same leaf in two paths has independent checkbox state`() {
        val personal = listOf("personal", "given_name")
        val employment = listOf("employment", "given_name")
        val credential = StoredCredential(id = 7L, format = "dc+sd-jwt", raw = "raw", batchId = 1L, instanceId = 0)
        val result = CredentialMatcher.MatchResult("pid", "dc+sd-jwt", listOf(credential), listOf(personal, employment))
        val answer = finalConsentSelections(
            listOf(result),
            listOf(result to listOf(credential)),
            mapOf(claimSelectionKey("pid", personal) to true, claimSelectionKey("pid", employment) to false),
        ).single()
        assertEquals(setOf(personal), answer.claimPaths)
    }
}
