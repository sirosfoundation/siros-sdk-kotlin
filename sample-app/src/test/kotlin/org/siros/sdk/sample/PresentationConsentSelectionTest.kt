package org.siros.sdk.sample

import org.junit.Assert.assertEquals
import org.junit.Test
import org.siros.sdk.credentials.CredentialMatcher
import org.siros.sdk.credentials.StoredCredential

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
