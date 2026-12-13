package org.siros.sdk.wallet.dcapi

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.siros.sdk.credentials.CredentialMatcher
import org.siros.sdk.credentials.CredentialMetadata
import org.siros.sdk.credentials.StoredCredential

class DCAPICandidateSelectionTest {
    private fun credential(id: Long) = StoredCredential(
        id = id,
        format = "dc+sd-jwt",
        raw = "credential-$id",
        metadata = CredentialMetadata(name = "credential-$id", vct = "urn:example:test"),
        batchId = id,
        instanceId = 0,
    )

    private fun query(id: String, candidates: List<StoredCredential>) = CredentialMatcher.MatchResult(
        queryId = id,
        format = "dc+sd-jwt",
        candidates = candidates,
        requestedClaims = emptyList(),
    )

    @Test
    fun `only the picked candidate is answered when several match one query`() {
        val a = credential(1)
        val b = credential(2)
        val answered = DCAPICandidateSelection.resolve(listOf(query("q", listOf(a, b))), listOf(a, b), listOf(1))
        assertEquals(listOf(1L), answered.single().credentials.map { it.id })
    }

    @Test
    fun `foreign missing empty and sentinel selections are refused`() {
        val a = credential(1)
        val b = credential(2)
        val results = listOf(query("q", listOf(a)))
        for (selection in listOf(null, emptyList(), listOf(2L), listOf(DCAPISelection.NO_SUCH_CREDENTIAL))) {
            assertThrows(DCAPIPresentationDeclined::class.java) {
                DCAPICandidateSelection.resolve(results, listOf(a, b), selection)
            }
        }
    }

    @Test
    fun `multi query request answers each query with exactly its picked credentials`() {
        val a = credential(1)
        val b = credential(2)
        val results = listOf(query("q1", listOf(a)), query("q2", listOf(b)))
        val answered = DCAPICandidateSelection.resolve(results, listOf(a, b), listOf(1, 2))
        assertEquals(mapOf("q1" to listOf(1L), "q2" to listOf(2L)), answered.associate { it.query.queryId to it.credentials.map { c -> c.id } })
        assertThrows(DCAPIPresentationDeclined::class.java) {
            DCAPICandidateSelection.resolve(results, listOf(a, b), listOf(1))
        }
    }

    @Test
    fun `one credential picked for two queries answers both and an unmatched query gets no token`() {
        val a = credential(1)
        val shared = listOf(query("q1", listOf(a)), query("q2", listOf(a)))
        val answered = DCAPICandidateSelection.resolve(shared + query("unmatched", emptyList()), listOf(a), listOf(1))
        assertEquals(listOf("q1", "q2"), answered.map { it.query.queryId })
    }
}
