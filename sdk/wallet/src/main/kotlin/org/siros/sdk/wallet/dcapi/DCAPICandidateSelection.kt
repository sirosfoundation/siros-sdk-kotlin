// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet.dcapi

import org.siros.sdk.credentials.CredentialMatcher
import org.siros.sdk.credentials.StoredCredential

/** The OS picker's exact credential choices, resolved against each DCQL query. */
internal object DCAPICandidateSelection {
    data class QuerySelection(
        val query: CredentialMatcher.MatchResult,
        val credentials: List<StoredCredential>,
    )

    /**
     * Fail closed unless every picked id is an eligible candidate and every
     * matched query is answered by at least one picked id. A credential that
     * satisfies several queries is selected independently for each of them.
     */
    fun resolve(
        results: List<CredentialMatcher.MatchResult>,
        eligibleCandidates: List<StoredCredential>,
        selectedCredentialIds: List<Long>?,
    ): List<QuerySelection> {
        val eligibleById = eligibleCandidates.associateBy { it.id }
        val candidateIds = results.flatMap { it.candidates }.map { it.id }.toSet()
        if (candidateIds.isEmpty()) {
            throw DCAPIPresentationDeclined(
                "No credential in the wallet matches the request",
                DCAPIRefusalReason.NO_MATCHING_CREDENTIAL,
            )
        }
        val selected = selectedCredentialIds.orEmpty().distinct()
        if (selected.isEmpty() || DCAPISelection.NO_SUCH_CREDENTIAL in selected || selected.any { it !in candidateIds }) {
            throw DCAPIPresentationDeclined(
                "The credential selected in the system picker is not available for this request",
                DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE,
            )
        }
        if (selected.any { it !in eligibleById }) {
            throw DCAPIPresentationDeclined(
                "No eligible copies of the requested credential remain - renew it to get more",
                DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE,
            )
        }

        // Empty results (including unsatisfiable credential-set alternatives)
        // receive no answer. Every query that did match must be covered.
        val answered = results.filter { it.candidates.isNotEmpty() }.map { query ->
            val picked = query.candidates.mapNotNull { candidate ->
                candidate.id.takeIf { it in selected }?.let { eligibleById[it] }
            }.distinctBy { it.id }
            if (picked.isEmpty()) {
                throw DCAPIPresentationDeclined(
                    "The system picker selection does not answer every credential query",
                    DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE,
                )
            }
            QuerySelection(query, picked)
        }
        if (answered.isEmpty()) {
            throw DCAPIPresentationDeclined(
                "No credential in the wallet matches the request",
                DCAPIRefusalReason.NO_MATCHING_CREDENTIAL,
            )
        }
        return answered
    }
}
