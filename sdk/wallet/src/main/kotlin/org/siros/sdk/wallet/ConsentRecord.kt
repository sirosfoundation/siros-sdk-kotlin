// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

/**
 * What the user consented to disclose for one (query, credential) pair - the
 * SAME value this wallet recorded for its own `select_credentials` decision,
 * the one thing an engine cannot have invented on its own.
 *
 * [claims] null means the WHOLE credential was consented with no claim-level
 * restriction (a DCQL query with no `claims` array, or a non-DCQL match) -
 * distinct from an explicit, empty claim set. The distinction matters
 * downstream: some signers (mdoc) read an empty disclosed-claims list as
 * "disclose nothing", others (SD-JWT) read it as "disclose everything" -
 * callers must pass [claims] through as recorded, never normalize it to
 * empty.
 */
internal data class ConsentedSelection(val queryId: String?, val credentialId: String, val claims: Set<String>?)

/**
 * The selection the wallet recorded for one flow: what a later
 * `sign_presentation` for that flow is answered from (WMP OpenID4x profile
 * Section 3.2.5 after spec #102 - the request itself carries no selection,
 * so the wallet trusts only this, its own record). Immutable; built once at
 * every point a flow's credential/claim basis is decided (the legacy
 * credential-selection step, the WMP match answer, the DC-API pick), never
 * mutated afterward, and cleared with the flow (or the whole session).
 */
internal class ConsentRecord(
    /**
     * The recorded selections, in the order they were recorded: the answer's
     * order (one presented token per selection, the first query's first).
     */
    val selections: List<ConsentedSelection>,
) {
    /** Whether [queryId]/[credentialId] was part of this consent at all. */
    fun contains(queryId: String?, credentialId: String): Boolean =
        selections.any { it.queryId == queryId && it.credentialId == credentialId }

    /**
     * The consented claims for [queryId]/[credentialId]: null means the WHOLE
     * credential was consented (no claim-level restriction). Returns null
     * both for "not consented" and for "consented, unrestricted" - callers
     * that need the two apart check [contains] first.
     */
    operator fun get(queryId: String?, credentialId: String): Set<String>? =
        selections.firstOrNull { it.queryId == queryId && it.credentialId == credentialId }?.claims
}
