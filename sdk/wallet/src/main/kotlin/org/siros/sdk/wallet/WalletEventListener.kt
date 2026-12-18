// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import org.siros.sdk.credentials.CredentialAttributeDiff
import org.siros.sdk.credentials.CredentialMatcher
import org.siros.sdk.credentials.CredentialUtils
import org.siros.sdk.credentials.StoredCredential

/**
 * Context provided when a verifier requests credential presentation.
 *
 * Contains the matched credentials, requested claims, and optional
 * verifier identity so the app can render an informed consent screen.
 */
data class PresentationRequest(
    /** Verifier display name (from trust evaluation), null if unknown. */
    val verifierName: String?,
    /** Trust evaluation result with full metadata. Null if trust was not evaluated. */
    val trustResult: TrustResult? = null,
    /** Matched credentials grouped by DCQL query. */
    val matchResults: List<CredentialMatcher.MatchResult>,
    /** Flat list of candidate credentials (convenience). */
    val candidates: List<StoredCredential>,
    /** DCQL credential set constraints, null if no `credential_sets` in query. */
    val credentialSets: List<CredentialMatcher.CredentialSetQuery>? = null,
    /** Which credential set options are satisfiable with available credentials. */
    val satisfiableOptions: List<CredentialMatcher.SatisfiableOption> = emptyList(),
) {
    /**
     * True when answering this request discloses NO credential data: every matched query is a circuit_zk / `zkp_req` query whose
     * PLAN consists only of the rulebook functions that return a derived value and never a claim (`pseudonym`, `age_check`). A consent
     * UI then has nothing to let the user select or confirm beyond choosing the credential and sharing or declining, so it can skip its
     * claim-selection and "confirm what is shared" steps.
     *
     * Fail closed: any query whose format asks for claims (which may ask for
     * the whole credential) keeps every step, and an empty request does too.
     */
    val disclosesNoClaims: Boolean
        get() = consentMatchResults.isNotEmpty() && consentMatchResults.all { r ->
            CredentialUtils.isCircuitZkFormat(r.format) && r.requestedClaims.flatten().isEmpty()
        }

    /**
     * The queries a consent UI shows: only those the wallet matched at least one credential for. A DCQL query without a candidate (one
     * alternative of a `credential_sets` option list the wallet cannot answer, with several alternatives each asking for the same
     * claims) has nothing to select or confirm, so it gets no claim-selection step and no card; an optional set with no match is skipped,
     * not an empty step. [matchResults] still lists every query (the matcher's full answer).
     */
    val consentMatchResults: List<CredentialMatcher.MatchResult>
        get() = matchResults.filter { it.candidates.isNotEmpty() }

    /**
     * How many steps a stepped consent UI needs: the overview with the credential choice, then (unless [disclosesNoClaims]) one
     * claim-selection step per [consentMatchResults] entry and a final "confirm what is shared" summary. Share and Decline are on the last step, so
     * a request that discloses nothing is one step.
     *
     * Does NOT account for [exclusiveChoiceGroups] - a UI with any of those needs its own extra step(s) and must size itself from
     * [activeConsentMatchResults] instead of [consentMatchResults] once the user has picked.
     */
    val consentStepCount: Int
        get() = if (disclosesNoClaims) 1 else consentMatchResults.size + 2

    /**
     * One DCQL `credential_sets` entry (OID4VP 1.0 §6.2) with more than one option the wallet can currently satisfy - e.g.
     * `options: [["mdl"], ["pid_1_8"], ["pid_mdoc_id"]]` where the wallet holds a matching credential for all three. Per §6.2 these
     * are alternatives, the wallet's choice: a set with exactly one satisfiable option has nothing to choose between (the single
     * candidate IS the answer, [consentMatchResults] already includes it and nothing else from that set).
     *
     * Found live (gdc e2e, nym_auth): a query with one required set of five single-credential alternatives let the consent screen
     * show every individually-matching credential as an independent, freely-checkable step - so the user selected claims from three
     * matching PID variants at once and sent all three in a single presentation, rather than the one the verifier's query actually
     * asked the wallet to choose. A consent UI must let the user pick exactly one option per entry here before building
     * [activeConsentMatchResults] / anything it sends.
     */
    data class ExclusiveChoiceGroup(
        /** Index into `credential_sets` (and [credentialSets]) this group is for. */
        val credentialSetIndex: Int,
        /** The satisfiable alternatives for this credential set - more than one, by construction. */
        val options: List<CredentialMatcher.SatisfiableOption>,
    )

    /**
     * [satisfiableOptions] grouped by `credentialSetIndex`, re-checked against [consentMatchResults]
     * rather than trusted at face value: a circuit_zk request's candidates are narrowed further by
     * its plan's own predicate check AFTER [satisfiableOptions] was computed (see SirosWallet's
     * `planCircuitZkMatches`), so an option reported satisfiable there can have lost its only
     * candidate by the time this is read. An option like that is not a real alternative any more -
     * [consentMatchResults] already has nothing for it - so it is dropped here before grouping,
     * not after: [exclusiveChoiceGroups] and [activeConsentMatchResults] share this SAME recheck
     * (a Copilot review on #353's follow-up caught them disagreeing - `exclusiveChoiceGroups` saw
     * the recheck and correctly reported `[[a],[b]]` as no-longer-ambiguous once `a` lost its
     * candidates, but [activeConsentMatchResults] still grouped the stale, pre-recheck options and
     * so still required a choice nothing would ever render, silently excluding the surviving `b`
     * instead of activating it automatically).
     */
    private val validSatisfiableOptionsByCredentialSetIndex: Map<Int, List<CredentialMatcher.SatisfiableOption>>
        get() {
            val consentQueryIds = consentMatchResults.map { it.queryId }.toSet()
            return satisfiableOptions
                .filter { option -> option.queryIds.all { it in consentQueryIds } }
                .groupBy { it.credentialSetIndex }
        }

    val exclusiveChoiceGroups: List<ExclusiveChoiceGroup>
        get() = validSatisfiableOptionsByCredentialSetIndex.entries
            .sortedBy { it.key }
            .map { (setIndex, options) -> ExclusiveChoiceGroup(setIndex, options) }
            .filter { it.options.size > 1 }

    /**
     * [consentMatchResults] restricted to the queries actually part of this presentation.
     *
     * Built as a union of what is "in", never by excluding what is "out" of [consentMatchResults]
     * - an earlier version did the latter (exclude every option of a group the choice did not
     * pick) and got it wrong two ways a Copilot review on #353 caught: with alternatives
     * `[[a,b],[a,c]]`, choosing `[a,b]` excluded `a` anyway because it also appears in the
     * NON-chosen option `[a,c]`, leaving an incomplete presentation; and with `[[a],[b,c]]` where
     * only `a` and `b` (not `c`) matched, there was no [ExclusiveChoiceGroup] at all to exclude
     * anything (only one OPTION - `[a]` - is satisfiable), so `b` leaked straight through
     * unfiltered even though its only option (`[b,c]`) can never be satisfied. A union avoids
     * both: every credential_sets member query id starts OUT, and is let back in only as a whole
     * satisfiable option - the sole one when a set isn't ambiguous, or the chosen one when it is.
     *
     * @param chosenOptionIndex credentialSetIndex -> the chosen option's [CredentialMatcher.SatisfiableOption.optionIndex], one entry
     *   per resolved [ExclusiveChoiceGroup]. A group absent here (not yet chosen) contributes nothing - nothing from
     *   an unresolved group is ever included, which is what stops the union-of-all-alternatives bug this mechanism exists
     *   to close from recurring for a group still mid-choice.
     */
    fun activeConsentMatchResults(chosenOptionIndex: Map<Int, Int>): List<CredentialMatcher.MatchResult> {
        val sets = credentialSets
        if (sets.isNullOrEmpty()) return consentMatchResults

        // Every query id that is a member of ANY option of ANY credential_sets entry -
        // "constrained" by the structure, whether or not that particular option turned out to be
        // satisfiable. A query outside this set is unconstrained and always stays active,
        // whatever is chosen elsewhere.
        val constrainedQueryIds = sets.flatMap { it.options.flatten() }.toSet()

        // Per credential-set index, the one option that is actually "in": the user's choice when
        // this set has more than one satisfiable option (an ExclusiveChoiceGroup - nothing from
        // it counts until chosen), or the sole satisfiable option when there's exactly one
        // (nothing to choose: that option IS the answer, multi-element or not). A set with zero
        // satisfiable options contributes nothing - neither its members' free pass (they ARE
        // constrained) nor an option to include.
        val activeFromSets = validSatisfiableOptionsByCredentialSetIndex.values.flatMap { options ->
            val active = if (options.size > 1) {
                options.firstOrNull { it.optionIndex == chosenOptionIndex[options.first().credentialSetIndex] }
            } else {
                options.single()
            }
            active?.queryIds.orEmpty()
        }.toSet()

        val activeQueryIds = activeFromSets + consentMatchResults.map { it.queryId }.filterNot { it in constrainedQueryIds }
        return consentMatchResults.filter { it.queryId in activeQueryIds }
    }
}

/**
 * Callback interface for wallet events that require user interaction.
 *
 * Implement this in your Activity or Fragment and pass it to
 * [SirosWallet.setEventListener]. All callbacks are invoked on the
 * main thread.
 */
/** One final (query, credential, claim-paths) decision returned by a consent UI. */
data class PresentationConsentSelection(
    val credentialId: Long,
    val queryId: String?,
    /** Null means unrestricted; an empty set explicitly discloses no claims. */
    val claimPaths: Set<List<String>>?,
)

/**
 * Claim-aware counterpart to the legacy id-only selection callback. The wallet
 * persists these exact paths and never rebuilds them from the verifier's DCQL.
 */
interface ClaimAwareCredentialSelectionListener {
    suspend fun onCredentialSelectionRequiredWithClaims(
        request: PresentationRequest,
    ): List<PresentationConsentSelection>
}

interface WalletEventListener {

    /**
     * A verifier has requested credentials. The app should present a
     * consent UI showing the verifier name and requested claims,
     * then return the IDs the user has consented to share.
     *
     * The [request] parameter provides verifier identity and the
     * DCQL match results including which claims are requested.
     *
     * Return an empty list to cancel the presentation.
     */
    suspend fun onCredentialSelectionRequired(
        request: PresentationRequest,
    ): List<Long>

    /**
     * A verifier's presentation requires the user's explicit consent (the
     * Rust engine's `consent` ask - the OID4VP consent-check in enforce mode:
     * the engine refuses the presentation unless the wallet's user says yes).
     *
     * Different from [onCredentialSelectionRequired]: that one picks WHICH
     * credentials to offer (a DCQL match); this one is the YES/NO on what was
     * already matched - the purpose (scope) the verifier asked for and the
     * claims the query would disclose.
     *
     * The default declines (fail closed): a host app that has not built a
     * consent UI must not have presentations proceed unconsented. Deployments
     * that do not run the consent-check in enforce mode never fire this.
     *
     * @param flowId The presentation flow asking.
     * @param purpose The scope the verifier asked for.
     * @param verifierName The verifier's own display name, when the trust
     *   evaluation resolved one (the same [TrustResult.entityName] the other
     *   consent surfaces render); null when none was resolved.
     * @param requestedClaims The claim names the query would disclose.
     * @return Whether the user consents to the presentation.
     */
    suspend fun onConsentRequested(
        flowId: String,
        purpose: String?,
        requestedClaims: List<String>,
        verifierName: String? = null,
        /** The verifier's raw client_id (the details view's subject - the
         * scheme-prefixed identifier a consent UI expands behind an
         * info-button, never the title's label). */
        verifierId: String? = null,
        /** The per-credential selections the consent covers (id + display
         * name + THIS credential's claims) when the match step recorded
         * them; empty when it did not. Lets a consent UI group the claims
         * under their credentials and de-duplicate the flat list. */
        selections: List<ConsentSelection> = emptyList(),
    ): Boolean = false

    /** One matched credential a WMP consent ask covers. */
    data class ConsentSelection(
        /** The wallet's own credential id (the store's). */
        val credentialId: Long,
        /** The credential's display name, when known. */
        val credentialName: String?,
        /** THIS credential's claim names; null = the whole credential. */
        val claims: List<String>?,
    )

    /**
     * A WMP credential match produced more than one candidate: the wallet
     * may pick one itself, or hand the choice to the user.
     *
     * - Return [CredentialAmbiguity.UserChoice] to let the user choose:
     *   the `UserChoice` answer's `selections` is the wallet's full
     *   credential-selection surface (the same one the legacy/DC-API path
presents
     *   via [onCredentialSelectionRequired] behind this facade).
     * - Return [CredentialAmbiguity.walletChoice] (the DEFAULT, matching
     *   the pre-#399 behavior) to let the wallet use its own first match
     *   and proceed straight to consent.
     *
     * Only called when a match is genuinely ambiguous (more than one
     * candidate for a query); a single match never asks.
     */
    suspend fun onCredentialAmbiguity(
        flowId: String,
        matches: List<ConsentSelection>,
    ): CredentialAmbiguity = CredentialAmbiguity.walletChoice

    /** The [onCredentialAmbiguity] answer: who picks among several matches. */
    sealed interface CredentialAmbiguity {
        /** The wallet proceeds with its own first match. The default. */
        data object walletChoice : CredentialAmbiguity

        /** The user chose these matches (from [matches]); the wallet proceeds with exactly them. */
        data class UserChoice(val selections: List<ConsentSelection>) : CredentialAmbiguity

        /** The user refused the presentation outright: no credential, the flow ends refused. */
        data object Declined : CredentialAmbiguity
    }

    /**
     * A new credential has been received from an issuer.
     * The SDK has already stored it — this callback is for
     * showing a confirmation / toast.
     */
    fun onCredentialReceived(credential: StoredCredential) {}

    /**
     * A WMP offer naming multiple credential configurations needs offer-acceptance consent before
     * its flow starts. Return the accepted configuration ids: under `ISSUE_ALL` this must be every
     * offered id; under `CHOOSE` it may be any non-empty subset. Null or an empty list declines the
     * whole offer. The default declines (fail closed); single-configuration offers do not call this.
     */
    suspend fun onIssuanceConsentRequired(offer: org.siros.sdk.credentials.CredentialOffer): List<String>? = null

    /**
     * A credential batch was renewed (credential re-issuance/renewal plan,
     * Phase 2, `AttributeDiffService`-equivalent, ISSU_59) and at least one
     * claim differs from the batch it replaced. The renewal's own network
     * round-trip was silent (no user interaction), but ISSU_59 mandates
     * notifying the user of any claim change - the app should surface this
     * (e.g. wallet-frontend #73's consent/notification popup) even though
     * [onCredentialReceived] already fired for the new credential.
     *
     * Not called when a renewal completes with identical claims (the fully
     * silent case per plan §4.4) - only when [CredentialAttributeDiff.hasChanges]
     * is true.
     */
    fun onCredentialRenewedWithAttributeDiff(credential: StoredCredential, diff: CredentialAttributeDiff) {}

    /**
     * A credential batch's eligible (unused) instance count has dropped to
     * or below its renew threshold (credential re-issuance/renewal plan
     * §4.3/wallet-frontend #72 parity - EUDI ARF ISSU_50/54's proactive
     * renewal trigger). The app should surface this as a near-expiry
     * banner/nudge (Phase 3 UX, not yet built here) rather than waiting for
     * the reactive fully-exhausted case. Fires at most once per drop below
     * threshold per [SirosWallet.recordPresentation] call - not repeated on
     * every recomposition.
     */
    fun onCredentialNearExpiry(credential: StoredCredential, eligibleRemaining: Int, threshold: Int) {}

    /**
     * Called when a flow completes (issuance or presentation).
     *
     * @param redirectUri For an OID4VP `direct_post.jwt` presentation, some
     *   verifiers (e.g. verifier.multipaz.org) return a `redirect_uri` in
     *   their response so the user's browser/session can be returned to the
     *   verifier's own page to see the result. When present, the app should
     *   open it (Custom Tab or browser), matching [onAuthorizationRequired]'s
     *   pattern. Null when the verifier didn't return one (also true for
     *   every OID4VCI issuance completion).
     */
    fun onFlowComplete(flowId: String, redirectUri: String? = null, matchedNothing: Boolean = false) {}

    /**
     * Called when a presentation completes carrying the §14.2 Response
     * Code — the verifier's one-time completion-gate code (wallet-core
     * #138 relays the engine's `response_code` beside the
     * `redirect_uri`; the code's only source is the verifier's answer —
     * the SDK never generates or caches it). The cross-device relay: the
     * code must reach the STARTING browser out-of-band — display it, or
     * render the `redirectUri` (whose query carries it) as a QR.
     * Opening the `redirectUri` on the wallet's own browser only
     * completes the flow same-device (the §14.2 gate contract,
     * verifier-core #136: the flow cookie is on the starting browser).
     * Fires beside [onFlowComplete] when the completion payload carried
     * the code (the [onNoMatchingCredential] precedent: both fire).
     *
     * @param responseCode The one-time gate code (URL-safe base64,
     *   exactly as the verifier's answer carried it).
     * @param redirectUri The completion URL the code rides — the QR the
     *   starting browser scans; the same-device open still works.
     */
    fun onPresentationResponseCode(flowId: String, responseCode: String, redirectUri: String? = null) {}

    /**
     * Called when a flow fails.
     *
     * @param redirectUri Some verifiers return a `redirect_uri` even from
     *   their error-response endpoint (e.g. when the user declines an OID4VP
     *   presentation) - see [onFlowComplete]'s equivalent param. Null unless
     *   the verifier provided one.
     */
    fun onFlowError(flowId: String, errorMessage: String, redirectUri: String? = null) {}

    /**
     * Called when a presentation flow matched NOTHING the wallet holds -
     * the engine's `no_matching_credential` progress, distinct from a
     * flow error: the flow itself completes (the verifier sees the
     * wallet's decline). The Swift twin's exact shape; Kotlin callers
     * that prefer it get it beside [onFlowComplete]'s `matchedNothing`
     * flag (both fire - the flag for the flag-only consumers, this for
     * the detail consumers).
     *
     * @param requestedTypes The credential types the verifier asked for
     *   (the DCQL `requested` list), for the "we don't hold X" message.
     * @param reason The engine's own reason text, when it carried one.
     * @param redirectUri The verifier's return URL, when its
     *   error-response endpoint provided one.
     */
    fun onNoMatchingCredential(flowId: String, requestedTypes: List<String>, reason: String?, redirectUri: String? = null) {}

    /**
     * Called when a transaction-log record (EC TS12 section 5.3) could not be
     * made durable. The record is still held for the running session; only
     * the durability promise is broken. The Swift twin's exact shape.
     */
    fun onTransactionLogFailure() {}

    /**
     * The issuer refused the auxiliary data the wallet sent because it holds a conflicting one (`AUXILIARY_DATA_CONFLICT`). Terminal
     * and NOT retryable ([AuxiliaryDataConflictException.retryable] is false): show [AuxiliaryDataConflictException.userMessageRes]
     * without a retry button. The default forwards the issuer's text to [onFlowError].
     */
    fun onAuxiliaryDataConflict(flowId: String, error: AuxiliaryDataConflictException) {
        onFlowError(flowId, error.issuerMessage)
    }

    /**
     * The issuer refused the auxiliary data of the key proofs (`invalid_proof`, `auxiliary_data: ...`). Terminal and NOT retryable
     * ([AuxiliaryDataRefusedException.retryable] is false); only the fixed [AuxiliaryDataRefusedException.reason] is carried, never the
     * issuer's text. The default calls [onFlowError] with a short fixed message.
     */
    fun onAuxiliaryDataRefused(flowId: String, error: AuxiliaryDataRefusedException) {
        onFlowError(flowId, "The issuer refused the wallet's auxiliary data (${error.reason.code}). Trying again will not help.")
    }

    /**
     * An issuance was refused because the issuer's trust could not be
     * established (remote evaluation negative or rejected, backend unreachable
     * with no positive local validation, or an unverifiable mdoc `issuerAuth`).
     * Nothing was stored. Called in addition to [onFlowError], which carries the
     * default English wording; apps wording it themselves use the string
     * resource `siros_issuer_not_trusted`. [reason] is for logs, not users.
     */
    fun onIssuerNotTrusted(flowId: String, issuer: String?, reason: String) {}

    /**
     * A presentation request carrying OpenID4VP `transaction_data` (EC TS12)
     * was refused or declined, with nothing signed. The SDK reports the
     * machine-readable [reason]; the app words it for the user in its own
     * language ([org.siros.sdk.credentials.TransactionDataReason.code] is the
     * cross-SDK reason code). Called in addition to [onFlowError] where the
     * transport reports a flow error. Not called for the DC API, whose
     * refusal is thrown to the caller of [SirosWallet.handleDCAPIRequest].
     */
    fun onTransactionDataRefused(flowId: String, reason: org.siros.sdk.credentials.TransactionDataReason) {
        // Optional: apps that do not word refusals themselves ignore it.
    }

    /**
     * An issuer requires user authorization (OAuth consent).
     *
     * The app should open [authorizationUrl] in a Custom Tab or browser.
     * When the user approves and the browser redirects to [redirectUri],
     * call [SirosWallet.completeAuthorization] with the received `code`
     * and `state` query parameters.
     *
     * @param flowId The flow that requires authorization.
     * @param authorizationUrl The URL to open for user consent.
     * @param redirectUri The expected redirect URI (register as an app link).
     * @param state OAuth state parameter for CSRF validation.
     */
    fun onAuthorizationRequired(
        flowId: String,
        authorizationUrl: String,
        redirectUri: String,
        state: String,
    ) {}

    /**
     * An issuer requires a transaction code (PIN) for pre-authorized issuance.
     *
     * Return the PIN/tx_code value, or null to cancel the flow.
     *
     * @param flowId The flow that requires a tx_code.
     * @param description Human-readable description from the issuer (may contain the code for testing).
     */
    fun onTxCodeRequired(
        flowId: String,
        description: String?,
    ): String? = null

    /**
     * The current session could not be silently refreshed and is no longer
     * valid - e.g. the engine WebSocket's token refresh failed before a
     * reconnect, or repeated REST calls were rejected as unauthenticated.
     * [SirosWallet] fires this *before* logging out (logout is launched
     * asynchronously right after), so wallet state read during this callback
     * may still briefly reflect the old session. Unlike [onFlowError] (a
     * specific flow's failure, session otherwise fine), this means the whole
     * session is gone - route the user to the login screen rather than
     * surfacing a generic error message.
     *
     * Since SID-AUTH-06 the SDK attempts exactly one login itself right after
     * this fires: a lifecycle cut-off is indistinguishable from an expired
     * session until that login is refused with `WALLET_SUSPENDED` /
     * `WALLET_REVOKED`, which is what turns it into
     * [WalletState.LifecycleBlocked] rather than an endless reauth loop. So an
     * implementation should show its login/progress screen and wait for the
     * state to change - it must NOT call [SirosWallet.login] itself, or two
     * WebAuthn ceremonies race on the session store, the wallet state and the
     * engine session.
     */
    fun onReauthenticationRequired() {
        // Default: no-op. Host apps override to route to a login screen.
    }

    /**
     * The backend refuses this installation because of its wallet instance's
     * lifecycle (SID-AUTH-06): the instance was suspended or revoked, or the
     * whole wallet was deactivated and its data erased. Fired when
     * [SirosWallet] enters [WalletState.LifecycleBlocked] - from a login, a
     * keystore unlock, a session resume, or the SDK's own single re-login
     * after a token cut-off.
     *
     * Unlike [onReauthenticationRequired] this is not "prompt again": another
     * login attempt with the same passkey is refused the same way until
     * someone else acts. `SUSPENDED` is lifted by reactivating the instance
     * from another device; `REVOKED` is terminal *for this installation's
     * instance* and needs a fresh enrollment; `DEACTIVATED` is terminal for
     * the whole wallet.
     *
     * `REVOKED` does **not** imply the wallet was deactivated and erased - it
     * is the per-instance case, and the account's other passkeys and devices
     * keep working - so nothing local is discarded for it. `DEACTIVATED` is
     * the refusal that says the wallet itself is gone, and by the time this
     * fires the SDK has already forgotten the cached account it was about -
     * or, when nothing identified that account, has deliberately kept every
     * one rather than guess. Read
     * [WalletState.LifecycleBlocked.cachedAccounts] for what actually
     * remains; neither reason is licence for an app to drop further state of
     * its own. Apps that already render [WalletState.LifecycleBlocked] need
     * not implement this.
     */
    fun onWalletLifecycleBlocked(reason: org.siros.sdk.auth.WalletLifecycleRefusal, message: String?) {
        // Default: no-op. The state change is the primary signal.
    }
}
