package org.siros.sdk.sample

/**
 * The 2026-11-16 settings-coverage bundles: the values + callbacks the
 * restructured Settings tab's new sections need, grouped so [SettingsTab]'s
 * parameter list stays finite. Each bundle is pure state + callbacks - the
 * same pattern the tab's individual parameters follow, just packed.
 */

/** The Security & Trust section's knobs (RICAL + VICAL, mode-first). */
data class TrustSettings(
    /** Reader (RICAL) trust evaluation mode - the deprecated boolean's full form. */
    val readerMode: org.siros.sdk.wallet.MdocTrustEvaluationMode = org.siros.sdk.wallet.MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK,
    val onReaderMode: (org.siros.sdk.wallet.MdocTrustEvaluationMode) -> Unit = {},
    /** RICAL local-fallback root, single PEM. */
    val readerRootPem: String = "",
    val onReaderRootPem: (String) -> Unit = {},
    /** Issuer (VICAL) trust evaluation mode - previously unexposed entirely. */
    val issuerMode: org.siros.sdk.wallet.MdocTrustEvaluationMode = org.siros.sdk.wallet.MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK,
    val onIssuerMode: (org.siros.sdk.wallet.MdocTrustEvaluationMode) -> Unit = {},
    /** VICAL local-fallback root, single PEM. */
    val issuerRootPem: String = "",
    val onIssuerRootPem: (String) -> Unit = {},
)

/** The Connection section's knobs (beyond the backend registry card). */
data class ConnectionSettings(
    /** TS11 registry base URL; blank = the SDK's derived default. */
    val registryUrl: String = "",
    val onRegistryUrl: (String) -> Unit = {},
    /** Validity/status clock-skew leeway, seconds. */
    val clockToleranceSeconds: Long = 60,
    val onClockToleranceSeconds: (Long) -> Unit = {},
    /** Trust-decision cache TTL, seconds; 0 disables. */
    val trustDecisionCacheTtlSeconds: Long = 300,
    val onTrustDecisionCacheTtlSeconds: (Long) -> Unit = {},
    /** Connect attempts per engine provider before failover. */
    val engineConnectRetries: Int = 2,
    val onEngineConnectRetries: (Int) -> Unit = {},
    /** The TS11 credential-tier catalog (the F.18 baseline-tier mechanism). */
    val tierCatalogEnabled: Boolean = false,
    val onTierCatalogEnabled: (Boolean) -> Unit = {},
    /** The catalog snapshot's TTL, minutes. */
    val tierCatalogTtlMinutes: Long = 60,
    val onTierCatalogTtlMinutes: (Long) -> Unit = {},
    /** How stale a failed refresh may be before Unavailable, hours. */
    val tierCatalogMaxStaleHours: Long = 24,
    val onTierCatalogMaxStaleHours: (Long) -> Unit = {},
)

/** The Credentials section's extra knobs (consumption policy stays separate). */
data class CredentialExtrasSettings(
    /** vct values handled as blind BBS credentials, one per line. */
    val bbsCredentialTypes: List<String> = emptyList(),
    val onBbsCredentialTypes: (List<String>) -> Unit = {},
    /** TS12 transaction_data handling (moved from the Account card, 2026-11-16). */
    val transactionDataEnabled: Boolean = false,
    val onTransactionDataEnabled: (Boolean) -> Unit = {},
    val onShowTransactionLog: (() -> Unit)? = null,
)

/** The Diagnostics section's knobs (moved out of the Account card + journal cap, 2026-11-16). */
data class DiagnosticsSettings(
    /** Credential-detail visibility on the credential cards. */
    val showCredentialDetails: Boolean = false,
    val onShowCredentialDetails: (Boolean) -> Unit = {},
    /** Diagnostic snackbar messages (the journal's ERROR/INFO feed). */
    val showDiagnosticMessages: Boolean = true,
    val onShowDiagnosticMessages: (Boolean) -> Unit = {},
    /** VEGA proof profiling JSONL diagnostics. */
    /** The journal's cap (previously a hard-coded 10 - the audit's unexposed knob). */
    val journalMaxEntries: Int = 10,
    val onJournalMaxEntries: (Int) -> Unit = {},
)

/**
 * The WIA instance key's policy section (siros-wscd-manager #183: the
 * manager never invents a key policy — the host states it, the Keystore
 * bakes it into the key and its attestation chain, and the backend's
 * instance-key gate reads it back and decides). EVERY knob of the policy,
 * per the tree-root AGENTS.md rule.
 */
data class WiaKeyPolicySettings(
    /** "strict" (per-use biometric+device credential) | "window" (one device-credential unlock per flow) | "none". */
    val mode: String = "strict",
    val onModeChange: (String) -> Unit = {},
    /** The window in seconds, when the mode is "window". */
    val windowSeconds: Int = 30,
    val onWindowSecondsChange: (Int) -> Unit = {},
    /** Whether signing requires an unlocked device. */
    val unlockedRequired: Boolean = true,
    val onUnlockedRequiredChange: (Boolean) -> Unit = {},
)
/**
 * The post-login Connection editor: the pre-login sheet's fields, opened
 * from the Backends section (the tester's 2026-12-04 finding: the
 * connection settings were reachable ONLY before login, so a logged-in
 * wallet could not repoint its engine — e.g. to a current remote engine
 * — without signing out first). The edits apply live as typed (the
 * sheet's own design); on a dismiss that changed any connection-bearing
 * field, [onConnectionChanged] fires and the wallet disconnects — the
 * next sign-in lands on the new connection.
 */
data class ConnectionEditorSettings(
    val backendUrl: String = "",
    val tenantId: String = "",
    val engineUrl: String = "",
    val useWmpProtocol: Boolean = false,
    val wmpEngineMode: org.siros.sdk.wallet.WmpEngineMode = org.siros.sdk.wallet.WmpEngineMode.HTTP_SSE,
    val wmpSendUrl: String = "",
    val wmpSseUrl: String = "",
    val engineLocalEnabled: Boolean = true,
    val engineRemoteEnabled: Boolean = true,
    val engineTenantTokens: Boolean = true,
    val onUpdateBackendUrl: (String) -> Unit = {},
    val onUpdateTenantId: (String) -> Unit = {},
    val onUpdateEngineUrl: (String) -> Unit = {},
    val onUpdateUseWmpProtocol: (Boolean) -> Unit = {},
    val onUpdateWmpEngineMode: (org.siros.sdk.wallet.WmpEngineMode, String, String) -> Unit = { _, _, _ -> },
    val onUpdateEngineLocalEnabled: (Boolean) -> Unit = {},
    val onUpdateEngineRemoteEnabled: (Boolean) -> Unit = {},
    val onUpdateEngineTenantTokens: (Boolean) -> Unit = {},
    /** The disconnect-on-change: the wallet signs out so the next login
     *  runs against the edited connection. */
    val onConnectionChanged: () -> Unit = {},
)

/** Whether the connection-bearing fields changed between two snapshots —
 *  the circuit-URL list is excluded (the trust surface reads it per flow;
 *  no re-login needed). */
internal fun ConnectionEditorSettings.connectionDiffersFrom(
    other: ConnectionEditorSettings,
): Boolean =
    backendUrl != other.backendUrl ||
        tenantId != other.tenantId ||
        engineUrl != other.engineUrl ||
        useWmpProtocol != other.useWmpProtocol ||
        wmpEngineMode != other.wmpEngineMode ||
        wmpSendUrl != other.wmpSendUrl ||
        wmpSseUrl != other.wmpSseUrl ||
        engineLocalEnabled != other.engineLocalEnabled ||
        engineRemoteEnabled != other.engineRemoteEnabled ||
        engineTenantTokens != other.engineTenantTokens
