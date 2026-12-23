package org.siros.sdk.sample

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.util.Log
import okhttp3.OkHttpClient
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import org.siros.sdk.credentials.CredentialConsumptionPolicy
import org.siros.sdk.credentials.CredentialOffer
import org.siros.sdk.credentials.CredentialUtils
import org.siros.sdk.credentials.Ts11CredentialDiscovery
import org.siros.sdk.credentials.Ts11DiscoveredCredential

import org.siros.sdk.keystore.OkHttpR2psTransport
import org.siros.sdk.wallet.dcapi.WalletSessionHolder
import org.siros.sdk.wallet.dcapi.SirosCredentialRegistry
import org.siros.sdk.credentials.PresentationRecord
import org.siros.sdk.credentials.SirosException
import org.siros.sdk.credentials.SignerSecurityProperties
import org.siros.sdk.credentials.StoredCredential
import org.siros.sdk.credentials.interop.CredentialStatus
import org.siros.sdk.keystore.ActivateLifecycleRequest
import org.siros.sdk.keystore.AuthProvider
import org.siros.sdk.keystore.BiometricPromptAuthenticator
import org.siros.sdk.keystore.CompositeCtap2Transport
import org.siros.sdk.keystore.DestroyLifecycleRequest
import org.siros.sdk.keystore.DestroyMode
import org.siros.sdk.keystore.DetailedKeyInfo
import org.siros.sdk.keystore.FactorKind
import org.siros.sdk.keystore.Fido2TransportMode
import org.siros.sdk.keystore.LifecycleState
import org.siros.sdk.keystore.LifecycleStatus
import org.siros.sdk.keystore.NfcCtap2Transport
import org.siros.sdk.keystore.PlayIntegrityProvider
import org.siros.sdk.keystore.R2psAuthMode
import org.siros.sdk.keystore.R2psConfig
import org.siros.sdk.keystore.RegisterLifecycleRequest
import org.siros.sdk.keystore.RotateLifecycleRequest
import org.siros.sdk.keystore.UniFFISigner
import org.siros.sdk.keystore.UsbCtap2Transport
import org.siros.sdk.keystore.WscdKeystoreAdapter
import org.siros.sdk.keystore.WscdManager
import org.siros.sdk.wallet.AddPasskeyResult
import org.siros.sdk.wallet.DeleteAccountResult
import org.siros.sdk.wallet.RememberScope
import org.siros.sdk.wallet.RequestWscdChoice
import org.siros.sdk.wallet.SirosWallet
import org.siros.sdk.wallet.WalletConfig
import org.siros.sdk.wallet.IssuanceSelectionPolicy
import org.siros.sdk.wallet.WalletEventListener
import org.siros.sdk.wallet.WalletState
import org.siros.sdk.wallet.PresentationRequest
import org.siros.sdk.wallet.DeepLinkType
import org.siros.sdk.wallet.WscdChoiceResult
import org.siros.sdk.wallet.classifyDeepLink
import uniffi.siros_wscd_manager.FfiWscdConfig

/** A terminal issuance/presentation flow failure, shown as a dialog with Retry/Cancel. */
data class FlowErrorInfo(val message: String, val canRetry: Boolean)

/**
 * One in-flight [org.siros.sdk.wallet.RequestWscdChoice] prompt - the SDK
 * asking which registered WSCD plugin to use for an upcoming
 * credential-issuance key batch, because more than one of
 * [WalletConfig.availableKeystores] meets the credential type's required
 * tier and neither a persisted TOFU choice nor [WalletConfig.defaultWscdMapping]
 * resolved it unambiguously. Mirrors proximity's `PendingConsent` shape
 * (see `ProximityEngagementScreen.kt`) exactly - the same
 * suspend-callback-to-dialog bridging pattern, just for a different SDK
 * callback.
 */
data class PendingWscdChoice(
    val issuer: String,
    val credentialType: String,
    val eligiblePluginIds: List<String>,
    /**
     * Call with the chosen plugin ID and how long to remember it to
     * approve, or a null plugin ID to cancel (the [RememberScope] argument
     * is ignored on cancel).
     */
    val respond: (pluginId: String?, rememberScope: RememberScope) -> Unit,
)

/**
 * One in-flight FIDO2 CTAP2 ClientPin prompt - `PreviewSignPlugin`'s
 * `generate_key`/`sign` call `AuthCallback.request_pin()` to obtain a
 * `pinUvAuthToken` (see `preview_sign_protocol::make_credential`/
 * `get_assertion` in siros-wscd-manager). [AuthProvider.requestPin] is
 * synchronous, not suspend (it's invoked off the Android main thread from
 * Rust's own FFI thread pool - see [Ctap2TransportBridge]'s doc comment
 * for the same pattern), so the bridge wraps this same
 * suspend-callback-to-dialog shape in `runBlocking` itself rather than
 * exposing it as a suspend function here.
 */
data class PendingPinEntry(
    val pluginId: String,
    /** What the SDK is asking (enter / choose / confirm, and why again): the dialog only renders it. */
    val request: org.siros.sdk.keystore.PinRequest = org.siros.sdk.keystore.PinRequest.Enter(pluginId),
    /** Call with the entered PIN to submit, or null to cancel. */
    val respond: (pin: String?) -> Unit,
)

/** Bridges [CompositeCtap2Transport]'s ambiguous-choice callback to a Compose dialog. */
data class PendingTransportChoice(val respond: (Fido2TransportMode?) -> Unit)

/**
 * Sample app ViewModel.
 *
 * The entire wallet lifecycle — auth, key management, engine protocol,
 * credential storage — is handled by [SirosWallet]. This ViewModel only
 * needs to expose UI-level state and forward user actions.
 */
class WalletViewModel(private val activity: Activity) : ViewModel() {

    /**
     * The CURRENT foreground activity (#512): the ViewModel outlives activity
     * recreations (a rotation), so anything that shows UI — the BiometricPrompt
     * ceremony above all — must resolve the live one, never the capture made at
     * construction. MainActivity assigns itself at every composition.
     */
    @Volatile var currentActivity: Activity = activity

    class Factory(private val activity: Activity) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return WalletViewModel(activity) as T
        }
    }

    // ── Configuration (editable before login) ───────────────────────

    private val _backendUrl: MutableStateFlow<String>
    val backendUrl: StateFlow<String> get() = _backendUrl

    /**
     * The multi-backend registry (Android-only by design - see
     * [BackendProfile]): every backend the user has registered, and which
     * one the app currently targets. Seeded from the current settings on
     * first run (init) so a pre-profiles user starts with their existing
     * backend as the "Default" profile; managed through the Settings
     * "Backends" card and the pre-login picker (see [switchBackend]).
     */
    private var _knownBackends: MutableStateFlow<List<BackendProfile>>
    val knownBackends: StateFlow<List<BackendProfile>> get() = _knownBackends

    /** The registry id of the backend the app currently targets. */
    private var _currentBackendId: MutableStateFlow<String?>
    val currentBackendId: StateFlow<String?> get() = _currentBackendId

    // Raw text of the "Engine URL (blank = auto)" field - blank means "derive
    // from the current backend URL" (see resolvedEngineUrl()), not "use the
    // BuildConfig.ENGINE_URL local-dev default" as a previous version of this
    // code did. That silently pinned every connection to 127.0.0.1:8082 even
    // after backendUrl was changed to a remote host, which looked to the user
    // like a hung/timed-out registration (the WebAuthn ceremony itself
    // succeeded; only the following engine WebSocket connect failed).
    private val _engineUrlOverride: MutableStateFlow<String>
    val engineUrlOverride: StateFlow<String> get() = _engineUrlOverride

    private val _tenantId: MutableStateFlow<String>
    val tenantId: StateFlow<String> get() = _tenantId

    private val _useWmpProtocol: MutableStateFlow<Boolean>
    val useWmpProtocol: StateFlow<Boolean> get() = _useWmpProtocol

    /** Which engine [useWmpProtocol] connects to (see [org.siros.sdk.wallet.WmpEngineMode]). */
    private val _wmpEngineMode: MutableStateFlow<org.siros.sdk.wallet.WmpEngineMode>
    val wmpEngineMode: StateFlow<org.siros.sdk.wallet.WmpEngineMode> get() = _wmpEngineMode

    /** The remote engine's WMP send endpoint (`.../wmp`, POST - the request/response binding). */
    private val _wmpSendUrl: MutableStateFlow<String>
    val wmpSendUrl: StateFlow<String> get() = _wmpSendUrl

    /** The remote engine's SSE endpoint (`.../wmp/events` - the engine's messages, with replay). */
    private val _wmpSseUrl: MutableStateFlow<String>
    val wmpSseUrl: StateFlow<String> get() = _wmpSseUrl

    /** See [org.siros.sdk.wallet.WmpEngineProvider.Local] - the in-process engine core. */
    private val _engineLocalEnabled: MutableStateFlow<Boolean>
    val engineLocalEnabled: StateFlow<Boolean> get() = _engineLocalEnabled

    /** See [org.siros.sdk.wallet.WmpEngineProvider.RemoteHttpSse] - the HTTP+SSE binding. */
    private val _engineRemoteEnabled: MutableStateFlow<Boolean>
    val engineRemoteEnabled: StateFlow<Boolean> get() = _engineRemoteEnabled

    /**
     * The remote engine's bearer KIND: tenant-bound (the AS's pseudonymous
     * engine token) or the user's own backend token. Must match the
     * deployment's `ENGINE_PRINCIPAL_MODE`: on by default - every deployed
     * engine this sample targets (sirosid-dev, GDC) runs tenant mode, where
     * a user token keeps the flows working but attributes the traffic to the
     * person instead of the tenant.
     */
    private val _engineTenantTokens: MutableStateFlow<Boolean>
    val engineTenantTokens: StateFlow<Boolean> get() = _engineTenantTokens

    private val _showCredentialDetails: MutableStateFlow<Boolean>
    val showCredentialDetails: StateFlow<Boolean> get() = _showCredentialDetails

    private val _showDiagnosticMessages: MutableStateFlow<Boolean>
    val showDiagnosticMessages: StateFlow<Boolean> get() = _showDiagnosticMessages

    /**
     * The wallet display name's local override (Settings): null = show the
     * login's own account display name in the header ("<name>'s Wallet");
     * a value = show that instead. The user's own name for their own
     * wallet, a UI-only preference the backend never sees.
     */
    private val _walletDisplayNameOverride: MutableStateFlow<String?>
    val walletDisplayNameOverride: StateFlow<String?> get() = _walletDisplayNameOverride

    /** Sets (or clears, null/blank) the override; persisted. */
    fun updateWalletDisplayNameOverride(value: String?) {
        val trimmed = value?.trim()
        val effective = trimmed.takeUnless { it.isNullOrEmpty() }
        _walletDisplayNameOverride.value = effective
        activity.getSharedPreferences(SETTINGS_PREFS, android.content.Context.MODE_PRIVATE)
            .edit().putString("wallet_display_name_override", effective).apply()
    }

    /**
     * The Home greeting's LOCAL override: the new design says "Hello" unless
     * the user edits the full text here (long-press the greeting). Persisted;
     * null = use the localized default.
     */
    private val _welcomeBackOverride: MutableStateFlow<String?> = MutableStateFlow(
        activity.getSharedPreferences(SETTINGS_PREFS, android.content.Context.MODE_PRIVATE)
            .getString("welcome_back_override", null)
    )
    val welcomeBackOverride: StateFlow<String?> get() = _welcomeBackOverride

    /** Sets (or clears, null/blank) the greeting override; persisted. */
    fun updateWelcomeBackOverride(value: String?) {
        val trimmed = value?.trim()
        val effective = trimmed.takeUnless { it.isNullOrEmpty() }
        _welcomeBackOverride.value = effective
        activity.getSharedPreferences(SETTINGS_PREFS, android.content.Context.MODE_PRIVATE)
            .edit().putString("welcome_back_override", effective).apply()
    }

    /**
     * Sample-app-local setting gating Home's "Get your PhotoID" onboarding
     * CTA (see [HomeScreen]). Deliberately NOT derived from any real
     * per-tenant server capability yet - `facetec-api`'s availability isn't
     * discoverable today, so this is a manual toggle a tester flips in
     * Settings, standing in for what a future backend-driven capability
     * flag would decide automatically.
     */
    private val _showPhotoIdOnboarding: MutableStateFlow<Boolean>
    val showPhotoIdOnboarding: StateFlow<Boolean> get() = _showPhotoIdOnboarding

    private val _credentialConsumptionPolicy: MutableStateFlow<CredentialConsumptionPolicy>
    val credentialConsumptionPolicy: StateFlow<CredentialConsumptionPolicy> get() = _credentialConsumptionPolicy

    /** See [org.siros.sdk.wallet.WalletConfig.preferLocalReaderTrustEvaluation]'s doc comment. */
    private val _preferLocalReaderTrustEvaluation: MutableStateFlow<Boolean>
    val preferLocalReaderTrustEvaluation: StateFlow<Boolean> get() = _preferLocalReaderTrustEvaluation

    /**
     * A single PEM-encoded RICAL root certificate for local reader-trust
     * fallback (see [org.siros.sdk.wallet.WalletConfig.readerTrustRootCertificatesPem]) -
     * blank means none configured, matching that config field defaulting to
     * an empty list.
     */
    private val _readerTrustRootCertificatePem: MutableStateFlow<String>
    val readerTrustRootCertificatePem: StateFlow<String> get() = _readerTrustRootCertificatePem

    // ── The 2026-11-16 settings-coverage additions (all persisted in
    // siros_test_overrides, applied by buildWalletConfig) ────────────

    /**
     * The TS11 credential-type registry base URL (see
     * [org.siros.sdk.wallet.WalletConfig.registryUrl]) - blank means the
     * SDK's derived default (`<backendUrl>/registry`), matching that
     * config field's null default.
     */
    private val _registryUrl: MutableStateFlow<String>
    val registryUrl: StateFlow<String> get() = _registryUrl

    /**
     * Validity-window / status-list clock-skew leeway in seconds (see
     * [org.siros.sdk.wallet.WalletConfig.clockToleranceSeconds]). Persisted
     * because a demo deployment with deliberately-expired test data needs
     * it larger than the 60s default.
     */
    private val _clockToleranceSeconds: MutableStateFlow<Long>
    val clockToleranceSeconds: StateFlow<Long> get() = _clockToleranceSeconds

    /**
     * The reuse window for identical successful remote trust decisions, in
     * seconds (see [org.siros.sdk.wallet.WalletConfig.trustDecisionCacheTtl]
     * - a Duration there, a plain long here). 0 disables the cache; the
     * default 300 matches the SDK's own default.
     */
    private val _trustDecisionCacheTtlSeconds: MutableStateFlow<Long>
    val trustDecisionCacheTtlSeconds: StateFlow<Long> get() = _trustDecisionCacheTtlSeconds

    /**
     * A single PEM-encoded VICAL root certificate for local issuer-trust
     * fallback (see [org.siros.sdk.wallet.WalletConfig.issuerTrustRootCertificatesPem]) -
     * the issuer-side mirror of [readerTrustRootCertificatePem], previously
     * entirely unexposed.
     */
    private val _issuerTrustRootCertificatePem: MutableStateFlow<String>
    val issuerTrustRootCertificatePem: StateFlow<String> get() = _issuerTrustRootCertificatePem

    /**
     * Which evaluation path reader (RICAL) trust takes (see
     * [org.siros.sdk.wallet.WalletConfig.readerTrustEvaluationMode]). The
     * deprecated boolean toggle covered only a fragment of this; the mode
     * is the full setting.
     */
    private val _readerTrustEvaluationMode: MutableStateFlow<org.siros.sdk.wallet.MdocTrustEvaluationMode>
    val readerTrustEvaluationMode: StateFlow<org.siros.sdk.wallet.MdocTrustEvaluationMode> get() = _readerTrustEvaluationMode

    /**
     * The VICAL mirror of [readerTrustEvaluationMode] (see
     * [org.siros.sdk.wallet.WalletConfig.issuerTrustEvaluationMode]) -
     * independently configurable, matching the two config fields'
     * independence.
     */
    private val _issuerTrustEvaluationMode: MutableStateFlow<org.siros.sdk.wallet.MdocTrustEvaluationMode>
    val issuerTrustEvaluationMode: StateFlow<org.siros.sdk.wallet.MdocTrustEvaluationMode> get() = _issuerTrustEvaluationMode

    /**
     * Credential types (vct values) handled as blind BBS credentials (see
     * [org.siros.sdk.wallet.WalletConfig.bbsCredentialTypes]) - a
     * deployment decision surfaced for demo completeness; one vct per
     * line in the editor.
     */
    private val _bbsCredentialTypes: MutableStateFlow<List<String>>
    val bbsCredentialTypes: StateFlow<List<String>> get() = _bbsCredentialTypes

    /**
     * Connect attempts per engine provider before failover (see
     * [org.siros.sdk.wallet.WalletConfig.engineConnectRetries]) -
     * previously hardcoded at the SDK default of 2.
     */
    private val _engineConnectRetries: MutableStateFlow<Int>
    val engineConnectRetries: StateFlow<Int> get() = _engineConnectRetries

    /**
     * The TS11 credential-tier catalog (see
     * [org.siros.sdk.wallet.WalletConfig.credentialTierCatalog]): ON builds
     * a [org.siros.sdk.credentials.Ts11CredentialTierCatalog] over the TS11
     * registry (the baseline key-storage tier at issuance - the F.18
     * demo's driving mechanism, the audit's item the UI never exposed);
     * OFF (the default) keeps the SDK's issuer-metadata-only behavior.
     * The catalog's own TTL (1h) and max-stale (24h) windows follow it -
     * the cache's freshness policy, previously compiled-in.
     */
    private val _tierCatalogEnabled: MutableStateFlow<Boolean>
    val tierCatalogEnabled: StateFlow<Boolean> get() = _tierCatalogEnabled
    private val _tierCatalogTtlMinutes: MutableStateFlow<Long>
    val tierCatalogTtlMinutes: StateFlow<Long> get() = _tierCatalogTtlMinutes
    private val _tierCatalogMaxStaleHours: MutableStateFlow<Long>
    val tierCatalogMaxStaleHours: StateFlow<Long> get() = _tierCatalogMaxStaleHours

    /**
     * Whether payment confirmation (EC TS12 `transaction_data`) requests are
     * handled. Persisted here and applied to the SDK at runtime by
     * [updateTransactionDataEnabled] - the SDK owns every decision about it.
     */
    private val _transactionDataEnabled: MutableStateFlow<Boolean>
    val transactionDataEnabled: StateFlow<Boolean> get() = _transactionDataEnabled

    
    /**
     * How the wallet treats requests: non-disclosure, `circuit_zk`, DC API origin
     * rules, verifier-id sources (see [org.siros.sdk.wallet.WalletPolicyOptions]).
     * Persisted here, applied by [buildWalletConfig] - so, as with
     * [vegaProfilingEnabled], it takes effect when the wallet is next CREATED
     * (after Disconnect, or an app restart), not on the running session.
     */
    private val _walletPolicy: MutableStateFlow<org.siros.sdk.wallet.WalletPolicyOptions>
    val walletPolicy: StateFlow<org.siros.sdk.wallet.WalletPolicyOptions> get() = _walletPolicy

    init {
        // Read test overrides - set either via the settings sheet UI, or (debug
        // builds only) via `adb shell am start ... --es backend_url ... --es
        // tenant_id ...` - see MainActivity.applyIntentTestOverrides(), which
        // copies matching intent extras into this same prefs store before the
        // ViewModel is constructed.
        val prefs = activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
        _backendUrl = MutableStateFlow(prefs.getString("backend_url", null) ?: DEFAULT_BACKEND_URL)
        _engineUrlOverride = MutableStateFlow(prefs.getString("engine_url", null) ?: "")
        _tenantId = MutableStateFlow(prefs.getString("tenant_id", null) ?: DEFAULT_TENANT_ID)
        // The multi-backend registry (Android-only; see BackendProfiles) -
        // seeded below once the individual settings exist.
        _knownBackends = MutableStateFlow(emptyList())
        _currentBackendId = MutableStateFlow(null)
        // JSON-encoded list (no existing precedent in this prefs store for a
        // List<String> value) - falls back to the single-mirror default
        // when absent or unparseable (e.g. a value written by a future
        // format this build doesn't understand).
        _useWmpProtocol = MutableStateFlow(prefs.getBoolean("use_wmp_protocol", false))
        // Which engine the WMP protocol connects to (the mode), and the
        // remote endpoints - persisted like use_wmp_protocol (the same
        // prefs, the same persist-on-every-update pattern).
        // The fresh-install default (0.26.4, the owner's call): the
        // REMOTE RUST ENGINE - the persisted preference still rules an
        // install that chose one, and the empty endpoint fields derive
        // from the engine base ladder, so the default connects with
        // zero endpoint configuration.
        _wmpEngineMode = MutableStateFlow(
            runCatching {
                org.siros.sdk.wallet.WmpEngineMode.valueOf(
                    prefs.getString("wmp_engine_mode", null) ?: org.siros.sdk.wallet.WmpEngineMode.HTTP_SSE.name,
                )
            }.getOrDefault(org.siros.sdk.wallet.WmpEngineMode.HTTP_SSE),
        )
        _wmpSendUrl = MutableStateFlow(prefs.getString("wmp_send_url", null) ?: "")
        _wmpSseUrl = MutableStateFlow(prefs.getString("wmp_sse_url", null) ?: "")
        // The prioritized provider list (user-configured): local first (the
        // in-process core), the remote binding second - both on by default,
        // so a dead engine fails over to the other. An empty enabled set
        // falls back to the legacy single-mode shape (the wmpEngineMode
        // picker in Settings).
        _engineLocalEnabled = MutableStateFlow(prefs.getBoolean("engine_local_enabled", true))
        _engineRemoteEnabled = MutableStateFlow(prefs.getBoolean("engine_remote_enabled", true))
        // On by default: every deployed engine this sample targets (the dev
        // stack, GDC) runs tenant mode, where the engine bearer is the AS's
        // pseudonymous kind - the user token keeps the flows working but
        // attributes the traffic to the person instead of the tenant.
        _engineTenantTokens = MutableStateFlow(prefs.getBoolean("engine_tenant_tokens", true))
        // Default follows build type (on for debug, off for release) - a
        // manual override either way is persisted across restarts, so e.g. a
        // tester can still flip it on in a release build if needed.
        _showCredentialDetails = MutableStateFlow(
            prefs.getBoolean("show_credential_details", BuildConfig.DEBUG)
        )
        // Raw FlowStep tokens shown alongside the friendly progress label -
        // default false: seeing both together in practice is redundant, the
        // localized label alone is enough. Kept as an opt-in toggle for
        // debugging (was default true during initial rollout).
        _showDiagnosticMessages = MutableStateFlow(
            prefs.getBoolean("show_diagnostic_messages", false)
        )
        _showPhotoIdOnboarding = MutableStateFlow(
            prefs.getBoolean("show_photo_id_onboarding", false)
        )
        // The wallet display name's LOCAL override: the header's
        // "<name>'s Wallet" shows the login's account display name unless
        // the user renames it here. Persisted, null = no override.
        _walletDisplayNameOverride = MutableStateFlow(
            prefs.getString("wallet_display_name_override", null)
        )
        // Core wallet policy (not a UI-only preference like the toggles
        // above) - persisted here, but enforced by SirosWallet itself. Can't
        // set it on `wallet` right here - that property initializes later in
        // declaration order - see its own initializer and rebuildWalletIfNeeded(),
        // both of which apply this value to whichever SirosWallet instance is current.
        _credentialConsumptionPolicy = MutableStateFlow(
            runCatching {
                CredentialConsumptionPolicy.valueOf(
                    prefs.getString("credential_consumption_policy", null) ?: ""
                )
            }.getOrDefault(CredentialConsumptionPolicy.NEVER_CONSUME)
        )
        _preferLocalReaderTrustEvaluation = MutableStateFlow(
            prefs.getBoolean("prefer_local_reader_trust_evaluation", false)
        )
        _readerTrustRootCertificatePem = MutableStateFlow(
            prefs.getString("reader_trust_root_certificate_pem", null) ?: ""
        )
        // The 2026-11-16 additions: same prefs store, same read-once-at-
        // construction pattern as the settings above.
        _registryUrl = MutableStateFlow(prefs.getString("registry_url", null) ?: "")
        _clockToleranceSeconds = MutableStateFlow(
            (prefs.getString("clock_tolerance_seconds", null)?.toLongOrNull()) ?: 60L
        )
        _trustDecisionCacheTtlSeconds = MutableStateFlow(
            (prefs.getString("trust_decision_cache_ttl_seconds", null)?.toLongOrNull()) ?: 300L
        )
        _issuerTrustRootCertificatePem = MutableStateFlow(
            prefs.getString("issuer_trust_root_certificate_pem", null) ?: ""
        )
        // The mode knobs: absent key = the SDK default
        // (REMOTE_WITH_LOCAL_FALLBACK), not a stored name - so a stored
        // REMOTE_ONLY from an older build cannot silently narrow.
        _readerTrustEvaluationMode = MutableStateFlow(
            prefs.getString("reader_trust_evaluation_mode", null)
                ?.let { runCatching { org.siros.sdk.wallet.MdocTrustEvaluationMode.valueOf(it) }.getOrNull() }
                ?: org.siros.sdk.wallet.MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK
        )
        _issuerTrustEvaluationMode = MutableStateFlow(
            prefs.getString("issuer_trust_evaluation_mode", null)
                ?.let { runCatching { org.siros.sdk.wallet.MdocTrustEvaluationMode.valueOf(it) }.getOrNull() }
                ?: org.siros.sdk.wallet.MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK
        )
        _bbsCredentialTypes = MutableStateFlow(
            prefs.getString("bbs_credential_types", null)?.let { raw ->
                runCatching { Json.decodeFromString(ListSerializer(String.serializer()), raw) }.getOrNull()
            } ?: emptyList()
        )
        _engineConnectRetries = MutableStateFlow(
            (prefs.getString("engine_connect_retries", null)?.toIntOrNull()) ?: 2
        )
        // The TS11 tier catalog: OFF = the SDK's issuer-metadata-only
        // behavior (the null config default); ON = a
        // Ts11CredentialTierCatalog over the registry, with its cache
        // windows (TTL/max-stale) alongside.
        _tierCatalogEnabled = MutableStateFlow(
            prefs.getBoolean("tier_catalog_enabled", false)
        )
        _tierCatalogTtlMinutes = MutableStateFlow(
            (prefs.getString("tier_catalog_ttl_minutes", null)?.toLongOrNull()) ?: 60L
        )
        _tierCatalogMaxStaleHours = MutableStateFlow(
            (prefs.getString("tier_catalog_max_stale_hours", null)?.toLongOrNull()) ?: 24L
        )
        _transactionDataEnabled = MutableStateFlow(
            activity.getSharedPreferences(SETTINGS_PREFS, android.content.Context.MODE_PRIVATE).getBoolean("transaction_data_enabled", false),
        )
        _walletPolicy = MutableStateFlow(
            activity.getSharedPreferences(SETTINGS_PREFS, android.content.Context.MODE_PRIVATE).let { p ->
                org.siros.sdk.wallet.WalletPolicyOptions.fromStored { p.getString("$POLICY_PREFIX$it", null) }
            },
        )
        // The backend registry: seeded from the current settings on first
        // run (BackendProfiles.seed), so a user who configured a backend
        // before profiles existed starts with it as their "Default"
        // profile rather than an empty picker. The individual flows above
        // stay the wallet's actual source of truth; the registry is the
        // user's management layer (see switchBackend).
        _knownBackends.value = org.siros.sdk.sample.BackendProfiles.seed(
            activity,
            _backendUrl.value,
            _tenantId.value,
            _engineUrlOverride.value,
        )
        _currentBackendId.value = org.siros.sdk.sample.BackendProfiles.currentId(activity)
    }

    // ── Payment confirmation (EC TS12) ──────────────────────────────

    private val transactionConsentGate = TransactionConsentGate()

    /** A payment confirmation the SDK asked to show, until the user answers. */
    val pendingTransactionConsent: StateFlow<org.siros.sdk.wallet.TransactionConsentRequest?> = transactionConsentGate.pending

    /** The user's answer to the pending payment confirmation. */
    fun answerTransactionConsent(confirmed: Boolean) = transactionConsentGate.answer(confirmed)

    // ── the WMP consent ask ───────────────────────────────────────────

    /** The engine's consent ask, on screen until the user answers. */
    private val _pendingWmpConsentAsk = MutableStateFlow<PendingWmpConsentAsk?>(null)

    /** The WMP consent ask the SDK wants shown, until the user answers. */
    val pendingWmpConsentAsk: StateFlow<PendingWmpConsentAsk?> get() = _pendingWmpConsentAsk

    /** The user's answer to [shown], which must be the pending one (a stale dialog's answer is ignored). */
    fun answerWmpConsentAsk(shown: PendingWmpConsentAsk, agreed: Boolean) {
        if (_pendingWmpConsentAsk.value === shown) _pendingWmpConsentAsk.value = null
        shown.answer.complete(agreed)
    }

    /** The user's ruling on a credential-match ambiguity: the wallet picks its first match. */
    fun ambiguityWalletChooses(pending: PendingAmbiguity) {
        pending.answer.complete(org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity.walletChoice)
    }

    /** The user CANCELLED the ambiguity dialog: the presentation is refused outright. */
    fun ambiguityDeclined(pending: PendingAmbiguity) {
        pending.answer.complete(org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity.Declined)
    }

    /** The user chose these matches from the ambiguity dialog. */
    fun ambiguityUserChooses(
        pending: PendingAmbiguity,
        picks: List<org.siros.sdk.wallet.WalletEventListener.ConsentSelection>,
    ) {
        pending.answer.complete(org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity.UserChoice(picks))
    }

    /** Applies the persisted setting and the consent hook to [target]. */
    private fun configureTransactionData(target: SirosWallet) {
        target.transactionDataEnabled = _transactionDataEnabled.value
        target.transactionConsentHandler = transactionConsentGate.handler
    }

    /** Persists the setting and applies it to the wallet now; it governs flows started afterwards. */
    fun updateTransactionDataEnabled(enabled: Boolean) {
        _transactionDataEnabled.value = enabled
        wallet.transactionDataEnabled = enabled
        // The app's own settings file, not the test-overrides one the older toggles share.
        activity.getSharedPreferences(SETTINGS_PREFS, android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("transaction_data_enabled", enabled)
            .apply()
    }

    private val _transactionLog = MutableStateFlow<List<org.siros.sdk.wallet.TransactionLogEntry>>(emptyList())
    val transactionLog: StateFlow<List<org.siros.sdk.wallet.TransactionLogEntry>> = _transactionLog
    private val _showTransactionLog = MutableStateFlow(false)
    val showTransactionLog: StateFlow<Boolean> = _showTransactionLog

    fun openTransactionLog() {
        _showTransactionLog.value = true
        viewModelScope.launch { _transactionLog.value = wallet.getTransactionLog() }
    }

    fun closeTransactionLog() {
        _showTransactionLog.value = false
    }

    /** Set by the SDK's refusal callback just before the matching flow error, so that error can be worded here. */
    private var lastTransactionRefusal: Pair<String, org.siros.sdk.credentials.TransactionDataReason>? = null

    // .trim(): the settings inputs are typed on a phone keyboard, and a
    // trailing line break survives into the saved URL — the
    // flow_start-rejection report's companion finding (2026-12-04): the
    // login answered IllegalArgumentException "Invalid URL host" with
    // the break inside the quoted host, until the URL was re-entered.
    // BackendRegistryCard's own save already trims (line 232); these
    // three are the other inputs that reach the wallet untrimmed.
    fun updateBackendUrl(url: String) { _backendUrl.value = url.trim() }
    fun updateTenantId(id: String) { _tenantId.value = id.trim() }
    fun updateEngineUrl(url: String) { _engineUrlOverride.value = url.trim() }

    // ── The backend registry (multi-backend; see BackendProfiles) ────────

    /**
     * Every backend the user has registered, seeded from the current
     * settings on first run (BackendProfiles.seed). The individual
     * `_backendUrl`-style flows stay the single source the wallet reads;
     * the registry is what the user manages.
     */
    /**
     * Upserts a profile into the registry. The caller hands the complete
     * profile (an edited copy); the id decides add vs edit.
     *
     * Editing the CURRENT backend also materializes the edit into the
     * individual connection settings (the prefs every reader consumes) -
     * found in review 2026-11-16: an edit to the active profile previously
     * changed only the registry, so the app kept running against the OLD
     * values until the user switched away and back. The materialization is
     * the same one [switchBackend] performs, minus the logout: the
     * settings are pre-login by design, and an in-place edit takes effect
     * at the next wallet construction, exactly like typing into the
     * pre-login fields does.
     */
    fun saveBackendProfile(profile: org.siros.sdk.sample.BackendProfile) {
        val next = _knownBackends.value.filterNot { it.id == profile.id } + profile
        _knownBackends.value = next
        org.siros.sdk.sample.BackendProfiles.save(activity, next)
        if (profile.id == _currentBackendId.value) {
            materializeBackendProfile(profile)
        }
    }

    /** Writes a profile into the individual connection prefs and flows. */
    private fun materializeBackendProfile(profile: org.siros.sdk.sample.BackendProfile) {
        val prefs = activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
        _backendUrl.value = profile.backendUrl
        _tenantId.value = profile.tenantId
        _engineUrlOverride.value = profile.engineUrl
        prefs.edit()
            .putString("backend_url", profile.backendUrl)
            .putString("tenant_id", profile.tenantId)
            .putString("engine_url", profile.engineUrl)
            .apply()
    }

    fun deleteBackendProfile(id: String) {
        // The current backend cannot be deleted out from under the active
        // wallet: switch away first, then delete.
        if (id == _currentBackendId.value) return
        val next = _knownBackends.value.filterNot { it.id == id }
        _knownBackends.value = next
        org.siros.sdk.sample.BackendProfiles.save(activity, next)
    }

    /**
     * Switches the app to a registered backend. Materializes the profile
     * into the individual connection prefs (the keys every existing reader
     * consumes), marks it current, and disconnects the active wallet: the
     * wallet's account, credentials and cached trust are bound to the
     * backend they came from, so a switch is a logout followed by a login
     * against the new backend. No silent cross-backend anything.
     */
    fun switchBackend(id: String) {
        val profile = _knownBackends.value.firstOrNull { it.id == id } ?: return
        materializeBackendProfile(profile)
        org.siros.sdk.sample.BackendProfiles.saveCurrentId(activity, profile.id)
        _currentBackendId.value = profile.id
        disconnect()
    }

    /**
     * Resolves the engine URL to actually connect to: an explicit override if
     * the user typed one, otherwise derived from the current backend URL -
     * same origin for any remote/reverse-proxied deployment (engine traffic
     * is split from backend traffic by path, e.g. wallet-proxy's
     * /api/v2/wallet, not by port), or backendUrl with the port swapped to
     * 8082 for plain localhost dev (where the engine really is a separate
     * listener on the same host).
     */
    private fun resolvedEngineUrl(): String {
        val override = _engineUrlOverride.value.trim()
        if (override.isNotBlank()) return override
        val backend = _backendUrl.value
        val isLocalhost = backend.contains("127.0.0.1") || backend.contains("localhost")
        return if (isLocalhost) backend.replace(Regex(":\\d+(?=/|$)"), ":8082") else backend
    }
    fun updateUseWmpProtocol(enabled: Boolean) {
        _useWmpProtocol.value = enabled
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("use_wmp_protocol", enabled)
            .apply()
    }

    /**
     * Updates and persists the engine mode (which engine the WMP protocol
     * connects to), and the remote endpoints with it - [updateWmpEngineMode]
     * keeps the pair consistent, so this is the single entry the settings UI
     * calls. A mode change takes effect at the next wallet construction
     * (the settings are pre-login by design).
     */
    fun updateWmpEngineMode(mode: org.siros.sdk.wallet.WmpEngineMode, sendUrl: String, sseUrl: String) {
        _wmpEngineMode.value = mode
        _wmpSendUrl.value = sendUrl
        _wmpSseUrl.value = sseUrl
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putString("wmp_engine_mode", mode.name)
            .putString("wmp_send_url", sendUrl)
            .putString("wmp_sse_url", sseUrl)
            .apply()
    }

    fun updateEngineLocalEnabled(enabled: Boolean) {
        _engineLocalEnabled.value = enabled
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("engine_local_enabled", enabled)
            .apply()
    }

    fun updateEngineRemoteEnabled(enabled: Boolean) {
        _engineRemoteEnabled.value = enabled
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("engine_remote_enabled", enabled)
            .apply()
    }

    fun updateEngineTenantTokens(enabled: Boolean) {
        _engineTenantTokens.value = enabled
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("engine_tenant_tokens", enabled)
            .apply()
    }

    fun updateShowCredentialDetails(enabled: Boolean) {
        _showCredentialDetails.value = enabled
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("show_credential_details", enabled)
            .apply()
    }

    fun updateShowDiagnosticMessages(enabled: Boolean) {
        _showDiagnosticMessages.value = enabled
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("show_diagnostic_messages", enabled)
            .apply()
    }

    fun updateShowPhotoIdOnboarding(enabled: Boolean) {
        _showPhotoIdOnboarding.value = enabled
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("show_photo_id_onboarding", enabled)
            .apply()
    }

    /**
     * Whether [credentials] already includes the PhotoID credential (see
     * [SIROS_ID_CREDENTIAL_CONFIGURATION_ID]'s doc comment) - Home's
     * onboarding CTA (gated by [showPhotoIdOnboarding]) only makes sense
     * to offer when it's still missing.
     */
    fun hasPhotoIdCredential(credentials: List<StoredCredential>): Boolean =
        credentials.any { it.credentialConfigurationId == SIROS_ID_CREDENTIAL_CONFIGURATION_ID }

    fun updateCredentialConsumptionPolicy(policy: CredentialConsumptionPolicy) {
        _credentialConsumptionPolicy.value = policy
        wallet.credentialConsumptionPolicy = policy
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putString("credential_consumption_policy", policy.name)
            .apply()
    }

    fun updatePreferLocalReaderTrustEvaluation(enabled: Boolean) {
        _preferLocalReaderTrustEvaluation.value = enabled
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putBoolean("prefer_local_reader_trust_evaluation", enabled)
            .apply()
    }

    /** Persists the policy; takes effect on the wallet [rebuildWalletIfNeeded] next creates - see [walletPolicy]. */
    fun updateWalletPolicy(options: org.siros.sdk.wallet.WalletPolicyOptions) {
        _walletPolicy.value = options
        activity.getSharedPreferences(SETTINGS_PREFS, android.content.Context.MODE_PRIVATE).edit().apply {
            options.toStored().forEach { (k, v) -> putString("$POLICY_PREFIX$k", v) }
        }.apply()
    }

    fun updateReaderTrustRootCertificatePem(pem: String) {
        _readerTrustRootCertificatePem.value = pem
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putString("reader_trust_root_certificate_pem", pem)
            .apply()
    }

    // ── The 2026-11-16 settings-coverage additions: same store, same
    // persist-on-every-update pattern; applied at the next wallet
    // construction (buildWalletConfig) ──────────────────────────────

    fun updateRegistryUrl(url: String) {
        _registryUrl.value = url
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("registry_url", url).apply()
    }

    fun updateClockToleranceSeconds(seconds: Long) {
        _clockToleranceSeconds.value = seconds
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("clock_tolerance_seconds", seconds.toString()).apply()
    }

    fun updateTrustDecisionCacheTtlSeconds(seconds: Long) {
        _trustDecisionCacheTtlSeconds.value = seconds
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("trust_decision_cache_ttl_seconds", seconds.toString()).apply()
    }

    fun updateIssuerTrustRootCertificatePem(pem: String) {
        _issuerTrustRootCertificatePem.value = pem
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("issuer_trust_root_certificate_pem", pem).apply()
    }

    fun updateReaderTrustEvaluationMode(mode: org.siros.sdk.wallet.MdocTrustEvaluationMode) {
        _readerTrustEvaluationMode.value = mode
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("reader_trust_evaluation_mode", mode.name).apply()
    }

    fun updateIssuerTrustEvaluationMode(mode: org.siros.sdk.wallet.MdocTrustEvaluationMode) {
        _issuerTrustEvaluationMode.value = mode
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("issuer_trust_evaluation_mode", mode.name).apply()
    }

    fun updateBbsCredentialTypes(types: List<String>) {
        _bbsCredentialTypes.value = types
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putString("bbs_credential_types", Json.encodeToString(ListSerializer(String.serializer()), types))
            .apply()
    }

    fun updateEngineConnectRetries(retries: Int) {
        _engineConnectRetries.value = retries
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("engine_connect_retries", retries.toString()).apply()
    }

    // The TS11 tier catalog (see _tierCatalogEnabled): on/off plus the
    // cache windows. Applied at the next wallet construction, same as the
    // other build-time knobs.
    fun updateTierCatalogEnabled(enabled: Boolean) {
        _tierCatalogEnabled.value = enabled
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putBoolean("tier_catalog_enabled", enabled).apply()
    }

    fun updateTierCatalogTtlMinutes(minutes: Long) {
        _tierCatalogTtlMinutes.value = minutes
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("tier_catalog_ttl_minutes", minutes.toString()).apply()
    }

    fun updateTierCatalogMaxStaleHours(hours: Long) {
        _tierCatalogMaxStaleHours.value = hours
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("tier_catalog_max_stale_hours", hours.toString()).apply()
    }

    // ── Plugin / R2PS configuration ──────────────────────────────────

    /**
     * Which plugin tab is currently open in [WscdScreen] (also the plugin
     * lifecycle actions there - Enroll/Rotate/Destroy/Refresh - operate on;
     * see [activePluginId]). Purely an internal "which tab" UI detail now,
     * NOT a second source of truth for the user's actual WSCD preference -
     * that's [wscdGlobalOverride] (persisted, feeds
     * [org.siros.sdk.wallet.WscdSelectionPolicy]), which this used to
     * duplicate via an separate in-memory-only chip picker. [selectPlugin]
     * only changes which tab is shown/diagnosed; it does NOT persist
     * anything - persisting a preference is now only ever done through
     * [setWscdGlobalOverride] (the tab's own "Preferred WSCD" toggle), and
     * the very first time this session learns the persisted override (see
     * [refreshWscdUserOverrides]) it seeds this StateFlow from it, so the
     * tab shown after login/reconnect matches the user's saved preference
     * rather than always defaulting to the same BuildConfig-based guess
     * below.
     */
    private val _selectedPluginId = MutableStateFlow(
        if (BuildConfig.R2PS_ENABLED) "r2ps" else "softkey",
    )
    val selectedPluginId: StateFlow<String> = _selectedPluginId

    /** Set once [refreshWscdUserOverrides] has seeded [_selectedPluginId] from the persisted override - see that function. */
    private var initialPluginTabSeeded = false

    private val _r2psEnabled = MutableStateFlow(BuildConfig.R2PS_ENABLED)
    val r2psEnabled: StateFlow<Boolean> = _r2psEnabled

    private val _r2psServerUrl = MutableStateFlow(DEFAULT_R2PS_URL)
    val r2psServerUrl: StateFlow<String> = _r2psServerUrl

    /**
     * Which physical transport [registerFido2OnSigner] wires up - dev-screen
     * toggle. Declared here, before [wallet], since [buildWalletConfig] (run
     * as part of constructing [wallet]) reads it via [buildWscdKeystore] ->
     * [registerFido2OnSigner] - a property read inside another property's
     * initializer must already be initialized itself, i.e. appear earlier in
     * the class body (see [_selectedPluginId] above for the same
     * constraint). Reading it before this declaration existed threw a NPE
     * from [MutableStateFlow.getValue] at construction time - a real bug,
     * not just a theoretical ordering concern.
     */
    private val _fido2TransportMode = MutableStateFlow(Fido2TransportMode.AUTO)
    val fido2TransportMode: StateFlow<Fido2TransportMode> = _fido2TransportMode
    fun setFido2TransportMode(mode: Fido2TransportMode) { _fido2TransportMode.value = mode }

    /**
     * Switch [WscdScreen]'s active plugin tab - also registers/restores
     * that plugin on the live diagnostic manager ([wallet]'s
     * [SirosWallet.wscdManager]) if it isn't already, so a previously
     * enrolled key (restored from privatedata - see [registerFido2OnSigner])
     * shows up in the Stored Keys list immediately, without the user
     * needing to tap Enroll again (which would create a brand NEW key
     * rather than just reveal the existing one).
     *
     * Deliberately does NOT persist anything - this is tab navigation, not
     * a preference change (see [_selectedPluginId]'s doc comment). To make
     * a plugin the persisted preference, use [setWscdGlobalOverride]
     * instead (the tab's "Preferred WSCD" toggle).
     */
    fun selectPlugin(pluginId: String) {
        _selectedPluginId.value = pluginId
        _r2psEnabled.value = pluginId == "r2ps"
        val manager = wallet.wscdManager ?: return
        when (pluginId) {
            "fido2" -> {
                registerFido2OnSigner(manager)
                restoreFido2PluginState()
            }
            "r2ps" -> registerR2psOnSigner(manager)
        }
        refreshWscdInfo()
    }
    fun updateR2psEnabled(enabled: Boolean) {
        _r2psEnabled.value = enabled
        if (enabled) _selectedPluginId.value = "r2ps"
        else if (_selectedPluginId.value == "r2ps") _selectedPluginId.value = "softkey"
    }
    fun updateR2psServerUrl(url: String) { _r2psServerUrl.value = url }

    /**
     * Developer-supplied pre-population for [WalletConfig.defaultWscdMapping]
     * - lets an integrator that already knows the right plugin for a given
     * (issuer, credentialType) pair skip [pendingWscdChoice] entirely (see
     * [org.siros.sdk.wallet.WscdSelectionPolicy]'s resolution order). This is
     * host-app/dev config, not an end-user preference, so it's edited from
     * [WscdScreen]'s collapsible Developer section rather than its always-
     * visible one, and - like [selectedPluginId]/[r2psServerUrl] - is in-
     * memory only (not persisted across app restarts): a real integrator
     * would supply this as a genuine compile-time config value, not a
     * runtime user setting.
     */
    private val _defaultWscdMappingText = MutableStateFlow(
        // The persisted F.18 mapping table (see updateDefaultWscdMappingText
        // for the 2026-11-16 persistence change); blank = none.
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .getString("default_wscd_mapping_text", null) ?: ""
    )
    val defaultWscdMappingText: StateFlow<String> = _defaultWscdMappingText

    /**
     * Parsed form of [defaultWscdMappingText]: one `issuer|credentialType=pluginId`
     * entry per line, blank lines and lines missing `=` ignored. Directly
     * usable as [WalletConfig.defaultWscdMapping] (same `"issuer|credentialType"`
     * key shape that class documents).
     */
    private val _defaultWscdMapping = MutableStateFlow(
        // Parsed at declaration from the SAME persisted text (not a second
        // read that could disagree): the wallet's buildWalletConfig reads
        // this from [wallet]'s initializer, which runs BEFORE any body
        // statement below - so anything not initialized here is empty-map
        // at the only moment it matters.
        _defaultWscdMappingText.value.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && it.contains('=') }
            .associate { line ->
                val (key, pluginId) = line.split('=', limit = 2)
                key.trim() to pluginId.trim()
            }
    )

    /**
     * Updates and persists the default WSCD mapping (F.18's
     * "issuer|credentialType=pluginId" pre-population table). Previously
     * in-memory only (a restart silently wiped a demo's mapping); the
     * 2026-11-16 settings restructure moved the editor into the general
     * settings structure, where a value that survives a restart is the
     * least a settings field owes its user. The "a real integrator
     * supplies compile-time config" story is unchanged - the persistence
     * is host-app prefs, not anything the SDK itself stores.
     */
    fun updateDefaultWscdMappingText(text: String) {
        _defaultWscdMappingText.value = text
        _defaultWscdMapping.value = text.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && it.contains('=') }
            .associate { line ->
                val (key, pluginId) = line.split('=', limit = 2)
                key.trim() to pluginId.trim()
            }
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putString("default_wscd_mapping_text", text)
            .apply()
    }

    // ── TS11 registry discovery (best-effort, see WscdScreen.Ts11DiscoveryCard) ──

    /**
     * Result of the last [discoverTs11Schemas] call, for [WscdScreen]'s
     * common (not per-plugin) "Discover from TS11 Registry" action -
     * queries the real `registry.siros.org` directly (see
     * [org.siros.sdk.credentials.Ts11RegistryClient]'s doc comment for why
     * this is preferable to go-wallet-backend's `/type-metadata`
     * cache/proxy for this purpose), and resolves each entry's real display
     * identity (`vct`/`doctype` + name/description) via
     * [Ts11CredentialDiscovery] - a raw registry entry only carries an
     * opaque UUID, not a human name, at the list level (see that class's
     * doc comment). Deliberately minimal: this only fetches and displays
     * candidates filtered by nominal tier match; it does not itself write
     * anything into [defaultWscdMappingText] (see [Ts11DiscoveryCard]'s
     * "Add"/"Add all" actions in WscdScreen.kt for that, and its doc
     * comment for the known issuer-less-schema limitation).
     */
    private val _ts11DiscoveredCredentials = MutableStateFlow<List<Ts11DiscoveredCredential>>(emptyList())
    val ts11DiscoveredCredentials: StateFlow<List<Ts11DiscoveredCredential>> = _ts11DiscoveredCredentials

    private val _ts11DiscoveryInProgress = MutableStateFlow(false)
    val ts11DiscoveryInProgress: StateFlow<Boolean> = _ts11DiscoveryInProgress

    fun discoverTs11Schemas() {
        if (_ts11DiscoveryInProgress.value) return
        _ts11DiscoveryInProgress.value = true
        viewModelScope.launch {
            try {
                // The CONFIGURED registry URL feeds the discovery (2026-11-16
                // registry-dedup): Ts11RegistryClient defaults to the
                // public registry.siros.org, so the Backends "TS11 registry
                // URL" setting previously never reached this fetch - two
                // registry URLs, two fetchers, no wiring. The configured URL
                // rides first in the sources list (the client tries sources
                // in order and merges); the public default stays as a
                // fallback source, so a blank/demo configuration keeps the
                // public catalog.
                val configured = _registryUrl.value.trim().trimEnd('/')
                val sources = buildList {
                    if (configured.isNotBlank()) add(configured)
                    add(org.siros.sdk.credentials.Ts11RegistryClient.DEFAULT_REGISTRY_URL)
                }
                _ts11DiscoveredCredentials.value =
                    Ts11CredentialDiscovery(
                        registryClient = org.siros.sdk.credentials.Ts11RegistryClient(sources = sources),
                    ).discover()
            } catch (e: Exception) {
                Log.w(TAG, "TS11 registry discovery failed", e)
            } finally {
                _ts11DiscoveryInProgress.value = false
            }
        }
    }

    // ── Add-credential state ────────────────────────────────────────

    private val _availableCredentials = MutableStateFlow<List<CredentialOffer>>(emptyList())
    val availableCredentials: StateFlow<List<CredentialOffer>> = _availableCredentials

    private val _isLoadingOffers = MutableStateFlow(false)
    val isLoadingOffers: StateFlow<Boolean> = _isLoadingOffers

    /** The SDK is refreshing the issuer catalog in the background while a (cached) list is already shown: a subtle indicator only. */
    private val _isRefreshingOffers = MutableStateFlow(false)
    val isRefreshingOffers: StateFlow<Boolean> = _isRefreshingOffers
    private var offersJob: kotlinx.coroutines.Job? = null

    private val _showAddCredential = MutableStateFlow(false)
    val showAddCredential: StateFlow<Boolean> = _showAddCredential

    /** Offer pending user confirmation before issuance starts. */
    private val _pendingIssuanceOffer = MutableStateFlow<CredentialOffer?>(null)
    val pendingIssuanceOffer: StateFlow<CredentialOffer?> = _pendingIssuanceOffer
    private val _pendingIssuanceSelections = MutableStateFlow<Set<String>>(emptySet())
    val pendingIssuanceSelections: StateFlow<Set<String>> = _pendingIssuanceSelections
    private var issuanceConsentContinuation: kotlinx.coroutines.CancellableContinuation<List<String>?>? = null
    private var issuanceConsentOpenedAddCredential = false

    fun toggleIssuanceConfiguration(configurationId: String, selected: Boolean) {
        _pendingIssuanceSelections.value = _pendingIssuanceSelections.value.toMutableSet().apply {
            if (selected) add(configurationId) else remove(configurationId)
        }
    }

    // ── Credential detail state ─────────────────────────────────────

    private val _selectedCredential = MutableStateFlow<StoredCredential?>(null)
    val selectedCredential: StateFlow<StoredCredential?> = _selectedCredential

    /**
     * Why each held credential cannot currently be used, by credential id -
     * the outcome of DIIP's Validity and Revocation Algorithm, which the SDK
     * runs (see `SirosWallet.refreshCredentialStatuses`). Credentials absent
     * from the map are usable.
     *
     * Held here rather than computed per card: evaluating it can fetch the
     * issuer's Token Status List, which is not something a Compose render
     * should do.
     */
    private val _credentialStatuses = MutableStateFlow<Map<Long, CredentialStatus>>(emptyMap())
    val credentialStatuses: StateFlow<Map<Long, CredentialStatus>> = _credentialStatuses

    /** The DIIP release this wallet's wire behaviour follows - see [WalletConfig.diipProfile]. */
    val diipProfile: org.siros.sdk.credentials.interop.DiipProfile get() = wallet.diipProfile

    /**
     * The credential set the published statuses describe, so a state emission
     * that did not change it does no work. `Ready`/`FlowActive` are emitted on
     * every engine progress update during a long issuance or presentation, and
     * each evaluation re-parses every credential and may fetch a status list.
     */
    private var statusesEvaluatedFor: List<Long>? = null
    private var statusesEvaluatedAt: Long = 0
    private var credentialStatusJob: Job? = null

    private fun refreshCredentialStatuses(credentials: List<StoredCredential>, force: Boolean = false) {
        val ids = credentials.map { it.id }.sorted()
        val now = System.currentTimeMillis()
        // Skipping an unchanged credential set is what keeps a long flow from
        // re-evaluating on every progress update. It must not mean "never
        // again", though: a status list that was unreachable becomes
        // reachable, and a suspension gets lifted, without any credential
        // being added or removed.
        val stale = now - statusesEvaluatedAt >= STATUS_REEVALUATION_INTERVAL_MS
        if (!force && !stale && ids == statusesEvaluatedFor) return
        statusesEvaluatedFor = ids
        statusesEvaluatedAt = now

        // Evaluating a credential's status parses it (CBOR, for an mdoc) and
        // can fetch and verify the issuer's status list, so it runs off the
        // main dispatcher; only the result is published back to the UI.
        //
        // Cancelling any refresh still in flight keeps overlapping evaluations
        // from racing to publish, and means the newest credential set wins
        // rather than whichever evaluation happens to finish last.
        credentialStatusJob?.cancel()
        credentialStatusJob = viewModelScope.launch {
            val statuses = withContext(Dispatchers.Default) {
                runCatching { wallet.refreshCredentialStatuses() }
            }.getOrElse {
                Log.w(TAG, "Could not refresh credential statuses", it)
                statusesEvaluatedFor = null
                statusesEvaluatedAt = 0
                return@launch
            }
            _credentialStatuses.value = statuses.filterValues { it != CredentialStatus.VALID }
        }
    }

    // ── Presentation history ────────────────────────────────────────

    private val _presentationHistory = MutableStateFlow<List<PresentationRecord>>(emptyList())
    val presentationHistory: StateFlow<List<PresentationRecord>> = _presentationHistory

    private val _showHistory = MutableStateFlow(false)
    val showHistory: StateFlow<Boolean> = _showHistory

    // ── Activate (QR scan + proximity engagement) state ─────────────

    /** Which mode the merged Activate screen is showing; null means Activate is closed. */
    enum class ActivateMode { Qr, Proximity }

    private val _activateMode = MutableStateFlow<ActivateMode?>(null)
    val activateMode: StateFlow<ActivateMode?> = _activateMode

    /** Opens Activate, always starting in QR mode (the default engagement path). */
    fun openActivate() {
        _activateMode.value = ActivateMode.Qr
    }

    /** Switches an already-open Activate screen into proximity/BLE mode. */
    fun switchToProximityEngagement() {
        _activateMode.value = ActivateMode.Proximity
    }

    /** Leaves Activate entirely, from either mode. */
    fun closeActivate() {
        _activateMode.value = null
    }

    /**
     * Non-null while a QR-triggered flow has been handed off to the wallet/engine
     * but no [WalletState.FlowActive]/[WalletState.Error] has arrived yet.
     *
     * Some issuers/verifiers (e.g. geneva2026.mdoc.online) are slow enough here
     * that, without this, the user sees the scanner close and then... nothing,
     * for long enough to think the scan didn't register and re-scan. The value
     * is the flow type ("issuance"/"presentation"), used to pick the right
     * "Contacting issuer/verifier…" copy; cleared in [observeWalletState] the
     * moment a real subsequent state (FlowActive, Error) takes over, or from
     * [handleQrResult]'s own catch/cancel paths.
     */
    private val _flowStarting = MutableStateFlow<String?>(null)
    val flowStarting: StateFlow<String?> = _flowStarting

    private var flowStartJob: Job? = null
    private var currentFlowParty = FlowParty.UNKNOWN
    private val flowStartDeadline = FlowStartDeadline(viewModelScope, onTimeout = ::onFlowStartTimeout)

    private fun beginFlowStart(flowType: String, party: FlowParty) {
        currentFlowParty = party
        _flowStarting.value = flowType
        flowStartDeadline.arm()
    }

    private fun finishFlowStart() {
        flowStartDeadline.clear()
        _flowStarting.value = null
    }

    private fun onFlowStartTimeout() {
        val party = currentFlowParty
        flowStartJob?.cancel()
        flowStartJob = null
        finishFlowStart()
        // The remote flow may have registered just before the deadline. Refuse it as well; there
        // is no engine flow left to complete after this terminal UI state.
        wallet.cancelCurrentFlow()
        val message = flowStartTimeoutMessage(party)
        errorJournal.record(
            title = activity.getString(R.string.error_journal_flow_title),
            summary = message,
            context = "flow start timeout",
        )
        _flowErrorDialog.value = FlowErrorInfo(message, canRetry = lastFlowRetry != null)
    }

    /** Dismiss the "starting…" step (e.g. user tapped Cancel before any flow state arrived). */
    fun cancelFlowStarting() {
        flowStartJob?.cancel()
        flowStartJob = null
        finishFlowStart()
        // Best-effort: if the engine actually registered a flow just as this ran,
        // this also cancels it server-side; cancelCurrentFlow() is a no-op otherwise.
        wallet.cancelCurrentFlow()
    }

    // ── Proximity (ISO 18013-5) engagement dependencies ──────────────
    // Navigation state lives above in `activateMode` - proximity is one of
    // Activate's two modes, not its own independent screen.

    /** For `BlePeripheralServer`'s injected `getCredentials` dependency - see its constructor doc comment. */
    suspend fun getCredentialsForProximity() = wallet.getCredentials()

    /** For `BlePeripheralServer`'s injected `signPresentation` dependency. */
    suspend fun signMdocPresentationForProximity(
        credentialId: Long,
        disclosedClaims: List<String>?,
        sessionTranscriptBytes: ByteArray,
    ) = wallet.signMdocPresentationForProximity(credentialId, disclosedClaims, sessionTranscriptBytes)

    /** For `BlePeripheralServer`/`BleCentralClient`'s injected `filterEligible` dependency. */
    suspend fun filterEligibleForProximity(instances: List<StoredCredential>): List<StoredCredential> =
        wallet.eligibleInstances(instances)

    /** For `PresentationConsentScreen`'s exhausted-query precheck - see [SirosWallet.availableKeyIds]. */
    suspend fun currentAvailableKeyIds(): Set<String> = wallet.availableKeyIds()

    /**
     * For `BlePeripheralServer`/`BleCentralClient`'s injected `evaluateReaderTrust`
     * dependency - adapts `SirosWallet.evaluateReaderTrust`'s richer
     * `TrustResult` (shared with the verifier/issuer trust paths) down to
     * `MdocProximitySession`'s narrower `ReaderTrustResult`.
     */
    suspend fun evaluateReaderTrustForProximity(x5chain: List<ByteArray>): org.siros.sdk.keystore.mdoc.ReaderTrustResult {
        val result = wallet.evaluateReaderTrust(x5chain)
        return org.siros.sdk.keystore.mdoc.ReaderTrustResult(
            trusted = result.trusted,
            reason = result.reason,
            entityName = result.entityName,
        )
    }

    // ── Loading / error feedback ────────────────────────────────────

    private val _isLoading = MutableStateFlow(false)
    val isLoading: StateFlow<Boolean> = _isLoading

    private val _errorMessage = MutableStateFlow<String?>(null)
    val errorMessage: StateFlow<String?> = _errorMessage

    // ── The error journal (the "Recent errors" screen) ────────────────
    //
    // A snackbar alone auto-dismisses in seconds and loses the failure
    // entirely; the journal keeps the last N (configurable in Settings,
    // default 10) with a title, a summary and the technical trail the user
    // must choose to see. Reachable from the snackbar's "Details" action and
    // the menu's "Recent errors" row.

    /**
     * The journal's cap, as a persisted setting (the 2026-11-16 settings
     * restructure: the hard-coded 10 was the one journal knob the audit
     * found unexposed). Declared BEFORE [errorJournal] (textual order) so
     * the journal can be constructed at the persisted cap.
     */
    private val _journalMaxEntries: MutableStateFlow<Int> = MutableStateFlow(
        (activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .getString("journal_max_entries", null)?.toIntOrNull()) ?: 10
    )
    val journalMaxEntries: StateFlow<Int> = _journalMaxEntries

    /** The journal itself; entries flow to the screen (capped at the persisted cap, persisted across restarts). */
    private val errorJournal = ErrorJournal(
        java.io.File(activity.filesDir, "message_journal.json")
    ).apply { setMaxEntries(_journalMaxEntries.value) }
    val errorJournalEntries: StateFlow<List<ErrorJournalEntry>> = errorJournal.entries

    /** Sets and persists the journal cap; the journal trims immediately. */
    fun updateJournalMaxEntries(cap: Int) {
        val clamped = cap.coerceAtLeast(1)
        _journalMaxEntries.value = clamped
        errorJournal.setMaxEntries(clamped)
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit().putString("journal_max_entries", clamped.toString()).apply()
    }

    /** The journal screen is open (menu row, snackbar action). */
    private val _showErrorJournal = MutableStateFlow(false)
    val showErrorJournal: StateFlow<Boolean> = _showErrorJournal

    fun openErrorJournal() { _errorMessage.value = null; _showErrorJournal.value = true }
    fun closeErrorJournal() { _showErrorJournal.value = false }
    fun clearErrorJournal() { errorJournal.clear() }


    /**
     * The ONE funnel every failure goes through: journal it (title + summary +
     * the technical trail), then show the snackbar. [cause] rides into the
     * entry's details; [titleRes] names the class of event;
     * [context]/[contact] are reserved for support routing and render only
     * when a source provides them.
     */
    private fun reportError(
        summary: String,
        cause: Throwable? = null,
        titleRes: Int = R.string.error_journal_generic_title,
        details: String? = null,
        context: String? = null,
        contact: String? = null,
    ) {
        errorJournal.record(
            title = activity.getString(titleRes),
            summary = summary,
            details = details,
            cause = cause,
            context = context,
            contact = contact,
        )
        _errorMessage.value = summary
    }

    fun clearError() { _errorMessage.value = null }

    /**
     * The INFO funnel: a non-error confirmation journalled alongside the
     * errors (severity INFO) and shown as the info snackbar. The journal
     * covers both classes; the screen filters by severity.
     */
    private fun reportInfo(
        summary: String,
        titleRes: Int = R.string.error_journal_info_title,
        details: String? = null,
        context: String? = null,
    ) {
        errorJournal.record(
            title = activity.getString(titleRes),
            summary = summary,
            severity = JournalSeverity.INFO,
            details = details,
            context = context,
        )
        _infoMessage.value = summary
    }

    // ── Info feedback (non-error, transient confirmations e.g. batch receipt) ─

    private val _infoMessage = MutableStateFlow<String?>(null)
    val infoMessage: StateFlow<String?> = _infoMessage

    /** Whether the CURRENT info message is a credential-received one (the snackbar's "Show me" rides only on it). */
    private val _infoShowsCredential = MutableStateFlow(false)
    val infoShowsCredential: StateFlow<Boolean> = _infoShowsCredential

    fun clearInfo() { _infoMessage.value = null; _infoShowsCredential.value = false }

    /**
     * Credentials received so far in the current flow. Flows in this app run
     * one at a time, so a plain counter reset on consumption (in
     * onFlowComplete) is enough - no need to key it by flowId, which
     * onCredentialReceived doesn't carry anyway.
     */
    private var receivedCredentialCount = 0

    /** The last credential a flow delivered — the "Show me" snackbar action's target. */
    private var lastReceivedCredential: StoredCredential? = null

    // ── Flow error feedback (issuance/presentation flows that fail server-side,
    // e.g. an untrusted issuer) ──────────────────────────────────────────────
    // Distinct from the transient Snackbar above: a flow error is terminal for
    // that flow (see SirosWallet's WalletEventListener.onFlowError), so the
    // user needs an explicit next action rather than a message that auto-dismisses.

    /** Re-runs whichever flow-starting call (QR scan or offer button) last ran, for Retry. */
    private var lastFlowRetry: (() -> Unit)? = null

    private val _flowErrorDialog = MutableStateFlow<FlowErrorInfo?>(null)
    val flowErrorDialog: StateFlow<FlowErrorInfo?> = _flowErrorDialog

    fun retryLastFlow() {
        val retry = lastFlowRetry
        _flowErrorDialog.value = null
        retry?.invoke()
    }

    fun dismissFlowError() {
        _flowErrorDialog.value = null
    }

    /**
     * Every registered WSCD plugin ID this session's [WalletConfig.availableKeystores]
     * actually offers - populated at [buildWalletConfig] time (see that
     * function, called below to construct [wallet]), for the Settings tab's
     * "preferred WSCD" / per-issuer override pickers to offer as options.
     * [buildWalletConfig] builds every known plugin ID unconditionally (not
     * only the one currently selected), so this always includes fido2/r2ps
     * even before the user has separately enrolled either through the WSCA
     * Developer screen. Declared here, before [wallet], since
     * [buildWalletConfig] (run as part of constructing [wallet]) writes to
     * it - a property used inside another property's initializer must
     * already be initialized itself, i.e. appear earlier in the class body
     * (see [_selectedPluginId] above for the same constraint on the
     * plugin-selection field it reads).
     */
    private val _availableWscdPluginIds = MutableStateFlow<List<String>>(emptyList())
    val availableWscdPluginIds: StateFlow<List<String>> = _availableWscdPluginIds

    // Keyed by manager instance -> the transport mode it was last registered
    // with. A plain "registered once, ever" guard (as R2PS still uses below)
    // is wrong here: buildWalletConfig() eagerly registers fido2 with
    // whatever _fido2TransportMode happened to be at WALLET-CONSTRUCTION
    // time (before the user can touch the dev screen's transport toggle) -
    // a one-shot guard would then permanently lock that manager to the
    // wrong transport, ignoring every later switch. Re-registering on the
    // SAME manager is safe (Rust's register_plugin is a plain HashMap
    // insert, no destructive side effect), so re-register whenever the
    // desired mode differs from what's currently registered, rather than
    // only ever once.
    // Declared here, before [wallet], since [buildWalletConfig] (run as part
    // of constructing [wallet]) reads it via [buildWscdKeystore] ->
    // [registerFido2OnSigner] - a property read inside another property's
    // initializer must already be initialized itself, i.e. appear earlier in
    // the class body (see [_selectedPluginId]/[_fido2TransportMode] above for
    // the same constraint). Left at its natural declaration point (right
    // next to [registerFido2OnSigner], far below [wallet]) threw the exact
    // same class of NPE those properties' own doc comments already warn
    // about - "$propertyName must not be null" from Kotlin's own
    // not-yet-initialized-property intrinsics check - confirmed live on a
    // real device: buildWscdKeystore's try/catch swallowed it and dropped
    // the fido2 keystore from the session entirely. ([wallet] itself was
    // the other such read, from inside [registerFido2OnSigner]; that one is
    // gone - see its doc comment and [restoreFido2PluginState].)
    private val fido2RegisteredTransport = java.util.Collections.synchronizedMap(
        java.util.IdentityHashMap<WscdManager, Fido2TransportMode>(),
    )

    /**
     * Managers whose FIDO2 plugin currently holds the key state persisted
     * in privatedata (restored via [restoreFido2PluginState], or freshly
     * exported by [saveFido2PluginState]). Guarded by the same lock as
     * [fido2RegisteredTransport]. Kept separately from that map because
     * "registered" and "holds the saved keys" are different facts: at
     * construction time there is no logged-in wallet to read saved state
     * from, so every plugin starts out registered but empty, and is only
     * caught up once the wallet becomes [WalletState.Ready].
     */
    private val fido2StateRestored: MutableSet<WscdManager> =
        java.util.Collections.newSetFromMap(java.util.IdentityHashMap<WscdManager, Boolean>())

    // Declared BEFORE [wallet]: its initializer builds the WalletConfig, which fills this (buildWscdKeystore). Kotlin initializes properties
    // in textual order, so a declaration below [wallet] is not yet initialized then (an NPE that buildWscdKeystore's catch turns into a
    // dropped keystore).
    /** The keystore adapter built for each plugin of the current [WalletConfig.availableKeystores]: the one an issuance with it signs through. */
    private val wscdAdapterByPlugin = java.util.concurrent.ConcurrentHashMap<String, WscdManager>()

    // ── ISO 18045 assurance-scheme editor (DEMO-ONLY) ────────────────
    //
    // The scheme's mapping tables are ecosystem POLICY, fixed at
    // integration time (WalletConfig.wscdAssuranceScheme) in any
    // production deployment - never a user setting. The sample app
    // exposes this editor purely as a demonstration tool: override a
    // label, re-map a plugin, reorder the tiers, then watch the WSCD
    // selection policy follow on the next issuance. Persisted so a demo
    // survives a restart; the Reset action returns to the SDK defaults.
    //
    // Declared BEFORE [wallet] (same textual-order rule as
    // [wscdAdapterByPlugin] above): buildWalletConfig() materializes this
    // into the WalletConfig from [wallet]'s own initializer, so a
    // declaration below it would be read before initialization (an NPE
    // that crashed the app at startup, 2026-11-16).
    private val _iso18045State = MutableStateFlow(
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .getString("iso18045_editor_state", null)
            ?.let { raw ->
                runCatching { Json.decodeFromString(org.siros.sdk.sample.Iso18045EditorState.serializer(), raw) }.getOrNull()
            } ?: org.siros.sdk.sample.Iso18045EditorState(),
    )
    val iso18045State: StateFlow<org.siros.sdk.sample.Iso18045EditorState> get() = _iso18045State

    // ── The WIA instance key's policy (siros-wscd-manager #183) ─────────
    // ALL the manager's key-policy knobs as sample settings (the tree-root
    // AGENTS.md rule): what authenticates a use of the key, how long one
    // authentication unlocks it, and whether the device must be unlocked.
    // buildWalletConfig hands this to the wallet, the wallet hands it to the
    // android-keystore plugin's challenge-bound generation, and the
    // Keystore bakes it into the key and its attestation chain — the
    // backend's instance-key gate reads it back and decides. Never invented
    // anywhere in between. Declared BEFORE [wallet] like [_iso18045State]:
    // buildWalletConfig materializes it from [wallet]'s initializer.
    private val wiaKeyPolicyPrefs =
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)

    /** The persisted mode: "strict" (per-use biometric+device credential), "window" (one device-credential unlock per flow), "none". */
    private val _wiaKeyPolicyMode = MutableStateFlow(wiaKeyPolicyPrefs.getString("wia_policy_mode", "strict")!!)
    val wiaKeyPolicyMode: StateFlow<String> get() = _wiaKeyPolicyMode

    private val _wiaKeyPolicyWindowSeconds = MutableStateFlow(wiaKeyPolicyPrefs.getInt("wia_policy_window", 30))
    val wiaKeyPolicyWindowSeconds: StateFlow<Int> get() = _wiaKeyPolicyWindowSeconds

    private val _wiaKeyPolicyUnlockedRequired = MutableStateFlow(wiaKeyPolicyPrefs.getBoolean("wia_policy_unlocked", true))
    val wiaKeyPolicyUnlockedRequired: StateFlow<Boolean> get() = _wiaKeyPolicyUnlockedRequired

    /** Updates and persists the policy (it applies at the next wallet construction). */
    fun updateWiaKeyPolicy(mode: String, windowSeconds: Int, unlockedRequired: Boolean) {
        _wiaKeyPolicyMode.value = mode
        _wiaKeyPolicyWindowSeconds.value = windowSeconds
        _wiaKeyPolicyUnlockedRequired.value = unlockedRequired
        wiaKeyPolicyPrefs.edit()
            .putString("wia_policy_mode", mode)
            .putInt("wia_policy_window", windowSeconds)
            .putBoolean("wia_policy_unlocked", unlockedRequired)
            .apply()
    }

    /** The settings' [org.siros.sdk.keystore.WscdKeyPolicy] form — what buildWalletConfig hands the wallet. */
    private fun wiaKeyPolicy(): org.siros.sdk.keystore.WscdKeyPolicy {
        val methods = when (_wiaKeyPolicyMode.value) {
            // The biometric window: the weak-class biometric + device credential
            // (the platform's window-compatible set, siros-wscd-manager #186) —
            // ONE face prompt per flow, never the lockscreen PIN.
            "window" -> setOf(
                org.siros.sdk.keystore.AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK,
                org.siros.sdk.keystore.AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
            )
            "none" -> emptySet()
            else -> setOf(
                org.siros.sdk.keystore.AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC,
                org.siros.sdk.keystore.AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
            )
        }
        val window = if (_wiaKeyPolicyMode.value == "window") _wiaKeyPolicyWindowSeconds.value else 0
        return org.siros.sdk.keystore.WscdKeyPolicy(methods, window, _wiaKeyPolicyUnlockedRequired.value)
    }

    // ── Wallet ──────────────────────────────────────────────────────

    /**
     * The live [SirosWallet] (issue #77): the sample's invite screen drives
     * `createInvitation` directly. Read-only view of the private field —
     * the rebuild paths (`rebuildWalletIfNeeded`) swap the instance.
     */
    val currentWallet: SirosWallet get() = wallet

    private var wallet: SirosWallet = SirosWallet.create(
        activity,
        buildWalletConfig(),
    ).also {
        it.credentialConsumptionPolicy = _credentialConsumptionPolicy.value
        configureTransactionData(it)
    }

    /**
     * Observable wallet state — collect this from your Composable.
     * Exposed via an indirection so that rebuilding the wallet (which
     * replaces the [SirosWallet] instance) does not leave Compose
     * subscribed to the old, destroyed instance's state flow.
     */
    private val _walletState = MutableStateFlow<WalletState>(wallet.state.value)
    val state: StateFlow<WalletState> = _walletState
    private var walletStateJob: Job? = null

    private fun observeWalletState() {
        walletStateJob?.cancel()
        walletStateJob = viewModelScope.launch {
            wallet.state.collect { newState ->
                _walletState.value = newState
                // A real subsequent state has arrived (FlowActive with the
                // engine's first progress step, an Error, or a bounce back to
                // Ready) - the transitional "starting…" step's job is done.
                finishFlowStart()
                // Keep the DC API credential-provider registry (and the
                // session it presents against) in sync with the wallet's
                // actual state - see WalletSessionHolder's doc comment for
                // why the DC API Activity needs this instead of its own
                // login flow.
                //
                // Keyed on whether this wallet currently *has* presentable
                // credentials, not on whether its engine happens to be
                // connected. Those are different questions, and answering the
                // second was a bug: a transient WebSocket failure took the
                // user's credentials out of the browser's credential picker,
                // and since the engine gives up after five reconnect attempts
                // they stayed out. Every site then reported "your info wasn't
                // found" while the app itself still listed the credentials
                // perfectly happily. Observed on a Pixel from one DNS blip:
                //
                //   Engine WebSocket failure … UnknownHostException
                //   WebSocket reconnection exhausted (5 attempts)
                //
                // A presentation started from the picker does not need the
                // engine — the matcher runs in the picker's own process and
                // the wallet signs locally — so dropping the registration on a
                // connectivity wobble removed a capability that still worked.
                when (newState) {
                    // Both carry credentials and both mean "logged in, keystore
                    // unlocked". FlowActive used to fall into the `else` below,
                    // which deregistered the wallet for the duration of any
                    // issuance or presentation flow.
                    is WalletState.Ready, is WalletState.FlowActive -> {
                        WalletSessionHolder.update(wallet)
                        SirosCredentialRegistry.refresh(
                            context = activity,
                            credentials = newState.credentialsOrEmpty(),
                            useStockMatcher = BuildConfig.STOCK_DC_MATCHER,
                        )
                        refreshCredentialStatuses(newState.credentialsOrEmpty())
                        refreshWscdTofuMapping()
                        refreshWscdUserOverrides()
                        restoreFido2PluginState()
                        maybeOfferWscdAutoEnroll()
                    }
                    // No usable credentials: logged out, the keystore is
                    // locked and nothing can be signed until PRF unlock, or
                    // this wallet instance is suspended/revoked (SID-AUTH-06),
                    // which is a logged-out wallet that cannot log back in.
                    // Offering an entry we cannot honour walks the user through
                    // a consent screen and then fails.
                    is WalletState.Disconnected,
                    is WalletState.KeystoreLocked,
                    is WalletState.LifecycleBlocked -> {
                        WalletSessionHolder.update(null)
                        SirosCredentialRegistry.clear(activity)
                        credentialStatusJob?.cancel()
                        statusesEvaluatedFor = null
                        statusesEvaluatedAt = 0
                        _credentialStatuses.value = emptyMap()
                    }

                    // Transient, and deliberately left alone. `Connecting` is
                    // every reconnect; `Error` is recoverable and the app
                    // offers a retry. Whatever was registered stays registered
                    // and stays correct, because neither state says the
                    // credentials went anywhere.
                    is WalletState.Connecting, is WalletState.Error -> Unit
                }
            }
        }
    }

    /**
     * The credentials a state carries, for the two states that carry any.
     *
     * `Ready` and `FlowActive` both hold a credential list and both mean the
     * keystore is unlocked; nothing else in [WalletState] does. Written as one
     * function so the DC API registry is fed from a single definition of
     * "presentable", rather than each call site deciding again.
     */
    private fun WalletState.credentialsOrEmpty(): List<StoredCredential> = when (this) {
        is WalletState.Ready -> credentials
        is WalletState.FlowActive -> credentials
        else -> emptyList()
    }

    /** Pending authorization flow ID (set when browser opens, consumed on redirect). */
    private var pendingAuthFlowId: String? = null

    // ── Presentation consent state ─────────────────────────────────

    private val _pendingPresentationRequest = MutableStateFlow<PresentationRequest?>(null)
    val pendingPresentationRequest: StateFlow<PresentationRequest?> = _pendingPresentationRequest

    /** The presentation deep links this session started (the spinner-clearing
     * and no-match message key: a local-WMP completion lands Ready → Ready,
     * which a conflated StateFlow never re-emits). */
    private val startedPresentationLinks = mutableSetOf<String>()

    /** A WMP credential-match ambiguity waiting for the user's ruling. */
    private val _pendingAmbiguity = MutableStateFlow<PendingAmbiguity?>(null)
    val pendingAmbiguity: StateFlow<PendingAmbiguity?> = _pendingAmbiguity

    /** The detail context of the WMP consent ask being bridged to the full screen. */
    private val _consentAskDetail = MutableStateFlow<ConsentAskDetail?>(null)

    /**
     * Which ask the full in-wallet consent screen ("Show me details")
     * answers, and at which step it lands:
     * - from the MINIMAL consent dialog: the selections are already fixed
     *   (the match/ambiguity step settled them) → land on the summary step,
     *   Share/Decline answer the consent ask itself.
     * - from the AMBIGUITY dialog: the choice is NOT yet made → land on the
     *   selection step, and Share answers the AMBIGUITY ask with the picked
     *   credential (the SDK then consents with exactly it).
     */
    private var consentAskBridge: ConsentAskBridge? = null

    /** Which WMP ask the full in-wallet consent screen answers. */
    internal sealed class ConsentAskBridge


    /** Bridged from the ambiguity dialog: Share answers UserChoice(the picked), Cancel refuses. */
    internal class FromAmbiguity(val pending: PendingAmbiguity) : ConsentAskBridge()

    /** The WMP consent ask's detail context: what the full screen renders. */
    class ConsentAskDetail(
        val verifierName: String?,
        val verifierId: String?,
        val selections: List<org.siros.sdk.wallet.WalletEventListener.ConsentSelection>,
    )

    /**
     * "Show me details" on the AMBIGUITY dialog: the same full in-wallet
     * consent screen, but landing at the SELECTION step - the choice of
     * credential is what the user came here to make. Share answers the
     * ambiguity ask with the picked credential (the SDK then consents and
     * signs exactly it); Cancel refuses the presentation outright.
     */
    fun showAmbiguityDetails(pending: PendingAmbiguity) {
        val creds = (wallet.state.value as? WalletState.Ready)?.credentials.orEmpty()
        val matchResults = pending.matches.mapNotNull { sel ->
            val cred = creds.find { it.id == sel.credentialId } ?: return@mapNotNull null
            org.siros.sdk.credentials.CredentialMatcher.MatchResult(
                queryId = "",
                format = cred.format,
                candidates = listOf(cred),
                requestedClaims = (sel.claims ?: emptyList()).map { listOf(it) },
            )
        }
        consentAskBridge = FromAmbiguity(pending)
        android.util.Log.i(
            "ConsentBridge",
            "ambiguity details: ${pending.matches.size} matches, landing at SELECT",
        )
        // The dialog goes away (its state cleared) so the full screen can
        // render; Back restores it (hideConsentDetails).
        _pendingAmbiguity.value = null
        _pendingPresentationRequest.value = PresentationRequest(
            verifierName = _consentAskDetail.value?.verifierName ?: _consentAskDetail.value?.verifierId,
            matchResults = matchResults,
            candidates = matchResults.flatMap { it.candidates },
        )
    }

    /** Back from the full consent screen to the dialog it bridged from. */
    fun hideConsentDetails() {
        val bridge = consentAskBridge
        consentAskBridge = null
        _pendingPresentationRequest.value = null
        // The ambiguity dialog returns when that is where we came from.
        if (bridge is FromAmbiguity) _pendingAmbiguity.value = bridge.pending
    }

    /**
     * Where the full consent screen lands when bridged: the CLAIM-SELECTION
     * step either way - that is where the actual information lives (the
     * claims, their values, the sd constraints) - never the summary, whose
     * "Ready to share" carries almost nothing until selections were made in
     * it (found on-device: the details bridge landed there and read as the
     * same popup with less information).
     */
    /** The WMP consent ask on screen: who is asking and the claims the verifier will receive. */
    class PendingWmpConsentAsk(
        val verifierName: String,
        val verifierId: String?,
        val requestedClaims: List<String>,
        internal val answer: CompletableDeferred<Boolean> = CompletableDeferred(),
    )

/** An ambiguity ask on screen: the matches and the answer channel. */
    class PendingAmbiguity(
        val matches: List<org.siros.sdk.wallet.WalletEventListener.ConsentSelection>,
        internal val answer: kotlinx.coroutines.CompletableDeferred<org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity>,
    )

    private var presentationContinuation: kotlinx.coroutines.CancellableContinuation<List<org.siros.sdk.wallet.PresentationConsentSelection>>? = null

    private val wmpJoinStore = JsonFileWmpJoinStore(activity)
    private var wmpJoinRestoreJob: Job? = null

    init {
        observeWalletState()
        setupEventListener()
        wmpJoinRestoreJob = viewModelScope.launch { restoreWmpJoins() }
    }

    /** Restore every joined group whose session still exists on its backend. */
    private suspend fun restoreWmpJoins() {
        wmpJoinStore.load().forEach { record ->
            if (wallet.resumeWmpJoin(record)) {
                persistJoinedGroups()
            }
        }
        // Deliberately no refreshWmpEndpoints() here: this runs from a
        // constructor-time launch, before that StateFlow is initialized.
        // openWmpEndpoints() refreshes on entry.
    }

    /** Persist the latest session + resumption token for every joined group. */
    private fun persistJoinedGroups() {
        wallet.connectedWmpEndpoints().forEach { endpoint ->
            endpoint.providerUrl?.let { provider ->
                wallet.wmpJoinRecord(provider)?.let(wmpJoinStore::save)
            }
        }
    }

    private fun setupEventListener() {
        wallet.setEventListener(object : WalletEventListener, org.siros.sdk.wallet.ClaimAwareCredentialSelectionListener {
            override suspend fun onCredentialSelectionRequired(request: PresentationRequest): List<Long> =
                onCredentialSelectionRequiredWithClaims(request).map { it.credentialId }

            override suspend fun onCredentialSelectionRequiredWithClaims(
                request: PresentationRequest,
            ): List<org.siros.sdk.wallet.PresentationConsentSelection> {
                // Show consent UI and suspend until user responds
                return kotlinx.coroutines.suspendCancellableCoroutine { cont ->
                    presentationContinuation = cont
                    _pendingPresentationRequest.value = request
                    // The SDK cancels this wait when the flow is lost (its engine connection ended): the consent screen goes with it.
                    cont.invokeOnCancellation {
                        if (presentationContinuation === cont) {
                            presentationContinuation = null
                            _pendingPresentationRequest.value = null
                        }
                    }
                }
            }

            override suspend fun onConsentRequested(
                flowId: String,
                purpose: String?,
                requestedClaims: List<String>,
                verifierName: String?,
                verifierId: String?,
                selections: List<org.siros.sdk.wallet.WalletEventListener.ConsentSelection>,
            ): Boolean {
                // The WMP OID4VP consent: an on-screen YES/NO over the engine's
                // ask (the purpose, the claims the verifier will receive, the
                // credentials that will carry them). The listener's default
                // DECLINES (fail closed) - without this override every WMP
                // presentation's consent is declined and no dialog is shown.
                val ask = PendingWmpConsentAsk(verifierName ?: purpose ?: "the verifier", verifierId, requestedClaims.distinct())
                _pendingWmpConsentAsk.value = ask
                // The detail context the AMBIGUITY dialog's "show details" bridge renders from.
                _consentAskDetail.value = ConsentAskDetail(verifierName, verifierId, selections)
                return ask.answer.await()
            }

            override suspend fun onCredentialAmbiguity(
                flowId: String,
                matches: List<org.siros.sdk.wallet.WalletEventListener.ConsentSelection>,
            ): org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity {
                // The user's ruling on a multi-match (issue #399): Choose the
                // picked match, or Cancel - which REFUSES the presentation
                // outright (never a silent fallback to the wallet's match).
                matches.forEach { m ->
                    android.util.Log.i(
                        "AmbiguityMatch",
                        "credentialId=${m.credentialId} name=${m.credentialName} claims=${m.claims}",
                    )
                }
                val deferred = kotlinx.coroutines.CompletableDeferred<org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity>()
                val pending = PendingAmbiguity(matches, deferred)
                _pendingAmbiguity.value = pending
                try {
                    return deferred.await()
                } finally {
                    if (_pendingAmbiguity.value === pending) _pendingAmbiguity.value = null
                }
            }

            override fun onAuthorizationRequired(
                flowId: String,
                authorizationUrl: String,
                redirectUri: String,
                state: String,
            ) {
                Log.d(TAG, "Authorization required for flow $flowId")
                pendingAuthFlowId = flowId

                // The SDK already applies the urlRewriter from WalletConfig,
                // so authorizationUrl is the external URL ready for the browser.
                Log.d(TAG, "Opening the authorization browser")
                val intent = Intent(Intent.ACTION_VIEW, Uri.parse(authorizationUrl))
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                activity.startActivity(intent)
            }

            override fun onTxCodeRequired(
                flowId: String,
                description: String?,
            ): String? {
                // The description and code are attacker-influenced secrets: neither
                // is logged, parsed, nor used as an answer. The holder must supply
                // the value received through the issuer's out-of-band channel.
                Log.i(TAG, "Transaction code required; requesting user entry")
                return requestPluginPin(org.siros.sdk.keystore.PinRequest.Enter("tx_code"))
                    .toString(Charsets.UTF_8)
            }

            override fun onTransactionDataRefused(flowId: String, reason: org.siros.sdk.credentials.TransactionDataReason) {
                lastTransactionRefusal = flowId to reason
            }

            override fun onFlowError(flowId: String, errorMessage: String, redirectUri: String?) {
                Log.e(TAG, "Flow $flowId failed: $errorMessage")
                // The same conflation hazard as onFlowComplete's fix.
                finishFlowStart()
                // A refused or declined payment confirmation is worded here, in the app's own
                // language; the SDK only reports the reason. A decline needs no error dialog.
                val refusal = lastTransactionRefusal?.takeIf { it.first == flowId }?.second
                lastTransactionRefusal = null
                if (refusal == org.siros.sdk.credentials.TransactionDataReason.DECLINED) {
                    receivedCredentialCount = 0
                    return
                }
                val refusalMessage = refusal?.let { activity.getString(transactionRefusalMessageRes(it)) } ?: errorMessage
                val shownMessage = namedFlowError(currentFlowParty, refusalMessage)
                // The journal: the flow error's raw engine message beside the
                // wording the dialog shows (the dialog persists, the journal
                // outlives it either way).
                errorJournal.record(
                    title = activity.getString(R.string.error_journal_flow_title),
                    summary = shownMessage,
                    details = errorMessage,
                    context = "flow: $flowId" + (redirectUri?.let { ", redirect: present" } ?: ""),
                )
                if (pendingAuthFlowId == flowId) {
                    pendingAuthFlowId = null
                }
                receivedCredentialCount = 0
                _flowErrorDialog.value = FlowErrorInfo(shownMessage, canRetry = lastFlowRetry != null)

                // Mirrors onFlowComplete below - a verifier can return a
                // redirect_uri from its error-response endpoint too (e.g. on
                // user-decline), so the user isn't left stranded in the
                // wallet just because the flow ended in an error rather than
                // success.
                openVerifierRedirect(redirectUri)
            }

            override fun onAuxiliaryDataConflict(flowId: String, error: org.siros.sdk.wallet.AuxiliaryDataConflictException) {
                showNonRetryableFlowError(flowId, activity.getString(error.userMessageRes), error.errorCode)
            }

            override fun onAuxiliaryDataRefused(flowId: String, error: org.siros.sdk.wallet.AuxiliaryDataRefusedException) {
                showNonRetryableFlowError(flowId, activity.getString(error.userMessageRes), "${error.errorCode}:${error.reason.code}")
            }

            /** A refusal the same request would meet again: the SDK's localised sentence and NO Retry. Only the fixed code is logged. */
            private fun showNonRetryableFlowError(flowId: String, message: String, code: String?) {
                Log.e(TAG, "Flow $flowId refused by the issuer (non-retryable): $code")
                finishFlowStart()
                if (pendingAuthFlowId == flowId) pendingAuthFlowId = null
                receivedCredentialCount = 0
                _flowErrorDialog.value = FlowErrorInfo(namedFlowError(FlowParty.ISSUER, message), canRetry = false)
            }

            override suspend fun onIssuanceConsentRequired(offer: CredentialOffer): List<String>? =
                kotlinx.coroutines.suspendCancellableCoroutine { cont ->
                    issuanceConsentContinuation = cont
                    // A person thinking over consent is not an unresponsive issuer.
                    flowStartDeadline.clear()
                    issuanceConsentOpenedAddCredential = !_showAddCredential.value
                    _showAddCredential.value = true
                    _pendingIssuanceSelections.value = offer.credentialConfigurationIds.toSet()
                    _pendingIssuanceOffer.value = offer
                    cont.invokeOnCancellation {
                        if (issuanceConsentContinuation === cont) {
                            issuanceConsentContinuation = null
                            if (issuanceConsentOpenedAddCredential) _showAddCredential.value = false
                            issuanceConsentOpenedAddCredential = false
                            _pendingIssuanceOffer.value = null
                            _pendingIssuanceSelections.value = emptySet()
                        }
                    }
                }

            override fun onCredentialReceived(credential: StoredCredential) {
                receivedCredentialCount++
                // The stash behind the completion snackbar's "Show me" action:
                // the last credential this flow delivered.
                lastReceivedCredential = credential
            }

            override fun onFlowComplete(flowId: String, redirectUri: String?, matchedNothing: Boolean) {
                // The spinner clears HERE too (not only via observeWalletState):
                // a completion that changes nothing the state-flow carries -
                // the no-match refusal lands Ready → Ready, and a conflated
                // StateFlow re-emits nothing for an equal value - so the
                // "contacting verifier" indicator would otherwise stay up
                // forever (found on-device: a presentation matching nothing
                // spun until the app was killed).
                finishFlowStart()
                // Read BEFORE the clear below - the branch order matters:
                // was a presentation started this session at all?
                val wasPresentation = startedPresentationLinks.isNotEmpty()
                startedPresentationLinks.clear()
                if (receivedCredentialCount > 0) {
                    reportInfo(
                        activity.getString(R.string.flow_credentials_received, receivedCredentialCount),
                        context = "flow: $flowId",
                    )
                    // The "Show me" action rides this message: it opens the
                    // last delivered credential's detail view.
                    _infoShowsCredential.value = lastReceivedCredential != null
                    receivedCredentialCount = 0
                } else if ((wallet.state.value as? WalletState.FlowActive)?.flowType == "presentation") {
                    // onFlowComplete fires before the SDK transitions FlowActive -> Ready
                    // (see SirosWallet's handleFlowComplete/WMP onComplete), so flowType
                    // is still readable here. Issuance gets the credential-count message
                    // above; presentation has no analogous per-item count, so a plain
                    // confirmation is the equivalent "something happened" signal for a
                    // flow whose whole point is watching this screen after a QR scan.
                    reportInfo(activity.getString(R.string.flow_presentation_sent), context = "flow: $flowId")
                } else if (matchedNothing) {
                    // The engine's explicit no-match refusal (the completion
                    // payload's refused=true): the verifier sees "wallet
                    // declined the request"; the wallet must say what
                    // actually happened (found on-device: a SUCCESSFUL
                    // cross-device presentation showed "no match" - the
                    // pre-fix heuristic could not tell the two apart).
                    // The journal records the no-match too (it reads as any other
                    // failure and disappears with the snackbar): a title of its own,
                    // the flow it belonged to.
                    reportInfo(
                        activity.getString(R.string.flow_no_matching_credential),
                        titleRes = R.string.error_journal_no_match_title,
                        context = "flow: $flowId",
                    )
                } else if (wasPresentation) {
                    // A presentation this session started, completing with
                    // nothing received and no refusal: it was SENT (the
                    // local-WMP path never enters FlowActive, so the old
                    // flowType check missed it entirely).
                    reportInfo(activity.getString(R.string.flow_presentation_sent), context = "flow: $flowId")
                }

                // Some verifiers (e.g. verifier.multipaz.org) return a
                // redirect_uri with their direct_post.jwt response so the
                // user's browser can be sent back to the verifier's own
                // result page. Without this, the flow just silently ends
                // on the wallet side with no way back to the verifier.
                openVerifierRedirect(redirectUri)
            }

            override fun onPresentationResponseCode(flowId: String, responseCode: String, redirectUri: String?) {
                // The §14.2 relay (the SDK's out-of-band callback, fired
                // beside onFlowComplete): the verifier gated the flow, and
                // the one-time code must reach the STARTING browser. A
                // QR-scanned presentation's starting browser is on ANOTHER
                // device - opening the redirect locally collects nothing -
                // so the sheet below shows the code + the completion URL as
                // a QR for the other screen to scan.
                _presentationGate.value = PresentationGate(flowId, responseCode, redirectUri)
            }
        })
    }

    /** Opens a verifier-provided redirect_uri (from flow completion or decline) in the browser. */
    private fun openVerifierRedirect(redirectUri: String?) {
        if (redirectUri == null) return
        Log.d(TAG, "Opening verifier redirect: $redirectUri")
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(redirectUri))
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        activity.startActivity(intent)
    }

    /** User consented to share selected credentials. */
    fun acceptPresentation(selections: List<org.siros.sdk.wallet.PresentationConsentSelection>) {
        // The full consent screen bridged from a WMP ask: its Share answers
        // THAT ask (consent: the fixed selections; ambiguity: the picked
        // credential becomes the UserChoice answer).
        val bridge = consentAskBridge
        if (bridge != null) {
            consentAskBridge = null
            _pendingPresentationRequest.value = null
            when (bridge) {
                is FromAmbiguity -> bridge.pending.answer.complete(
                    org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity.UserChoice(
                        bridge.pending.matches.filter { match -> selections.any { it.credentialId == match.credentialId } },
                    ),
                )
            }
            return
        }
        _pendingPresentationRequest.value = null
        presentationContinuation?.resume(selections, null)
        presentationContinuation = null
    }

    /** User declined the presentation request. */
    fun declinePresentation() {
        // The bridge counterpart of acceptPresentation's: a decline answers
        // the bridged ask - the consent ask declined, or the presentation
        // refused outright (ambiguity).
        val bridge = consentAskBridge
        if (bridge != null) {
            consentAskBridge = null
            _pendingPresentationRequest.value = null
            when (bridge) {
                is FromAmbiguity -> bridge.pending.answer.complete(
                    org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity.Declined,
                )
            }
            return
        }
        _pendingPresentationRequest.value = null
        presentationContinuation?.resume(emptyList(), null)
        presentationContinuation = null
    }

    /**
     * Handle an OAuth redirect from the browser.
     * Called by MainActivity when the deep-link classifier returns [DeepLinkType.AuthCallback].
     * The `iss` query parameter (RFC 9207), when the redirect carried one,
     * rides along: the legacy stateless resume sends it beside the state,
     * and backends whose AS demands it refuse the resume without it.
     */
    fun handleAuthRedirect(code: String, state: String, iss: String? = null) {
        val flowId = pendingAuthFlowId

        if (flowId != null) {
            Log.i(TAG, "Auth redirect: code=${code.take(8)}..., state=${state.take(8)}...")
            pendingAuthFlowId = null
            wallet.completeAuthorization(flowId, code, state, iss)
        } else {
            Log.e(TAG, "Auth redirect but no pending flow")
            reportError(activity.getString(R.string.error_auth_failed))
        }
    }

    fun login(accountId: String? = null) {
        rebuildWalletIfNeeded()
        _isLoading.value = true
        viewModelScope.launch {
            try {
                wallet.login(accountId)
            } catch (e: Exception) {
                reportError(localizedErrorMessage(e), cause = e)
            } finally {
                _isLoading.value = false
            }
        }
    }

    fun register(displayName: String) {
        rebuildWalletIfNeeded()
        _isLoading.value = true
        viewModelScope.launch {
            try {
                wallet.register(displayName)
            } catch (e: Exception) {
                reportError(localizedErrorMessage(e), cause = e)
            } finally {
                _isLoading.value = false
            }
        }
    }

    fun startIssuance(credentialOfferUri: String) {
        lastFlowRetry = { startIssuance(credentialOfferUri) }
        beginFlowStart("issuance", FlowParty.ISSUER)
        viewModelScope.launch {
            try {
                wallet.startIssuance(credentialOfferUri)
            } catch (e: Exception) {
                // A user/lifecycle cancel is not a failure to report - but a
                // timeout (awaitConnected's withTimeout) is also a
                // CancellationException and is one.
                if (isSilentCancellation(e)) throw e
                Log.e(TAG, "startIssuance failed", e)
                finishFlowStart()
                reportError(namedFlowError(FlowParty.ISSUER, localizedErrorMessage(e)), cause = e)
            }
        }
    }

    fun startPresentation(requestUri: String) {
        lastFlowRetry = { startPresentation(requestUri) }
        beginFlowStart("presentation", FlowParty.VERIFIER)
        viewModelScope.launch {
            try {
                wallet.startPresentation(requestUri)
            } catch (e: Exception) {
                Log.e(TAG, "startPresentation failed", e)
                finishFlowStart()
                reportError(namedFlowError(FlowParty.VERIFIER, localizedErrorMessage(e)), cause = e)
            }
        }
    }

    /**
     * Auto-authenticate for testing/conformance only.
     * Only active in debug builds — production apps must require explicit user login.
     */
    private suspend fun ensureAuthenticatedForTesting() {
        if (!BuildConfig.DEBUG) return // No-op in release builds
        fun isConnectedState(state: WalletState): Boolean {
            return state is WalletState.Ready || state is WalletState.FlowActive
        }

        suspend fun waitForConnected(timeoutMs: Long = 15000): Boolean {
            val started = System.currentTimeMillis()
            while (System.currentTimeMillis() - started < timeoutMs) {
                if (isConnectedState(wallet.state.value)) return true
                delay(200)
            }
            return isConnectedState(wallet.state.value)
        }

        // Already connected? Done.
        if (isConnectedState(wallet.state.value)) return

        // If state is Connecting, wait briefly for it to finish.
        if (wallet.state.value is WalletState.Connecting) {
            if (waitForConnected()) return
        }

        // Rebuild wallet if in Error state so login/register start fresh.
        if (wallet.state.value is WalletState.Error) {
            rebuildWalletIfNeeded()
        }

        try {
            Log.i(TAG, "Automation auth: attempting login")
            wallet.login()
            if (waitForConnected()) return
            Log.w(TAG, "Automation auth: login returned but wallet not ready, trying register")
        } catch (e: Exception) {
            Log.w(TAG, "Automation auth: login failed (${e.message}), trying register")
        }

        // Rebuild if login left us in Error state.
        if (wallet.state.value is WalletState.Error) {
            rebuildWalletIfNeeded()
        }

        try {
            Log.i(TAG, "Automation auth: attempting register")
            wallet.register("Conformance User")
            if (waitForConnected()) return
        } catch (e: Exception) {
            Log.e(TAG, "Automation auth: register failed", e)
            throw e
        }

        if (!isConnectedState(wallet.state.value)) {
            throw IllegalStateException("Wallet not connected after auth (state=${wallet.state.value})")
        }
    }

    fun cancelCurrentFlow() {
        wallet.cancelCurrentFlow()
    }

    fun disconnect() {
        wmpJoinStore.clear()
        wallet.logout()
        _showAddCredential.value = false
        _availableCredentials.value = emptyList()
        // Navigation state must not survive the session it belongs to: left
        // set, the Devices sub-screen would be what the next login renders
        // instead of the wallet tabs.
        _showDevices.value = false
        _walletInstances.value = emptyList()
        _activateMode.value = null
        _showIDVPreparation.value = false
    }

    private val _deletingAccount = MutableStateFlow(false)
    val deletingAccount: StateFlow<Boolean> = _deletingAccount

    /**
     * Delete the account on the server and wipe this device. The SDK asks for
     * the passkey assertion through the wallet's own provider and wipes only
     * when the account is gone; this just reports each outcome.
     */
    fun deleteAccount(confirmation: String) {
        viewModelScope.launch {
            _deletingAccount.value = true
            try {
                when (val result = wallet.deleteAccount(confirmation)) {
                    is DeleteAccountResult.Deleted -> {
                        resetAccountScreens()
                        reportInfo(if (result.localWipe.complete) {
                            activity.getString(R.string.delete_account_done)
                        } else {
                            activity.getString(R.string.delete_account_wipe_incomplete)
                        })
                    }
                    is DeleteAccountResult.CleanupPending -> {
                        resetAccountScreens()
                        reportInfo(if (result.localWipe.complete) {
                            activity.getString(R.string.delete_account_cleanup_pending)
                        } else {
                            activity.getString(R.string.delete_account_wipe_incomplete)
                        })
                    }
                    is DeleteAccountResult.OperatorRequired -> {
                        resetAccountScreens()
                        reportError(if (result.localWipe.complete) {
                            activity.getString(R.string.delete_account_operator_required)
                        } else {
                            activity.getString(R.string.delete_account_wipe_incomplete)
                        })
                    }
                    is DeleteAccountResult.RetryNeeded ->
                        reportError(activity.getString(R.string.delete_account_retry))
                    is DeleteAccountResult.ConfirmationRequired ->
                        reportError(activity.getString(R.string.delete_account_confirmation_required))
                    is DeleteAccountResult.StepUpUnavailable ->
                        reportError(activity.getString(R.string.delete_account_step_up_unavailable))
                    is DeleteAccountResult.StepUpRequired,
                    is DeleteAccountResult.StepUpFailed ->
                        reportError(activity.getString(R.string.delete_account_step_up_failed))
                    is DeleteAccountResult.StepUpExpired ->
                        reportError(activity.getString(R.string.delete_account_step_up_expired))
                    is DeleteAccountResult.SessionRevoked ->
                        reportError(activity.getString(R.string.delete_account_session_revoked))
                    is DeleteAccountResult.NoPasskey ->
                        reportError(activity.getString(R.string.delete_account_no_passkey))
                    is DeleteAccountResult.InsufficientScope ->
                        reportError(activity.getString(R.string.delete_account_insufficient_scope))
                    is DeleteAccountResult.NotFound ->
                        reportError(activity.getString(R.string.delete_account_not_found))
                }
            } catch (e: Exception) {
                Log.e(TAG, "deleteAccount failed", e)
                reportError(localizedErrorMessage(e), cause = e)
            } finally {
                _deletingAccount.value = false
            }
        }
    }

    private val _addingPasskey = MutableStateFlow(false)
    val addingPasskey: StateFlow<Boolean> = _addingPasskey

    /**
     * Add a passkey to this account. The SDK asks an existing passkey to
     * authorise it, creates the new one and syncs its PRF entry; this only
     * reports the outcome.
     */
    fun addPasskey(nickname: String) {
        viewModelScope.launch {
            _addingPasskey.value = true
            try {
                when (val result = wallet.addPasskey(nickname)) {
                    is AddPasskeyResult.Added -> reportInfo(activity.getString(R.string.add_passkey_done))
                    is AddPasskeyResult.AuthorizerUnavailable ->
                        reportError(activity.getString(R.string.add_passkey_authorizer_unavailable))
                    is AddPasskeyResult.PasskeyCreationUnavailable ->
                        reportError(activity.getString(R.string.add_passkey_creation_unavailable))
                    is AddPasskeyResult.AuthorizationRequired,
                    is AddPasskeyResult.AuthorizationFailed ->
                        reportError(activity.getString(R.string.add_passkey_authorization_failed))
                    is AddPasskeyResult.PrfUnsupported ->
                        reportError(activity.getString(R.string.add_passkey_prf_unsupported))
                    is AddPasskeyResult.RetryNeeded ->
                        reportError(activity.getString(R.string.add_passkey_retry))
                    is AddPasskeyResult.PrivateDataConflict ->
                        reportError(activity.getString(R.string.add_passkey_conflict))
                    is AddPasskeyResult.RegistrationRejected ->
                        reportError(activity.getString(R.string.add_passkey_rejected))
                    is AddPasskeyResult.WalletLocked ->
                        reportError(activity.getString(R.string.add_passkey_locked))
                    is AddPasskeyResult.InsufficientScope ->
                        reportError(activity.getString(R.string.add_passkey_insufficient_scope))
                    is AddPasskeyResult.SessionRevoked ->
                        reportError(activity.getString(R.string.add_passkey_session_revoked))
                }
            } catch (e: Exception) {
                Log.e(TAG, "addPasskey failed", e)
                reportError(localizedErrorMessage(e), cause = e)
            } finally {
                _addingPasskey.value = false
            }
        }
    }

    private fun resetAccountScreens() {
        _showAddCredential.value = false
        _availableCredentials.value = emptyList()
        _showDevices.value = false
        _walletInstances.value = emptyList()
        _activateMode.value = null
        _showIDVPreparation.value = false
    }

    // ── Account & Passkey management ────────────────────────────────

    /** Remove a cached account from the local registry. */
    fun forgetAccount(accountId: String) {
        wallet.forgetAccount(accountId)
    }

    /** List passkeys registered for the current account. */
    fun listPasskeys(): List<org.siros.sdk.wallet.CachedPasskey> {
        return wallet.listPasskeys()
    }

    /** Rename a passkey's user-visible nickname. */
    fun renamePasskey(credentialId: String, nickname: String) {
        wallet.renamePasskey(credentialId, nickname)
    }

    /**
     * Open the add-credential screen. The SDK keeps a stale-while-revalidate catalog of the issuers' offers: a cached list is shown at
     * once (also after a cold start) and replaced when the background refresh finishes; only a first-ever load shows the spinner.
     */
    // Issue #77: the invite-a-wallet screen (the invitation QR).
    private val _showInviteWallet = MutableStateFlow(false)
    val showInviteWallet: StateFlow<Boolean> = _showInviteWallet

    /**
     * The §14.2 completion gate (verifier-core #136's contract): the
     * one-time code a gated presentation's answer carried, with the
     * completion URL it rides. Non-null while the sheet is up — the
     * out-of-band material for the starting browser (the code as text +
     * the URL as a QR).
     */
    data class PresentationGate(
        val flowId: String,
        /** The one-time gate code — exactly the verifier's answer's bytes. */
        val code: String,
        /** The completion URL (the code rides its query) — the QR to scan. */
        val redirectUri: String?,
    )

    private val _presentationGate = MutableStateFlow<PresentationGate?>(null)
    val presentationGate: StateFlow<PresentationGate?> = _presentationGate

    /** Close the §14.2 sheet (the flow is already complete; nothing to cancel). */
    fun dismissPresentationGate() {
        _presentationGate.value = null
    }

    /** Issue #77: open the invite-a-wallet screen (the invitation QR). */
    fun openInviteWallet() {
        _showInviteWallet.value = true
    }

    /** Issue #77: close it. */
    fun closeInviteWallet() {
        _showInviteWallet.value = false
    }

    fun openAddCredential() {
        _showAddCredential.value = true
        // Filter out the plain "siros_id" offer: the "Scan Physical ID card" row above the list (onStartIDV/startIDV()) is the one,
        // unified path to a SIROS ID credential - it drives real FaceTec identity verification before issuance. Leaving the
        // no-questions-asked issuer offer alongside it would give the user two competing, confusing routes to the same credential,
        // one of which silently skips verification.
        fun shown(offers: List<CredentialOffer>) = offers.filterNot { it.credentialConfigurationId == SIROS_ID_CREDENTIAL_CONFIGURATION_ID }
        val cached = shown(wallet.availableCredentials.value.offers)
        if (cached.isNotEmpty()) _availableCredentials.value = cached
        _isLoadingOffers.value = cached.isEmpty()
        offersJob?.cancel()
        offersJob = viewModelScope.launch {
            // Updates (the refresh finishing) reach the list while the screen is open.
            launch {
                wallet.availableCredentials.collect { catalog ->
                    _isRefreshingOffers.value = catalog.refreshing
                    // An empty list is a legitimate result too (the last issuer or configuration was removed); a failed refresh
                    // keeps the stale offers in the SDK, so it never arrives here as an empty list.
                    if (catalog.fetchedAtMillis > 0L) _availableCredentials.value = shown(catalog.offers)
                }
            }
            try {
                _availableCredentials.value = shown(wallet.getAvailableCredentials())
                android.util.Log.d("SIROS_VM", "Available credentials: ${_availableCredentials.value.size}")
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                android.util.Log.e("SIROS_VM", "getAvailableCredentials failed", e)
                if (_availableCredentials.value.isEmpty()) reportError(e.message ?: "Failed to load available credentials", cause = e)
            } finally {
                _isLoadingOffers.value = false
            }
        }
    }

    /** Retry from the empty/error state of the add-credential screen: an explicit refresh, not a cache read. */
    fun retryAvailableCredentials() {
        _isLoadingOffers.value = _availableCredentials.value.isEmpty()
        viewModelScope.launch {
            try {
                wallet.refreshAvailableCredentials()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                android.util.Log.e("SIROS_VM", "refreshAvailableCredentials failed", e)
                reportError(e.message ?: "Failed to load available credentials")
            } finally {
                _isLoadingOffers.value = false
            }
        }
    }

    /** Close the add-credential screen. */
    fun closeAddCredential() {
        _showAddCredential.value = false
        offersJob?.cancel()
        offersJob = null
        _isRefreshingOffers.value = false
    }

    /** User picked a credential to issue. */
    fun selectCredentialOffer(offer: CredentialOffer) {
        if (offer.credentialConfigurationIds.size > 1) {
            // The SDK's WMP offer-consent ask owns the multi-select dialog and its validated answer.
            startIssuanceByOffer(offer)
        } else {
            _pendingIssuanceSelections.value = offer.credentialConfigurationIds.toSet()
            _pendingIssuanceOffer.value = offer
        }
    }

    /** User confirmed the pending issuance offer. */
    fun confirmIssuance() {
        val offer = _pendingIssuanceOffer.value ?: return
        val continuation = issuanceConsentContinuation
        issuanceConsentContinuation = null
        issuanceConsentOpenedAddCredential = false
        _pendingIssuanceOffer.value = null
        _showAddCredential.value = false
        if (continuation != null) {
            val selected = _pendingIssuanceSelections.value.toList()
            _pendingIssuanceSelections.value = emptySet()
            continuation.resume(selected, null)
            flowStartDeadline.arm()
        } else {
            startIssuanceByOffer(offer)
        }
    }

    /**
     * Renew [credential]'s batch (credential re-issuance/renewal plan,
     * Phase 2, §4.4's silent-vs-user-facing design): try the silent
     * OID4VCI `refresh_token` grant first (no user interaction) via
     * [SirosWallet.renewCredential] - if a refresh_token was ever captured
     * for this batch and the issuer accepts it, this replaces the batch in
     * place with no visible flow at all. Only if that's unavailable (no
     * stored refresh_token) or fails does this fall back to the existing
     * full `authorization_code` re-issuance path (the issuer-browsing-free
     * flow this method used to always take), per ISSU_60's
     * graceful-retry requirement.
     *
     * The UI never distinguishes "silent refresh available" from "full
     * re-issuance only" up front - every renew affordance (detail-screen
     * icon, long-press menu, exhausted-credential overlay) is always shown
     * and always calls this same method, since the user has no way to know
     * in advance which path applies and showing two different actions would
     * only confuse them. [R.string.credential_renew_not_possible] is the
     * one remaining user-visible outcome, for the residual case where even
     * full re-issuance isn't possible (no known issuer/credential
     * configuration on file for this credential at all).
     */
    fun renewCredential(credential: StoredCredential) {
        viewModelScope.launch {
            try {
                wallet.renewCredential(credential.batchId)
                return@launch
            } catch (e: Exception) {
                Log.i(TAG, "Silent renewal unavailable/failed for batch ${credential.batchId}, falling back to full re-issuance", e)
            }
            val issuerId = credential.credentialIssuerIdentifier
            val configId = credential.credentialConfigurationId
            if (issuerId == null || configId == null) {
                reportError(activity.getString(R.string.credential_renew_not_possible))
                return@launch
            }
            startIssuanceByOffer(
                CredentialOffer(
                    credentialConfigurationId = configId,
                    credentialIssuerIdentifier = issuerId,
                    credentialName = credential.metadata?.name ?: credential.format,
                    issuerName = credential.metadata?.issuer?.name ?: issuerId,
                ),
                replacesBatchId = credential.batchId,
            )
        }
    }

    private fun startIssuanceByOffer(offer: CredentialOffer, replacesBatchId: Long? = null) {
        lastFlowRetry = { startIssuanceByOffer(offer, replacesBatchId) }
        beginFlowStart("issuance", FlowParty.ISSUER)
        viewModelScope.launch {
            try {
                wallet.startIssuanceByOffer(offer, replacesBatchId)
            } catch (e: Exception) {
                // A user/lifecycle cancel is not a failure to report - but a
                // timeout (awaitConnected's withTimeout) is also a
                // CancellationException and is one.
                if (isSilentCancellation(e)) throw e
                if (e.message?.contains("already in progress") == true) {
                    // Not an error: an issuance is already running (this
                    // renewal's own fallback, typically - or one started
                    // elsewhere) and this second start was correctly
                    // refused. Surfacing it as a scary error dialog
                    // alongside the delivered credential is the confusion
                    // (found on-device: renew → invalid_grant → fallback
                    // issuance → browser auth → credential received, while
                    // a second Renew tap mid-flight raised exactly this).
                    Log.i(TAG, "Issuance already in progress; ignoring the second start", e)
                    finishFlowStart()
                    reportInfo(activity.getString(R.string.issuance_already_in_progress))
                    return@launch
                }
                Log.e(TAG, "Failed to start issuance for ${offer.credentialConfigurationId}", e)
                finishFlowStart()
                reportError(namedFlowError(FlowParty.ISSUER, e.message ?: "Failed to start issuance"))
            }
        }
    }

    /** User cancelled the pending issuance offer. */
    fun cancelIssuance() {
        val continuation = issuanceConsentContinuation
        issuanceConsentContinuation = null
        if (continuation != null && issuanceConsentOpenedAddCredential) _showAddCredential.value = false
        issuanceConsentOpenedAddCredential = false
        _pendingIssuanceOffer.value = null
        _pendingIssuanceSelections.value = emptySet()
        continuation?.resume(null, null)
    }

    // ── Identity Verification (FaceTec IDV) ─────────────────────────

    /** IDV server URL — defaults to facetec-api co-hosted with the backend. */
    val idvServerUrl: String get() = _backendUrl.value.trimEnd('/') + "/idv"

    private val _showIDVPreparation = MutableStateFlow(false)
    val showIDVPreparation: StateFlow<Boolean> = _showIDVPreparation

    /**
     * Opens the IDV preparation/consent screen - the real entry point for
     * FaceTec-driven onboarding, reachable both from the Add Credential
     * list's "Scan Physical ID card" row and directly from Home (see
     * HomeScreen's PhotoID onboarding CTA). A top-level, ViewModel-owned
     * flag rather than screen-local state, deliberately, so Home doesn't
     * need to route through the Add Credential screen just to reach it.
     */
    fun openIDVPreparation() {
        _showIDVPreparation.value = true
    }

    fun closeIDVPreparation() {
        _showIDVPreparation.value = false
    }

    fun startIDV() {
        _showAddCredential.value = false
        _showIDVPreparation.value = false
        viewModelScope.launch {
            try {
                _isLoading.value = true
                val token = wallet.getAccessToken() // Auth token for facetec-api
                // FaceTec 10: one session relays its blobs to facetec-api's
                // process-request. Needs the FaceTec AAR on the classpath and a
                // device key identifier (-PfacetecDeviceKeyIdentifier=...);
                // without either, verifyIdentityAndIssue reports it unavailable.
                val provider = org.siros.sdk.idv.facetec.FaceTecIDVProvider(
                    org.siros.sdk.idv.facetec.FaceTecIDVConfig(
                        processRequestUrl = "$idvServerUrl/v1/process-request",
                        authToken = "Bearer $token",
                        deviceKeyIdentifier = BuildConfig.FACETEC_DEVICE_KEY_IDENTIFIER,
                    )
                )
                wallet.verifyIdentityAndIssue(provider, activity)
            } catch (e: org.siros.sdk.idv.IDVException) {
                android.util.Log.e("SIROS_VM", "IDV failed", e)
                // IDVException is not a SirosException, so localizedErrorMessage
                // would not find its idv_* code.
                reportError(
                    ERROR_CODE_RESOURCES[e.errorCode]?.let(activity::getString)
                        ?: e.message ?: "Identity verification failed",
                    cause = e,
                )
            } catch (e: Exception) {
                // Cancelling the pending issuance (startIssuance inside
                // verifyIdentityAndIssue) is not a failure to report.
                if (isSilentCancellation(e)) throw e
                android.util.Log.e("SIROS_VM", "IDV failed", e)
                reportError(e.message ?: "Identity verification failed")
            } finally {
                _isLoading.value = false
            }
        }
    }

    // ── Credential detail ───────────────────────────────────────────

    fun openCredentialDetail(credential: StoredCredential) {
        if (!_showCredentialDetails.value) return
        _selectedCredential.value = credential
    }

    /**
     * Opens the detail view unconditionally — the "Show me" snackbar action
     * after a credential was received (a fresh credential is exactly what the
     * setting gates: a tap-through from a just-issued one). The stash is the
     * credential itself ([onCredentialReceived] set it); nothing else is
     * looked up, a cleared stash simply opens nothing.
     */
    fun openLastReceivedCredential() {
        lastReceivedCredential?.let { _selectedCredential.value = it }
    }

    fun closeCredentialDetail() {
        _selectedCredential.value = null
    }

    fun deleteCredential(credentialId: Long) {
        _selectedCredential.value = null
        viewModelScope.launch {
            try {
                wallet.deleteCredential(credentialId)
            } catch (e: Exception) {
                reportError(e.message ?: "Delete failed")
            }
        }
    }

    // ── Presentation history ────────────────────────────────────────

    /** Publishes the wallet's presentation log as it stands; Home's attention count and the credential deck read it. */
    fun refreshPresentationHistory() {
        _presentationHistory.value = wallet.presentationHistory
    }

    /**
     * The credential-filtered history (2026-11-16): the detail view's
     * "Recent presentations" opens the same history screen narrowed to one
     * credential - [PresentationHistoryScreen]'s filterCredentialId,
     * driven here. The filter does not survive an unfiltered open (null
     * again), so the menu's History row stays the account-wide view.
     */
    private val _historyFilterCredentialId = MutableStateFlow<Long?>(null)
    val historyFilterCredentialId: StateFlow<Long?> get() = _historyFilterCredentialId

    fun openHistoryForCredential(credentialId: Long) {
        refreshPresentationHistory()
        _historyFilterCredentialId.value = credentialId
        _showHistory.value = true
    }

    fun openHistory() {
        refreshPresentationHistory()
        _historyFilterCredentialId.value = null
        _showHistory.value = true
    }

    fun closeHistory() {
        _showHistory.value = false
    }

    // ── WSCD lifecycle ──────────────────────────────────────────────

    private val _lifecycleState = MutableStateFlow<LifecycleState?>(null)
    val lifecycleState: StateFlow<LifecycleState?> = _lifecycleState

    private val _enrollmentInProgress = MutableStateFlow(false)
    val enrollmentInProgress: StateFlow<Boolean> = _enrollmentInProgress

    /**
     * True while [enrollWscd]/[rotateLifecycle]/[destroyLifecycle] is in
     * flight - lets the WSCA Developer screen disable all three buttons
     * while any one of them is running. Without this, rapid re-tapping
     * (e.g. a user impatiently tapping Enroll again while a slow real CTAP2
     * ceremony is still awaiting a touch) launches overlapping coroutines
     * that interleave unpredictably - confirmed on real hardware producing
     * a burst of concurrent register/activate/destroy calls within the
     * same ~100ms window.
     */
    private val _wscdLifecycleBusy = MutableStateFlow(false)
    val wscdLifecycleBusy: StateFlow<Boolean> = _wscdLifecycleBusy

    /**
     * True once the user has entered their FIDO2 PIN (see
     * [awaitFido2PinEntry]) and the app is now waiting for them to actually
     * present the physical authenticator - i.e. hold a YubiKey against the
     * phone's NFC antenna, or plug/keep it plugged in over USB. Drives
     * [Fido2PresentKeyGuide]'s visual instructions.
     *
     * This split exists because holding an NFC key against the back of the
     * phone and typing a PIN on the touchscreen at the same time is not
     * physically possible with one hand free - the PIN must be collected
     * BEFORE the tap-and-hold begins, not mid-ceremony while the key is
     * already in place (see [awaitFido2PinEntry]'s doc comment for the full
     * rationale, confirmed against real hardware testing).
     */
    private val _fido2AwaitingPresentation = MutableStateFlow(false)
    val fido2AwaitingPresentation: StateFlow<Boolean> = _fido2AwaitingPresentation

    /**
     * Enrolment's FIRST tap is discovering the key (the SDK's `describe`, no PIN yet): `fido2AwaitingPresentation` only
     * turns on from `onSecondTap`, so without this the user who just accepted an auto-enroll offer sees nothing at all
     * until either a PIN dialog or (for a key without one) the ceremony's own activity - discovery can silently time
     * out with no indication the wallet is waiting for anything. Cleared on the first PIN prompt (tap 1 resolved) or,
     * for a key without PIN support, when the ceremony itself starts; always cleared in `enrollWscd`'s `finally`.
     */
    private val _fido2EnrolmentDiscovering = MutableStateFlow(false)
    val fido2EnrolmentDiscovering: StateFlow<Boolean> = _fido2EnrolmentDiscovering

    /** The currently in-flight enroll/rotate coroutine, if any - lets [cancelWscdLifecycleOp] abort it. */
    private var wscdLifecycleJob: kotlinx.coroutines.Job? = null

    /**
     * Abort the in-flight [enrollWscd]/[rotateLifecycle] operation, e.g. the
     * user backing out of [Fido2PresentKeyGuide] instead of presenting the
     * key. Cancelling the job still runs its `finally` block (resetting
     * [wscdLifecycleBusy]/[fido2AwaitingPresentation] and clearing
     * [typedAheadPin]), so this can't leave the screen stuck the way an
     * unbounded hang used to.
     */
    fun cancelWscdLifecycleOp() {
        wscdLifecycleJob?.cancel()
    }

    // ── WSCD auto-enroll offer ────────────────────────────────────────

    /** Which plugin ID (if any) is currently offering to auto-enroll - see [maybeOfferWscdAutoEnroll]. */
    private val _pendingAutoEnrollOffer = MutableStateFlow<String?>(null)
    val pendingAutoEnrollOffer: StateFlow<String?> = _pendingAutoEnrollOffer

    /**
     * Offered at most once per process - a user who dismisses it isn't
     * re-nagged every time [WalletState.Ready] re-emits (e.g. after a
     * token refresh), and one who accepts obviously doesn't need it again
     * once [enrollWscd] runs.
     */
    private var autoEnrollOffered = false

    /**
     * Checked every time the wallet becomes [WalletState.Ready] (i.e. right
     * after a successful login, and on later re-connects). If the login
     * credential's [org.siros.sdk.auth.WscdAutoEnrollHint] (see that
     * interface's doc comment) suggests this might be a WSCD-capable
     * device, that plugin is available in this session, and nothing is
     * enrolled for it yet, offers the user a one-tap prompt to enroll it -
     * see [respondToAutoEnrollOffer] for what accepting actually does.
     */
    private fun maybeOfferWscdAutoEnroll() {
        if (autoEnrollOffered) return
        viewModelScope.launch {
            val hint = wallet.wscdAutoEnrollHint() ?: return@launch
            if (!hint.suggestsWscdCapableDevice()) return@launch
            val pluginId = hint.hintedWscdPluginId
            if (pluginId !in _availableWscdPluginIds.value) return@launch
            if (wallet.wscdCredentials(pluginId) != null) return@launch
            autoEnrollOffered = true
            _pendingAutoEnrollOffer.value = pluginId
        }
    }

    /**
     * The user's answer to [pendingAutoEnrollOffer]. Accepting switches to
     * that plugin's tab (so [activePluginId]/[enrollWscd] resolve to it,
     * exactly as if the user had opened [WscdScreen] and picked it
     * themselves) and starts the normal enroll flow - same PIN-first +
     * present-key sequence as the manual Enroll button, since accepting
     * this offer is still only a HINT that the device supports signing;
     * the enrollment attempt itself is what actually confirms it.
     */
    fun respondToAutoEnrollOffer(accept: Boolean) {
        val pluginId = _pendingAutoEnrollOffer.value ?: return
        _pendingAutoEnrollOffer.value = null
        if (accept) {
            selectPlugin(pluginId)
            enrollWscd()
        }
    }

    /**
     * Stored reference to the UniFFISigner for diagnostic-only calls
     * ([UniFFISigner.listKeysDetailed]/[UniFFISigner.securityProperties])
     * that aren't part of the [WscdManager]/[org.siros.sdk.keystore.KeystoreManager]
     * surface at all - everything else (lifecycle, plugin registration)
     * goes through [wallet]'s own [SirosWallet.wscdManager].
     */
    private var wscdSigner: UniFFISigner? = null

    // buildWalletConfig() now builds a separate manager instance per plugin
    // ID (see availableKeystores) in addition to whichever one backs the
    // active `wscdSigner`/`wallet.wscdManager` - a single shared Boolean
    // here would make the FIRST manager instance's registration silently
    // suppress every later instance's, including the live one enrollWscd()
    // actually cares about. Tracked per manager INSTANCE (identity, not
    // equals) instead.
    private val r2psRegisteredManagers = java.util.Collections.newSetFromMap(java.util.IdentityHashMap<WscdManager, Boolean>())

    /** Register the R2PS plugin on the given manager (idempotent per instance). */
    private fun registerR2psOnSigner(manager: WscdManager) {
        if (!r2psRegisteredManagers.add(manager)) return
        // Generate ephemeral P-256 key pair for the R2PS message envelope
        // (JWS/JWE identity) - required regardless of auth mode.
        val kpg = java.security.KeyPairGenerator.getInstance("EC")
        kpg.initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        val clientKeyPem = "-----BEGIN PRIVATE KEY-----\n" +
            android.util.Base64.encodeToString(kp.private.encoded, android.util.Base64.NO_WRAP)
                .chunked(64).joinToString("\n") +
            "\n-----END PRIVATE KEY-----"
        val serverPubPem = "-----BEGIN PUBLIC KEY-----\n" +
            android.util.Base64.encodeToString(kp.public.encoded, android.util.Base64.NO_WRAP)
                .chunked(64).joinToString("\n") +
            "\n-----END PUBLIC KEY-----"
        val r2psConfig = R2psConfig(
            serverUrl = _r2psServerUrl.value,
            clientId = "sample-app",
            context = "wallet",
            clientKeyPem = clientKeyPem,
            serverPublicKeyPem = serverPubPem,
            authMode = R2psAuthMode.Opaque,
        )
        manager.registerR2psPlugin(r2psConfig, OkHttpR2psTransport(serverUrl = _r2psServerUrl.value))
        Log.i(TAG, "R2PS plugin registered at ${_r2psServerUrl.value}")
    }

    /**
     * Register the FIDO2 previewSign plugin on the given manager with
     * whichever transport [_fido2TransportMode] currently selects -
     * re-registering if that differs from what's currently registered (see
     * [fido2RegisteredTransport]'s doc comment), or if [savedState] carries
     * key state this manager has not been given yet.
     *
     * Deliberately does NOT read [wallet]: it is called from
     * [buildWalletConfig]'s eager keystore construction, which runs inside
     * [wallet]'s own property initializer, before [wallet] exists. It used
     * to read `wallet.wscdCredentials("fido2")` here, and on a cold start
     * that threw an NPE which [buildWscdKeystore]'s try/catch turned into
     * "no fido2 keystore at all" - the plugin was not registered empty, it
     * was dropped from [WalletConfig.availableKeystores] entirely until the
     * next wallet rebuild. Saved key state is instead restored once there is
     * a logged-in wallet to read it from - see [restoreFido2PluginState] -
     * and callers that already hold it (e.g. [enrollWscd]) pass it in.
     *
     * @param savedState the base64url-encoded, sealed key state synced via
     *   privatedata (see [SirosWallet.wscdCredentials]), or null to register
     *   the plugin with no keys. Callers that generate a NEW key must re-save
     *   via [saveFido2PluginState] afterward - this function only restores.
     * @param stateKey the same account-owned 32-byte key that sealed
     *   [savedState], required exactly when saved state is supplied. Legacy
     *   v0.15 plaintext is not decoded as a fallback: v0.16 rejects it.
     */
    private fun registerFido2OnSigner(
        manager: WscdManager,
        savedState: String? = null,
        stateKey: ByteArray? = null,
    ) = synchronized(fido2RegisteredTransport) {
        require((savedState == null) == (stateKey == null)) {
            "FIDO2 saved state and its state key must be supplied together"
        }
        // The check-and-write on fido2RegisteredTransport must be atomic as
        // a whole, not just each individual map op (synchronizedMap already
        // makes those thread-safe on their own) - a genuine concurrent call
        // for the same manager could otherwise both see a stale "not yet
        // registered for this mode" result and both proceed to
        // re-register/create a fresh transport instance.
        val mode = _fido2TransportMode.value
        val restoring = savedState != null && manager !in fido2StateRestored
        if (fido2RegisteredTransport[manager] == mode && !restoring) return@synchronized
        val transport = when (mode) {
            Fido2TransportMode.AUTO -> CompositeCtap2Transport(
                UsbCtap2Transport(activity.applicationContext),
                NfcCtap2Transport(activity),
                ::requestTransportChoice,
            )
            Fido2TransportMode.USB -> UsbCtap2Transport(activity.applicationContext)
            Fido2TransportMode.NFC -> NfcCtap2Transport(activity)
        }
        if (savedState != null && stateKey != null) {
            val sealedState = java.util.Base64.getUrlDecoder().decode(savedState)
            manager.registerFido2PluginWithState(transport, sealedState, stateKey)
            fido2StateRestored.add(manager)
            Log.i(TAG, "FIDO2 previewSign plugin restored from sealed saved state (transport=$mode)")
        } else {
            manager.registerFido2Plugin(transport)
            // A fresh plugin instance (this is a re-registration for a new
            // transport mode, or the very first one) holds no keys, whatever
            // the previous instance held - so a later restore pass must
            // treat this manager as not yet caught up.
            fido2StateRestored.remove(manager)
            Log.i(TAG, "FIDO2 previewSign plugin registered (transport=$mode)")
        }
        fido2RegisteredTransport[manager] = mode
    }

    /** Fetch the persisted state key before using the sealed state it protects. */
    private suspend fun restoreFido2OnSigner(manager: WscdManager, savedState: String) {
        registerFido2OnSigner(manager, savedState, wallet.wscdStateKey())
    }

    /**
     * The FIDO2 key state persisted in privatedata for this account, or null
     * if there is none (or the wallet cannot be read right now - not logged
     * in, keystore locked). Never throws: a failed read must degrade to "no
     * keys to restore", exactly what a fresh account looks like.
     */
    private suspend fun savedFido2State(): String? = try {
        wallet.wscdCredentials("fido2")
    } catch (e: Exception) {
        Log.w(TAG, "Could not read saved FIDO2 plugin state", e)
        null
    }

    /**
     * Give every manager that has the FIDO2 plugin registered the key state
     * persisted in privatedata, once. Called whenever the wallet becomes
     * [WalletState.Ready] - the first moment privatedata is readable - so a
     * FIDO2 key enrolled in an earlier process, or on another device sharing
     * this account, is addressable in this one. Without this, every
     * credential bound to such a key looked like a "shadow" (key-unavailable)
     * credential after a cold start even though the key was never lost.
     */
    private fun restoreFido2PluginState() {
        viewModelScope.launch {
            val savedState = savedFido2State() ?: return@launch
            val pending = synchronized(fido2RegisteredTransport) {
                fido2RegisteredTransport.keys.filter { it !in fido2StateRestored }
            }
            pending.forEach { restoreFido2OnSigner(it, savedState) }
        }
    }

    /**
     * Re-export the FIDO2 plugin's current key state and persist it via
     * privatedata (see [SirosWallet.saveWscdCredentials]), so keys
     * enrolled/generated in this process are addressable from any device
     * sharing this account. Must be called after any operation that could
     * have added a FIDO2 key - currently only [enrollWscd] does; real
     * credential issuance's own key generation
     * (`resolveEffectiveKeystoreForIssuance`/`generateKeypairs` in the SDK)
     * does NOT yet call this, so a FIDO2 key generated via that path - as
     * opposed to this dev screen's Enroll button - will NOT currently
     * survive a restart either. Fixing that needs an equivalent hook at
     * the SDK level, not here.
     */
    private suspend fun saveFido2PluginState(manager: WscdManager) {
        try {
            val stateKey = wallet.wscdStateKey()
            val sealedState = manager.exportFido2State(stateKey)
            val encodedState = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(sealedState)
            wallet.saveWscdCredentials("fido2", encodedState)
            // What this manager holds IS now the saved state; a later
            // restore pass must not re-register it from an older copy.
            synchronized(fido2RegisteredTransport) { fido2StateRestored.add(manager) }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to save FIDO2 plugin state", e)
        }
    }

    /**
     * Enroll the WSCD: register + activate lifecycle.
     * Identity binding is handled separately via OID4VCI credential issuance
     * (deferred flow + key attestation), not at this layer.
     */
    /** The FIDO2 enrolment in progress: its collected PIN answers the ceremony's PIN prompts (see [requestFido2Pin]). */
    @Volatile
    private var fido2Enrolment: org.siros.sdk.keystore.Fido2EnrolmentSession? = null

    fun enrollWscd() {
        if (_wscdLifecycleBusy.value) return
        _wscdLifecycleBusy.value = true
        _enrollmentInProgress.value = true
        wscdLifecycleJob = viewModelScope.launch {
            try {
                val manager = wallet.wscdManager
                if (manager == null) {
                    reportError("WSCD signer not initialized")
                    return@launch
                }
                val pluginId = activePluginId
                // Lazily register R2PS plugin if switching at runtime
                if (pluginId == "r2ps") {
                    registerR2psOnSigner(manager)
                } else if (pluginId == "fido2") {
                    // With saved state, so the export after enrolment carries
                    // the keys already held for this account, not just the
                    // new one.
                    savedFido2State()?.let { restoreFido2OnSigner(manager, it) }
                        ?: registerFido2OnSigner(manager)
                }
                if (pluginId == "fido2") {
                    // Discover, then ask: the SDK describes the key (no PIN dialog), shows the dialog that fits it, re-describes
                    // on the second tap and runs the ceremony. The app only shows the dialogs and the hints.
                    _fido2EnrolmentDiscovering.value = true
                    val session = org.siros.sdk.keystore.Fido2EnrolmentSession(manager) { request ->
                        // Tap 1 resolved: a PIN dialog takes over from here.
                        _fido2EnrolmentDiscovering.value = false
                        awaitFido2PinEntry(request)?.toByteArray()
                    }
                    fido2Enrolment = session
                    val enrolment = session.enrol(
                        onSecondTap = { _fido2AwaitingPresentation.value = typesPinAheadFor(_fido2TransportMode.value) },
                    ) {
                        // A key without PIN support never raises a PIN prompt: discovery's own dialog ends once the ceremony starts.
                        _fido2EnrolmentDiscovering.value = false
                        // A hard ceiling on the CEREMONY (not on the user typing): see enrollCeremony.
                        kotlinx.coroutines.withTimeout(WSCD_LIFECYCLE_OP_TIMEOUT_MS) { enrollCeremony(manager, pluginId) }
                    }
                    Log.i(TAG, "Enrolled FIDO2 authenticator ${enrolment.info.aaguidString}")
                } else {
                    kotlinx.coroutines.withTimeout(WSCD_LIFECYCLE_OP_TIMEOUT_MS) { enrollCeremony(manager, pluginId) }
                }
            } catch (e: Exception) {
                Log.e(TAG, "WSCD enrollment failed", e)
                Log.e(MainActivity.WSCA_TEST_TAG, """{"action":"enroll","status":"error","error":"${e.message?.replace("\"", "'")}"}""")
                reportError(if (e is kotlinx.coroutines.TimeoutCancellationException) {
                    "Enrollment timed out - no security key detected in time"
                } else if (e is org.siros.sdk.keystore.WscdPinException) {
                    // The SDK's own short localised text; nothing to interpret here.
                    activity.getString(e.failure.messageRes)
                } else if (e is org.siros.sdk.keystore.Fido2EnrolmentException) {
                    activity.getString(e.failure.messageRes) + (e.reason?.let { " ($it)" } ?: "")
                } else {
                    "Enrollment failed: ${e.message}"
                })
            } finally {
                fido2Enrolment?.clear()
                fido2Enrolment = null
                _enrollmentInProgress.value = false
                _wscdLifecycleBusy.value = false
                _fido2AwaitingPresentation.value = false
                _fido2EnrolmentDiscovering.value = false
                typedAheadPin.clear()
            }
        }
    }

    /**
     * The enrolment ceremony proper. A hard ceiling on the WHOLE ceremony, not just its individual sub-steps:
     * CompositeCtap2Transport's USB/NFC race (and each transport's own internal waits) already time out on their own, but a bug
     * in any of that racing logic could still hang indefinitely - confirmed on real hardware (an NFC reconnect cascade left this
     * coroutine stuck, silently blocking every later Enroll/Rotate/Destroy tap since wscdLifecycleBusy never got a chance to
     * reset). Without an outer bound, that kind of hang is unrecoverable without restarting the app.
     */
    private suspend fun enrollCeremony(manager: WscdManager, pluginId: String) {
        // The context of the CAPTURED pluginId, never the live tab (see contextIdFor's doc comment): registerFido2OnSigner and
        // the describe/ask ceremony above already ran against this plugin, however long that took.
        val contextId = contextIdFor(pluginId)
        val factorKind = when (pluginId) {
            "r2ps" -> FactorKind.Opaque
            else -> FactorKind.RawSign
        }

        val regOutcome = manager.registerLifecycle(
            RegisterLifecycleRequest(
                pluginId = pluginId,
                contextId = contextId,
                factorKind = factorKind,
                algorithm = "ES256",
            ),
        )
        _lifecycleState.value = regOutcome.state
        Log.i(TAG, "Lifecycle registered: context=$contextId state=${regOutcome.state}")

        val actOutcome = manager.activateLifecycle(
            ActivateLifecycleRequest(
                pluginId = pluginId,
                contextId = contextId,
            ),
        )
        _lifecycleState.value = actOutcome.state
        Log.i(TAG, "Lifecycle activated: context=$contextId state=${actOutcome.state}")
        if (pluginId == "fido2") saveFido2PluginState(manager)
        Log.i(MainActivity.WSCA_TEST_TAG, """{"action":"enroll","status":"ok","state":"${actOutcome.state}","context_id":"$contextId"}""")
    }

    // ── Devices screen state (wallet instance lifecycle, SID-AUTH-06) ──

    private val _showDevices = MutableStateFlow(false)
    val showDevices: StateFlow<Boolean> = _showDevices

    /**
     * Issue #77's endpoint surface: the WMP backends this wallet is
     * connected to — the SDK ([SirosWallet.connectedWmpEndpoints]) owns the
     * tracking, this is the screen's snapshot. Refreshed on open/refresh
     * (a StateFlow of the live peers would need the SDK to expose change
     * events — a snapshot answers the sample's question: "what am I
     * connected to RIGHT NOW?").
     */
    private val _showWmpEndpoints = MutableStateFlow(false)
    val showWmpEndpoints: StateFlow<Boolean> = _showWmpEndpoints
    private val _wmpEndpoints = MutableStateFlow<List<org.siros.sdk.wallet.WmpEndpointInfo>>(emptyList())
    val wmpEndpoints: StateFlow<List<org.siros.sdk.wallet.WmpEndpointInfo>> = _wmpEndpoints

    /**
     * Issue #77: the group inbox snapshot — the recent messages per
     * session ([WmpGroupMessage]), newest first, alongside the live
     * collector ([wmpEventsJob]) that appends arrivals.
     */
    private val _wmpMessages = MutableStateFlow<List<org.siros.sdk.wallet.WmpGroupMessage>>(emptyList())
    val wmpMessages: StateFlow<List<org.siros.sdk.wallet.WmpGroupMessage>> = _wmpMessages

    /**
     * Per-group trace visibility (user opt-in): the backend whose Trace is on.
     * Persisted in the settings store, so the toggle survives app restarts.
     * The key is the provider URL, or ORIGIN_ENGINE for the wallet's own
     * engine session.
     */
    private val _traceEnabled = MutableStateFlow<Map<String, Boolean>>(emptyMap())
    val traceEnabled: StateFlow<Map<String, Boolean>> = _traceEnabled

    private val tracePreferences = WmpTracePreferences(
        activity.getSharedPreferences(SETTINGS_PREFS, android.content.Context.MODE_PRIVATE)
    )

    init {
        _traceEnabled.value = tracePreferences.load()
    }

    /** Whether this group's message trace is visible (default off). */
    fun isTraceEnabled(backend: String): Boolean = _traceEnabled.value[backend] == true

    /** Turn one group's message trace on or off, persisted. */
    fun setTraceEnabled(backend: String, enabled: Boolean) {
        tracePreferences.setEnabled(backend, enabled)
        _traceEnabled.value = _traceEnabled.value + (backend to enabled)
    }

    private var wmpEventsJob: kotlinx.coroutines.Job? = null

    /** Issue #77: open the endpoint list (refreshing the snapshot + starting the live collector). */
    fun openWmpEndpoints() {
        _showWmpEndpoints.value = true
        wmpEventsJob?.cancel()
        wmpEventsJob = viewModelScope.launch {
            // Startup restore and the login-time wallet rebuild are async.
            // Snapshotting before their replacement wallet has resumed its
            // joins produces an empty Groups screen that never catches up.
            wmpJoinRestoreJob?.join()
            refreshWmpEndpoints()
            refreshWmpMessages()
            wallet.groupMessageEvents().collect { msg ->
                _wmpMessages.value = wallet.wmpGroupInbox()
                reportInfo(
                    activity.getString(R.string.wmp_group_message_arrived, msg.text),
                    context = "wmp:${msg.backend}",
                )
            }
        }
    }

    /** Issue #77: close it (the live collector goes with the screen). */
    fun closeWmpEndpoints() {
        _showWmpEndpoints.value = false
        wmpEventsJob?.cancel()
        wmpEventsJob = null
    }

    /** Issue #77: re-read the connected backends from the SDK. */
    fun refreshWmpEndpoints() {
        _wmpEndpoints.value = wallet.connectedWmpEndpoints()
    }

    /**
     * Issue #77: re-pull the recent group messages (the poll), then read
     * the inbox snapshot from the SDK's store (the poll appends into it;
     * the store IS the inbox — the dedup lives there now, keyed by the
     * message id).
     */
    fun refreshWmpMessages() {
        viewModelScope.launch {
            runCatching { wallet.pollGroupMessages() }
            _wmpMessages.value = wallet.wmpGroupInbox()
        }
    }

    /**
     * Issue #77: leave one invited backend's group — the SDK closes the
     * join session server-side and forgets the backend; the persisted
     * record goes with it so a restart never resumes a closed session.
     * Rejoining needs a fresh invite (the nonce is single-use).
     */
    fun leaveGroup(backend: String) {
        viewModelScope.launch {
            try {
                wallet.leaveWmpJoin(backend)
                wmpJoinStore.remove(backend)
            } catch (e: Exception) {
                if (isSilentCancellation(e)) throw e
                reportError(e.message ?: "Leaving the group failed", cause = e, context = "wmp:$backend")
            }
            refreshWmpEndpoints()
            refreshWmpMessages()
        }
    }

    /**
     * Issue #77: reply to the group an invited backend's invitation named —
     * the message rides that backend's join peer. (The engine backend has
     * no joined group on the invitation path: this refuses there; the
     * engine's own `sendMessage(to, text)` covers the configured case.)
     */
    fun replyToGroup(backend: String, text: String) {
        viewModelScope.launch {
            try {
                wallet.replyToGroup(backend, text)
                reportInfo(
                    activity.getString(R.string.wmp_endpoint_reply_sent, text),
                    context = "wmp:$backend",
                )
                refreshWmpMessages()
            } catch (e: Exception) {
                if (isSilentCancellation(e)) throw e
                reportError(e.message ?: "The reply failed", cause = e, context = "wmp:$backend")
            }
        }
    }

    private val _walletInstances = MutableStateFlow<List<org.siros.sdk.auth.WalletInstance>>(emptyList())
    val walletInstances: StateFlow<List<org.siros.sdk.auth.WalletInstance>> = _walletInstances

    private val _devicesLoading = MutableStateFlow(false)
    val devicesLoading: StateFlow<Boolean> = _devicesLoading

    private val _devicesError = MutableStateFlow<String?>(null)
    val devicesError: StateFlow<String?> = _devicesError

    fun openDevices() {
        _showDevices.value = true
        refreshDevices()
    }

    fun closeDevices() {
        _showDevices.value = false
        _devicesError.value = null
    }

    fun refreshDevices() {
        viewModelScope.launch { loadDevices() }
    }

    private suspend fun loadDevices() {
        _devicesLoading.value = true
        _devicesError.value = null
        try {
            _walletInstances.value = wallet.listWalletInstances()
        } catch (e: Exception) {
            Log.w(TAG, "listWalletInstances failed", e)
            // Graceful degradation (2026-11-16): a 404 means this backend does
            // not serve the wallet-instance lifecycle routes (the feature
            // lives on the backend's wallet-instance-lifecycle release; the
            // deployed GDC wallet-backend predates it). A plain "not
            // supported by this backend" beats a raw API error for what is a
            // deployment fact, not a failure the user can act on - and the
            // screen stays usable (empty, with the message) rather than an
            // unexpected-error dead end.
            if (e is org.siros.sdk.credentials.BackendApiException && e.code == 404) {
                _devicesError.value = "This backend does not support wallet instances (not deployed)."
            } else {
                _devicesError.value = localizedErrorMessage(e)
            }
        } finally {
            _devicesLoading.value = false
        }
    }

    // ── WSCA developer screen state ─────────────────────────────────

    private val _showWscaDeveloper = MutableStateFlow(false)
    val showWscaDeveloper: StateFlow<Boolean> = _showWscaDeveloper

    private val _showIso18045Editor = MutableStateFlow(false)
    val showIso18045Editor: StateFlow<Boolean> get() = _showIso18045Editor

    /** Updates and persists the editor state (the scheme applies at the next wallet construction). */
    fun updateIso18045State(state: org.siros.sdk.sample.Iso18045EditorState) {
        _iso18045State.value = state
        activity.getSharedPreferences("siros_test_overrides", android.content.Context.MODE_PRIVATE)
            .edit()
            .putString("iso18045_editor_state", Json.encodeToString(org.siros.sdk.sample.Iso18045EditorState.serializer(), state))
            .apply()
    }

    fun openIso18045Editor() { _showIso18045Editor.value = true }
    fun closeIso18045Editor() { _showIso18045Editor.value = false }

    private val _wscdKeys = MutableStateFlow<List<DetailedKeyInfo>>(emptyList())
    val wscdKeys: StateFlow<List<DetailedKeyInfo>> = _wscdKeys

    private val _wscdKeySecurityProps = MutableStateFlow<Map<String, SignerSecurityProperties>>(emptyMap())
    val wscdKeySecurityProps: StateFlow<Map<String, SignerSecurityProperties>> = _wscdKeySecurityProps

    private val _wscdLifecycleStatus = MutableStateFlow<LifecycleStatus?>(null)
    val wscdLifecycleStatus: StateFlow<LifecycleStatus?> = _wscdLifecycleStatus

    /**
     * The context ID used for this plugin's lifecycle session - fixed and
     * deterministic per plugin (not a fresh timestamp-based ID per enroll,
     * as this used to generate), so it never needs its own persistence:
     * any process, on any device sharing this account, can recompute the
     * exact same context ID a restored key was registered under.
     * `register_lifecycle`'s Rust implementation overwrites this context's
     * entry on every call, so re-enrolling under the same ID (e.g.
     * destroy -> enroll again) is exactly the intended "one active
     * enrollment per plugin" flow this dev screen models - it does not
     * accumulate multiple simultaneous enrollments per plugin.
     */
    private val lifecycleContextId: String
        get() = contextIdFor(activePluginId)

    /**
     * The context ID of [pluginId] specifically - for a coroutine that captured a plugin ID earlier (e.g. [enrollWscd]'s
     * `pluginId`) and must keep using THAT one even if the user switches tabs while the operation (discovery, a PIN
     * ceremony) is in flight. [lifecycleContextId] reads the CURRENT tab and must not be used once a plugin ID has been
     * captured - a tab switch mid-enrolment used to register/activate the key under the new tab's context, which no
     * later status/rotation/destruction call (all keyed on the captured session's own plugin) would ever look up.
     */
    private fun contextIdFor(pluginId: String) = "ctx-$pluginId"

    /** The plugin ID used for the current lifecycle session. */
    private val activePluginId: String
        get() = _selectedPluginId.value

    fun openWscaDeveloper() {
        _showWscaDeveloper.value = true
        refreshWscdInfo()
    }

    fun closeWscaDeveloper() {
        _showWscaDeveloper.value = false
    }

    fun refreshWscdInfo() {
        viewModelScope.launch {
            val signer = wscdSigner
            if (signer != null) {
                try {
                    val keys = signer.listKeysDetailed()
                    _wscdKeys.value = keys
                    val props = mutableMapOf<String, SignerSecurityProperties>()
                    for (key in keys) {
                        try {
                            props[key.keyId] = signer.securityProperties(key.keyId)
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to get security properties for ${key.keyId}", e)
                        }
                    }
                    _wscdKeySecurityProps.value = props
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to list keys", e)
                }
            }
            val manager = wallet.wscdManager ?: return@launch
            // lifecycleContextId is now deterministic per plugin (see its
            // own doc comment) and PreviewSignPlugin::from_state restores
            // the plugin's lifecycle map, not just its keys - so this call
            // correctly reflects "not enrolled" for a plugin with no
            // lifecycle context yet, and "Active" for a restored one,
            // without needing to derive anything from listKeys() here.
            try {
                _wscdLifecycleStatus.value = manager.lifecycleStatus(activePluginId, lifecycleContextId)
                _lifecycleState.value = _wscdLifecycleStatus.value?.state
            } catch (e: Exception) {
                Log.w(TAG, "Failed to get lifecycle status", e)
            }
        }
    }

    // ── WSCD selection policy (WscdSelectionPolicy) ──────────────────

    /**
     * The active account's persisted WSCD TOFU mapping (see
     * [org.siros.sdk.wallet.WscdSelectionPolicy]) - `"issuer|credentialType"`
     * -> plugin ID - for the Settings tab. Refreshed explicitly (see
     * [refreshWscdTofuMapping]), same pattern as [wscdKeys]/[refreshWscdInfo]:
     * there's no reactive change stream for this SDK-internal state, only
     * discrete points where the host app knows it may have changed.
     */
    private val _wscdTofuMapping = MutableStateFlow<Map<String, String>>(emptyMap())
    val wscdTofuMapping: StateFlow<Map<String, String>> = _wscdTofuMapping

    fun refreshWscdTofuMapping() {
        _wscdTofuMapping.value = wallet.wscdTofuMapping()
    }

    /** "Forget this choice" - clears one persisted TOFU entry and refreshes. */
    fun forgetWscdTofuMapping(issuer: String, credentialType: String) {
        wallet.clearWscdTofuMapping(issuer, credentialType)
        refreshWscdTofuMapping()
    }

    /** "Forget all choices" - clears every persisted TOFU entry and refreshes. */
    fun forgetAllWscdTofuMappings() {
        wallet.clearAllWscdTofuMappings()
        refreshWscdTofuMapping()
    }

    /**
     * The active account's explicit user overrides (see
     * [org.siros.sdk.wallet.WscdSelectionPolicy]'s doc comment on the
     * distinction from TOFU): [_wscdGlobalOverride] is the single "always use
     * this plugin, every issuer" preference,
     * [_wscdUserOverrides] is the `"issuer|credentialType"` -> plugin ID map
     * of per-issuer overrides. Refreshed the same way as [_wscdTofuMapping]
     * (see [refreshWscdTofuMapping]'s doc comment) - no reactive change
     * stream, only discrete points where the host app knows it may have
     * changed.
     */
    private val _wscdGlobalOverride = MutableStateFlow<String?>(null)
    val wscdGlobalOverride: StateFlow<String?> = _wscdGlobalOverride

    private val _wscdUserOverrides = MutableStateFlow<Map<String, String>>(emptyMap())
    val wscdUserOverrides: StateFlow<Map<String, String>> = _wscdUserOverrides

    fun refreshWscdUserOverrides() {
        _wscdGlobalOverride.value = wallet.currentGlobalUserOverride()
        _wscdUserOverrides.value = wallet.currentUserOverrides()
        // Seed the initially-shown WSCD tab from the user's persisted
        // preference - but only the first time this session learns it, so
        // later refreshes (e.g. a reconnect) don't yank the user back to
        // their preferred tab while they're deliberately looking at another
        // one. See _selectedPluginId's doc comment for why this can't
        // happen any earlier (no wallet/account exists yet at that point).
        if (!initialPluginTabSeeded) {
            initialPluginTabSeeded = true
            _wscdGlobalOverride.value?.let { _selectedPluginId.value = it }
        }
    }

    /** Set (or, with `pluginId = null`, clear) the single global user override and refresh. */
    fun setWscdGlobalOverride(pluginId: String?) {
        if (pluginId != null) wallet.setGlobalUserOverride(pluginId) else wallet.clearGlobalUserOverride()
        refreshWscdUserOverrides()
    }

    /** Set a per-(issuer, credentialType) user override and refresh. */
    fun setWscdUserOverride(issuer: String, credentialType: String, pluginId: String) {
        wallet.setUserOverride(issuer, credentialType, pluginId)
        refreshWscdUserOverrides()
    }

    /** Clear one per-(issuer, credentialType) user override and refresh. */
    fun clearWscdUserOverride(issuer: String, credentialType: String) {
        wallet.clearUserOverride(issuer, credentialType)
        refreshWscdUserOverrides()
    }

    private val _pendingWscdChoice = MutableStateFlow<PendingWscdChoice?>(null)
    val pendingWscdChoice: StateFlow<PendingWscdChoice?> = _pendingWscdChoice

    /**
     * The user's answer to the current [pendingWscdChoice] dialog, or
     * cancellation if `pluginId` is null (in which case `rememberScope` is
     * ignored). See [RememberScope]'s doc comment for what each scope does.
     */
    fun respondToWscdChoice(pluginId: String?, rememberScope: RememberScope = RememberScope.THIS_ISSUER) {
        _pendingWscdChoice.value?.respond?.invoke(pluginId, rememberScope)
    }

    /**
     * Bridges [org.siros.sdk.wallet.WscdSelectionPolicy]'s suspending
     * "ask the host app which plugin to use" callback to a Compose dialog,
     * via [_pendingWscdChoice] - exactly [ProximityEngagementScreen]'s
     * `requestConsent` pattern (suspend, publish state, resume on the
     * user's answer), just wired at [WalletConfig] construction time
     * instead of from inside a screen Composable, since this callback must
     * exist before [SirosWallet.create] is even called.
     */
    private val requestWscdChoice: RequestWscdChoice = { issuer, credentialType, eligiblePluginIds ->
        withContext(Dispatchers.Main.immediate) {
            suspendCancellableCoroutine { continuation ->
                val pending = PendingWscdChoice(
                    issuer = issuer,
                    credentialType = credentialType,
                    eligiblePluginIds = eligiblePluginIds,
                    respond = { pluginId, rememberScope ->
                        _pendingWscdChoice.value = null
                        if (continuation.isActive) {
                            continuation.resume(
                                if (pluginId != null) {
                                    WscdChoiceResult.Chosen(pluginId, rememberScope)
                                } else {
                                    WscdChoiceResult.Cancelled
                                },
                                onCancellation = null,
                            )
                        }
                    },
                )
                _pendingWscdChoice.value = pending
                continuation.invokeOnCancellation {
                    if (_pendingWscdChoice.value === pending) _pendingWscdChoice.value = null
                }
            }
        }
    }

    private val _pendingTransportChoice = MutableStateFlow<PendingTransportChoice?>(null)
    val pendingTransportChoice: StateFlow<PendingTransportChoice?> = _pendingTransportChoice

    /** The user's answer to the current [pendingTransportChoice] dialog, or cancellation if `mode` is null. */
    fun respondToTransportChoice(mode: Fido2TransportMode?) {
        _pendingTransportChoice.value?.respond?.invoke(mode)
    }

    /**
     * Bridges [CompositeCtap2Transport]'s "ask which transport to use"
     * callback to a Compose dialog - same suspend/publish/resume shape as
     * [requestWscdChoice]/[PendingPinEntry].
     */
    private suspend fun requestTransportChoice(): Fido2TransportMode? =
        withContext(Dispatchers.Main.immediate) {
            suspendCancellableCoroutine { continuation ->
                val pending = PendingTransportChoice { mode ->
                    _pendingTransportChoice.value = null
                    if (continuation.isActive) continuation.resume(mode, onCancellation = null)
                }
                _pendingTransportChoice.value = pending
                continuation.invokeOnCancellation {
                    if (_pendingTransportChoice.value === pending) _pendingTransportChoice.value = null
                }
            }
        }

    private val _pendingPinEntry = MutableStateFlow<PendingPinEntry?>(null)
    val pendingPinEntry: StateFlow<PendingPinEntry?> = _pendingPinEntry

    /** The user's answer to the current [pendingPinEntry] dialog, or cancellation if `pin` is null. */
    fun respondToPinEntry(pin: String?) {
        _pendingPinEntry.value?.respond?.invoke(pin)
    }

    /**
     * Show the PIN dialog and suspend until the user submits or cancels -
     * the real suspend-native version of this bridge, usable directly from
     * a coroutine (unlike [requestFido2Pin], which must block a non-Main
     * thread since it's called synchronously from Rust's FFI callback).
     *
     * Called from [enrollWscd]/[rotateLifecycle] BEFORE any transport work
     * starts, so the PIN is already known by the time the user needs to
     * present the physical authenticator - see [_fido2AwaitingPresentation]'s
     * doc comment for why this ordering matters: entering a PIN needs the
     * touchscreen, but holding an NFC key against the phone needs both
     * hands, and the CTAP2 ceremony needs one continuous physical session
     * once it starts. Asking for the PIN mid-ceremony (the old behavior)
     * forced the user to set the key down to type, which could drop the
     * NFC session entirely.
     */
    private suspend fun awaitPinEntry(
        request: org.siros.sdk.keystore.PinRequest,
    ): String? = withContext(Dispatchers.Main.immediate) {
        // A PIN prompt means the presentation guide ("PIN accepted, hold the key") no longer holds - the key was described again and
        // differs, or the ceremony asks once more - so it is closed before every prompt.
        _fido2AwaitingPresentation.value = false
        suspendCancellableCoroutine { continuation ->
            val pending = PendingPinEntry(
                pluginId = request.pluginId,
                request = request,
                respond = { pin ->
                    _pendingPinEntry.value = null
                    if (continuation.isActive) {
                        continuation.resume(pin, onCancellation = null)
                    }
                },
            )
            _pendingPinEntry.value = pending
            continuation.invokeOnCancellation {
                if (_pendingPinEntry.value === pending) _pendingPinEntry.value = null
            }
        }
    }

    /**
     * Cached by [enrollWscd]/[rotateLifecycle] right after
     * [awaitFido2PinEntry] resolves, so [requestFido2Pin] - called from
     * Rust's FFI thread mid-ceremony - can return it immediately instead of
     * popping the dialog again while the user is physically holding the key
     * in place. Cleared in the `finally` block of whichever operation set
     * it, so a PIN never outlives the one operation it was collected for.
     */
    private val typedAheadPin = org.siros.sdk.keystore.TypedAheadPin()

    /**
     * Whether the PIN is typed BEFORE the ceremony: for NFC (and AUTO, which may end up on NFC) because holding a key to the phone
     * leaves no hand for typing. Over USB the key is plugged in already when the PIN is needed, so it is asked AFTER the key is
     * connected, mid-ceremony, not typed ahead.
     */
    private fun typesPinAheadFor(mode: Fido2TransportMode): Boolean = mode != Fido2TransportMode.USB

    /**
     * The transport an operation will actually use: the one its manager's FIDO2 plugin was REGISTERED with (changing the selection
     * later does not re-register it), else the current selection. Rotation and issuance use the registered one; enrollment
     * re-registers from the current selection first, so the selection is its transport.
     */
    private fun registeredFido2Mode(manager: WscdManager?): Fido2TransportMode = synchronized(fido2RegisteredTransport) {
        // THAT manager's registration only: another keystore's entry (a different signer's USB registration, say) says nothing about it.
        manager?.let { fido2RegisteredTransport[it] } ?: _fido2TransportMode.value
    }


    /**
     * Bridges [org.siros.sdk.keystore.AuthProvider.requestPin] (synchronous,
     * called off the main thread - see [PendingPinEntry]'s doc comment) to
     * a Compose dialog, via [_pendingPinEntry]. `runBlocking` here is safe
     * for the same reason it's safe in [Ctap2TransportBridge].
     *
     * Prefers [typedAheadPin] when set (the normal case for
     * [enrollWscd]/[rotateLifecycle], which prefetch it up front - see that
     * field's doc comment) so this returns instantly without ever showing a
     * dialog mid-ceremony. Falls back to the blocking dialog for any call
     * path that didn't prefetch (e.g. a FIDO2 signature requested during
     * real credential presentation, outside the dev-screen flows).
     */
    private suspend fun awaitFido2PinEntry(
        request: org.siros.sdk.keystore.PinRequest = org.siros.sdk.keystore.PinRequest.Enter("fido2"),
    ): String? = awaitPinEntry(request)

    private fun requestPluginPin(request: org.siros.sdk.keystore.PinRequest): ByteArray {
        if (request.pluginId == "fido2") {
            // Enrolment and NFC typed-ahead answers belong only to FIDO2.
            fido2Enrolment?.answer(request)?.let { return it }
            typedAheadPin.take(request)?.let { return it }
        }
        return kotlinx.coroutines.runBlocking(Dispatchers.Main.immediate) {
            awaitPinEntry(request) ?: throw RuntimeException("PIN entry cancelled")
        }.toByteArray()
    }

    private fun requestFido2Pin(request: org.siros.sdk.keystore.PinRequest = org.siros.sdk.keystore.PinRequest.Enter("fido2")): ByteArray =
        requestPluginPin(request)

    /**
     * Emit WSCA status as structured JSON to logcat for test automation.
     * The test harness parses lines with tag [MainActivity.WSCA_TEST_TAG].
     */
    fun emitWscaTestStatus() {
        viewModelScope.launch {
            val signer = wscdSigner
            val state = _lifecycleState.value?.name ?: "null"
            val ctxId = lifecycleContextId
            val plugin = activePluginId
            val keys = try {
                signer?.listKeysDetailed()?.joinToString(",") { k ->
                    """{"kid":"${k.keyId}","alg":"${k.algorithm}","plugin":"${k.pluginId}","created":${k.createdAt}}"""
                } ?: ""
            } catch (_: Exception) { "" }
            val json = """{"action":"status","state":"$state","context_id":"$ctxId","plugin":"$plugin","r2ps_enabled":${_r2psEnabled.value},"keys":[$keys]}"""
            Log.i(MainActivity.WSCA_TEST_TAG, json)
        }
    }

    fun rotateLifecycle() {
        if (_wscdLifecycleBusy.value) return
        _wscdLifecycleBusy.value = true
        wscdLifecycleJob = viewModelScope.launch {
            try {
                // See enrollWscd's identical prefetch step for why the PIN
                // must be collected before any transport work starts.
                if (activePluginId == "fido2" && typesPinAheadFor(registeredFido2Mode(wallet.wscdManager))) {
                    val pin = awaitFido2PinEntry()
                    if (pin == null) {
                        reportError("Rotation cancelled")
                        return@launch
                    }
                    typedAheadPin.hold(pin.toByteArray())
                    _fido2AwaitingPresentation.value = true
                }
                kotlinx.coroutines.withTimeout(WSCD_LIFECYCLE_OP_TIMEOUT_MS) {
                val manager = wallet.wscdManager
                val ctxId = lifecycleContextId
                if (manager == null) {
                    reportError("WSCD not enrolled")
                    Log.e(MainActivity.WSCA_TEST_TAG, """{"action":"rotate","status":"error","error":"WSCD not enrolled (manager=false)"}""")
                    return@withTimeout
                }
                val outcome = manager.rotateLifecycle(
                    RotateLifecycleRequest(
                        pluginId = activePluginId,
                        contextId = ctxId,
                        algorithm = "ES256",
                    ),
                )
                _lifecycleState.value = outcome.state
                Log.i(TAG, "Lifecycle rotated: context=$ctxId state=${outcome.state}")
                Log.i(MainActivity.WSCA_TEST_TAG, """{"action":"rotate","status":"ok","state":"${outcome.state}","context_id":"$ctxId"}""")
                refreshWscdInfo()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Lifecycle rotation failed", e)
                Log.e(MainActivity.WSCA_TEST_TAG, """{"action":"rotate","status":"error","error":"${e.message?.replace("\"", "'")}"}""")
                reportError(if (e is kotlinx.coroutines.TimeoutCancellationException) {
                    "Rotation timed out - no security key detected in time"
                } else {
                    "Rotation failed: ${e.message}"
                })
            } finally {
                _wscdLifecycleBusy.value = false
                _fido2AwaitingPresentation.value = false
                typedAheadPin.clear()
            }
        }
    }

    // There's deliberately only one Destroy action exposed to callers. The
    // old LocalOnly/RemoteRevokeIfSupported split as two separate UI buttons
    // was confusing (for the fido2 plugin they currently behave identically
    // - see preview_sign.rs's destroy_lifecycle, which never reads
    // request.mode) and put a decision on the user that's really the
    // plugin's to make. Always requesting RemoteRevokeIfSupported lets each
    // plugin's own destroy_lifecycle hook decide whether there's any remote
    // side effect to attempt (r2ps.rs does; preview_sign.rs is a local-only
    // no-op) without the caller needing to know which.
    fun destroyLifecycle() {
        if (_wscdLifecycleBusy.value) return
        _wscdLifecycleBusy.value = true
        viewModelScope.launch {
            try {
                kotlinx.coroutines.withTimeout(WSCD_LIFECYCLE_OP_TIMEOUT_MS) {
                val manager = wallet.wscdManager
                val ctxId = lifecycleContextId
                if (manager == null) {
                    reportError("WSCD not enrolled")
                    Log.e(MainActivity.WSCA_TEST_TAG, """{"action":"destroy","status":"error","error":"WSCD not enrolled (manager=false)"}""")
                    return@withTimeout
                }
                val outcome = manager.destroyLifecycle(
                    DestroyLifecycleRequest(
                        pluginId = activePluginId,
                        contextId = ctxId,
                        mode = DestroyMode.RemoteRevokeIfSupported,
                    ),
                )
                _lifecycleState.value = outcome.state
                Log.i(TAG, "Lifecycle destroyed: state=${outcome.state} remotePerformed=${outcome.remotePerformed}")
                Log.i(MainActivity.WSCA_TEST_TAG, """{"action":"destroy","status":"ok","state":"${outcome.state}","remote_performed":"${outcome.remotePerformed}"}""")
                refreshWscdInfo()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Lifecycle destruction failed", e)
                Log.e(MainActivity.WSCA_TEST_TAG, """{"action":"destroy","status":"error","error":"${e.message?.replace("\"", "'")}"}""")
                reportError(if (e is kotlinx.coroutines.TimeoutCancellationException) {
                    "Destruction timed out"
                } else {
                    "Destruction failed: ${e.message}"
                })
            } finally {
                _wscdLifecycleBusy.value = false
            }
        }
    }

    // ── QR scanner ──────────────────────────────────────────────────

    fun handleQrResult(uri: String) {
        closeActivate()
        // "Scan QR code" is now reachable from the Add Credential chooser
        // (see AddCredentialScreen's onScanQr), not just from Home - so a
        // flow actually starting here must leave Add Credential entirely,
        // the same way startIDV() above clears _showAddCredential for the
        // sibling "Scan passport" option. Without this, _showAddCredential
        // stays true for the rest of the flow, and MainActivity's top-level
        // `when` checks `showAddCredential` before it ever reaches the
        // WalletState.FlowActive branch that would otherwise show
        // FlowActiveView - the chooser screen is drawn forever over a flow
        // that's silently progressing underneath it.
        _showAddCredential.value = false
        lastFlowRetry = { handleQrResult(uri) }

        // Classification is pure/synchronous (see DeepLinkClassifier.kt), so it's
        // safe to resolve up front and reuse below rather than re-classifying
        // inside the coroutine - that also lets us set the right "starting…"
        // copy (issuance vs. presentation) immediately, in the same frame the
        // scanner closes, instead of only after the network work below begins.
        val link = classifyDeepLink(uri, REDIRECT_SCHEME)
        val (flowType, party) = when (link) {
            is DeepLinkType.CredentialOffer -> "issuance" to FlowParty.ISSUER
            // Issue #77: the invitation consume (a session bootstrap, not a
            // flow — but the same "working…" indicator reads).
            is DeepLinkType.Invitation -> "invitation" to FlowParty.INVITER
            // PresentationRequest, Unknown (fallback below treats it as a
            // presentation attempt), and AuthCallback (not reachable from a QR
            // scan in practice) all get the same generic "verifier" copy.
            else -> "presentation" to FlowParty.VERIFIER
        }
        beginFlowStart(flowType, party)

        flowStartJob = viewModelScope.launch {
            try {
                val jUri = try { java.net.URI(uri) } catch (_: Exception) { null }
                Log.i(TAG, "handleQrResult: ${jUri?.scheme}://${jUri?.host}")
                // The invitation join builds its OWN peer (the invite's
                // backend) — it needs NO connected engine. Waiting for Ready
                // here (the debug gate) put the whole cold-start engine
                // connect (resume + token + WS/SSE handshake) in front of
                // the join (found on-device: several seconds before the join
                // even started). The engine-needing paths keep the gate.
                if (link !is DeepLinkType.Invitation) ensureAuthenticatedForTesting()
                when (link) {
                    is DeepLinkType.CredentialOffer -> {
                        Log.i(TAG, "Routing to issuance")
                        // Everything from here through the engine actually reporting
                        // back (resolving display metadata, VCTM, client attestation -
                        // see SirosWallet.startIssuance) can be slow against a real
                        // issuer; _flowStarting stays visible until observeWalletState
                        // sees the resulting FlowActive/Error come through.
                        wallet.startIssuance(link.uri)
                    }
                    is DeepLinkType.PresentationRequest -> {
                        Log.i(TAG, "Routing to presentation")
                        // false: the SDK ignored a redelivered duplicate of a request already started; nothing will come through
                        // the wallet state for this attempt, so its "contacting the verifier" indicator must not stay up.
                        if (wallet.startPresentation(link.uri)) startedPresentationLinks.add(link.uri) else finishFlowStart()
                    }
                    // Issue #77: the wallet-to-wallet invitation — the
                    // scanned QR bootstraps a session (the engine consumes
                    // the nonce single-use). No flow state: the consume
                    // answer IS the session, ready for whatever follows.
                    is DeepLinkType.Invitation -> {
                        Log.i(TAG, "Routing to invitation consume")
                        wallet.consumeInvitation(link.uri)
                        // Persist the joined session + the latest resumption
                        // token so the group restores after an app restart.
                        persistJoinedGroups()
                        // The join is NOT a flow: nothing transitions, so
                        // without this the success was silent (the scan
                        // closed, home screen, no signal). Name the outcome.
                        reportInfo(
                            activity.getString(R.string.invite_joined),
                            context = "invitation",
                        )
                        finishFlowStart()
                    }
                    else -> {
                        // Fallback: treat unclassified URIs as presentation requests
                        // (covers plain https://...?request_uri= patterns from QR codes)
                        Log.i(TAG, "Routing to presentation (unclassified)")
                        if (wallet.startPresentation(uri)) startedPresentationLinks.add(uri) else finishFlowStart()
                    }
                }
            } catch (e: Exception) {
                if (isSilentCancellation(e)) throw e
                Log.e(TAG, "QR/deep-link flow failed", e)
                reportError(namedFlowError(currentFlowParty, e.message ?: "QR flow failed"))
                finishFlowStart()
            }
        }
    }

    /**
     * Rebuild the SirosWallet instance if the user changed the
     * backend URL or tenant ID since the last creation.
     */
    private fun rebuildWalletIfNeeded() {
        val current = wallet
        val currentState = current.state.value
        if (currentState is WalletState.Disconnected || currentState is WalletState.Error) {
            wmpJoinRestoreJob?.cancel()
            current.destroy()
            // Review of #298: the add-credential chooser's offersJob (see openAddCredential) collects the OLD
            // wallet's availableCredentials StateFlow by reference - left running, it would silently go on
            // watching a destroyed wallet that can never emit again, so neither its background refresh nor a
            // user-triggered Retry would ever reach the screen. closeAddCredential() also resets the chooser's
            // own visible state, which a stale snapshot from the previous account would otherwise leave showing.
            closeAddCredential()
            wallet = SirosWallet.create(
                activity,
                buildWalletConfig(),
            ).also {
                it.credentialConsumptionPolicy = _credentialConsumptionPolicy.value
                configureTransactionData(it)
            }
            observeWalletState()
            setupEventListener()
            // Join peers live on the SirosWallet instance. Rebuilding for a
            // login destroyed the startup-restored peers, so restore them
            // again on the replacement before Groups takes its snapshot.
            wmpJoinRestoreJob = viewModelScope.launch { restoreWmpJoins() }
        }
    }

    /**
     * Builds a WSCD-backed [org.siros.sdk.keystore.KeystoreManager] for
     * [pluginId] - the same `UniFFISigner`/`FfiWscdConfig` construction
     * [buildWalletConfig] always used for its single `keystore` field,
     * extracted so [WalletConfig.availableKeystores] can offer more than one
     * plugin without duplicating this logic. [trackAsDiagnosticSigner]
     * should be `true` only for the plugin this call site treats as the
     * session's "current" one - [wscdSigner] backs the WSCA Developer
     * screen's diagnostics ([refreshWscdInfo]) and [enrollWscd]'s lifecycle
     * calls, both of which only make sense for a single active plugin at a
     * time.
     */
    private fun buildWscdKeystore(pluginId: String, trackAsDiagnosticSigner: Boolean): org.siros.sdk.keystore.KeystoreManager? =
        try {
            // Softkey material uses WscdKeystoreAdapter's PRF-protected,
            // synced privatedata container. v0.16's plaintext development
            // file remains explicitly disabled in the production sample.
            val wscdConfig = FfiWscdConfig(
                defaultPlugin = pluginId,
                softkeyKeysFile = "",
                allowPlaintextSoftkeyFile = false,
            )
            val signer = UniFFISigner(
                wscdConfig,
                authProvider = object : AuthProvider {
                    override fun requestPin(pluginId: String): ByteArray =
                        requestPluginPin(org.siros.sdk.keystore.PinRequest.Enter(pluginId))

                    // Every plugin, including R2PS, requires the user's real
                    // secret. There is deliberately no repository-known fallback.
                    override fun requestPin(request: org.siros.sdk.keystore.PinRequest): ByteArray =
                        requestPluginPin(request)

                    override fun requestWebauthnAssertion(
                        pluginId: String,
                        challenge: ByteArray,
                        rpId: String,
                        allowedCredentials: List<ByteArray>,
                    ): ByteArray {
                        throw RuntimeException("WebAuthn assertion not implemented in sample app")
                    }
                },
            )
            if (pluginId == "r2ps") {
                registerR2psOnSigner(signer)
            } else if (pluginId == "fido2") {
                registerFido2OnSigner(signer)
            }
            Log.i(TAG, "WSCD keystore initialized with plugin: $pluginId")
            if (trackAsDiagnosticSigner) wscdSigner = signer
            val adapter = WscdKeystoreAdapter(signer)
            // The plugin was registered on the signer; the wallet reaches it through this adapter (and enrollment/rotation re-register
            // through it), so the registered transport is recorded for the adapter too.
            synchronized(fido2RegisteredTransport) {
                fido2RegisteredTransport[signer]?.let { fido2RegisteredTransport[adapter] = it }
            }
            wscdAdapterByPlugin[pluginId] = adapter
            adapter
        } catch (e: Exception) {
            Log.w(TAG, "Failed to initialize WSCD keystore for plugin $pluginId, falling back to default", e)
            null
        }

    private fun buildWalletConfig(): WalletConfig {
        val proxyUrl = BuildConfig.ISSUER_PROXY_URL
        // Disable user-auth-bound keys on emulators/Waydroid where the lock screen
        // cannot be reliably unlocked via ADB.
        val isEmulator = Build.FINGERPRINT.contains("generic") ||
            Build.PRODUCT.contains("sdk") ||
            Build.MODEL.contains("Emulator") ||
            Build.HARDWARE == "ranchu" ||
            Build.MANUFACTURER.equals("waydroid", ignoreCase = true) ||
            Build.BRAND == "google" && Build.DEVICE?.startsWith("generic") == true

        // Build WSCD-backed keystore with the selected plugin
        val selectedPlugin = _selectedPluginId.value
        val keystore = buildWscdKeystore(selectedPlugin, trackAsDiagnosticSigner = true)

        // Every known plugin this session can actually back, keyed by plugin
        // ID, for WalletConfig.availableKeystores - lets WscdSelectionPolicy
        // pick among them by required tier instead of always using the
        // single `keystore` above. Each is unconditionally offered here, not
        // only once the user has separately "enrolled" it via the WSCA
        // Developer screen: registering a plugin (UsbCtap2Transport,
        // OkHttpR2psTransport) is side-effect-free until it's actually asked
        // to sign, so there's no reason to withhold it from
        // WscdSelectionPolicy's auto-pick logic - only fido2/r2ps hardware
        // itself needs to be present at actual signing time. The currently
        // selected plugin (if it initialized successfully) reuses the EXACT
        // SAME instance as `keystore` above (not a second copy), both so it
        // isn't built/registered twice and so SirosWallet's
        // `currentDefaultPluginId` lookup (`=== keystore`) still recognizes it.
        val availableKeystores = buildMap {
            if (keystore != null) put(selectedPlugin, keystore)
            listOfNotNull("softkey", "fido2", if (_r2psEnabled.value) "r2ps" else null)
                .filter { it != selectedPlugin }
                .forEach { pluginId ->
                    buildWscdKeystore(pluginId, trackAsDiagnosticSigner = false)?.let { put(pluginId, it) }
                }
        }
        _availableWscdPluginIds.value = availableKeystores.keys.sorted()

        // 0/unset = disabled (default) - a real cloud project number is tied
        // to the host app's own Play Console/Firebase project and can't be
        // hardcoded into the SDK or sample app; native attestation simply
        // stays off (matching pre-native-attestation behavior) until one is
        // supplied.
        val playIntegrityCloudProjectNumber = BuildConfig.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER
        val nativeAttestationProvider = if (playIntegrityCloudProjectNumber != 0L) {
            PlayIntegrityProvider(activity, playIntegrityCloudProjectNumber)
        } else {
            null
        }

        val base = WalletConfig(
            backendUrl = _backendUrl.value,
            tenantId = _tenantId.value,
            // Issue #77: the group inbox/outbox persistence — the app's own
            // store (one JSON file under the wallet's private storage; a
            // real app would use its database). The SDK owns the seam, this
            // is the sample's implementation.
            wmpMessageStore = JsonFileWmpMessageStore(activity.filesDir),
            // Demonstrate the multi-credential offer-consent checkboxes (#402). The SDK default
            // remains IssueAll for hosts that want one-tap acceptance of the whole offer.
            issuanceSelectionPolicy = IssuanceSelectionPolicy.CHOOSE,
            // The DEMO-ONLY editor's materialized scheme (see _iso18045State):
            // a production deployment fixes this at integration time and
            // the editor does not exist; the sample applies the edited
            // tables so the WSCD selection policy can be demonstrated.
            wscdAssuranceScheme = _iso18045State.value.toScheme(),
            // Explicit override > derived from backendUrl (see resolvedEngineUrl())
            engineUrl = resolvedEngineUrl(),
            useWmpProtocol = _useWmpProtocol.value,
            // Which engine the WMP protocol connects to, and its endpoints:
            // remote (the Rust engine's HTTP+SSE binding) or local (the
            // AAR's engine core in-process, over the sample app's ports).
            wmpEngineMode = _wmpEngineMode.value,
            wmpSendUrl = _wmpSendUrl.value.trim().ifEmpty { null },
            wmpSseUrl = _wmpSseUrl.value.trim().ifEmpty { null },
            // The single-mode path's (empty provider list) bearer kind - the
            // same toggle the remote provider carries, so the two shapes
            // agree on the deployment's ENGINE_PRINCIPAL_MODE either way.
            wmpTenantTokens = _engineTenantTokens.value,
            // The PRIORITIZED provider list (user-configured): local first
            // (the in-process core), the remote binding second - each
            // connected in order with the config's retries before failing
            // over. An empty enabled set keeps the legacy single-mode
            // shape (wmpEngineMode above, the picker in Settings). The
            // local provider's trust goes through the backend proxy's
            // TAC-gated PDP routes with the wallet's own backend bearer.
            engineProviders = buildList {
                if (_engineLocalEnabled.value) {
                    add(
                        org.siros.sdk.wallet.WmpEngineProvider.Local { ctx ->
                            org.siros.sdk.transport.wmp.WmpUniFFITransport(
                                http = OkHttpEngineHttp(),
                                host = org.siros.sdk.transport.wmp.UniFfiEngineAskHost(ctx.asks),
                                pdp = ProxyPdp(
                                    client = OkHttpClient(),
                                    baseUrl = _backendUrl.value,
                                    bearerProvider = ctx.bearerProvider,
                                ),
                            )
                        },
                    )
                }
                val sendUrl = _wmpSendUrl.value.trim()
                val sseUrl = _wmpSseUrl.value.trim()
                if (_engineRemoteEnabled.value && sendUrl.isNotEmpty() && sseUrl.isNotEmpty()) {
                    add(
                        org.siros.sdk.wallet.WmpEngineProvider.RemoteHttpSse(
                            sendUrl = sendUrl,
                            sseUrl = sseUrl,
                            // The bearer KIND must match the deployment's
                            // ENGINE_PRINCIPAL_MODE: the tenant kind (the AS's
                            // pseudonymous engine token) for the tenant-mode
                            // engines this sample targets, the user's own
                            // backend token for a user-mode engine.
                            tenantTokens = _engineTenantTokens.value,
                        ),
                    )
                }
            },
            engineConnectRetries = _engineConnectRetries.value,
            wmpTransport = if (_wmpEngineMode.value == org.siros.sdk.wallet.WmpEngineMode.LOCAL) {
                { asks ->
                    // The local engine over the app's HTTP port, the WALLET's
                    // own ask handlers (the SDK's WalletEngineAskHandler, carried
                    // by UniFfiEngineAskHost), and no trust stack (fail closed
                    // at the trust step until one is wired).
                    org.siros.sdk.transport.wmp.WmpUniFFITransport(
                        http = OkHttpEngineHttp(),
                        host = org.siros.sdk.transport.wmp.UniFfiEngineAskHost(asks),
                        pdp = null,
                    )
                }
            } else null,
            redirectUri = REDIRECT_URI,
            // Emulators/Waydroid don't reliably have a working Credential Manager
            // passkey provider - fall back to the local KeyStore-backed provider there.
            useSystemCredentialManager = !isEmulator,
            requireUserAuth = !isEmulator,
            // The WIA instance key the android-keystore WSCD plugin provisions is
            // per-use user-authenticated by siros-wscd-manager's design; the host
            // owes the plugin the ceremony. MainActivity is a FragmentActivity for
            // this - BiometricPrompt requires one - and the prompt fires at the
            // signing moment (the user is present: they just came back from the
            // browser). Emulators can't satisfy a biometric prompt over ADB, so
            // there the plugin keeps its degraded unattested behavior instead.
            wscdUserAuthenticator = if (isEmulator) {
                org.siros.sdk.keystore.WscdUserAuthenticator.None
            } else {
                // Custom, not PlatformDefault: the sample resolves the CURRENT activity at
                // prompt time (#512) — the wallet's own default captures its creation-time
                // activity, which dies with the first rotation.
                org.siros.sdk.keystore.WscdUserAuthenticator.Custom(
                    BiometricPromptAuthenticator(
                        activity = { currentActivity as FragmentActivity },
                        title = activity.getString(R.string.wscd_user_auth_title),
                    ),
                )
            },
            // The WIA instance key's policy from the settings (siros-wscd-manager
            // #183: host-supplied, never manager-invented — see updateWiaKeyPolicy).
            wscdWiaKeyPolicy = wiaKeyPolicy(),
            keystore = keystore,
            nativeAttestationProvider = nativeAttestationProvider,
            urlRewriter = if (proxyUrl.isNotBlank()) { url ->
                // Rewrite Docker-internal issuer URLs to the dev proxy
                url.replace("https://vc-proxy:8443", proxyUrl)
                    .replace("http://vc-proxy:8443", proxyUrl)
            } else null,
            availableKeystores = availableKeystores,
            // The TS11 credential-tier catalog (see _tierCatalogEnabled):
            // ON builds one over the registry with the configured cache
            // windows; OFF keeps the SDK's issuer-metadata-only default.
            // Needs availableKeystores (the config constructor enforces
            // it - the tier is met by one of the registered keystores).
            credentialTierCatalog = if (_tierCatalogEnabled.value && availableKeystores.isNotEmpty()) {
                org.siros.sdk.credentials.Ts11CredentialTierCatalog(
                    ttlMillis = _tierCatalogTtlMinutes.value * 60_000,
                    maxStaleMillis = _tierCatalogMaxStaleHours.value * 3_600_000,
                )
            } else {
                null
            },
            // Developer-supplied via WscdScreen's collapsible Developer
            // section ("Default WSCD Mapping" text box) - dev/host-app
            // config, not an end-user setting, so it lives there rather
            // than in that screen's always-visible user-facing section.
            defaultWscdMapping = _defaultWscdMapping.value.takeIf { it.isNotEmpty() },
            requestWscdChoice = requestWscdChoice,
            preferLocalReaderTrustEvaluation = _preferLocalReaderTrustEvaluation.value,
            readerTrustRootCertificatesPem = _readerTrustRootCertificatePem.value.takeIf { it.isNotBlank() }
                ?.let { listOf(it) } ?: emptyList(),
            // The 2026-11-16 additions (settings coverage): each reads its
            // own flow; each takes effect at this, the next wallet
            // construction.
            registryUrl = _registryUrl.value.trim().takeIf { it.isNotBlank() },
            clockToleranceSeconds = _clockToleranceSeconds.value,
            trustDecisionCacheTtl = java.time.Duration.ofSeconds(_trustDecisionCacheTtlSeconds.value),
            issuerTrustRootCertificatesPem = _issuerTrustRootCertificatePem.value.takeIf { it.isNotBlank() }
                ?.let { listOf(it) } ?: emptyList(),
            // The mode knobs supersede the deprecated booleans: the boolean
            // is still honored (the deprecated prefs keep their meaning for
            // upgrades) but the mode is the fuller statement, so the mode
            // wins where both are non-default.
            readerTrustEvaluationMode = when {
                _readerTrustEvaluationMode.value != org.siros.sdk.wallet.MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK ->
                    _readerTrustEvaluationMode.value
                _preferLocalReaderTrustEvaluation.value ->
                    org.siros.sdk.wallet.MdocTrustEvaluationMode.LOCAL_ONLY
                else -> null
            },
            issuerTrustEvaluationMode = _issuerTrustEvaluationMode.value
                .takeIf { it != org.siros.sdk.wallet.MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK },
            bbsCredentialTypes = _bbsCredentialTypes.value.toSet(),
            // Mirrors enrollWscd/rotateLifecycle's own prefetch-PIN-before-
            // transport pattern (see awaitFido2PinEntry's doc comment) for
            // real credential issuance too - found necessary via live
            // hardware testing: without this, a real sign request's only
            // PIN surface was a blocking dialog popped mid-CTAP2-ceremony,
            // with no "present your key now" cue for the transport-connect
            // wait that happens first.
            onWscdOperationStart = { pluginId ->
                if (pluginId == "fido2" && typesPinAheadFor(registeredFido2Mode(wscdAdapterByPlugin["fido2"]))) {
                    val pin = awaitFido2PinEntry()
                    if (pin != null) {
                        typedAheadPin.hold(pin.toByteArray())
                        _fido2AwaitingPresentation.value = true
                    }
                }
            },
            onWscdOperationEnd = {
                _fido2AwaitingPresentation.value = false
                typedAheadPin.clear()
            },
        )
        // The user's request-policy settings (non-disclosure, DC API origin rules).
        val policy = _walletPolicy.value
        return policy.applyTo(base)
    }

    companion object {
        /** The app's own settings file (the older toggles share the test-overrides file). */
        private const val SETTINGS_PREFS = "siros_sample_settings"

        /** Key prefix of the persisted [org.siros.sdk.wallet.WalletPolicyOptions]. */
        private const val POLICY_PREFIX = "wallet_policy_"

        private const val TAG = "SIROS_VM"

        /**
         * How long an evaluated set of credential statuses is reused before
         * being re-evaluated, even when the credentials themselves have not
         * changed - so a status list that was unreachable, or a suspension
         * that has been lifted, is picked up without a restart.
         */
        private const val STATUS_REEVALUATION_INTERVAL_MS = 5 * 60 * 1000L
        private val DEFAULT_BACKEND_URL = BuildConfig.DEFAULT_BACKEND_URL
        private const val DEFAULT_TENANT_ID = "default"
        private const val DEFAULT_R2PS_URL = "http://192.168.240.1:9443"
        private const val REDIRECT_URI = "siros-sample://callback"
        private const val REDIRECT_SCHEME = "siros-sample"

        /**
         * OID4VCI `credential_configuration_id` for the SIROS ID credential
         * (see vc-issuer's config: `credential_configurations.siros_id`) -
         * used to hide the plain issuer offer from [openAddCredential]'s list
         * in favor of the "Scan Physical ID card" / [startIDV] row, which is
         * the one path meant to actually issue this credential.
         */
        private const val SIROS_ID_CREDENTIAL_CONFIGURATION_ID = "siros_id"

        /**
         * Hard ceiling for enroll/rotate/destroy so a hang anywhere in the
         * underlying transport (confirmed possible on real hardware, e.g. an
         * NFC reconnect cascade) can't permanently strand
         * [wscdLifecycleBusy] at true and lock the WSCA screen's actions.
         */
        private const val WSCD_LIFECYCLE_OP_TIMEOUT_MS = 60_000L

        /** Map SDK error codes to Android string resource IDs. */
        private val ERROR_CODE_RESOURCES = mapOf(
            "network_error" to R.string.error_network_error,
            "network_timeout" to R.string.error_network_timeout,
            "auth_failed" to R.string.error_auth_failed,
            "auth_expired" to R.string.error_auth_expired,
            "keystore_error" to R.string.error_keystore_error,
            "keystore_locked" to R.string.error_keystore_locked,
            "wallet_error" to R.string.error_wallet_error,
            "wallet_not_connected" to R.string.error_wallet_not_connected,
            "wallet_prf_unsupported" to R.string.error_wallet_prf_unsupported,
            "idv_cancelled" to R.string.error_idv_cancelled,
            "idv_unavailable" to R.string.error_idv_unavailable,
            "idv_liveness_failed" to R.string.error_idv_liveness_failed,
            "idv_verification_failed" to R.string.error_idv_verification_failed,
            "idv_network_error" to R.string.error_idv_network_error,
            "idv_nfc_not_requested" to R.string.error_idv_nfc_not_requested,
            "idv_nfc_device_not_capable" to R.string.error_idv_nfc_device_not_capable,
            "idv_nfc_skipped" to R.string.error_idv_nfc_skipped,
            "idv_nfc_chip_read_failed" to R.string.error_idv_nfc_chip_read_failed,
            "idv_nfc_not_authenticated" to R.string.error_idv_nfc_not_authenticated,
            "idv_chip_untrusted" to R.string.error_idv_chip_untrusted,
            "idv_chip_photo_mismatch" to R.string.error_idv_chip_photo_mismatch,
            "idv_chip_data_unverified" to R.string.error_idv_chip_data_unverified,
            "idv_document_expired" to R.string.error_idv_document_expired,
            "idv_session_expired" to R.string.error_idv_session_expired,
            "ctap2_not_available" to R.string.error_ctap2_not_available,
            "ctap2_connection_failed" to R.string.error_ctap2_connection_failed,
            "ctap2_timeout" to R.string.error_ctap2_timeout,
            "ctap2_device_disconnected" to R.string.error_ctap2_device_disconnected,
            "insufficient_credentials" to R.string.error_insufficient_credentials,
            "flow_error" to R.string.error_flow_error,
        )
    }

    /**
     * Resolve a localized error message from an exception.
     * Uses [SirosException.errorCode] to look up a translated string resource,
     * falling back to the generic error message if no match is found.
     */
    private fun localizedErrorMessage(e: Exception): String {
        val code = (e as? SirosException)?.errorCode
        val resId = code?.let { ERROR_CODE_RESOURCES[it] }
        return if (resId != null) {
            activity.getString(resId)
        } else {
            activity.getString(R.string.error_generic)
        }
    }
}

/**
 * Whether [e] is a cancellation to unwind quietly (the user cancelled, or the
 * scope ended) rather than a failure to show. [kotlinx.coroutines.TimeoutCancellationException]
 * is a CancellationException too, but it is an internal timeout - e.g. the engine
 * connect - and must reach the failure handling.
 */
internal fun isSilentCancellation(e: Throwable): Boolean =
    e is kotlinx.coroutines.CancellationException && e !is kotlinx.coroutines.TimeoutCancellationException
