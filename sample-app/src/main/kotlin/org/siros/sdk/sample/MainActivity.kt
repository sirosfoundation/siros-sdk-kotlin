package org.siros.sdk.sample

import androidx.compose.ui.platform.testTag
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.draw.clip
import android.os.Bundle
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.TextButton
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import org.siros.sdk.credentials.PresentationRecord
import org.siros.sdk.wallet.WalletState
import android.util.Log
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import org.siros.sdk.wallet.DeepLinkType
import org.siros.sdk.wallet.classifyDeepLink

class MainActivity : FragmentActivity() {
    private lateinit var viewModel: WalletViewModel
    private val tag = "SIROS_MAIN"
    private var pendingWscaIntent: android.content.Intent? = null

    /**
     * Copies backend_url/tenant_id/engine_url string extras from the launch
     * intent into the "siros_test_overrides" prefs store WalletViewModel
     * reads at construction time - e.g.:
     *   adb shell am start -n org.siros.sdk.sample/.MainActivity \
     *     --es backend_url "https://sirosid-<env>-wallet-proxy.fly.dev" \
     *     --es tenant_id "default"
     * Debug builds only (matches the existing ACTION_WSCA_TEST precedent) -
     * an exported activity honoring these in a release build would let any
     * app on the device silently redirect a real wallet's backend URL.
     * Must run before the ViewModel is constructed (i.e. before setContent),
     * since it only reads these prefs once, in its init block.
     */
    private fun applyIntentTestOverrides(intent: android.content.Intent?) {
        if (!BuildConfig.DEBUG || intent == null) return
        val backendUrl = intent.getStringExtra("backend_url")
        val tenantId = intent.getStringExtra("tenant_id")
        val engineUrl = intent.getStringExtra("engine_url")
        if (backendUrl == null && tenantId == null && engineUrl == null) return
        getSharedPreferences("siros_test_overrides", MODE_PRIVATE).edit().apply {
            backendUrl?.let { putString("backend_url", it) }
            tenantId?.let { putString("tenant_id", it) }
            engineUrl?.let { putString("engine_url", it) }
        }.apply()
    }

    private fun dispatchIncomingUri(uri: android.net.Uri?) {
        if (uri == null || !::viewModel.isInitialized) return

        Log.i(tag, "Incoming URI: ${uri.scheme}://${uri.host}")
        when (val link = classifyDeepLink(uri, REDIRECT_SCHEME)) {
            is DeepLinkType.AuthCallback -> viewModel.handleAuthRedirect(link.code, link.state, link.iss)
            is DeepLinkType.CredentialOffer -> viewModel.handleQrResult(link.uri)
            is DeepLinkType.PresentationRequest -> viewModel.handleQrResult(link.uri)
            // Issue #77: the invitation QR/deep-link - the same consume path
            // the scanner's result takes.
            is DeepLinkType.Invitation -> viewModel.handleQrResult(link.uri)
            is DeepLinkType.Unknown -> Log.d(tag, "Ignoring non-wallet URI: ${uri.scheme}://${uri.host}")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Must run before WalletViewModel.Factory constructs the ViewModel -
        // it only reads siros_test_overrides prefs once, in its init block.
        applyIntentTestOverrides(intent)
        // Queue WSCA test intent for dispatch after ViewModel is ready
        if (intent?.action == ACTION_WSCA_TEST && BuildConfig.DEBUG) {
            pendingWscaIntent = intent
        }
        val vmFactory = WalletViewModel.Factory(this)
        val themeSettings = ThemeSettings(getSharedPreferences(ThemeSettings.PREFS, MODE_PRIVATE))
        setContent {
            val themeMode by themeSettings.mode.collectAsState()
            androidx.compose.runtime.CompositionLocalProvider(LocalThemeSettings provides themeSettings) {
            SirosTheme(darkTheme = themeMode.isDark(androidx.compose.foundation.isSystemInDarkTheme())) {
                Surface(
                    // No inset padding on the root: the window is edge to
                    // edge (forced since API 35), so padding the root away
                    // from the navigation bar leaves the white window
                    // background showing through as a strip under the app -
                    // a narrow white band under the bottom bar, found
                    // on-device. The root paints under the insets instead,
                    // and every screen's own bottom furniture takes the
                    // inset (see WalletChrome).
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    viewModel = viewModel(factory = vmFactory)
                    // #512: the ViewModel outlives activity recreations (rotation); everything
                    // that shows UI (the BiometricPrompt ceremony) resolves the CURRENT activity
                    // through this, never the one captured at construction.
                    viewModel.currentActivity = this@MainActivity
                    LaunchedEffect(Unit) {
                        dispatchIncomingUri(intent?.data)
                        // The launching intent is handled once: an activity re-created later (a configuration change, a return from the
                        // browser) would otherwise deliver the same deep link again from getIntent().
                        setIntent(android.content.Intent(intent).apply { data = null })
                        pendingWscaIntent?.let {
                            dispatchWscaTestAction(it)
                            pendingWscaIntent = null
                        }
                    }
                    var showVerifier by rememberSaveable { mutableStateOf(false) }
                    val verifierViewModel = remember {
                        VerifierViewModel(
                            transportFactory = { engagement, _ ->
                                openMdocBleTransport(this@MainActivity, engagement)
                            },
                            nfcHandoverReader = {
                                org.siros.sdk.verifier.mdoc.proximity.ndef.android.MdocNfcEngagementReader(
                                    this@MainActivity,
                                ).read()
                            },
                        )
                    }
                    if (showVerifier) {
                        val verifierState by verifierViewModel.state.collectAsState()
                        MdocVerifierScreen(
                            state = verifierState,
                            onEndpointChange = verifierViewModel::updateEndpoint,
                            onTenantChange = verifierViewModel::updateTenant,
                            onStartScan = verifierViewModel::startScan,
                            onStartNfc = verifierViewModel::startNfc,
                            onBluetoothPermissionsDenied = verifierViewModel::bluetoothPermissionsDenied,
                            onQrScanned = verifierViewModel::onQrScanned,
                            onCancelScan = verifierViewModel::cancelScan,
                            onClear = verifierViewModel::clear,
                            onBack = {
                                verifierViewModel.cancelVerification()
                                showVerifier = false
                            },
                        )
                    } else {
                        WalletScreen(viewModel, onVerify = { showVerifier = true })
                    }
                }
            }
            }
        }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        if (intent.action == ACTION_WSCA_TEST && BuildConfig.DEBUG) {
            if (::viewModel.isInitialized) {
                dispatchWscaTestAction(intent)
            } else {
                pendingWscaIntent = intent
            }
        } else {
            dispatchIncomingUri(intent.data)
        }
    }

    /**
     * Handle WSCA test automation intents (debug builds only).
     *
     * Dispatches to the real ViewModel lifecycle methods — same code path
     * as the UI buttons. Results are emitted via logcat with tag [WSCA_TEST_TAG]
     * so the test harness can parse outcomes.
     *
     * Usage from adb:
     *   adb shell am start -n $PKG/.MainActivity -a org.siros.sdk.sample.WSCA_TEST \
     *     --es wsca_action enroll [--es plugin_id r2ps] [--es factor_kind opaque]
     */
    private fun dispatchWscaTestAction(intent: android.content.Intent) {
        if (!::viewModel.isInitialized) {
            Log.e(WSCA_TEST_TAG, """{"action":"error","error":"ViewModel not initialized"}""")
            return
        }
        val action = intent.getStringExtra("wsca_action") ?: run {
            Log.e(WSCA_TEST_TAG, """{"action":"error","error":"missing wsca_action extra"}""")
            return
        }
        Log.i(WSCA_TEST_TAG, """{"action":"$action","status":"dispatching"}""")
        when (action) {
            "enroll" -> viewModel.enrollWscd()
            "rotate" -> viewModel.rotateLifecycle()
            "destroy" -> viewModel.destroyLifecycle()
            "status" -> viewModel.emitWscaTestStatus()
            "config" -> {
                intent.getStringExtra("plugin_id")?.let {
                    viewModel.selectPlugin(it)
                }
                intent.getStringExtra("r2ps_enabled")?.let {
                    viewModel.updateR2psEnabled(it.toBooleanStrictOrNull() ?: false)
                }
                intent.getStringExtra("r2ps_url")?.let {
                    viewModel.updateR2psServerUrl(it)
                }
                Log.i(WSCA_TEST_TAG, """{"action":"config","status":"applied","plugin_id":"${viewModel.selectedPluginId.value}","r2ps_enabled":${viewModel.r2psEnabled.value},"r2ps_url":"${viewModel.r2psServerUrl.value}"}""")
            }
            "refresh" -> viewModel.refreshWscdInfo()
            else -> Log.e(WSCA_TEST_TAG, """{"action":"error","error":"unknown action: $action"}""")
        }
    }

    companion object {
        private const val REDIRECT_SCHEME = "siros-sample"
        internal const val ACTION_WSCA_TEST = "org.siros.sdk.sample.WSCA_TEST"
        internal const val WSCA_TEST_TAG = "WSCA_TEST_RESULT"
    }
}

private suspend fun openMdocBleTransport(
    context: android.content.Context,
    engagement: org.siros.sdk.verifier.mdoc.proximity.MdocEngagement,
): org.siros.sdk.verifier.mdoc.proximity.MdocMessageTransport {
    val election = org.siros.sdk.verifier.mdoc.proximity.MdocBleTransportFactory.start(context, engagement)
    try {
        val transport = election.await()
        return object : org.siros.sdk.verifier.mdoc.proximity.MdocMessageTransport {
            override suspend fun send(message: ByteArray) = transport.send(message)

            override suspend fun receive(): ByteArray = transport.receive()

            override suspend fun close() {
                try {
                    transport.close()
                } finally {
                    election.close()
                }
            }
        }
    } catch (error: Throwable) {
        election.close()
        throw error
    }
}

/** The screens the bottom bar and the menu lead to. */
enum class WalletDestination { Home, Menu, Credentials, Share, Settings, About }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WalletScreen(viewModel: WalletViewModel, onVerify: () -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val walletState by viewModel.state.collectAsState()
    val r2psServerUrl by viewModel.r2psServerUrl.collectAsState()
    val showAddCredential by viewModel.showAddCredential.collectAsState()
    val showInviteWallet by viewModel.showInviteWallet.collectAsState()
    val showIDVPreparation by viewModel.showIDVPreparation.collectAsState()
    val availableCredentials by viewModel.availableCredentials.collectAsState()
    val isRefreshingOffers by viewModel.isRefreshingOffers.collectAsState()
    val isLoadingOffers by viewModel.isLoadingOffers.collectAsState()
    val isLoading by viewModel.isLoading.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }
    val errorMessage by viewModel.errorMessage.collectAsState()
    val infoMessage by viewModel.infoMessage.collectAsState()
    val flowErrorDialog by viewModel.flowErrorDialog.collectAsState()
    val presentationGate by viewModel.presentationGate.collectAsState()
    val pendingWscdChoice by viewModel.pendingWscdChoice.collectAsState()
    val pendingPinEntry by viewModel.pendingPinEntry.collectAsState()
    val pendingTransportChoice by viewModel.pendingTransportChoice.collectAsState()
    val fido2AwaitingPresentation by viewModel.fido2AwaitingPresentation.collectAsState()
    val fido2EnrolmentDiscovering by viewModel.fido2EnrolmentDiscovering.collectAsState()
    val fido2TransportMode by viewModel.fido2TransportMode.collectAsState()
    val pendingAutoEnrollOffer by viewModel.pendingAutoEnrollOffer.collectAsState()
    val presentationHistory by viewModel.presentationHistory.collectAsState()
    val selectedCredential by viewModel.selectedCredential.collectAsState()
    val showHistory by viewModel.showHistory.collectAsState()
    val showErrorJournal by viewModel.showErrorJournal.collectAsState()
    val errorJournalEntries by viewModel.errorJournalEntries.collectAsState()
    val activateMode by viewModel.activateMode.collectAsState()
    val flowStarting by viewModel.flowStarting.collectAsState()
    val pendingPresentation by viewModel.pendingPresentationRequest.collectAsState()
    val useWmpProtocol by viewModel.useWmpProtocol.collectAsState()
    val wmpEngineModeState by viewModel.wmpEngineMode.collectAsState()
    val wmpSendUrlState by viewModel.wmpSendUrl.collectAsState()
    val wmpSseUrlState by viewModel.wmpSseUrl.collectAsState()
    val showCredentialDetails by viewModel.showCredentialDetails.collectAsState()
    val pendingTransactionConsent by viewModel.pendingTransactionConsent.collectAsState()
    val pendingWmpConsentAsk by viewModel.pendingWmpConsentAsk.collectAsState()
    val pendingAmbiguity by viewModel.pendingAmbiguity.collectAsState()
    val showTransactionLog by viewModel.showTransactionLog.collectAsState()

    // The snackbar's Details action label, resolved in composition (the
    // effect block below is not a composable context).
    val errorDetailsLabel = androidx.compose.ui.res.stringResource(R.string.snackbar_error_details)
    LaunchedEffect(errorMessage) {
        errorMessage?.let {
            // withDismissAction shows Material3's built-in close (X) icon on the
            // snackbar; Long duration gives users time to read an error before it
            // auto-dismisses, while the X still lets them dismiss immediately. The
            // Details action opens the error journal — the failure outlives its
            // snackbar there (the entry was recorded when the message was raised).
            val result = snackbarHostState.showSnackbar(
                message = it,
                actionLabel = errorDetailsLabel,
                withDismissAction = true,
                duration = SnackbarDuration.Long,
            )
            if (result == androidx.compose.material3.SnackbarResult.ActionPerformed) {
                viewModel.openErrorJournal()
            }
            viewModel.clearError()
        }
    }

    // The credential-received snackbar's "Show me" label, resolved in
    // composition (the effect block below is not a composable context).
    val showCredentialLabel = androidx.compose.ui.res.stringResource(R.string.snackbar_show_credential)
    val infoShowsCredential by viewModel.infoShowsCredential.collectAsState()
    LaunchedEffect(infoMessage, infoShowsCredential) {
        infoMessage?.let {
            val result = snackbarHostState.showSnackbar(
                message = it,
                actionLabel = if (infoShowsCredential) showCredentialLabel else null,
                withDismissAction = true,
            )
            if (infoShowsCredential && result == androidx.compose.material3.SnackbarResult.ActionPerformed) {
                // A credential just arrived: the action opens its detail view
                // (unconditional — a fresh credential is exactly what the
                // showCredentialDetails setting gates).
                viewModel.openLastReceivedCredential()
            }
            viewModel.clearInfo()
        }
    }

    // Terminal flow failure (e.g. untrusted issuer) - unlike the Snackbar above,
    // this needs an explicit user decision rather than an auto-dismissing toast,
    // since the flow itself is already over and won't resume on its own.
    flowErrorDialog?.let { info ->
        androidx.compose.material3.AlertDialog(
            onDismissRequest = viewModel::dismissFlowError,
            title = { Text(stringResource(R.string.flow_error_title)) },
            text = { Text(info.message) },
            confirmButton = {
                TextButton(onClick = viewModel::retryLastFlow, enabled = info.canRetry) {
                    Text(stringResource(R.string.error_retry))
                }
            },
            dismissButton = {
                TextButton(onClick = viewModel::dismissFlowError) {
                    Text(stringResource(R.string.flow_cancel))
                }
            },
        )
    }

    // The §14.2 completion gate (verifier-core #136's contract): the
    // one-time code a gated presentation carried, with the completion URL
    // as a QR — the out-of-band material for the starting browser (a
    // QR-scanned presentation's starting browser is on another device).
    // Rendered here beside the other app-global dialogs for the same
    // reason they are: the flow can complete under any screen.
    presentationGate?.let { gate ->
        ResponseCodeDialog(gate, onDismiss = viewModel::dismissPresentationGate)
    }

    // The SDK asking which registered WSCD plugin to use for an upcoming
    // credential-issuance key batch (see WscdSelectionPolicy's doc comment) -
    // fires when more than one plugin meets the credential type's required
    // tier and neither a persisted choice nor a dev-supplied default mapping
    // resolves it. Can appear regardless of which tab/screen is showing
    // (issuance can be triggered from a QR scan, a deep link, etc.), so -
    // like flowErrorDialog above - it's rendered here rather than inside any
    // one screen.
    pendingWscdChoice?.let { pending ->
        WscdChoiceDialog(pending, onChoose = viewModel::respondToWscdChoice)
    }

    // FIDO2 CTAP2 ClientPin asking for the authenticator's real PIN (see
    // PendingPinEntry's doc comment) - same rationale as pendingWscdChoice
    // above for rendering it here rather than inside one specific screen.
    pendingPinEntry?.let { pending ->
        PinEntryDialog(pending, onSubmit = viewModel::respondToPinEntry)
    }

    // CompositeCtap2Transport found both USB and NFC available around the
    // same time (see that class's AMBIGUITY_GRACE_MS doc comment) - same
    // rationale as pendingPinEntry above for rendering it here.
    pendingTransportChoice?.let {
        TransportChoiceDialog(respond = viewModel::respondToTransportChoice)
    }

    // PIN accepted, now waiting for the user to physically present the key
    // (see WalletViewModel.fido2AwaitingPresentation's doc comment for why
    // this is a separate step from PIN entry above, not shown at the same
    // time).
    if (fido2AwaitingPresentation) {
        Fido2PresentKeyGuide(
            mode = fido2TransportMode,
            onCancel = viewModel::cancelWscdLifecycleOp,
        )
    }

    // Enrolment's first tap: the SDK is describing the key, before any PIN dialog (or, for a key without a PIN, before the
    // ceremony itself) takes over - see WalletViewModel.fido2EnrolmentDiscovering's doc comment.
    if (fido2EnrolmentDiscovering) {
        Fido2PresentKeyGuide(
            mode = fido2TransportMode,
            discovering = true,
            onCancel = viewModel::cancelWscdLifecycleOp,
        )
    }

    // Offered once per process right after a successful login - see
    // WalletViewModel.maybeOfferWscdAutoEnroll's doc comment. Rendered here
    // (not inside one specific screen) for the same reason as the other
    // pending-* dialogs above: it can fire regardless of which screen is
    // currently showing.
    pendingAutoEnrollOffer?.let { pluginId ->
        AutoEnrollOfferDialog(pluginId = pluginId, onRespond = viewModel::respondToAutoEnrollOffer)
    }

    // The wallet instance this installation logs in with is suspended, or the
    // wallet was deactivated and its data erased (SID-AUTH-06). Not an error
    // to retry: only someone else - another device, the provider - can lift
    // it, so this gets its own screen rather than the login screen's
    // "Welcome back" with a passkey that will be refused again.
    (walletState as? WalletState.LifecycleBlocked)?.let { blocked ->
        WalletBlockedScreen(
            reason = blocked.reason,
            message = blocked.message,
            onRetry = { viewModel.login() },
            // The account is already forgotten by the time a revoked wallet
            // reaches here; logging out is what puts the app back on the
            // login/register screen where a new enrollment starts.
            onEnrollAgain = viewModel::disconnect,
            isLoading = isLoading,
        )
        return
    }

    // Not logged in → show login screen (no app chrome)
    if (walletState is WalletState.Disconnected || walletState is WalletState.Connecting) {
        val cachedAccounts = (walletState as? WalletState.Disconnected)?.cachedAccounts ?: emptyList()
        val backendUrlState by viewModel.backendUrl.collectAsState()
        val tenantIdState by viewModel.tenantId.collectAsState()
        val engineUrlOverrideState by viewModel.engineUrlOverride.collectAsState()
        val preferLocalReaderTrustEvaluationState by viewModel.preferLocalReaderTrustEvaluation.collectAsState()
        val readerTrustRootCertificatePemState by viewModel.readerTrustRootCertificatePem.collectAsState()
        val engineLocalEnabledState by viewModel.engineLocalEnabled.collectAsState()
        val engineRemoteEnabledState by viewModel.engineRemoteEnabled.collectAsState()
        val engineTenantTokensState by viewModel.engineTenantTokens.collectAsState()
        LoginScreen(
            cachedAccounts = cachedAccounts,
            backendUrl = backendUrlState,
            tenantId = tenantIdState,
            engineUrl = engineUrlOverrideState,
            useWmpProtocol = useWmpProtocol,
            wmpEngineMode = wmpEngineModeState,
            wmpSendUrl = wmpSendUrlState,
            wmpSseUrl = wmpSseUrlState,
            backends = viewModel.knownBackends.collectAsState().value,
            currentBackendId = viewModel.currentBackendId.collectAsState().value,
            onSwitchBackend = viewModel::switchBackend,
            onSaveBackend = viewModel::saveBackendProfile,
            onDeleteBackend = viewModel::deleteBackendProfile,
            preferLocalReaderTrustEvaluation = preferLocalReaderTrustEvaluationState,
            readerTrustRootCertificatePem = readerTrustRootCertificatePemState,
            engineLocalEnabled = engineLocalEnabledState,
            engineRemoteEnabled = engineRemoteEnabledState,
            engineTenantTokens = engineTenantTokensState,
            showPreLoginSettings = BuildConfig.SHOW_PRE_LOGIN_SETTINGS,
            isLoading = isLoading || walletState is WalletState.Connecting,
            snackbarHostState = snackbarHostState,
            onLogin = viewModel::login,
            onLoginAccount = { account -> viewModel.login(account.accountId) },
            onForgetAccount = viewModel::forgetAccount,
            onRegister = { name -> viewModel.register(name) },
            onVerify = onVerify,
            onUpdateBackendUrl = viewModel::updateBackendUrl,
            onUpdateTenantId = viewModel::updateTenantId,
            onUpdateEngineUrl = viewModel::updateEngineUrl,
            onUpdateUseWmpProtocol = viewModel::updateUseWmpProtocol,
            onUpdateWmpEngineMode = viewModel::updateWmpEngineMode,
            onUpdatePreferLocalReaderTrustEvaluation = viewModel::updatePreferLocalReaderTrustEvaluation,
            onUpdateReaderTrustRootCertificatePem = viewModel::updateReaderTrustRootCertificatePem,
            onUpdateEngineLocalEnabled = viewModel::updateEngineLocalEnabled,
            onUpdateEngineRemoteEnabled = viewModel::updateEngineRemoteEnabled,
            onUpdateEngineTenantTokens = viewModel::updateEngineTenantTokens,
        )
        return
    }

    // Fatal error without a valid session → full-screen error, no navigation chrome.
    // The user must tap "Retry" (which disconnects → back to login).
    if (walletState is WalletState.Error) {
        ErrorView(
            message = (walletState as WalletState.Error).message,
            onRetry = viewModel::disconnect,
        )
        return
    }

    // WSCA developer sub-screen state (read here so it's available in the `when` below)
    val showWscaDeveloper by viewModel.showWscaDeveloper.collectAsState()
    val showIso18045Editor by viewModel.showIso18045Editor.collectAsState()
    val showDevices by viewModel.showDevices.collectAsState()
    val showWmpEndpoints by viewModel.showWmpEndpoints.collectAsState()
    // Where the user is among the screens the Home / Scan QR / Menu bar and the
    // menu lead to. The view-model's own flags (history, add credential, the
    // scanner, ...) stack over whichever of these is current.
    var destination by rememberSaveable { mutableStateOf(WalletDestination.Home) }
    // The row the menu highlights: the screen it was opened from.
    var menuOrigin by rememberSaveable { mutableStateOf<MenuItem?>(null) }
    var needsAttentionOnly by rememberSaveable { mutableStateOf(false) }
    var proximityStyle by rememberSaveable { mutableStateOf(ProximityStyle.Qr) }
    var addCredentialsPromptDismissed by rememberSaveable { mutableStateOf(false) }
    // The header names the wallet's owner on every screen, including the ones
    // shown while a flow is running and the state is no longer Ready.
    val readyDisplayName = (walletState as? WalletState.Ready)?.displayName
    var lastDisplayName by rememberSaveable { mutableStateOf<String?>(null) }
    LaunchedEffect(readyDisplayName) { if (readyDisplayName != null) lastDisplayName = readyDisplayName }
    // The header's local rename (long-press the header): the override is
    // the FULL header string ("demo's Wallet"), verbatim, winning over the
    // account-derived one.
    val displayNameOverride by viewModel.walletDisplayNameOverride.collectAsState()
    // The long-press rename's open state, and the full header string the
    // dialog starts from: the override when set, else the account-derived
    // "<name>'s Wallet" (or "My Wallet").
    var editWalletName by remember { mutableStateOf<String?>(null) }

    // Measured height of the custom bottom tab bar Row below, so the shared
    // SnackbarHost (which spans every sub-screen in the Box below - see its
    // comment) can pad itself above the bar instead of rendering on top of it.
    // Reset to 0 via DisposableEffect when the bar itself isn't composed (any
    // branch other than the main tabs below), so it doesn't leave stale
    // padding under the snackbar on those other screens.
    var bottomNavBarHeightPx by remember { mutableIntStateOf(0) }

    // Everything below shares one Box so the SnackbarHost always has somewhere to
    // render, no matter which sub-screen is active - previously each sub-screen
    // branch `return`ed before ever reaching a SnackbarHost, so post-login errors
    // (e.g. a failed credential issuance) were silently swallowed.
    val closeOverlays = {
        viewModel.closeActivate()
        viewModel.closeIDVPreparation()
        viewModel.closeAddCredential()
        viewModel.closeHistory()
    }
    val go: (WalletDestination) -> Unit = {
        // Issue #77: EVERY navigation away cancels a running flow start
        // (the invite join especially) — the back arrow alone used to be
        // the only way out, and a system back during the join did nothing
        // (the handler was gated on flowStarting == null). The cancel is
        // complete: the consume coroutine aborts (the SDK closes and
        // evicts the half-joined peer — a spent nonce never poisons the
        // cache), the spinner clears.
        if (flowStarting != null) viewModel.cancelFlowStarting()
        closeOverlays()
        destination = it
    }
    val currentMenuItem = when {
        showHistory -> MenuItem.History
        showErrorJournal -> MenuItem.RecentErrors
        showAddCredential || showIDVPreparation -> MenuItem.AddCredentials
        else -> when (destination) {
            WalletDestination.Credentials -> MenuItem.ManageCredentials
            WalletDestination.Share -> MenuItem.ShareInPerson
            WalletDestination.Settings -> MenuItem.Settings
            WalletDestination.About -> MenuItem.About
            WalletDestination.Home, WalletDestination.Menu -> null
        }
    }
    // The Home greeting's local override: long-press "Hello" to edit it
    // (blank = back to the localized default) -
    // the same local-override pattern the header's wallet name carries.
    val welcomeBackOverride by viewModel.welcomeBackOverride.collectAsState()
    var editGreeting by remember { mutableStateOf<Boolean?>(null) }
    // The dialog edits the FULL greeting text (the override's own shape):
    // the current override verbatim, else the localized default greeting -
    // computed in THIS scope because stringResource cannot run inside
    // the onEditGreeting callback.
    val accountGreetingString = androidx.compose.ui.res.stringResource(R.string.home_welcome_back)
    if (editGreeting != null) {
        var greetingField by remember(welcomeBackOverride, editGreeting) {
            mutableStateOf(welcomeBackOverride ?: accountGreetingString)
        }
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { editGreeting = null },
            title = { Text(androidx.compose.ui.res.stringResource(R.string.settings_edit_greeting)) },
            text = {
                androidx.compose.material3.OutlinedTextField(
                    value = greetingField,
                    onValueChange = { greetingField = it },
                    singleLine = true,
                )
            },
            confirmButton = {
                androidx.compose.material3.TextButton(onClick = {
                    viewModel.updateWelcomeBackOverride(greetingField.takeIf { it.isNotBlank() })
                    editGreeting = null
                }) { Text(androidx.compose.ui.res.stringResource(R.string.header_rename_save)) }
            },
            dismissButton = {
                androidx.compose.material3.TextButton(onClick = { editGreeting = null }) {
                    Text(androidx.compose.ui.res.stringResource(R.string.cancel))
                }
            },
        )
    }

    // The header long-press rename dialog: the FULL header string
    // ("demo's Wallet") is editable; blank = back to the
    // account-derived string. The initial value is computed in THIS
    // composable scope because stringResource cannot run inside the
    // onEditDisplayName callback.
    val accountHeaderString = (readyDisplayName ?: lastDisplayName)
        ?.takeIf { it.isNotBlank() }
        ?.let { androidx.compose.ui.res.stringResource(R.string.header_wallet_of, it) }
        ?: androidx.compose.ui.res.stringResource(R.string.header_my_wallet)
    if (editWalletName != null) {
        var field by remember(displayNameOverride) {
            mutableStateOf(displayNameOverride ?: accountHeaderString)
        }
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { editWalletName = null },
            title = { Text(androidx.compose.ui.res.stringResource(R.string.settings_wallet_display_name)) },
            text = {
                androidx.compose.material3.OutlinedTextField(
                    value = field,
                    onValueChange = { field = it },
                    singleLine = true,
                )
            },
            confirmButton = {
                androidx.compose.material3.TextButton(onClick = {
                    viewModel.updateWalletDisplayNameOverride(field.takeIf { it.isNotBlank() })
                    editWalletName = null
                }) { Text(androidx.compose.ui.res.stringResource(R.string.header_rename_save)) }
            },
            dismissButton = {
                androidx.compose.material3.TextButton(onClick = { editWalletName = null }) {
                    Text(androidx.compose.ui.res.stringResource(R.string.cancel))
                }
            },
        )
    }

    // The frame of every signed-in screen (see WalletChrome): `back` non-null
    // swaps the three-way bar for a single Back button.
    val chrome: @Composable (WalletNavItem?, Boolean, (() -> Unit)?, @Composable () -> Unit) -> Unit =
        { selected, brandHeader, back, content ->
            DisposableEffect(Unit) {
                onDispose { bottomNavBarHeightPx = 0 }
            }
            WalletChrome(
                displayName = readyDisplayName ?: lastDisplayName,
                displayNameOverride = displayNameOverride,
                selected = selected,
                onHome = { go(WalletDestination.Home) },
                onScanQr = {
                    closeOverlays()
                    viewModel.openActivate()
                },
                onMenu = {
                    if (currentMenuItem != null || destination != WalletDestination.Menu) menuOrigin = currentMenuItem
                    go(WalletDestination.Menu)
                },
                onAccount = { go(WalletDestination.Settings) },
                // Opens the rename dialog; the initial value is computed in
                // the dialog's own composable scope (stringResource cannot
                // run inside a callback).
                onEditDisplayName = { editWalletName = "" },
                brandHeader = brandHeader,
                onBack = back,
                onBottomBarHeight = { bottomNavBarHeightPx = it },
                content = content,
            )
        }

    // System Back steps out of the stacked screens one at a time, then from
    // any destination to Home. The full-screen states above the chrome
    // (consent, credential detail, settings sub-screens) keep their own Back.
    // Issue #77: a running flow start (the invite join especially) answers
    // the system back too — it cancels COMPLETELY (the join coroutine aborts,
    // the half-joined peer is closed and evicted) rather than dead-ending
    // the press (the handler used to be disabled while flowStarting != null).
    val chromeVisible = pendingAmbiguity == null && pendingPresentation == null && pendingTransactionConsent == null &&
        pendingWmpConsentAsk == null && !showTransactionLog && selectedCredential == null &&
        !showDevices && !showWscaDeveloper && !showIso18045Editor && !showWmpEndpoints && flowStarting == null
    androidx.activity.compose.BackHandler(
        enabled = (flowStarting != null) || (
            chromeVisible && (
                activateMode != null || showIDVPreparation || showAddCredential || showHistory || showErrorJournal ||
                    (destination != WalletDestination.Home && walletState is WalletState.Ready)
                )
            ),
    ) {
        when {
            flowStarting != null -> viewModel.cancelFlowStarting()
            showHistory -> viewModel.closeHistory()
            showErrorJournal -> viewModel.closeErrorJournal()
            activateMode != null -> viewModel.closeActivate()
            showIDVPreparation -> viewModel.closeIDVPreparation()
            showAddCredential -> viewModel.closeAddCredential()
            else -> destination = WalletDestination.Home
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        when {
            // A credential-match ambiguity (issue #399): the user rules on a
            // multi-match BEFORE the engine consents/signs - wallet's first
            // pick or their own. Rendered above everything: the consent
            // dialog only follows once the match is decided.
            pendingPresentation != null -> {
                // Recomputed per new presentation request, not cached: a key
                // lost since the last check must be reflected immediately -
                // see SirosWallet.availableKeyIds's doc comment.
                var availableKeyIds by remember(pendingPresentation) { mutableStateOf(emptySet<String>()) }
                LaunchedEffect(pendingPresentation) {
                    availableKeyIds = viewModel.currentAvailableKeyIds()
                }
                PresentationConsentScreen(
                    request = pendingPresentation!!,
                    onAccept = viewModel::acceptPresentation,
                    onDecline = viewModel::declinePresentation,
                    presentationHistory = presentationHistory,
                    consumptionPolicy = viewModel.credentialConsumptionPolicy.collectAsState().value,
                    availableKeyIds = availableKeyIds,
                    // The WMP ambiguity bridge: land at the CLAIM-SELECTION step -
                    // the choice of credential is the point.
                    startAt = ConsentEntryPoint.SELECT,
                )
            }

            // Payment confirmation (EC TS12) - the SDK built the request; this only renders it
            pendingTransactionConsent != null -> TransactionConsentDialog(
                request = pendingTransactionConsent!!,
                onConfirm = { viewModel.answerTransactionConsent(true) },
                onDeny = { viewModel.answerTransactionConsent(false) },
            )

            // circuit_zk presentation (what the verifier will receive) - the SDK built the request and owns the wording
            pendingAmbiguity != null -> pendingAmbiguity!!.let { pending ->
                AmbiguityDialog(
                    pending = pending,
                    onUserChooses = { viewModel.ambiguityUserChooses(pending, it) },
                    onCancel = { viewModel.ambiguityDeclined(pending) },
                    // The full in-wallet flow at the SELECTION step: the
                    // choice of credential is the point of this dialog.
                    onDetails = { viewModel.showAmbiguityDetails(pending) },
                )
            }

            // The WMP consent ask — shown as a full-screen overlay
            pendingWmpConsentAsk != null -> pendingWmpConsentAsk!!.let { ask ->
                ConsentAskDialog(
                    ask = ask,
                    onAgree = { viewModel.answerWmpConsentAsk(ask, true) },
                    onDecline = { viewModel.answerWmpConsentAsk(ask, false) },
                )
            }

            showTransactionLog -> TransactionLogScreen(
                entries = viewModel.transactionLog.collectAsState().value,
                onBack = viewModel::closeTransactionLog,
            )

            // Credential detail sub-screen
            selectedCredential != null -> CredentialDetailScreen(
                credential = selectedCredential!!,
                onBack = viewModel::closeCredentialDetail,
                onDelete = { viewModel.deleteCredential(selectedCredential!!.id) },
                onRenew = { viewModel.renewCredential(selectedCredential!!) },
                // This credential's own presentation history, filtered
                // (2026-11-16): the detail view's "Recent presentations".
                onShowPresentations = viewModel::openHistoryForCredential,
                credentialStatus = viewModel.credentialStatuses.collectAsState().value[selectedCredential!!.id],
            )

            // Presentation history sub-screen - filtered when opened from
            // a credential's detail view (openHistoryForCredential), the
            // account-wide list otherwise.
            showHistory -> chrome(null, false, null) {
                PresentationHistoryScreen(
                    history = presentationHistory,
                    filterCredentialId = viewModel.historyFilterCredentialId.collectAsState().value,
                )
            }

            // The error journal ("Recent errors"): the last N failures with
            // their technical details behind an explicit reveal, reached from
            // the menu or the snackbar's Details action.
            showErrorJournal -> chrome(null, false, viewModel::closeErrorJournal) {
                ErrorJournalScreen(
                    entries = errorJournalEntries,
                    onClear = viewModel::clearErrorJournal,
                    // The presentation history rides the journal surface
                    // (2026-11-16 review): the journal is the wallet's
                    // messages-and-activity screen, so this account's
                    // presentations list below the error entries.
                    history = presentationHistory,
                    onShowHistory = viewModel::openHistory,
                )
            }

            // Settings → Devices: this user's wallet instances (SID-AUTH-06).
            showDevices -> DevicesScreen(
                instances = viewModel.walletInstances.collectAsState().value,
                loading = viewModel.devicesLoading.collectAsState().value,
                errorMessage = viewModel.devicesError.collectAsState().value,
                onBack = viewModel::closeDevices,
                onRefresh = viewModel::refreshDevices,
            )
            showWmpEndpoints -> WmpEndpointsScreen(
                // The GROUPS only: the invited backends' joined groups. The
                // wallet's own engine session is infrastructure (General's
                // WMP sessions block lists it) — it was never a group the
                // wallet joined, and showing it beside the real groups read
                // as a second "thing" that wasn't one.
                endpoints = viewModel.wmpEndpoints.collectAsState().value.filter {
                    it.origin == org.siros.sdk.wallet.WmpEndpointInfo.ORIGIN_INVITATION
                },
                messages = viewModel.wmpMessages.collectAsState().value,
                traceEnabled = viewModel.traceEnabled.collectAsState().value,
                onToggleTrace = viewModel::setTraceEnabled,
                onBack = viewModel::closeWmpEndpoints,
                onRefresh = {
                    viewModel.refreshWmpEndpoints()
                    viewModel.refreshWmpMessages()
                },
                onSend = viewModel::replyToGroup,
                onLeave = viewModel::leaveGroup,
            )

            // Consolidated WSCD settings sub-screen (one tab per plugin -
            // see WscdScreen.kt's doc comment; replaces the old standalone
            // "WSCA Developer" screen plus the WSCD cards that used to live
            // in the Settings tab below).
            showWscaDeveloper -> {
                val wscdKeys by viewModel.wscdKeys.collectAsState()
                val wscdLifecycleStatus by viewModel.wscdLifecycleStatus.collectAsState()
                val wscdKeySecurityProps by viewModel.wscdKeySecurityProps.collectAsState()
                val selectedPluginId by viewModel.selectedPluginId.collectAsState()
                WscdScreen(
                    lifecycleState = viewModel.lifecycleState.collectAsState().value,
                    lifecycleStatus = wscdLifecycleStatus,
                    keys = wscdKeys,
                    keySecurityProps = wscdKeySecurityProps,
                    selectedPluginId = selectedPluginId,
                    r2psServerUrl = r2psServerUrl,
                    defaultWscdMappingText = viewModel.defaultWscdMappingText.collectAsState().value,
                    fido2TransportMode = viewModel.fido2TransportMode.collectAsState().value,
                    wscdLifecycleBusy = viewModel.wscdLifecycleBusy.collectAsState().value,
                    wscdGlobalOverride = viewModel.wscdGlobalOverride.collectAsState().value,
                    wscdUserOverrides = viewModel.wscdUserOverrides.collectAsState().value,
                    wscdTofuMapping = viewModel.wscdTofuMapping.collectAsState().value,
                    ts11DiscoveredCredentials = viewModel.ts11DiscoveredCredentials.collectAsState().value,
                    ts11DiscoveryInProgress = viewModel.ts11DiscoveryInProgress.collectAsState().value,
                    onSelectPlugin = viewModel::selectPlugin,
                    onSelectFido2TransportMode = viewModel::setFido2TransportMode,
                    onR2psServerUrlChange = viewModel::updateR2psServerUrl,
                    onDefaultWscdMappingTextChange = viewModel::updateDefaultWscdMappingText,
                    onEnroll = viewModel::enrollWscd,
                    onRotate = viewModel::rotateLifecycle,
                    onDestroy = viewModel::destroyLifecycle,
                    onRefresh = viewModel::refreshWscdInfo,
                    onSetWscdGlobalOverride = viewModel::setWscdGlobalOverride,
                    onSetWscdUserOverride = viewModel::setWscdUserOverride,
                    onClearWscdUserOverride = viewModel::clearWscdUserOverride,
                    onForgetWscdTofuMapping = viewModel::forgetWscdTofuMapping,
                    onForgetAllWscdTofuMapping = viewModel::forgetAllWscdTofuMappings,
                    onDiscoverTs11Schemas = viewModel::discoverTs11Schemas,
                    onBack = viewModel::closeWscaDeveloper,
                )
            }

            // The DEMO-ONLY ISO 18045 assurance-scheme editor (see
            // Iso18045EditorScreen): full-attention editing of the mapping
            // tables a production deployment fixes at integration time.
            viewModel.showIso18045Editor.collectAsState().value -> {
                Iso18045EditorScreen(
                    state = viewModel.iso18045State.collectAsState().value,
                    onUpdate = viewModel::updateIso18045State,
                    onBack = viewModel::closeIso18045Editor,
                )
            }

            // Activate: the QR scanner, or an ISO 18013-5 device engagement
            // presented as an NFC tap or a displayed QR code - see
            // WalletViewModel.ActivateMode's doc comment. A full-attention
            // screen: Back replaces the three-way bar.
            activateMode != null -> chrome(null, true, viewModel::closeActivate) {
                ActivateScreen(
                    mode = activateMode!!,
                    proximityStyle = proximityStyle,
                    onQrScanned = viewModel::handleQrResult,
                    getCredentials = viewModel::getCredentialsForProximity,
                    signPresentation = viewModel::signMdocPresentationForProximity,
                    filterEligible = viewModel::filterEligibleForProximity,
                    evaluateReaderTrust = viewModel::evaluateReaderTrustForProximity,
                    onBack = viewModel::closeActivate,
                )
            }

            // Transitional "starting…" sub-screen: shown the instant a QR-triggered
            // flow is handed off to the wallet/engine, until a real subsequent state
            // (FlowActive below, or an error) takes over - see flowStarting's doc
            // comment in WalletViewModel for why this exists (slow issuers/verifiers).
            flowStarting != null -> FlowStartingView(
                flowType = flowStarting,
                onCancel = viewModel::cancelFlowStarting,
            )

            // Scan Photo ID (FaceTec): what the scan involves and the consent
            // that starts it - reached from Add Credentials and from Home's
            // Photo ID prompt.
            showIDVPreparation -> chrome(null, false, null) {
                IDVPreparationScreen(
                    onStartScan = viewModel::startIDV,
                    onBack = viewModel::closeIDVPreparation,
                )
            }

            // Invite a Wallet (issue #77): the invitation QR — create +
            // show + share; the counterparty scans it with the same wallet
            // scanner every other flow uses.
            showInviteWallet -> chrome(null, false, null) {
                InviteWalletScreen(
                    wallet = viewModel.currentWallet,
                    onBack = viewModel::closeInviteWallet,
                )
            }

            // Add Credentials
            showAddCredential -> chrome(null, false, null) {
                val pendingOffer by viewModel.pendingIssuanceOffer.collectAsState()
                val pendingSelections by viewModel.pendingIssuanceSelections.collectAsState()
                AddCredentialScreen(
                    offers = availableCredentials,
                    isLoading = isLoadingOffers,
                    isRefreshing = isRefreshingOffers,
                    onOfferSelected = viewModel::selectCredentialOffer,
                    pendingOffer = pendingOffer,
                    pendingSelections = pendingSelections,
                    onToggleConfiguration = viewModel::toggleIssuanceConfiguration,
                    onConfirmIssuance = viewModel::confirmIssuance,
                    onCancelIssuance = viewModel::cancelIssuance,
                    onStartIDV = viewModel::openIDVPreparation,
                    // The wallet's one QR scanner, stacked over this screen
                    // exactly like Scan Photo ID above.
                    onScanQr = viewModel::openActivate,
                    // NOT openAddCredential, which now only reads the cache (#298 review): the empty-state Retry
                    // button must actually fetch, or it does nothing during the cache's TTL window.
                    onRetry = viewModel::retryAvailableCredentials,
                )
            }

            // The destinations of the bottom bar and the menu
            else -> {
                // Recomputed whenever wallet state changes (new credential, key
                // restored after unlock, etc.) so the credential list's "shadow"
                // (renew-only) display state - see CredentialCard.isExhausted -
                // never lags behind the signer's actual key inventory.
                var credentialsTabAvailableKeyIds by remember { mutableStateOf(emptySet<String>()) }
                var keyInventoryKnown by remember { mutableStateOf(false) }
                LaunchedEffect(walletState) {
                    credentialsTabAvailableKeyIds = viewModel.currentAvailableKeyIds()
                    keyInventoryKnown = true
                }
                val credentialStatuses by viewModel.credentialStatuses.collectAsState()
                val ready = walletState as? WalletState.Ready
                // What "needs attention" depends on beyond the credentials
                // themselves: whether a presented copy can be presented again,
                // which copies have been presented, and the time.
                val copiesReusable = viewModel.credentialConsumptionPolicy.collectAsState().value ==
                    org.siros.sdk.credentials.CredentialConsumptionPolicy.NEVER_CONSUME
                val attentionNow = rememberNowAtExpiries(ready?.credentials.orEmpty().map { it.expiresAt })
                androidx.lifecycle.compose.LifecycleResumeEffect(walletState, destination) {
                    viewModel.refreshPresentationHistory()
                    onPauseOrDispose { }
                }
                chrome(
                    when {
                        ready == null -> null
                        destination == WalletDestination.Home -> WalletNavItem.Home
                        destination == WalletDestination.Menu -> WalletNavItem.Menu
                        else -> null
                    },
                    ready != null && (destination == WalletDestination.Home || destination == WalletDestination.Menu),
                    null,
                ) {
                    when (val state = walletState) {
                        is WalletState.Ready -> when (destination) {
                            WalletDestination.Home -> {
                                val homeConsumptionPolicy = viewModel.credentialConsumptionPolicy.collectAsState().value
                                val attentionCount = remember(
                                    state.credentials, presentationHistory, credentialsTabAvailableKeyIds,
                                    credentialStatuses, keyInventoryKnown, attentionNow, copiesReusable, homeConsumptionPolicy,
                                ) {
                                    org.siros.sdk.credentials.CredentialUtils
                                        .groupForDisplay(state.credentials, presentationHistory, credentialsTabAvailableKeyIds, homeConsumptionPolicy)
                                        .count { it.needsAttention(credentialStatuses, keyInventoryKnown, attentionNow, copiesReusable) }
                                }
                                HomeScreen(
                                    displayName = state.displayName,
                                    // The greeting's local override: the FULL
                                    // text, verbatim (the header-name pattern).
                                    greetingOverride = welcomeBackOverride,
                                    attentionCount = attentionCount,
                                    onEditGreeting = { editGreeting = true },
                                    onShowAttention = {
                                        needsAttentionOnly = true
                                        go(WalletDestination.Credentials)
                                    },
                                    onManageCredentials = {
                                        needsAttentionOnly = false
                                        go(WalletDestination.Credentials)
                                    },
                                    onShareInPerson = { go(WalletDestination.Share) },
                                    showAddCredentials = !addCredentialsPromptDismissed,
                                    onAddCredentials = viewModel::openAddCredential,
                                    onDismissAddCredentials = { addCredentialsPromptDismissed = true },
                                    showPhotoIdOnboarding = viewModel.showPhotoIdOnboarding.collectAsState().value &&
                                        !viewModel.hasPhotoIdCredential(state.credentials),
                                    onStartPhotoIdOnboarding = viewModel::openIDVPreparation,
                                )
                            }
                            WalletDestination.Menu -> MenuScreen(
                                current = menuOrigin,
                                onBack = { go(WalletDestination.Home) },
                                onSelect = { item ->
                                    when (item) {
                                        MenuItem.ManageCredentials -> {
                                            needsAttentionOnly = false
                                            go(WalletDestination.Credentials)
                                        }
                                        // Issue #77: the invitation QR —
                                        // menu-only (Home was too crowded).
                                        MenuItem.InviteWallet -> viewModel.openInviteWallet()
                                        MenuItem.ShareInPerson -> go(WalletDestination.Share)
                                        MenuItem.History -> viewModel.openHistory()
                                        MenuItem.RecentErrors -> viewModel.openErrorJournal()
                                        // Issue #77's endpoint surface: the connected WMP backends.
                                        MenuItem.WmpEndpoints -> viewModel.openWmpEndpoints()
                                        MenuItem.AddCredentials -> viewModel.openAddCredential()
                                        MenuItem.Settings -> go(WalletDestination.Settings)
                                        MenuItem.About -> go(WalletDestination.About)
                                        MenuItem.Faq -> {
                                            context.startActivity(
                                                android.content.Intent(
                                                    android.content.Intent.ACTION_VIEW,
                                                    android.net.Uri.parse("https://siros.org/resources"),
                                                ),
                                            )
                                        }
                                        MenuItem.Verify -> onVerify()
                                        MenuItem.Logout -> viewModel.disconnect()
                                    }
                                },
                            )
                            WalletDestination.Share -> ShareInPersonScreen(
                                onTap = {
                                    proximityStyle = ProximityStyle.Nfc
                                    viewModel.switchToProximityEngagement()
                                },
                                onShowQr = {
                                    proximityStyle = ProximityStyle.Qr
                                    viewModel.switchToProximityEngagement()
                                },
                                onScanQr = viewModel::openActivate,
                            )
                            WalletDestination.About -> AboutScreen()
                            WalletDestination.Settings -> SettingsTab(
                            wmpEndpoints = viewModel.wmpEndpoints.collectAsState().value,
                            state = state,
                            // The 2026-11-16 restructure bundles (SettingsSections.kt):
                            // full trust modes, connection tuning, credential types.
                            trustSettings = TrustSettings(
                                readerMode = viewModel.readerTrustEvaluationMode.collectAsState().value,
                                onReaderMode = viewModel::updateReaderTrustEvaluationMode,
                                readerRootPem = viewModel.readerTrustRootCertificatePem.collectAsState().value,
                                onReaderRootPem = viewModel::updateReaderTrustRootCertificatePem,
                                issuerMode = viewModel.issuerTrustEvaluationMode.collectAsState().value,
                                onIssuerMode = viewModel::updateIssuerTrustEvaluationMode,
                                issuerRootPem = viewModel.issuerTrustRootCertificatePem.collectAsState().value,
                                onIssuerRootPem = viewModel::updateIssuerTrustRootCertificatePem,
                            ),
                            connectionEditor = ConnectionEditorSettings(
                                backendUrl = viewModel.backendUrl.collectAsState().value,
                                tenantId = viewModel.tenantId.collectAsState().value,
                                engineUrl = viewModel.engineUrlOverride.collectAsState().value,
                                useWmpProtocol = useWmpProtocol,
                                wmpEngineMode = viewModel.wmpEngineMode.collectAsState().value,
                                wmpSendUrl = viewModel.wmpSendUrl.collectAsState().value,
                                wmpSseUrl = viewModel.wmpSseUrl.collectAsState().value,
                                engineLocalEnabled = viewModel.engineLocalEnabled.collectAsState().value,
                                engineRemoteEnabled = viewModel.engineRemoteEnabled.collectAsState().value,
                                engineTenantTokens = viewModel.engineTenantTokens.collectAsState().value,
                                onUpdateBackendUrl = viewModel::updateBackendUrl,
                                onUpdateTenantId = viewModel::updateTenantId,
                                onUpdateEngineUrl = viewModel::updateEngineUrl,
                                onUpdateUseWmpProtocol = viewModel::updateUseWmpProtocol,
                                onUpdateWmpEngineMode = viewModel::updateWmpEngineMode,
                                onUpdateEngineLocalEnabled = viewModel::updateEngineLocalEnabled,
                                onUpdateEngineRemoteEnabled = viewModel::updateEngineRemoteEnabled,
                                onUpdateEngineTenantTokens = viewModel::updateEngineTenantTokens,
                                onConnectionChanged = viewModel::disconnect,
                            ),
                            connectionSettings = ConnectionSettings(
                                registryUrl = viewModel.registryUrl.collectAsState().value,
                                onRegistryUrl = viewModel::updateRegistryUrl,
                                clockToleranceSeconds = viewModel.clockToleranceSeconds.collectAsState().value,
                                onClockToleranceSeconds = viewModel::updateClockToleranceSeconds,
                                trustDecisionCacheTtlSeconds = viewModel.trustDecisionCacheTtlSeconds.collectAsState().value,
                                onTrustDecisionCacheTtlSeconds = viewModel::updateTrustDecisionCacheTtlSeconds,
                                engineConnectRetries = viewModel.engineConnectRetries.collectAsState().value,
                                onEngineConnectRetries = viewModel::updateEngineConnectRetries,
                                tierCatalogEnabled = viewModel.tierCatalogEnabled.collectAsState().value,
                                onTierCatalogEnabled = viewModel::updateTierCatalogEnabled,
                                tierCatalogTtlMinutes = viewModel.tierCatalogTtlMinutes.collectAsState().value,
                                onTierCatalogTtlMinutes = viewModel::updateTierCatalogTtlMinutes,
                                tierCatalogMaxStaleHours = viewModel.tierCatalogMaxStaleHours.collectAsState().value,
                                onTierCatalogMaxStaleHours = viewModel::updateTierCatalogMaxStaleHours,
                            ),
                            credentialExtrasSettings = CredentialExtrasSettings(
                                bbsCredentialTypes = viewModel.bbsCredentialTypes.collectAsState().value,
                                onBbsCredentialTypes = viewModel::updateBbsCredentialTypes,
                            ),
                            backendUrl = viewModel.backendUrl.collectAsState().value,
                            tenantId = viewModel.tenantId.collectAsState().value,
                            useWmpProtocol = useWmpProtocol,
                            backends = viewModel.knownBackends.collectAsState().value,
                            currentBackendId = viewModel.currentBackendId.collectAsState().value,
                            onSaveBackend = viewModel::saveBackendProfile,
                            onDeleteBackend = viewModel::deleteBackendProfile,
                            onSwitchBackend = viewModel::switchBackend,
                            diipProfile = viewModel.diipProfile,
                            presentationCount = presentationHistory.size,
                            onDisconnect = viewModel::disconnect,
                            deletingAccount = viewModel.deletingAccount.collectAsState().value,
                            onDeleteAccount = viewModel::deleteAccount,
                            onShowHistory = viewModel::openHistory,
                            onShowWscdSettings = viewModel::openWscaDeveloper,
                            onShowIso18045Editor = viewModel::openIso18045Editor,
                            onShowDevices = viewModel::openDevices,
                            onForgetAccount = viewModel::forgetAccount,
                            passkeys = viewModel.listPasskeys(),
                            onRenamePasskey = viewModel::renamePasskey,
                            addingPasskey = viewModel.addingPasskey.collectAsState().value,
                            onAddPasskey = viewModel::addPasskey,
                            showPhotoIdOnboarding = viewModel.showPhotoIdOnboarding.collectAsState().value,
                            onUpdateShowPhotoIdOnboarding = viewModel::updateShowPhotoIdOnboarding,
                            credentialConsumptionPolicy = viewModel.credentialConsumptionPolicy.collectAsState().value,
                            onUpdateCredentialConsumptionPolicy = viewModel::updateCredentialConsumptionPolicy,
                            // The Diagnostics bundle (moved out of the Account card, 2026-11-16).
                            diagnosticsSettings = DiagnosticsSettings(
                                showCredentialDetails = showCredentialDetails,
                                onShowCredentialDetails = viewModel::updateShowCredentialDetails,
                                showDiagnosticMessages = viewModel.showDiagnosticMessages.collectAsState().value,
                                onShowDiagnosticMessages = viewModel::updateShowDiagnosticMessages,
                                journalMaxEntries = viewModel.journalMaxEntries.collectAsState().value,
                                onJournalMaxEntries = viewModel::updateJournalMaxEntries,
                            ),
                            // The WIA instance key's policy (siros-wscd-manager #183):
                            // every knob of the host's key policy, applied at the
                            // next wallet construction.
                            wiaKeyPolicySettings = WiaKeyPolicySettings(
                                mode = viewModel.wiaKeyPolicyMode.collectAsState().value,
                                onModeChange = { mode ->
                                    viewModel.updateWiaKeyPolicy(
                                        mode,
                                        viewModel.wiaKeyPolicyWindowSeconds.value,
                                        viewModel.wiaKeyPolicyUnlockedRequired.value,
                                    )
                                },
                                windowSeconds = viewModel.wiaKeyPolicyWindowSeconds.collectAsState().value,
                                onWindowSecondsChange = { seconds ->
                                    viewModel.updateWiaKeyPolicy(
                                        viewModel.wiaKeyPolicyMode.value,
                                        seconds,
                                        viewModel.wiaKeyPolicyUnlockedRequired.value,
                                    )
                                },
                                unlockedRequired = viewModel.wiaKeyPolicyUnlockedRequired.collectAsState().value,
                                onUnlockedRequiredChange = { unlocked ->
                                    viewModel.updateWiaKeyPolicy(
                                        viewModel.wiaKeyPolicyMode.value,
                                        viewModel.wiaKeyPolicyWindowSeconds.value,
                                        unlocked,
                                    )
                                },
                            ),
                            preferLocalReaderTrustEvaluation = viewModel.preferLocalReaderTrustEvaluation.collectAsState().value,
                            onUpdatePreferLocalReaderTrustEvaluation = viewModel::updatePreferLocalReaderTrustEvaluation,
                            readerTrustRootCertificatePem = viewModel.readerTrustRootCertificatePem.collectAsState().value,
                            onUpdateReaderTrustRootCertificatePem = viewModel::updateReaderTrustRootCertificatePem,
                            walletPolicy = viewModel.walletPolicy.collectAsState().value,
                            onUpdateWalletPolicy = viewModel::updateWalletPolicy,
                            // The Profiles bundle (the 2026-11-16 review's third
                            // section): TS12 transaction data. Unwired at this
                            // call site until now — the toggle rendered at its
                            // false default with the null-handler no-op, and the
                            // transaction log never showed (found live in the
                            // operator's device test, 2026-12-07).
                            transactionDataEnabled = viewModel.transactionDataEnabled.collectAsState().value,
                            onUpdateTransactionDataEnabled = viewModel::updateTransactionDataEnabled,
                            onShowTransactionLog = viewModel::openTransactionLog,
                        )
                            WalletDestination.Credentials -> CredentialsTab(
                            state = state,
                            presentationHistory = presentationHistory,
                            onCredentialClick = viewModel::openCredentialDetail,
                            onRenewCredential = viewModel::renewCredential,
                            onDeleteCredential = { viewModel.deleteCredential(it.id) },
                            onAddCredential = viewModel::openAddCredential,
                            availableKeyIds = credentialsTabAvailableKeyIds,
                            credentialStatuses = credentialStatuses,
                            needsAttentionOnly = needsAttentionOnly,
                            onNeedsAttentionOnlyChange = { needsAttentionOnly = it },
                            keyInventoryKnown = keyInventoryKnown,
                            copiesReusable = copiesReusable,
                            consumptionPolicy = viewModel.credentialConsumptionPolicy.collectAsState().value,
                            nowMillis = attentionNow,
                        )
                        }
                        is WalletState.FlowActive -> {
                            FlowActiveView(
                                state = state,
                                onCancel = viewModel::cancelCurrentFlow,
                                showDiagnosticMessages = viewModel.showDiagnosticMessages.collectAsState().value,
                            )
                        }
                        is WalletState.Error -> {
                            ErrorView(message = state.message, onRetry = viewModel::disconnect)
                        }
                        else -> { /* Disconnected/Connecting handled above */ }
                    }
                }
            }
        }

        val bottomNavBarHeightDp = with(LocalDensity.current) { bottomNavBarHeightPx.toDp() }
        SnackbarHost(
            hostState = snackbarHostState,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(bottom = bottomNavBarHeightDp),
        )
    }
}

// ── Login Screen ────────────────────────────────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LoginScreen(
    cachedAccounts: List<org.siros.sdk.wallet.CachedAccount>,
    backendUrl: String,
    tenantId: String,
    engineUrl: String,
    useWmpProtocol: Boolean,
    wmpEngineMode: org.siros.sdk.wallet.WmpEngineMode,
    wmpSendUrl: String,
    wmpSseUrl: String,
    // The registered backends to manage before signing in (switching
    // materializes a profile into the connection fields).
    backends: List<org.siros.sdk.sample.BackendProfile> = emptyList(),
    currentBackendId: String? = null,
    onSwitchBackend: (String) -> Unit = {},
    onSaveBackend: (org.siros.sdk.sample.BackendProfile) -> Unit = {},
    onDeleteBackend: (String) -> Unit = {},
    preferLocalReaderTrustEvaluation: Boolean = false,
    readerTrustRootCertificatePem: String = "",
    engineLocalEnabled: Boolean = true,
    engineRemoteEnabled: Boolean = true,
    engineTenantTokens: Boolean = true,
    showPreLoginSettings: Boolean,
    isLoading: Boolean,
    snackbarHostState: SnackbarHostState,
    onLogin: () -> Unit,
    onLoginAccount: (org.siros.sdk.wallet.CachedAccount) -> Unit,
    onForgetAccount: (String) -> Unit,
    onRegister: (String) -> Unit,
    onVerify: () -> Unit,
    onUpdateBackendUrl: (String) -> Unit,
    onUpdateTenantId: (String) -> Unit,
    onUpdateEngineUrl: (String) -> Unit,
    onUpdateUseWmpProtocol: (Boolean) -> Unit,
    onUpdateWmpEngineMode: (org.siros.sdk.wallet.WmpEngineMode, String, String) -> Unit,
    onUpdatePreferLocalReaderTrustEvaluation: (Boolean) -> Unit = {},
    onUpdateReaderTrustRootCertificatePem: (String) -> Unit = {},
    onUpdateEngineLocalEnabled: (Boolean) -> Unit = {},
    onUpdateEngineRemoteEnabled: (Boolean) -> Unit = {},
    onUpdateEngineTenantTokens: (Boolean) -> Unit = {},
) {
    var showRegister by remember { mutableStateOf(false) }
    var showOtherLogin by remember { mutableStateOf(false) }
    var registerName by remember { mutableStateOf("") }
    var showBackendInfo by remember { mutableStateOf(false) }
    var showSettingsSheet by remember { mutableStateOf(false) }

    if (showSettingsSheet) {
        PreLoginSettingsSheet(
            backendUrl = backendUrl,
            tenantId = tenantId,
            engineUrl = engineUrl,
            useWmpProtocol = useWmpProtocol,
            wmpEngineMode = wmpEngineMode,
            wmpSendUrl = wmpSendUrl,
            wmpSseUrl = wmpSseUrl,
            backends = backends,
            currentBackendId = currentBackendId,
            onSwitchBackend = onSwitchBackend,
            onSaveBackend = onSaveBackend,
            onDeleteBackend = onDeleteBackend,
            preferLocalReaderTrustEvaluation = preferLocalReaderTrustEvaluation,
            readerTrustRootCertificatePem = readerTrustRootCertificatePem,
            engineLocalEnabled = engineLocalEnabled,
            engineRemoteEnabled = engineRemoteEnabled,
            engineTenantTokens = engineTenantTokens,
            onUpdateBackendUrl = onUpdateBackendUrl,
            onUpdateTenantId = onUpdateTenantId,
            onUpdateEngineUrl = onUpdateEngineUrl,
            onUpdateUseWmpProtocol = onUpdateUseWmpProtocol,
            onUpdateWmpEngineMode = onUpdateWmpEngineMode,
            onUpdatePreferLocalReaderTrustEvaluation = onUpdatePreferLocalReaderTrustEvaluation,
            onUpdateReaderTrustRootCertificatePem = onUpdateReaderTrustRootCertificatePem,
            onUpdateEngineLocalEnabled = onUpdateEngineLocalEnabled,
            onUpdateEngineRemoteEnabled = onUpdateEngineRemoteEnabled,
            onUpdateEngineTenantTokens = onUpdateEngineTenantTokens,
            onDismiss = { showSettingsSheet = false },
        )
    }

    StatusBarIcons(
        dark = false,
        restoreTo = true,
        barColor = SirosDesign.mobileBrand,
        restoreBarColor = MaterialTheme.colorScheme.background,
    )
    Scaffold(
        containerColor = SirosDesign.mobileBrand,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            WalletHeader(
                displayName = null,
                displayNameOverride = null,
                onBrand = true,
                onAccount = { if (showPreLoginSettings) showSettingsSheet = true },
                onSettings = if (showPreLoginSettings) ({ showSettingsSheet = true }) else null,
            )
        },
    ) { padding ->
        Box(modifier = Modifier.fillMaxSize().padding(padding)) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 32.dp, vertical = 16.dp)
                    .padding(bottom = 56.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
            Spacer(modifier = Modifier.height(24.dp))
            Text(
                text = "Hello",
                style = MaterialTheme.typography.headlineLarge,
                fontWeight = FontWeight.Bold,
                color = Color.White,
            )
            Spacer(modifier = Modifier.height(8.dp))
            // Info icon showing backend URL
            Row(
                modifier = Modifier.clickable { showBackendInfo = !showBackendInfo },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.Info, contentDescription = "Backend info", modifier = Modifier.size(14.dp),
                    tint = Color.White)
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    if (showBackendInfo) backendUrl else stringResource(R.string.login_tagline),
                    style = MaterialTheme.typography.bodySmall,
                    color = Color.White,
                )
            }
            Spacer(modifier = Modifier.height(20.dp))

            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = Color.White),
                elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
            ) {
                CompositionLocalProvider(LocalContentColor provides Color(0xFF172033)) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    when {
                        // Mode C: Registration
                        showRegister -> {
                            Text(stringResource(R.string.login_register_button),
                                style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            OutlinedTextField(
                                value = registerName,
                                onValueChange = { if (it.toByteArray().size <= 64) registerName = it },
                                label = { Text("Display name") },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                                enabled = !isLoading,
                                shape = RoundedCornerShape(12.dp),
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedTextColor = LocalContentColor.current,
                                    unfocusedTextColor = LocalContentColor.current,
                                    disabledTextColor = LocalContentColor.current,
                                    focusedLabelColor = LocalContentColor.current,
                                    unfocusedLabelColor = LocalContentColor.current,
                                    disabledLabelColor = LocalContentColor.current,
                                    cursorColor = LocalContentColor.current,
                                    focusedSupportingTextColor = LocalContentColor.current,
                                    unfocusedSupportingTextColor = LocalContentColor.current,
                                    disabledSupportingTextColor = LocalContentColor.current,
                                ),
                                supportingText = { Text("${registerName.toByteArray().size}/64") },
                            )
                            Button(
                                onClick = { onRegister(registerName) },
                                modifier = Modifier.fillMaxWidth().height(48.dp),
                                enabled = !isLoading && registerName.isNotBlank(),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                if (isLoading) {
                                    CircularProgressIndicator(modifier = Modifier.size(20.dp),
                                        color = MaterialTheme.colorScheme.onPrimary, strokeWidth = 2.dp)
                                    Spacer(modifier = Modifier.width(8.dp))
                                }
                                Text("Sign up with passkey")
                            }
                            TextButton(onClick = { showRegister = false }) {
                                Text("Already have an account? Login")
                            }
                        }

                        // Mode A: Cached accounts (returning users)
                        cachedAccounts.isNotEmpty() && !showOtherLogin -> {
                            Text("Welcome back",
                                style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            cachedAccounts.forEach { account ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Button(
                                        onClick = { onLoginAccount(account) },
                                        modifier = Modifier.weight(1f).height(48.dp),
                                        enabled = !isLoading,
                                        shape = RoundedCornerShape(12.dp),
                                    ) {
                                        if (isLoading) {
                                            CircularProgressIndicator(modifier = Modifier.size(20.dp),
                                                color = MaterialTheme.colorScheme.onPrimary, strokeWidth = 2.dp)
                                            Spacer(modifier = Modifier.width(8.dp))
                                        }
                                        Text(account.displayName, maxLines = 1)
                                    }
                                    Spacer(modifier = Modifier.width(8.dp))
                                    IconButton(onClick = { onForgetAccount(account.accountId) }) {
                                        Icon(Icons.Default.Close, contentDescription = "Forget account")
                                    }
                                }
                            }
                            TextButton(onClick = { showOtherLogin = true }) {
                                Text("Use other account")
                            }
                        }

                        // Mode B: Generic passkey login
                        else -> {
                            Button(
                                onClick = onLogin,
                                modifier = Modifier.fillMaxWidth().height(48.dp),
                                enabled = !isLoading,
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                if (isLoading) {
                                    CircularProgressIndicator(modifier = Modifier.size(20.dp),
                                        color = MaterialTheme.colorScheme.onPrimary, strokeWidth = 2.dp)
                                    Spacer(modifier = Modifier.width(8.dp))
                                }
                                Text(stringResource(R.string.login_button))
                            }
                            TextButton(onClick = { showRegister = true }) {
                                Text("New here? Sign up")
                            }
                            if (cachedAccounts.isNotEmpty()) {
                                TextButton(onClick = { showOtherLogin = false }) {
                                    Text("Back to saved accounts")
                                }
                            }
                        }
                    }
                }
                }
            }
            Spacer(modifier = Modifier.height(12.dp))
            OutlinedButton(
                onClick = onVerify,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                enabled = !isLoading,
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = Color.White,
                    contentColor = SirosDesign.mobileBrand,
                ),
            ) {
                Text("Verify nearby mdoc (no account required)")
            }
        } // Column
            Text(
                text = "Powered by SIROS Foundation",
                style = MaterialTheme.typography.bodySmall,
                color = Color.White,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 16.dp),
            )
        } // Box
    } // Scaffold padding
} // LoginScreen

// ── Pre-Login Settings Bottom Sheet ────────────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PreLoginSettingsSheet(
    backendUrl: String,
    tenantId: String,
    engineUrl: String,
    useWmpProtocol: Boolean,
    wmpEngineMode: org.siros.sdk.wallet.WmpEngineMode,
    wmpSendUrl: String,
    wmpSseUrl: String,
    // The registered backends to manage before signing in (switch
    // materializes the profile into the fields below; with no wallet yet,
    // it only sets the target).
    backends: List<org.siros.sdk.sample.BackendProfile> = emptyList(),
    currentBackendId: String? = null,
    onSwitchBackend: (String) -> Unit = {},
    onSaveBackend: (org.siros.sdk.sample.BackendProfile) -> Unit = {},
    onDeleteBackend: (String) -> Unit = {},
    preferLocalReaderTrustEvaluation: Boolean = false,
    readerTrustRootCertificatePem: String = "",
    engineLocalEnabled: Boolean = true,
    engineRemoteEnabled: Boolean = true,
    engineTenantTokens: Boolean = true,
    onUpdateBackendUrl: (String) -> Unit,
    onUpdateTenantId: (String) -> Unit,
    onUpdateEngineUrl: (String) -> Unit,
    onUpdateUseWmpProtocol: (Boolean) -> Unit,
    onUpdateWmpEngineMode: (org.siros.sdk.wallet.WmpEngineMode, String, String) -> Unit,
    onUpdatePreferLocalReaderTrustEvaluation: (Boolean) -> Unit = {},
    onUpdateReaderTrustRootCertificatePem: (String) -> Unit = {},
    onUpdateEngineLocalEnabled: (Boolean) -> Unit = {},
    onUpdateEngineRemoteEnabled: (Boolean) -> Unit = {},
    onUpdateEngineTenantTokens: (Boolean) -> Unit = {},
    onDismiss: () -> Unit,
) {
    var editBackendUrl by remember(backendUrl) { mutableStateOf(backendUrl) }
    var editTenantId by remember(tenantId) { mutableStateOf(tenantId) }
    var editEngineUrl by remember(engineUrl) { mutableStateOf(engineUrl) }
    // The WMP engine mode and the remote endpoints - edited locally, one
    // update carrying the triple (the mode change re-persists the pair).
    var editWmpEngineMode by remember { mutableStateOf(wmpEngineMode) }
    var editWmpSendUrl by remember { mutableStateOf(wmpSendUrl) }
    var editWmpSseUrl by remember { mutableStateOf(wmpSseUrl) }
    fun pushWmpEngineSettings() = onUpdateWmpEngineMode(editWmpEngineMode, editWmpSendUrl, editWmpSseUrl)
    // One URL per line for editing - joined/split at the boundary with
    // TextField state directly.
    var editReaderTrustRootCertificatePem by remember { mutableStateOf(readerTrustRootCertificatePem) }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp)
                .padding(bottom = 32.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(
                "Connection Settings",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                "Configure before registering. Changes take effect on next connection.",
                style = MaterialTheme.typography.bodySmall,
                color = SirosDesign.secondaryText,
            )

            // Full backend management before registration: add, edit,
            // delete and switch profiles. Switching materializes the choice
            // without a logout confirmation because no session exists yet.
            BackendRegistryCard(
                backends = backends,
                currentBackendId = currentBackendId,
                onSaveBackend = onSaveBackend,
                onDeleteBackend = onDeleteBackend,
                onSwitchBackend = onSwitchBackend,
                confirmSwitch = false,
            )

            OutlinedTextField(
                value = editBackendUrl,
                onValueChange = { editBackendUrl = it; onUpdateBackendUrl(it) },
                label = { Text("Backend URL") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = editTenantId,
                onValueChange = { editTenantId = it; onUpdateTenantId(it) },
                label = { Text("Tenant ID") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            OutlinedTextField(
                value = editEngineUrl,
                onValueChange = { editEngineUrl = it; onUpdateEngineUrl(it) },
                label = { Text("Engine URL (blank = derived from the backend)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            // Transport protocol toggle
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("WMP Protocol", style = MaterialTheme.typography.bodyLarge)
                    Text(
                        if (useWmpProtocol) "JSON-RPC 2.0 (WMP)" else "Legacy engine protocol",
                        style = MaterialTheme.typography.bodySmall,
                        color = SirosDesign.secondaryText,
                    )
                }
                Switch(
                    checked = useWmpProtocol,
                    onCheckedChange = onUpdateUseWmpProtocol,
                )
            }

            // Which engine the WMP protocol connects to, and its endpoints -
            // selected BEFORE login/registration (the sheet's own rule):
            // the Go engine's WebSocket (the historic default), the Rust
            // engine remote over HTTP+SSE, or the Rust engine in-process
            // (the AAR - the app's own ports answer its asks).
            if (useWmpProtocol) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Text("WMP Engine", style = MaterialTheme.typography.bodyLarge)
                    for (mode in org.siros.sdk.wallet.WmpEngineMode.entries) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .selectable(
                                    selected = mode == editWmpEngineMode,
                                    onClick = {
                                        editWmpEngineMode = mode
                                        pushWmpEngineSettings()
                                    },
                                    role = Role.RadioButton,
                                ),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = mode == editWmpEngineMode,
                                onClick = {
                                    editWmpEngineMode = mode
                                    pushWmpEngineSettings()
                                },
                            )
                            Text(
                                when (mode) {
                                    org.siros.sdk.wallet.WmpEngineMode.LEGACY_WS -> "Go engine (WebSocket)"
                                    org.siros.sdk.wallet.WmpEngineMode.HTTP_SSE -> "Rust engine (remote, HTTP+SSE)"
                                    org.siros.sdk.wallet.WmpEngineMode.LOCAL -> "Rust engine (in-process, AAR)"
                                },
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    }
                }
                if (editWmpEngineMode == org.siros.sdk.wallet.WmpEngineMode.HTTP_SSE) {
                    OutlinedTextField(
                        value = editWmpSendUrl,
                        onValueChange = {
                            editWmpSendUrl = it
                            pushWmpEngineSettings()
                        },
                        label = { Text("WMP send URL (POST /wmp; blank = derived from the backend)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = editWmpSseUrl,
                        onValueChange = {
                            editWmpSseUrl = it
                            pushWmpEngineSettings()
                        },
                        label = { Text("WMP SSE URL (GET /wmp/events; blank = derived from the backend)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                    )
                    Text(
                        "Blank fields derive from the engine base (the Engine URL, else the backend's well-known discovery, else the backend itself): <base>/wmp and <base>/wmp/events. A dev stack with WMP_ENGINE=yes serves these at " +
                            "http://<host>:8780/wmp and /wmp/events.",
                        style = MaterialTheme.typography.bodySmall,
                        color = SirosDesign.secondaryText,
                    )
                }

                // The prioritized engine providers: each connected in order
                // (retries each) until one answers - the connected session is
                // pinned to it. An empty enabled set keeps the single-mode
                // shape above (the mode picker).
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Local engine first", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            "The AAR's engine core on this device; trust via the backend PDP.",
                            style = MaterialTheme.typography.bodySmall,
                            color = SirosDesign.secondaryText,
                        )
                    }
                    Switch(
                        checked = engineLocalEnabled,
                        onCheckedChange = onUpdateEngineLocalEnabled,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Remote engine (failover)", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            "The HTTP+SSE binding; needs the URLs above.",
                            style = MaterialTheme.typography.bodySmall,
                            color = SirosDesign.secondaryText,
                        )
                    }
                    Switch(
                        checked = engineRemoteEnabled,
                        onCheckedChange = onUpdateEngineRemoteEnabled,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Tenant engine tokens", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            "The remote bearer kind: the AS's pseudonymous tenant token " +
                                "(ENGINE_PRINCIPAL_MODE=tenant, the deployed shape) or your " +
                                "own backend token (a user-mode engine).",
                            style = MaterialTheme.typography.bodySmall,
                            color = SirosDesign.secondaryText,
                        )
                    }
                    Switch(
                        checked = engineTenantTokens,
                        onCheckedChange = onUpdateEngineTenantTokens,
                    )
                }
            }

            // RICAL reader-trust local fallback (Geneva 2026 interop event) -
            // off by default: the remote go-trust `mdocrical` AuthZEN call
            // is preferred since only it honors RICAL's temporary/dynamic
            // trust roots. See WalletConfig.preferLocalReaderTrustEvaluation.
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Evaluate reader trust locally", style = MaterialTheme.typography.bodyLarge)
                    Text(
                        "Skip the remote RICAL trust check and validate proximity readers " +
                            "only against the root certificate below.",
                        style = MaterialTheme.typography.bodySmall,
                        color = SirosDesign.secondaryText,
                    )
                }
                Switch(
                    checked = preferLocalReaderTrustEvaluation,
                    onCheckedChange = onUpdatePreferLocalReaderTrustEvaluation,
                )
            }
            OutlinedTextField(
                value = editReaderTrustRootCertificatePem,
                onValueChange = { text ->
                    editReaderTrustRootCertificatePem = text
                    onUpdateReaderTrustRootCertificatePem(text)
                },
                label = { Text("RICAL root certificate (PEM)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = false,
            )
        }
    }
}

// ── Credentials Tab ─────────────────────────────────────────────────

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CredentialsTab(
    state: WalletState.Ready,
    presentationHistory: List<org.siros.sdk.credentials.PresentationRecord>,
    onCredentialClick: (org.siros.sdk.credentials.StoredCredential) -> Unit,
    onRenewCredential: (org.siros.sdk.credentials.StoredCredential) -> Unit,
    onDeleteCredential: (org.siros.sdk.credentials.StoredCredential) -> Unit,
    onAddCredential: () -> Unit,
    modifier: Modifier = Modifier,
    availableKeyIds: Set<String> = emptySet(),
    /** The "Needs attention" filter, held by the caller so Home's banner can open this screen on it. */
    needsAttentionOnly: Boolean = false,
    onNeedsAttentionOnlyChange: (Boolean) -> Unit = {},
    /** False until [availableKeyIds] has been read - see [needsAttention]'s `countExhausted`. */
    keyInventoryKnown: Boolean = true,
    /** Whether a presented copy can be presented again - see [needsAttention]'s `copiesReusable`. */
    copiesReusable: Boolean = false,
    /**
     * The wallet's consumption policy - the usage counts (the "remaining
     * copies" ribbon) honour it exactly as eligibility does: under
     * [org.siros.sdk.credentials.CredentialConsumptionPolicy.NEVER_CONSUME]
     * nothing consumes, so the count stays whole however often it was
     * presented (the accredify report: the PID badge read 0 after every
     * presentation while the gate kept presenting it).
     */
    consumptionPolicy: org.siros.sdk.credentials.CredentialConsumptionPolicy =
        org.siros.sdk.credentials.CredentialConsumptionPolicy.CONSUME_ALL,
    /** The time "needs attention" is judged at; the caller advances it as credentials expire. */
    nowMillis: Long = System.currentTimeMillis(),
    /**
     * Why a credential cannot currently be used, by credential id - the SDK's
     * run of DIIP's Validity and Revocation Algorithm (see
     * `WalletViewModel.credentialStatuses`). Credentials absent from the map
     * are usable.
     */
    credentialStatuses: Map<Long, org.siros.sdk.credentials.interop.CredentialStatus> = emptyMap(),
) {
    // One entry per batch (see StoredCredential.batchId) instead of one per
    // issued copy - mirrors wallet-frontend's fetchVcData grouping so a
    // 5-copy batch issuance shows as a single card with a remaining-copies
    // ribbon, not five swipeable duplicates.
    val grouped = remember(state.credentials, presentationHistory, availableKeyIds, consumptionPolicy) {
        org.siros.sdk.credentials.CredentialUtils.groupForDisplay(state.credentials, presentationHistory, availableKeyIds, consumptionPolicy)
    }

    var pendingDeleteFor by remember { mutableStateOf<org.siros.sdk.credentials.StoredCredential?>(null) }

    // The credential lifted out of the deck (see CredentialStack) - held
    // here rather than in the deck so that it outlives leaving the screen:
    // a card lifted before tapping into a credential's detail is still
    // lifted on returning.
    var liftedBatchId by rememberSaveable { mutableStateOf<Long?>(null) }

    pendingDeleteFor?.let { credential ->
        AlertDialog(
            onDismissRequest = { pendingDeleteFor = null },
            title = { Text(stringResource(R.string.credential_detail_delete_confirm_title)) },
            text = {
                Text(stringResource(
                    R.string.credential_detail_delete_confirm_message,
                    credential.metadata?.name ?: credential.format,
                ))
            },
            confirmButton = {
                TextButton(onClick = {
                    pendingDeleteFor = null
                    onDeleteCredential(credential)
                }) {
                    Text(
                        stringResource(R.string.credential_detail_delete_confirm),
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteFor = null }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }

    var query by rememberSaveable { mutableStateOf("") }
    val shown = remember(grouped, credentialStatuses, needsAttentionOnly, keyInventoryKnown, query, nowMillis, copiesReusable) {
        grouped.filter {
            (!needsAttentionOnly || it.needsAttention(credentialStatuses, keyInventoryKnown, nowMillis, copiesReusable)) &&
                it.credential.matchesSearch(query)
        }
    }

    androidx.compose.foundation.layout.BoxWithConstraints(modifier = modifier.fillMaxSize()) {
        // Where the screen is too short for the controls and a usable deck
        // (a phone in landscape), the page scrolls and the deck gets the
        // height of the viewport; otherwise the deck fills what is left.
        val viewportHeight = maxHeight
        val compact = isCompactHeight(viewportHeight.value)
        Column(
            modifier = Modifier
                .fillMaxSize()
                .then(if (compact) Modifier.verticalScroll(rememberScrollState()) else Modifier)
                .padding(horizontal = ScreenMargin)
                .padding(top = 12.dp),
        ) {
            ScreenTitle(stringResource(R.string.manage_title))
            Spacer(modifier = Modifier.height(12.dp))
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth().testTag(MANAGE_SEARCH_TAG),
                placeholder = {
                    Text(stringResource(R.string.manage_search), color = SirosDesign.secondaryText)
                },
                singleLine = true,
                shape = RoundedCornerShape(4.dp),
                colors = androidx.compose.material3.OutlinedTextFieldDefaults.colors(
                    unfocusedContainerColor = SirosDesign.altSurface,
                    focusedContainerColor = SirosDesign.altSurface,
                    unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                ),
            )
            Spacer(modifier = Modifier.height(16.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterPill(
                    label = stringResource(R.string.manage_filter_all, grouped.size),
                    selected = !needsAttentionOnly,
                    onClick = { onNeedsAttentionOnlyChange(false) },
                    modifier = Modifier.testTag(MANAGE_FILTER_ALL_TAG),
                )
                FilterPill(
                    label = stringResource(R.string.manage_filter_attention),
                    selected = needsAttentionOnly,
                    onClick = { onNeedsAttentionOnlyChange(true) },
                    modifier = Modifier.testTag(MANAGE_FILTER_ATTENTION_TAG),
                )
            }
            Spacer(modifier = Modifier.height(16.dp))

            when {
                grouped.isEmpty() -> EmptyCredentialsCard(onClick = onAddCredential)
                shown.isEmpty() -> Text(
                    text = stringResource(
                        if (needsAttentionOnly && query.isBlank()) R.string.manage_none_need_attention else R.string.manage_no_match,
                    ),
                    style = MaterialTheme.typography.bodyLarge,
                    color = SirosDesign.secondaryText,
                    modifier = Modifier.padding(vertical = 24.dp),
                )
                // A partially-overlapping, interactive deck: CredentialStack
                // owns its own scrolling and its own pile order; the lift is
                // held here so it outlives the deck (a card lifted before
                // entering a detail is still lifted on coming back).
                else -> CredentialStack(
                    entries = shown,
                    onCredentialClick = onCredentialClick,
                    onLiftCredential = { liftedBatchId = it.batchId },
                    onRenewCredential = onRenewCredential,
                    onDeleteCredential = { pendingDeleteFor = it },
                    modifier = if (compact) {
                        Modifier.fillMaxWidth().height(viewportHeight).testTag(MANAGE_DECK_TAG)
                    } else {
                        Modifier.fillMaxSize().testTag(MANAGE_DECK_TAG)
                    },
                    credentialStatuses = credentialStatuses,
                    liftedBatchId = liftedBatchId,
                    onLiftedBatchIdChange = { liftedBatchId = it },
                    copiesReusable = copiesReusable,
                )
            }
        }
        androidx.compose.material3.FloatingActionButton(
            onClick = onAddCredential,
            modifier = Modifier.align(Alignment.BottomEnd).padding(end = ScreenMargin, bottom = 16.dp).size(64.dp),
            shape = CircleShape,
            containerColor = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
        ) {
            Icon(Icons.Filled.Add, contentDescription = stringResource(R.string.add_credential_title), modifier = Modifier.size(32.dp))
        }
    }
}

/**
 * The current time, re-read when the app resumes and each time one of
 * [expiries] (JWT `exp`, epoch seconds) passes - so what is judged by it,
 * such as "needs attention", changes when a credential expires on screen.
 */
@Composable
internal fun rememberNowAtExpiries(expiries: List<Long?>): Long {
    var now by remember { mutableStateOf(System.currentTimeMillis()) }
    androidx.lifecycle.compose.LifecycleResumeEffect(Unit) {
        now = System.currentTimeMillis()
        onPauseOrDispose { }
    }
    LaunchedEffect(now, expiries) {
        // `now` only picks which expiry is next; the wait is measured from the
        // clock at the moment the effect (re)starts, so a change to `expiries`
        // mid-wait still wakes at the expiry itself.
        val deadline = now + (millisUntilNextExpiry(expiries, now) ?: return@LaunchedEffect)
        kotlinx.coroutines.delay((deadline - System.currentTimeMillis()).coerceAtLeast(0))
        now = System.currentTimeMillis()
    }
    return now
}

/** How long after [nowMillis] the next of [expiries] (epoch seconds) passes; null when none lies ahead. */
internal fun millisUntilNextExpiry(expiries: List<Long?>, nowMillis: Long): Long? =
    expiries.filterNotNull().map { it * 1000L }.filter { it >= nowMillis }.minOrNull()?.let { it - nowMillis + 1 }

/**
 * Whether a Manage credentials viewport of [heightDp] is too short to hold
 * the title, search field and filters (about 230dp) and still leave the deck
 * the height of one card.
 */
internal fun isCompactHeight(heightDp: Float): Boolean = heightDp < 480f

const val MANAGE_DECK_TAG = "manage_deck"
const val MANAGE_SEARCH_TAG = "manage_search"
const val MANAGE_FILTER_ALL_TAG = "manage_filter_all"
const val MANAGE_FILTER_ATTENTION_TAG = "manage_filter_attention"

/** One of the two filter pills over the credential list; the selected one is filled. */
@Composable
private fun FilterPill(label: String, selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    Text(
        text = label,
        style = MaterialTheme.typography.bodyLarge,
        fontWeight = FontWeight.Medium,
        // Brand blue, not the design's paler #7C96BF: white text on that fill
        // has a 3:1 contrast, below the 4.5:1 body text needs.
        color = if (selected) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onBackground,
        modifier = modifier
            .clip(CircleShape)
            .then(if (selected) Modifier.background(MaterialTheme.colorScheme.primaryContainer) else Modifier)
            .selectable(selected = selected, role = androidx.compose.ui.semantics.Role.Tab, onClick = onClick)
            .padding(horizontal = 18.dp, vertical = 8.dp),
    )
}

@Composable
fun EmptyCredentialsCard(onClick: () -> Unit) {
    Card(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = SirosDesign.altSurface),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(
                imageVector = Icons.Filled.Add,
                contentDescription = null,
                modifier = Modifier.size(48.dp),
                tint = MaterialTheme.colorScheme.primary,
            )
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = stringResource(R.string.credentials_empty_title),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Medium,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = stringResource(R.string.credentials_empty_subtitle),
                style = MaterialTheme.typography.bodyMedium,
                color = SirosDesign.secondaryText,
                textAlign = TextAlign.Center,
            )
        }
    }
}

// ── Settings Tab ────────────────────────────────────────────────────

/** Localized display label for a [org.siros.sdk.credentials.CredentialConsumptionPolicy] value. */
private fun credentialConsumptionPolicyLabelRes(policy: org.siros.sdk.credentials.CredentialConsumptionPolicy): Int =
    when (policy) {
        org.siros.sdk.credentials.CredentialConsumptionPolicy.CONSUME_ALL -> R.string.credential_consumption_consume_all
        org.siros.sdk.credentials.CredentialConsumptionPolicy.CONSUME_NON_ZKP -> R.string.credential_consumption_consume_non_zkp
        org.siros.sdk.credentials.CredentialConsumptionPolicy.NEVER_CONSUME -> R.string.credential_consumption_never_consume
    }

@Composable
fun SettingsTab(
    state: WalletState.Ready,
    backendUrl: String,
    tenantId: String,
    useWmpProtocol: Boolean,
    // The live WMP sessions (the groups' connection plumbing - General's
    // WMP sessions block reads them; the groups screen keeps the identity).
    wmpEndpoints: List<org.siros.sdk.wallet.WmpEndpointInfo> = emptyList(),
    // The backend registry (multi-backend add/switch; see BackendProfile).
    // Android-only by design - the Swift sample app keeps a single backend
    // (iOS registers redirect schemes statically in the Info.plist).
    backends: List<org.siros.sdk.sample.BackendProfile> = emptyList(),
    currentBackendId: String? = null,
    onSaveBackend: (org.siros.sdk.sample.BackendProfile) -> Unit = {},
    onDeleteBackend: (String) -> Unit = {},
    onSwitchBackend: (String) -> Unit = {},
    /**
     * The DIIP release this wallet's wire behaviour follows. A build-time
     * choice (`WalletConfig.diipProfile`), so it is shown, not offered.
     */
    diipProfile: org.siros.sdk.credentials.interop.DiipProfile =
        org.siros.sdk.credentials.interop.DiipProfile.LATEST,
    presentationCount: Int,
    onDisconnect: () -> Unit,
    deletingAccount: Boolean = false,
    onDeleteAccount: (confirmation: String) -> Unit,
    onShowHistory: () -> Unit,
    onShowWscdSettings: () -> Unit,
    onShowIso18045Editor: () -> Unit = {},
    onShowDevices: () -> Unit = {},
    // The login-cached accounts ("Other Accounts" in the Passkeys section).
    cachedAccounts: List<org.siros.sdk.wallet.CachedAccount> = emptyList(),
    onForgetAccount: ((String) -> Unit)? = null,
    passkeys: List<org.siros.sdk.wallet.CachedPasskey> = emptyList(),
    onRenamePasskey: ((String, String) -> Unit)? = null,
    addingPasskey: Boolean = false,
    onAddPasskey: ((String) -> Unit)? = null,
    onUpdateUseWmpProtocol: ((Boolean) -> Unit)? = null,
    showPhotoIdOnboarding: Boolean = false,
    onUpdateShowPhotoIdOnboarding: ((Boolean) -> Unit)? = null,
    credentialConsumptionPolicy: org.siros.sdk.credentials.CredentialConsumptionPolicy =
        org.siros.sdk.credentials.CredentialConsumptionPolicy.NEVER_CONSUME,
    onUpdateCredentialConsumptionPolicy: ((org.siros.sdk.credentials.CredentialConsumptionPolicy) -> Unit)? = null,
    // The Diagnostics bundle (SettingsSections.kt): the diagnostic toggles
    // + the journal cap, moved out of the Account card 2026-11-16.
    diagnosticsSettings: DiagnosticsSettings = DiagnosticsSettings(),
    wiaKeyPolicySettings: WiaKeyPolicySettings = WiaKeyPolicySettings(),
    // The Profiles bundle (2026-11-16 review): TS12 transaction data - the
    // presentation-behavior profiles, their own sub-menu.
    transactionDataEnabled: Boolean = false,
    onUpdateTransactionDataEnabled: ((Boolean) -> Unit)? = null,
    onShowTransactionLog: (() -> Unit)? = null,
    // RICAL reader-trust local fallback - see PreLoginSettingsSheet's identical
    // controls for why this exists. Duplicated here (not moved) because
    // PreLoginSettingsSheet also configures backendUrl/tenantId, which must
    // stay reachable before a session exists; reader trust is just as useful
    // to flip mid-session (e.g. right before a proximity test), where the
    // pre-login sheet is no longer reachable at all.
    preferLocalReaderTrustEvaluation: Boolean = false,
    onUpdatePreferLocalReaderTrustEvaluation: ((Boolean) -> Unit)? = null,
    readerTrustRootCertificatePem: String = "",
    onUpdateReaderTrustRootCertificatePem: ((String) -> Unit)? = null,
    // The 2026-11-16 restructure: the full Security & Trust, Connection
    // Tuning and Credential Types sections (SettingsSections.kt). The
    // deprecated RICAL boolean above stays honored (buildWalletConfig
    // reconciles) but the mode dropdowns are the real setting now.
    trustSettings: TrustSettings = TrustSettings(),
    connectionSettings: ConnectionSettings = ConnectionSettings(),
    connectionEditor: ConnectionEditorSettings = ConnectionEditorSettings(),
    credentialExtrasSettings: CredentialExtrasSettings = CredentialExtrasSettings(),
    walletPolicy: org.siros.sdk.wallet.WalletPolicyOptions = org.siros.sdk.wallet.WalletPolicyOptions(),
    onUpdateWalletPolicy: ((org.siros.sdk.wallet.WalletPolicyOptions) -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    // ONE scroll container per screen (2026-11-16): the outer Column does
    // NOT scroll - the menu is short, and each sub-screen below carries its
    // own verticalScroll. A nesting of the two crashed Settings on entry
    // ("vertically scrollable component was measured with an infinity
    // maximum height").
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
    ) {
        var section by rememberSaveable { mutableStateOf<SettingsSection?>(null) }
        if (section == null) {
            SettingsMenu(
                onSelect = { section = it },
                onDisconnect = onDisconnect,
            )
        } else {
            val selected = section!!
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 0.dp, vertical = 0.dp),
            ) {
                Text(
                    text = selected.title(),
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold,
                )
                TextButton(onClick = { section = null }) { Text("← All settings") }
                Spacer(modifier = Modifier.height(12.dp))

                when (selected) {
                    SettingsSection.GENERAL -> {
                        SettingsGeneral(
                            state = state, backendUrl = backendUrl, tenantId = tenantId,
                            useWmpProtocol = useWmpProtocol, diipProfile = diipProfile,
                            wmpEndpoints = wmpEndpoints,
                        )
                        Spacer(modifier = Modifier.height(16.dp))
                        // Passkeys + other cached accounts: General owns
                        // them (2026-11-16 review) - account-level facts,
                        // not their own section.
                        SettingsPasskeysSection(
                            passkeys = passkeys,
                            onRenamePasskey = onRenamePasskey,
                            addingPasskey = addingPasskey,
                            onAddPasskey = onAddPasskey,
                            cachedAccounts = cachedAccounts,
                            onForgetAccount = onForgetAccount,
                        )
                    }
                    SettingsSection.BACKENDS -> {
                        BackendRegistryCard(
                            backends = backends,
                            currentBackendId = currentBackendId,
                            onSaveBackend = onSaveBackend,
                            onDeleteBackend = onDeleteBackend,
                            onSwitchBackend = onSwitchBackend,
                        )
                        Spacer(modifier = Modifier.height(16.dp))
                        ConnectionTuningSection(settings = connectionSettings)
                        // The connection editor, post-login (the tester's
                        // 2026-12-04 finding): the pre-login sheet's fields,
                        // opened here so a signed-in wallet can repoint its
                        // engine without signing out first. A dismiss that
                        // changed a connection-bearing field disconnects —
                        // the next sign-in runs against the edit.
                        var showConnectionEditor by rememberSaveable { mutableStateOf(false) }
                        var openedConnection by remember(connectionEditor) {
                            mutableStateOf(connectionEditor)
                        }
                        SettingsLinkCard(
                            title = "Connection settings",
                            description = "Backend, tenant, engine, protocol — signs you out to apply",
                            button = "Edit",
                            onButton = {
                                openedConnection = connectionEditor
                                showConnectionEditor = true
                            },
                        )
                        if (showConnectionEditor) {
                            PreLoginSettingsSheet(
                                backendUrl = connectionEditor.backendUrl,
                                tenantId = connectionEditor.tenantId,
                                engineUrl = connectionEditor.engineUrl,
                                useWmpProtocol = connectionEditor.useWmpProtocol,
                                wmpEngineMode = connectionEditor.wmpEngineMode,
                                wmpSendUrl = connectionEditor.wmpSendUrl,
                                wmpSseUrl = connectionEditor.wmpSseUrl,
                                engineLocalEnabled = connectionEditor.engineLocalEnabled,
                                engineRemoteEnabled = connectionEditor.engineRemoteEnabled,
                                engineTenantTokens = connectionEditor.engineTenantTokens,
                                onUpdateBackendUrl = connectionEditor.onUpdateBackendUrl,
                                onUpdateTenantId = connectionEditor.onUpdateTenantId,
                                onUpdateEngineUrl = connectionEditor.onUpdateEngineUrl,
                                onUpdateUseWmpProtocol = connectionEditor.onUpdateUseWmpProtocol,
                                onUpdateWmpEngineMode = connectionEditor.onUpdateWmpEngineMode,
                                onUpdateEngineLocalEnabled = connectionEditor.onUpdateEngineLocalEnabled,
                                onUpdateEngineRemoteEnabled = connectionEditor.onUpdateEngineRemoteEnabled,
                                onUpdateEngineTenantTokens = connectionEditor.onUpdateEngineTenantTokens,
                                onDismiss = {
                                    showConnectionEditor = false
                                    if (connectionEditor.connectionDiffersFrom(openedConnection)) {
                                        connectionEditor.onConnectionChanged()
                                    }
                                },
                            )
                        }
                    }
                    SettingsSection.TRUST -> {
                        TrustSection(settings = trustSettings)
                        Spacer(modifier = Modifier.height(16.dp))
                        // The WIA instance key's policy (siros-wscd-manager #183):
                        // the key-storage choice's own knobs belong with them.
                        WiaKeyPolicySection(settings = wiaKeyPolicySettings)
                        Spacer(modifier = Modifier.height(16.dp))
                        // Security Keys folded into Security & Trust
                        // (2026-11-16 review): the key-storage choices are
                        // part of the trust surface. The WSCD screen and the
                        // ISO 18045 demo editor stay full screens (their
                        // entry points land here).
                        SettingsLinkCard(
                            title = "Security Keys (WSCD)",
                            description = "Which secure key storage backs each credential: the plugin tabs (transport, lifecycle, stored keys), the F.18 default mapping, and the ISO 18045 assurance-scheme demo editor.",
                            button = "WSCD Settings",
                            secondaryButton = "ISO 18045 assurance scheme",
                            onButton = onShowWscdSettings,
                            onSecondaryButton = onShowIso18045Editor,
                        )
                    }
                    SettingsSection.CREDENTIALS -> CredentialConsumptionSection(
                        credentialConsumptionPolicy = credentialConsumptionPolicy,
                        onUpdateCredentialConsumptionPolicy = onUpdateCredentialConsumptionPolicy,
                    )
                    SettingsSection.PROFILES -> ProfileSection(
                        transactionDataEnabled = transactionDataEnabled,
                        onTransactionDataEnabled = onUpdateTransactionDataEnabled ?: {},
                        onShowTransactionLog = onShowTransactionLog,
                    )
                    SettingsSection.REQUEST_POLICY ->
                        RequestPolicyCard(policy = walletPolicy, onChange = onUpdateWalletPolicy)
                    SettingsSection.ZKP -> {
                        // The BBS blind-credential vct list: which credentials
                        // the (frozen) BBS issuance path may commit to.
                        BbsCredentialTypesCard(
                            types = credentialExtrasSettings.bbsCredentialTypes,
                            onTypes = credentialExtrasSettings.onBbsCredentialTypes,
                        )
                    }
                    SettingsSection.DEVICES -> SettingsLinkCard(
                        title = "Devices",
                        description = "This account's wallet instances: the wallets signed in to this account.",
                        button = "Manage devices",
                        onButton = onShowDevices,
                    )
                    SettingsSection.DIAGNOSTICS -> DiagnosticsSection(settings = diagnosticsSettings)
                    SettingsSection.DANGER -> SettingsDangerSection(
                        deletingAccount = deletingAccount,
                        onDeleteAccount = onDeleteAccount,
                    )
                }
                Spacer(modifier = Modifier.height(32.dp))
            }
        }
    }
}

/**
 * The settings sections (2026-11-16): a menu of sub-menus, per the
 * approved structure - "everything is a sub-menu", General first (the
 * old Account card's facts, Appearance folded in), each other section
 * its own destination.
 */
enum class SettingsSection(val label: String) {
    GENERAL("General"),
    BACKENDS("Backends"),
    TRUST("Security & Trust"),
    CREDENTIALS("Credentials"),
    REQUEST_POLICY("Request Policy"),
    ZKP("ZKP & Proofs"),
    PROFILES("Profiles"),
    DEVICES("Devices"),
    DIAGNOSTICS("Diagnostics"),
    DANGER("Danger Zone"),
}

@Composable
private fun SettingsSection.title() = stringResourceless(label)

/**
 * The section's display title (the enum's label - the same string, this
 * stub keeps title() simple above).
 */
@Composable
private fun stringResourceless(text: String): String = text

/**
 * The menu: one row per section, then the terminal actions (history,
 * logout, delete). Kept here (not a section) because they are actions,
 * not settings groups.
 */
@Composable
private fun SettingsMenu(
    onSelect: (SettingsSection) -> Unit,
    onDisconnect: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
    ) {
        Text(
            text = stringResource(R.string.settings_title),
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(modifier = Modifier.height(24.dp))

        SettingsSection.entries.forEach { section ->
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
            ) {
                Column(modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onSelect(section) }
                    .padding(20.dp),
                ) {
                    Text(
                        text = section.label,
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.Medium,
                    )
                    Text(
                        text = section.description(),
                        style = MaterialTheme.typography.bodySmall,
                        color = SirosDesign.secondaryText,
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Logout
        OutlinedButton(
            onClick = onDisconnect,
            modifier = Modifier.fillMaxWidth().height(48.dp),
            shape = RoundedCornerShape(12.dp),
        ) {
            Text(stringResource(R.string.settings_logout))
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}

@Composable
private fun SettingsSection.description(): String = when (this) {
    SettingsSection.GENERAL -> "This account, this app: facts, appearance, passkeys, other accounts."
    SettingsSection.BACKENDS -> "Every known backend, the current one, and the connection tuning."
    SettingsSection.TRUST -> "Reader (RICAL) and issuer (VICAL) trust; the key storages (WSCD) and the WIA key policy."
    SettingsSection.CREDENTIALS -> "Consumption policy, BBS types, TS12 transaction data."
    SettingsSection.REQUEST_POLICY -> "Non-disclosure, expected origins, signed requests."
    SettingsSection.ZKP -> "BBS blind credentials."
    SettingsSection.PROFILES -> "TS12 transaction data; the presentation-behavior profiles."
    SettingsSection.DEVICES -> "This account's wallet instances."
    SettingsSection.DIAGNOSTICS -> "Diagnostic messages, profiling, the error journal's cap."
    SettingsSection.DANGER -> "Irreversible: delete this account on the backend and wipe this device."
}

/**
 * The old Account card's facts, retitled General (the 2026-11-16
 * structure: first section, Appearance folded in - General owns the
 * app-level facts and the appearance mode).
 */
@Composable
private fun SettingsGeneral(
    state: WalletState.Ready,
    backendUrl: String,
    tenantId: String,
    useWmpProtocol: Boolean,
    diipProfile: org.siros.sdk.credentials.interop.DiipProfile,
    wmpEndpoints: List<org.siros.sdk.wallet.WmpEndpointInfo> = emptyList(),
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(20.dp)) {
            Text(
                text = "General",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = SirosDesign.secondaryText,
            )
            Spacer(modifier = Modifier.height(12.dp))
            SettingsRow(stringResource(R.string.settings_signed_in_as), state.displayName ?: state.userId)
            SettingsRow(stringResource(R.string.settings_backend_url), backendUrl)
            SettingsRow(stringResource(R.string.settings_tenant_id), tenantId)
            SettingsRow(stringResource(R.string.settings_credentials_stored), state.credentials.size.toString())
            SettingsRow(stringResource(R.string.settings_app_version), BuildConfig.VERSION_NAME)
            SettingsRow("Transport", if (useWmpProtocol) "WMP (JSON-RPC 2.0)" else "Legacy")
            SettingsRow(
                stringResource(R.string.settings_interop_profiles),
                "HAIP \u00b7 DIIP ${diipProfile.version.uppercase()}",
            )
        }
    }
    Spacer(modifier = Modifier.height(16.dp))

    // The WMP sessions (the groups' connection plumbing - its home since
    // the group cards dropped the ⓘ): every live backend this wallet
    // holds a session on, its session id, its group, its endpoints. The
    // GROUPS screen keeps the identity (the name, the state, the
    // capabilities); General keeps the facts.
    if (wmpEndpoints.isNotEmpty()) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
        ) {
            Column(modifier = Modifier.fillMaxWidth().padding(20.dp)) {
                Text(
                    text = "WMP sessions",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = SirosDesign.secondaryText,
                )
                Spacer(modifier = Modifier.height(8.dp))
                wmpEndpoints.forEach { ep ->
                    val title = ep.groupName ?: ep.groupId ?: ep.sessionId ?: return@forEach
                    SettingsRow(title, ep.state)
                    ep.sessionId?.let { SettingsRow("    session", it) }
                    ep.groupId?.let { if (it != ep.sessionId) SettingsRow("    group", it) }
                    ep.providerUrl?.let { SettingsRow("    provider", it) }
                    SettingsRow("    send", ep.sendUrl)
                    ep.sseUrl?.let { SettingsRow("    events", it) }
                    Spacer(modifier = Modifier.height(6.dp))
                }
            }
        }
        Spacer(modifier = Modifier.height(16.dp))
    }

    // Appearance folded into General: follow the device, or always light,
    // or always dark.
    AppearanceSetting()
}

/**
 * The credential consumption policy radio card (moved into the
 * Credentials section, 2026-11-16).
 */
@Composable
private fun CredentialConsumptionSection(
    credentialConsumptionPolicy: org.siros.sdk.credentials.CredentialConsumptionPolicy,
    onUpdateCredentialConsumptionPolicy: ((org.siros.sdk.credentials.CredentialConsumptionPolicy) -> Unit)?,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(20.dp)) {
            Text(
                stringResource(R.string.settings_credential_consumption_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = SirosDesign.secondaryText,
            )
            Text(
                stringResource(R.string.settings_credential_consumption_description),
                style = MaterialTheme.typography.bodySmall,
                color = SirosDesign.secondaryText,
            )
            Spacer(modifier = Modifier.height(12.dp))
            Column(Modifier.selectableGroup()) {
                for (policy in org.siros.sdk.credentials.CredentialConsumptionPolicy.entries) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .selectable(
                                selected = policy == credentialConsumptionPolicy,
                                onClick = { onUpdateCredentialConsumptionPolicy?.invoke(policy) },
                                role = Role.RadioButton,
                                enabled = onUpdateCredentialConsumptionPolicy != null,
                            )
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(
                            selected = policy == credentialConsumptionPolicy,
                            onClick = { onUpdateCredentialConsumptionPolicy?.invoke(policy) },
                            enabled = onUpdateCredentialConsumptionPolicy != null,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(stringResource(credentialConsumptionPolicyLabelRes(policy)), style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }
    }
}

/**
 * A section that is a link out to a full screen (the WSCD settings, the
 * Devices manager): title, description, one or two entry buttons.
 */
@Composable
private fun SettingsLinkCard(
    title: String,
    description: String,
    button: String,
    onButton: () -> Unit,
    secondaryButton: String? = null,
    onSecondaryButton: (() -> Unit)? = null,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(20.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, color = SirosDesign.secondaryText)
            Text(description, style = MaterialTheme.typography.bodySmall, color = SirosDesign.secondaryText)
            Spacer(modifier = Modifier.height(12.dp))
            OutlinedButton(
                onClick = onButton,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(12.dp),
            ) { Text(button) }
            if (secondaryButton != null && onSecondaryButton != null) {
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onSecondaryButton,
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) { Text(secondaryButton) }
            }
        }
    }
}

/**
 * The Passkeys section: this account's passkeys (rename/add) and the other
 * cached accounts (forget). Moved into its own sub-menu 2026-11-16.
 */
@Composable
private fun SettingsPasskeysSection(
    passkeys: List<org.siros.sdk.wallet.CachedPasskey>,
    onRenamePasskey: ((String, String) -> Unit)?,
    addingPasskey: Boolean,
    onAddPasskey: ((String) -> Unit)?,
    cachedAccounts: List<org.siros.sdk.wallet.CachedAccount>,
    onForgetAccount: ((String) -> Unit)?,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(20.dp)) {
            Text("Passkeys", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, color = SirosDesign.secondaryText)
            Spacer(modifier = Modifier.height(8.dp))
            if (passkeys.isEmpty()) {
                Text("No passkeys registered", style = MaterialTheme.typography.bodySmall, color = SirosDesign.secondaryText)
            } else {
                passkeys.forEach { passkey ->
                    var editing by remember { mutableStateOf(false) }
                    var nickname by remember { mutableStateOf(passkey.nickname) }
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        if (editing) {
                            OutlinedTextField(
                                value = nickname,
                                onValueChange = { nickname = it },
                                modifier = Modifier.weight(1f),
                                singleLine = true,
                                shape = RoundedCornerShape(8.dp),
                            )
                            IconButton(onClick = {
                                onRenamePasskey?.invoke(passkey.credentialId, nickname)
                                editing = false
                            }) {
                                Icon(Icons.Default.Check, contentDescription = "Save", modifier = Modifier.size(18.dp))
                            }
                            IconButton(onClick = { editing = false; nickname = passkey.nickname }) {
                                Icon(Icons.Default.Close, contentDescription = "Cancel", modifier = Modifier.size(18.dp))
                            }
                        } else {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    passkey.nickname.ifEmpty { "Passkey ${passkey.credentialId.take(8)}..." },
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                                Text(
                                    "ID: ${passkey.credentialId.take(16)}...",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = SirosDesign.secondaryText,
                                )
                            }
                            IconButton(onClick = { editing = true }) {
                                Icon(Icons.Default.Edit, contentDescription = "Rename")
                            }
                        }
                    }
                }
            }
            if (onAddPasskey != null) {
                var showAdd by remember { mutableStateOf(false) }
                var newNickname by remember { mutableStateOf("") }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { newNickname = ""; showAdd = true },
                    enabled = !addingPasskey,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                ) { Text(stringResource(R.string.add_passkey_button)) }
                if (showAdd) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = newNickname,
                            onValueChange = { newNickname = it },
                            label = { Text(stringResource(R.string.add_passkey_nickname)) },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(8.dp),
                        )
                        TextButton(
                            onClick = { onAddPasskey(newNickname); showAdd = false },
                            enabled = newNickname.isNotBlank() && !addingPasskey,
                        ) { Text(stringResource(R.string.add_passkey_confirm)) }
                    }
                }
            }
        }
    }
    Spacer(modifier = Modifier.height(16.dp))
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(20.dp)) {
            Text("Other Accounts", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, color = SirosDesign.secondaryText)
            Spacer(modifier = Modifier.height(8.dp))
            if (cachedAccounts.isEmpty()) {
                Text("No other cached accounts", style = MaterialTheme.typography.bodySmall, color = SirosDesign.secondaryText)
            } else {
                cachedAccounts.forEach { account ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(account.displayName.ifEmpty { account.accountId }, style = MaterialTheme.typography.bodyMedium)
                        }
                        TextButton(onClick = { onForgetAccount?.invoke(account.accountId) }) {
                            Text("Forget")
                        }
                    }
                }
            }
        }
    }
}

/**
 * The Danger Zone (2026-11-16 review): the destructive actions, separated
 * from everything else so they are never adjacent to a setting a user
 * touches routinely. Delete account today - the one irreversible action
 * the settings tree holds.
 */
@Composable
private fun SettingsDangerSection(
    deletingAccount: Boolean,
    onDeleteAccount: (String) -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(modifier = Modifier.fillMaxWidth().padding(20.dp)) {
            Text(
                "Danger Zone",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.error,
            )
            Text(
                stringResource(R.string.delete_account_message),
                style = MaterialTheme.typography.bodySmall,
                color = SirosDesign.secondaryText,
            )
            Spacer(modifier = Modifier.height(12.dp))
            var showDeleteConfirm by remember { mutableStateOf(false) }
            var typedConfirmation by remember { mutableStateOf("") }
            OutlinedButton(
                onClick = { typedConfirmation = ""; showDeleteConfirm = true },
                enabled = !deletingAccount,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
            ) {
                Text(stringResource(R.string.delete_account_button))
            }
            if (showDeleteConfirm) {
                androidx.compose.material3.AlertDialog(
                    onDismissRequest = { showDeleteConfirm = false },
                    title = { Text(stringResource(R.string.delete_account_title)) },
                    text = {
                        Column {
                            Text(stringResource(R.string.delete_account_message))
                            Spacer(modifier = Modifier.height(12.dp))
                            androidx.compose.material3.OutlinedTextField(
                                value = typedConfirmation,
                                onValueChange = { typedConfirmation = it },
                                singleLine = true,
                                label = { Text("DELETE") },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    },
                    confirmButton = {
                        TextButton(
                            enabled = typedConfirmation == "DELETE",
                            onClick = {
                                showDeleteConfirm = false
                                onDeleteAccount(typedConfirmation)
                            },
                        ) {
                            Text(stringResource(R.string.delete_account_confirm), color = MaterialTheme.colorScheme.error)
                        }
                    },
                    dismissButton = {
                        TextButton(onClick = { showDeleteConfirm = false }) {
                            Text(stringResource(R.string.delete_account_cancel))
                        }
                    },
                )
            }
        }
    }
}

@Composable
private fun SettingsRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = SirosDesign.secondaryText,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
            color = MaterialTheme.colorScheme.primary,
        )
    }
}

// ── Flow Starting View ──────────────────────────────────────────────

/**
 * Transitional feedback step shown the instant a QR-triggered flow is handed
 * off to the wallet/engine, before the engine has reported back with the
 * first real [WalletState.FlowActive] progress step (or an error).
 *
 * Without this, closing the QR scanner leaves the user staring at whatever
 * screen was behind it with no indication anything is happening - long
 * enough against a slow issuer/verifier that a user may conclude the scan
 * didn't register and re-scan. This view has no progress fraction of its own
 * (there's no flow yet to report progress on) - it exists purely to bridge
 * that silent gap.
 */
@Composable
fun FlowStartingView(
    flowType: String?,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        SirosSpinner(progress = null)
        Spacer(modifier = Modifier.height(24.dp))
        Text(
            text = when (flowType) {
                "issuance" -> stringResource(R.string.flow_starting_issuance)
                // Issue #77: the invitation join is its OWN lane — a session
                // bootstrap, not a verification. The generic "verifier" copy
                // was wrong and alarming (found on-device: the invite scan
                // read "Contacting verifier…").
                "invitation" -> stringResource(R.string.flow_starting_invitation)
                else -> stringResource(R.string.flow_starting_presentation)
            },
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Medium,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = when (flowType) {
                "invitation" -> stringResource(R.string.flow_starting_invitation_subtitle)
                else -> stringResource(R.string.flow_starting_subtitle)
            },
            style = MaterialTheme.typography.bodyMedium,
            color = SirosDesign.secondaryText,
            textAlign = TextAlign.Center,
        )
        Spacer(modifier = Modifier.height(32.dp))
        OutlinedButton(
            onClick = onCancel,
            shape = RoundedCornerShape(12.dp),
        ) {
            Text(stringResource(R.string.flow_cancel))
        }
    }
}

// ── Flow Active View ────────────────────────────────────────────────

@Composable
fun FlowActiveView(
    state: WalletState.FlowActive,
    onCancel: () -> Unit,
    showDiagnosticMessages: Boolean = true,
    modifier: Modifier = Modifier,
) {
    val stepProgress = flowStepProgress(state.flowType, state.status)

    // The visual must never sit frozen for the full duration of a
    // long-running step (most notably native ZK proof generation, which can
    // take real wall-clock time with zero intermediate progress signal from
    // the underlying Rust/Longfellow library) - so the displayed value is
    // decoupled from raw step-completion events via FlowProgressAnimator,
    // which eases the display value forward on its own ticker between real
    // events and snaps to the genuine value the instant one arrives. A fresh
    // animator per flowId keeps state from leaking across flows.
    val progressAnimator = remember(state.flowId) { FlowProgressAnimator() }
    val displayProgress by progressAnimator.displayProgress.collectAsState()
    LaunchedEffect(state.flowId) { progressAnimator.run() }
    LaunchedEffect(stepProgress) { progressAnimator.onRealProgress(stepProgress) }

    Column(
        modifier = modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        SirosSpinner(progress = if (stepProgress != null) displayProgress else null)
        Spacer(modifier = Modifier.height(24.dp))
        Text(
            text = when (state.flowType) {
                "issuance" -> stringResource(R.string.flow_issuing)
                "presentation" -> stringResource(R.string.flow_presenting)
                else -> stringResource(R.string.flow_processing)
            },
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Medium,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = stringResource(flowStepLabelRes(state.status)),
            style = MaterialTheme.typography.bodyMedium,
            color = SirosDesign.secondaryText,
        )
        if (showDiagnosticMessages) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = stringResource(R.string.flow_diagnostic_label, state.status),
                style = MaterialTheme.typography.bodySmall,
                color = SirosDesign.secondaryText.copy(alpha = 0.7f),
            )
        }
        Spacer(modifier = Modifier.height(32.dp))
        OutlinedButton(
            onClick = onCancel,
            shape = RoundedCornerShape(12.dp),
        ) {
            Text(stringResource(R.string.flow_cancel))
        }
    }
}

// ── Error View ──────────────────────────────────────────────────────

@Composable
fun ErrorView(message: String, onRetry: () -> Unit, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.error_title),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Medium,
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error,
            textAlign = TextAlign.Center,
        )
        Spacer(modifier = Modifier.height(24.dp))
        Button(onClick = onRetry, shape = RoundedCornerShape(12.dp)) {
            Text(stringResource(R.string.error_retry))
        }
    }
}

/**
 * The WMP consent ask: who is asking and the claims the verifier will receive. The
 * demo's own minimal wording - the SDK builds no consent text for this ask.
 */
@Composable
private fun ConsentAskDialog(
    ask: WalletViewModel.PendingWmpConsentAsk,
    onAgree: () -> Unit,
    onDecline: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDecline,
        title = { Text("Share with ${ask.verifierName}?") },
        text = {
            Column {
                if (ask.requestedClaims.isEmpty()) {
                    Text("This verifier asks for no claim values.")
                } else {
                    Text("The verifier will receive:")
                    ask.requestedClaims.forEach { claim ->
                        Text("• $claim", style = MaterialTheme.typography.bodySmall)
                    }
                }
                ask.verifierId?.let {
                    Text(
                        text = it,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onAgree) { Text("Share") }
        },
        dismissButton = {
            TextButton(onClick = onDecline) { Text("Cancel") }
        },
    )
}
