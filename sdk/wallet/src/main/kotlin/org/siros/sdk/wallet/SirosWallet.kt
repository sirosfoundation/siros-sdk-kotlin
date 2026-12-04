// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import android.app.Activity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.putJsonObject
import com.nimbusds.jose.JWSVerifier
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.Ed25519Verifier
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.OctetKeyPair
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.SignedJWT
import org.siros.sdk.auth.AuthSession
import org.siros.sdk.auth.AuthServerClient
import org.siros.sdk.auth.AuthTokens
import org.siros.sdk.auth.BackendApiClient
import org.siros.sdk.auth.AuthProvider
import org.siros.sdk.auth.CredentialManagerAuthProvider
import org.siros.sdk.auth.LocalAuthProvider
import org.siros.sdk.auth.PrfOutput
import org.siros.sdk.auth.DELETE_ACCOUNT_CONFIRMATION
import org.siros.sdk.auth.AddPasskeyBegin
import org.siros.sdk.auth.AddPasskeyOutcome
import org.siros.sdk.auth.DeleteAccountBegin
import org.siros.sdk.auth.DeleteAccountOutcome
import org.siros.sdk.auth.ERROR_CREDENTIAL_NOT_OWNED
import org.siros.sdk.auth.ERROR_KEY_ATTESTATION_INVALID
import org.siros.sdk.auth.ERROR_KEY_ATTESTATION_NOT_QUALIFYING
import org.siros.sdk.auth.keyAttestationNotQualifyingReason
import org.siros.sdk.auth.ERROR_KEY_ATTESTATION_TYPE_UNSUPPORTED
import org.siros.sdk.auth.ERROR_KEY_ATTESTATION_UNAVAILABLE
import org.siros.sdk.auth.StepUpAuthenticator
import org.siros.sdk.auth.WalletInstance
import org.siros.sdk.auth.WalletLifecycleRefusal
import org.siros.sdk.auth.apiErrorCode
import org.siros.sdk.auth.apiRefusalMessage
import org.siros.sdk.auth.apiRefusalScope
import org.siros.sdk.auth.WebAuthnAuthClient
import org.siros.sdk.auth.WscdAutoEnrollHint
import org.siros.sdk.credentials.AuthException
import org.siros.sdk.credentials.Integrity
import org.siros.sdk.credentials.IssuerEntitlement
import org.siros.sdk.credentials.BackendApiException
import org.siros.sdk.credentials.KeystoreException
import org.siros.sdk.credentials.UnsupportedSchemaVersionException
import org.siros.sdk.credentials.NetworkException
import org.siros.sdk.credentials.SirosException
import org.siros.sdk.credentials.TransactionDataError
import org.siros.sdk.credentials.WalletException
import org.siros.sdk.credentials.CredentialStore
import org.siros.sdk.credentials.InMemoryCredentialStore
import org.siros.sdk.credentials.StoredCredential
import org.siros.sdk.credentials.CredentialOffer
import org.siros.sdk.credentials.CredentialMetadata
import org.siros.sdk.credentials.CredentialMatcher
import org.siros.sdk.credentials.PresentationRecord
import org.siros.sdk.credentials.IssuerEntry
import org.siros.sdk.credentials.IssuerMetadata
import org.siros.sdk.credentials.CredentialConfiguration
import org.siros.sdk.credentials.CredentialConsumptionPolicy
import org.siros.sdk.credentials.CredentialUtils
import org.siros.sdk.credentials.docTypes
import org.siros.sdk.credentials.Vctm
import org.siros.sdk.credentials.ZkCircuitClient
import org.siros.sdk.credentials.interop.AuthorizationDetail
import org.siros.sdk.credentials.interop.AuthorizationDetails
import org.siros.sdk.credentials.interop.CredentialStatus
import org.siros.sdk.credentials.interop.HolderBinding
import org.siros.sdk.credentials.interop.InteropProfile
import org.siros.sdk.credentials.interop.CredentialStatusEvaluator
import org.siros.sdk.credentials.interop.DidMethod
import org.siros.sdk.credentials.interop.DidRelationship
import org.siros.sdk.credentials.interop.DidResolver
import org.siros.sdk.credentials.interop.DiipProfile
import org.siros.sdk.credentials.interop.TokenStatusListClient
import org.siros.sdk.credentials.COSE_ALG_ES256
import org.siros.sdk.credentials.CredentialFormat
import org.siros.sdk.credentials.CredentialTypeRef
import org.siros.sdk.credentials.ZkProofSystemRegistry
import org.siros.sdk.credentials.VerifierIdentity
import com.upokecenter.cbor.CBORObject
import org.siros.sdk.credentials.mdoc.MdocCbor
import org.siros.sdk.keystore.mdoc.MdocCose
import org.siros.sdk.credentials.VctmFetcher
import org.siros.sdk.credentials.MddlSchema
import org.siros.sdk.credentials.MddlSchemaFetcher
import org.siros.sdk.keystore.BbsHolderStateVault
import org.siros.sdk.keystore.CredentialRefreshTokenEntry
import org.siros.sdk.keystore.DCAPIResponseEncryption
import org.siros.sdk.keystore.EncryptedContainer
import org.siros.sdk.keystore.JweKeystore
import org.siros.sdk.keystore.KeypairInfo
import org.siros.sdk.keystore.KeystoreManager
import org.siros.sdk.keystore.LongfellowZkProofSystem
import org.siros.sdk.keystore.MdocDeviceResponseBuilder
import org.siros.sdk.keystore.ZkMdocPresentation
import org.siros.sdk.keystore.WscdKeystoreAdapter
import org.siros.sdk.keystore.WscdManager
import org.siros.sdk.wallet.dcapi.DCAPIRequest
import org.siros.sdk.wallet.dcapi.PickerIconCache
import org.siros.sdk.wallet.dcapi.SirosCredentialRegistry
import org.siros.sdk.wallet.dcapi.DCAPIRequestParser
import org.siros.sdk.wallet.dcapi.DCAPIRequestRules
import org.siros.sdk.wallet.dcapi.ExpectedOriginsMode
import org.siros.sdk.transport.CredentialNotifier
import org.siros.sdk.transport.DeliveredResponseMetadata
import org.siros.sdk.transport.engine.FlowCompleteMessage
import org.siros.sdk.transport.engine.CredentialMatch
import org.siros.sdk.transport.engine.CredentialNotificationEvent
import org.siros.sdk.transport.engine.CredentialResult
import org.siros.sdk.transport.engine.FlowError
import org.siros.sdk.transport.engine.ProofObject
import org.siros.sdk.transport.engine.SignRequestMessage
import org.siros.sdk.transport.engine.WalletEngineSession
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import timber.log.Timber
import java.security.SecureRandom
import java.util.Base64

/**
 * Main entry point for the SIROS Wallet SDK.
 *
 * Provides a single, self-contained API for wallet apps:
 *
 * ```kotlin
 * val wallet = SirosWallet.create(activity, WalletConfig("https://wallet.sirosid.dev"))
 * wallet.login()               // WebAuthn + PRF + keystore + engine — all automatic
 * wallet.state.collect { ... }  // observe state to drive UI
 * ```
 *
 * The SDK handles WebAuthn authentication with PRF extension, HKDF key
 * derivation, JWE keystore unlock, encrypted private-data sync with the
 * backend, and the engine WebSocket session for issuance/presentation flows.
 *
 * The only things the host app is responsible for are:
 * 1. Providing an [Activity] context (for the passkey system UI).
 * 2. Observing [state] and rendering the appropriate screens.
 * 3. Implementing [WalletEventListener] for credential-selection UX.
 */

/**
 * Context saved from an `authorization_required` progress message, needed to resume
 * an OID4VCI flow after the OAuth browser redirects back to the app.
 *
 * The WebSocket session that started the flow very often will not survive the
 * redirect step - Android backgrounds/throttles the app while the external browser
 * (or Custom Tab) is in the foreground, and the engine session dies with it (see
 * [SirosWallet.completeAuthorization]). [offerJson] is the exact `credential_offer`
 * object the backend already parsed, round-tripped verbatim so resume never needs
 * to re-fetch a possibly single-use `credential_offer_uri`.
 */
/** The WMP paths' connection refusal — one message, three call sites (SonarCloud S1192). */
private const val NOT_CONNECTED_TO_AN_ENGINE = "The wallet is not connected to an engine"

private data class PendingAuthorization(
    val offerJson: String?,
    val redirectUri: String,
    val codeVerifier: String?,
    val state: String,
    /**
     * The backend's signed `authorization_context` (go-wallet-backend's stateless-resume
     * transaction JWT, handed over with the authorization URL). The stateless resume
     * REQUIRES it - `resumeWithAuthCode` re-derives nothing from the rediscovered
     * metadata but trusts the context's stashed endpoints/PKCE policy - so it rides the
     * stash from the authorization redirect to the resume exactly like the code
     * verifier does. Null on backends predating it (they don't send it and don't
     * want it).
     */
    val authorizationContext: String? = null,
    /**
     * The issuance attempt ([SirosWallet]'s start epoch) this authorization belongs to, when it was saved. A callback that arrives
     * after a cancel or a newer issuance is for a SUPERSEDED attempt and must not resume anything (nor borrow the newer one's context).
     */
    val issuanceEpoch: Int = -1,
)

/** Facade methods that need a live backend session throw this when there is none. */
private const val NOT_LOGGED_IN = "Not logged in"

/**
 * The engine's error code for a presentation this wallet cannot satisfy
 * (go-wallet-backend `ErrCodeNoMatchingCredential`). Its `details` carry
 * `requested_types` (what the verifier asked for) and `no_match_reason` (what
 * this wallet reported).
 */
private const val ERROR_NO_MATCHING_CREDENTIAL = "NO_MATCHING_CREDENTIAL"

/**
 * A randomly-generated uint32-range identifier, matching wallet-frontend's
 * `WalletStateUtils.getRandomUint32()` exactly (CSPRNG, full 1..2^32-1 range,
 * 0 remapped to 1) - used for both [StoredCredential.id] (`credentialId`) and
 * [org.siros.sdk.credentials.PresentationRecord.id] (`presentationId`), so
 * either client can read the other's privatedata-spec container.
 */
// A single, reused instance - constructing a fresh SecureRandom() per call is
// a well-known anti-pattern (wasteful, and on some platforms rapid
// back-to-back instantiation can yield correlated or even duplicate output,
// which is exactly what previously caused two ids in the same batch-issuance
// loop to collide and silently overwrite each other in the credential store's
// id-keyed map).
private val idRandom = SecureRandom()

private fun randomUint32Id(): Long {
    val bytes = ByteArray(4)
    idRandom.nextBytes(bytes)
    val value = ((bytes[0].toLong() and 0xFF) shl 24) or
        ((bytes[1].toLong() and 0xFF) shl 16) or
        ((bytes[2].toLong() and 0xFF) shl 8) or
        (bytes[3].toLong() and 0xFF)
    return if (value == 0L) 1L else value
}

class SirosWallet private constructor(
    private val activity: Activity,
    private val config: WalletConfig,
) {
    /**
     * The wallet's group message store (issue #77): the inbox, the outbox,
     * the poll cursors — CLIENT-SIDE ONLY (never the backend: the relay is
     * the Delivery Service, wmp-mls.md §5; its own queueing may back onto
     * Valkey or similar, that's the gateway's business). The app supplies
     * its persistence through the config (`wmpMessageStore`); the default
     * (null) runs the in-memory store.
     */
    private val wmpMessageStore: WmpMessageStore =
        config.wmpMessageStore ?: InMemoryWmpMessageStore()
    // The DC API request rules, copied out of [config] once. Nullable only so a
    // wallet built without running initializers (tests) falls back to the defaults.
    private val dcApiExpectedOriginsMode: ExpectedOriginsMode? = config.dcApiExpectedOrigins
    private val dcApiRequiresSignedRequest: ((kotlinx.serialization.json.JsonObject?) -> Boolean)? =
        config.dcApiRequiresSignedRequest

    // circuit_zk matching support; null (also for a wallet built without initializers)
    // means the feature is off and a circuit_zk query matches nothing.
    private val verifierIdRegistry: VerifierIdRegistry? = VerifierIdRegistry(config.circuitZkVerifierIdTypes, config.circuitZkVerifierIdSources)

    init {
        // The guard is shared by every enforcement point, which are stateless utilities. This wallet
        // registers its own policy; another wallet's looser one cannot weaken it (the guard applies the union).
        org.siros.sdk.credentials.CredentialDisclosureGuard.register(this, config.nonDisclosurePolicy)
    }
    // The real catalog prover unless the host set one; built on first use because it needs the circuit
    // client, which is declared further down. Never the fake: that is an explicit opt-in through the config.
    private val defaultCircuitZkProverHolder = lazy {
        org.siros.sdk.keystore.CatalogCircuitZkProver.standard(
            zkCircuitClient,
            zkPresentation,
            config.circuitZkNativeProver ?: org.siros.sdk.keystore.UniffiNymAuthNativeProver(),
            profiles = config.circuitZkProfiles,
            predicates = config.circuitZkPredicateFunctions,
        )
    }
    private val circuitZkProver: org.siros.sdk.keystore.CircuitZkProver? = config.circuitZkProver

    /** The handlers for the active prover, without forcing the default prover to initialize for a custom one. */
    private fun circuitZkHandlerList(): List<org.siros.sdk.keystore.CircuitZkFunctionHandler> {
        if (circuitZkProver == null) return defaultCircuitZkProverHolder.value.handlers
        val result = org.siros.sdk.keystore.PredicateFunctionHandler.handlersFor(config.circuitZkPredicateFunctions) +
            config.circuitZkProfiles.flatMap { it.handlers }
        require(result.map { it.functionId }.toSet().size == result.size) {
            "circuit_zk function id is claimed by two profiles"
        }
        return result
    }

    /** Drops every resident ZK prover: the mdoc proof systems' and the default circuit_zk prover's circuit. */
    private fun releaseAllZkProvers() {
        zkPresentation.releaseProvers()
        if (defaultCircuitZkProverHolder.isInitialized()) defaultCircuitZkProverHolder.value.releaseProvers()
    }
    private val circuitZkSupport: org.siros.sdk.credentials.CircuitZkSupport? =
        if (config.circuitZk && config.circuitZkCircuits != null) {
            org.siros.sdk.credentials.CircuitZkSupport(
                // The shared matcher's planner unless the app brings its own.
                config.circuitZkPlanner ?: org.siros.sdk.credentials.SharedCircuitZkPlanner(),
                config.circuitZkValidator ?: defaultCircuitZkValidator(config.circuitZkCircuits, config.circuitZkPredicateFunctions),
                config.circuitZkCircuits,
            )
        } else {
            null
        }

    /**
     * The document types served through `circuit_zk` (empty while it is off).
     * Pass to `SirosCredentialRegistry.refresh` as `claimlessDoctypes`: those
     * credentials are registered with no claims.
     */
    val circuitZkDocTypes: Set<String>
        get() = circuitZkSupport?.circuits?.docTypes().orEmpty()

    /**
     * The circuits of a catalog [manifest] as the default `circuit_zk` prover can serve them: pass the result as
     * [WalletConfig.circuitZkCircuits]. Legacy Longfellow and Vega-mc entries are offered for the proposed
     * claim-disclosure function only; any entry no adapter claims, and that declares no functions or
     * capabilities, is offered for nothing.
     */
    fun circuitZkCircuitsOf(manifest: org.siros.sdk.credentials.ZkManifest): List<org.siros.sdk.credentials.CircuitZkCircuit> =
        defaultCircuitZkProverHolder.value.circuitsOf(manifest)

    /**
     * The circuits served through `circuit_zk` (empty while it is off). Pass to
     * `SirosCredentialRegistry.refresh` as `circuitZkCircuits`, so the OS
     * picker offers `circuit_zk` rows and honours the verifier's circuit lists.
     */
    val circuitZkCircuits: List<org.siros.sdk.credentials.CircuitZkCircuit>
        get() = try {
            circuitZkSupport?.circuits?.circuits().orEmpty()
        } catch (e: Exception) {
            // A failing catalog registers no circuits: nothing is offered.
            emptyList()
        }

    // ── Public API ──────────────────────────────────────────────────

    /**
     * Whether this wallet handles OpenID4VP `transaction_data` requests (EC
     * TS12 payment SCA). Initially [WalletConfig.transactionDataEnabled]
     * (`false`). Thread-safe, readable and writable at any time.
     *
     * A change applies to flows started after it: what a flow declared to the
     * orchestrator when it started is fixed for that flow. On the WMP
     * transport capabilities are offered per **session**, so a change takes
     * effect only once a new session is created (the next [connect]); on the
     * legacy engine transport it is read at each presentation start.
     *
     * Setting this to `true` is not enough on its own: see
     * [isTransactionDataEffectivelyEnabled].
     */
    @Volatile
    var transactionDataEnabled: Boolean = config.transactionDataEnabled

    /**
     * Shows `transaction_data` requests to the user. `null` (the default)
     * means the wallet cannot show a transaction and so behaves as if
     * [transactionDataEnabled] were `false`. Thread-safe.
     */
    @Volatile
    var transactionConsentHandler: TransactionConsentHandler? = null

    /**
     * Asks the user to consent to a `circuit_zk` presentation (what the verifier will receive), once per
     * request and before anything is signed or proved. A sibling of [transactionConsentHandler], not
     * coupled to [transactionDataEnabled]. `null` (the default) means the wallet cannot ask, so it refuses
     * every `circuit_zk` request ([org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.CONSENT_UNAVAILABLE]). A DC
     * API request can bring its own handler, which takes precedence (see [handleDCAPIRequest]). Thread-safe.
     */
    @Volatile
    var presentationConsentHandler: PresentationConsentHandler? = null

    /** How long the user has to answer a presentation consent; `null` is the default of two minutes. For tests. */
    @Volatile
    internal var presentationConsentTimeoutMillis: Long? = null

    /**
     * Whether `transaction_data` handling is in force: [transactionDataEnabled]
     * **and** a [transactionConsentHandler] is registered. Only then does the wallet declare
     * support to the orchestrator; otherwise it declares nothing, the
     * orchestrator refuses `transaction_data` requests for it, and a request
     * that reaches the wallet anyway (for example through the DC API, which
     * has no negotiation) is refused with `invalid_transaction_data` rather
     * than ignored.
     */
    val isTransactionDataEffectivelyEnabled: Boolean
        get() = transactionDataEnabled &&
            transactionConsentHandler != null

    @Volatile
    private var customTransactionLogStore: TransactionLogStore? = null

    private val defaultTransactionLogStore: TransactionLogStore by lazy {
        // The encrypted preferences (Keystore access, decryption) are created lazily on the
        // store's first I/O, which JsonTransactionLogStore runs on Dispatchers.IO.
        val prefs by lazy {
            androidx.security.crypto.EncryptedSharedPreferences.create(
                "siros_transaction_log",
                androidx.security.crypto.MasterKeys.getOrCreate(androidx.security.crypto.MasterKeys.AES256_GCM_SPEC),
                activity.applicationContext,
                androidx.security.crypto.EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                androidx.security.crypto.EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        }
        JsonTransactionLogStore(
            read = { prefs.getString(TRANSACTION_LOG_KEY, null) },
            write = { value ->
                prefs.edit().apply { if (value == null) remove(TRANSACTION_LOG_KEY) else putString(TRANSACTION_LOG_KEY, value) }.commit()
            },
            keepCorrupt = { prefs.edit().putString(TRANSACTION_LOG_KEY + "_corrupt", it).commit() },
            clearCorrupt = { prefs.edit().remove(TRANSACTION_LOG_KEY + "_corrupt").commit() },
        )
    }

    /**
     * Where SCA attempts are recorded (EC TS12 5.3). Defaults to encrypted
     * app-private storage; replace it to keep the log elsewhere.
     */
    var transactionLogStore: TransactionLogStore
        get() = customTransactionLogStore ?: defaultTransactionLogStore
        set(value) {
            customTransactionLogStore = value
        }

    /** The SCA transaction log, newest first (EC TS12 5.3). */
    suspend fun getTransactionLog(): List<TransactionLogEntry> = transactionLogStore.entries()

    /**
     * Whether the flow now in progress declared `transaction_data` support
     * when it started: a later change of [transactionDataEnabled] applies to
     * the next flow only. Legacy engine: set at [startPresentation].
     */
    @Volatile
    private var engineFlowDeclaredTransactionData: Boolean = false

    /** The same for the WMP session: offered once, at session creation. */
    @Volatile
    private var wmpSessionDeclaredTransactionData: Boolean = false

    /** Test seam: replaces the production type-metadata source. */
    @Volatile
    internal var transactionMetadataSourceOverride: org.siros.sdk.wallet.transaction.TransactionMetadataSource? = null

    /**
     * Where a credential's `secret_seed` comes from for the ssc-based pseudonym configs: by default the
     * seed the issuer delivered with that credential, read from the keystore ([KeystoreSecretSeedSource]);
     * a keystore that cannot hold one yields none, and every such request is refused. Internal seam,
     * replaceable in tests.
     */
    @Volatile
    internal var credentialSecretSeedSource: CredentialSecretSeedSource =
        KeystoreSecretSeedSource { id -> storedCredentialMetadata(id) }

    /** The delivered `metadata` of a stored credential. Never display it, log it or put it in a presentation. */
    internal suspend fun storedCredentialMetadata(id: Long): kotlinx.serialization.json.JsonArray? =
        (keystore as? JweKeystore)?.getCredentialMetadata(id)
            ?: (keystore as? WscdKeystoreAdapter)?.getCredentialMetadata(id)

    private fun transactionCoordinator(
        consentOverride: TransactionConsentHandler? = null,
    ): org.siros.sdk.wallet.transaction.TransactionDataCoordinator {
        val source = transactionMetadataSourceOverride
            ?: org.siros.sdk.wallet.transaction.VctmTransactionMetadataSource(registryUrl, ::fetchRegistryBounded)
        return org.siros.sdk.wallet.transaction.TransactionDataCoordinator(
            validator = org.siros.sdk.wallet.transaction.TransactionDataValidator(source),
            display = org.siros.sdk.wallet.transaction.TransactionDisplayBuilder(source, java.util.Locale.getDefault().toLanguageTag()),
            consentHandler = { consentOverride ?: transactionConsentHandler },
            capability = {
                try {
                    keystore.scaAuthenticationCapability(it.raw, it.kid)
                } catch (_: AbstractMethodError) {
                    // A keystore compiled before this method existed reports no factors.
                    org.siros.sdk.keystore.ScaAuthenticationCapability.cannot("This keystore does not report the authentication it applies")
                }
            },
            log = { transactionLogStore },
            // The Swift `onTransactionLogFailure` twin: a log write that could
            // not be made durable reaches the listener, exactly as Swift's
            // `reportTransactionLogFailure` does.
            onLogFailure = {
                synchronized(consentLock) { eventListener }?.onTransactionLogFailure()
            },
        )
    }

    /**
     * Signs an SD-JWT VC presentation with the transaction bound in. A keystore
     * compiled against an SDK that predates the binding overload throws
     * [AbstractMethodError] here (the interface default lives in `DefaultImpls`
     * under the current compiler settings); that is turned into a refusal
     * instead of an Error escaping.
     */
    private suspend fun signScaVp(
        cred: org.siros.sdk.credentials.StoredCredential,
        disclosedClaims: List<String>?,
        nonce: String,
        audience: String,
        binding: org.siros.sdk.keystore.TransactionBinding,
        plan: org.siros.sdk.wallet.transaction.ScaPresentationPlan,
    ): String = try {
        keystore.signVpToken(cred.raw, disclosedClaims, nonce, audience, cred.kid, binding)
    } catch (e: Throwable) {
        // Consent was given but nothing could be presented: the log must not stay "consented" alone.
        plan.signingFailed(e)
        if (e is AbstractMethodError) {
            throw KeystoreException(
                "This keystore cannot bind transaction_data to a presentation",
                errorCode = "transaction_data_unsupported_keystore",
            )
        }
        throw e
    }

    /**
     * The wallet's own registry, read for the `transaction_data` path with the
     * wallet's headers but a hard size cap, a call timeout and no redirects
     * (the display-metadata path has none of these). `null` on any failure.
     */
    private suspend fun fetchRegistryBounded(url: String): String? = withContext(Dispatchers.IO) {
        try {
            val request = Request.Builder().url(url).get()
            request.header("X-Tenant-ID", config.tenantId)
            val token = try {
                legacyAppToken ?: authTokens.ensureBackendToken().raw
            } catch (e: Exception) {
                null
            }
            if (token != null) request.header("Authorization", "Bearer $token")
            val client = httpClient.newBuilder()
                .callTimeout(10, java.util.concurrent.TimeUnit.SECONDS)
                .followRedirects(false)
                .followSslRedirects(false)
                .build()
            client.newCall(request.build()).execute().use { response ->
                if (!response.isSuccessful) return@use null
                val source = response.body?.source() ?: return@use null
                source.request(TRANSACTION_METADATA_MAX_BYTES + 1)
                if (source.buffer.size > TRANSACTION_METADATA_MAX_BYTES) return@use null
                source.readUtf8()
            }
        } catch (e: java.io.IOException) {
            null
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    /**
     * Runs the `transaction_data` pipeline for a request and returns what to
     * sign with.
     *
     * @param declared whether TS12 handling was in force for this flow.
     * @throws TransactionDataError to refuse or decline; nothing is signed.
     */
    private suspend fun processTransactionData(
        request: org.siros.sdk.wallet.transaction.TransactionDataRequest,
        declared: Boolean,
        consentOverride: TransactionConsentHandler? = null,
    ): org.siros.sdk.wallet.transaction.ScaPresentationPlan {
        val coordinator = transactionCoordinator(consentOverride)
        if (!declared) {
            coordinator.refuse(request, TransactionDataError(
                org.siros.sdk.credentials.TransactionDataReason.DISABLED,
                "The request carries transaction_data, which this wallet is not set up to process; refusing it",
            ))
        }
        return coordinator.process(request)
    }

    /** Wire entries to pipeline entries; a request an orchestrator sent without `raw` is refused and logged. */
    private suspend fun wireEntries(
        wire: List<org.siros.sdk.transport.wmp.openid4x.TransactionData>,
        verifier: String?,
    ): List<org.siros.sdk.wallet.transaction.TransactionDataEntry> = try {
        wire.map { org.siros.sdk.wallet.transaction.TransactionDataEntry.fromWire(it) }
    } catch (e: TransactionDataError) {
        transactionCoordinator().recordUnreadable(verifier, e)
        throw e
    }

    private val _state = MutableStateFlow<WalletState>(WalletState.Disconnected())

    /** Observable wallet state. Collect this from your UI layer. */
    val state: StateFlow<WalletState> = _state.asStateFlow()

    /** Helper: build Disconnected with current cached accounts. */
    private fun disconnectedState() = WalletState.Disconnected(
        cachedAccounts = accountRegistry.listLoginableAccounts(),
    )

    /** Helper: build Ready with current cached accounts. */
    private fun readyState(userId: String, displayName: String?, credentials: List<org.siros.sdk.credentials.StoredCredential>) =
        WalletState.Ready(userId = userId, displayName = displayName, credentials = credentials,
            cachedAccounts = accountRegistry.listAccounts())

    /** All known accounts across all tenants. Survives logout. */
    fun listAccounts(): List<CachedAccount> = accountRegistry.listAccounts()

    /** Accounts that have passkeys and can log in. */
    fun listLoginableAccounts(): List<CachedAccount> = accountRegistry.listLoginableAccounts()

    /**
     * Get a valid access token for authenticated API calls (e.g., IDV backend).
     * Returns the raw JWT string. Throws if no session is active.
     */
    suspend fun getAccessToken(): String {
        return authTokens.ensureBackendToken().raw
    }

    /** Remove a cached account (forgets it from the login screen). */
    fun forgetAccount(accountId: String) {
        accountRegistry.removeAccount(accountId)
        if (accountRegistry.activeAccountId == accountId) {
            logout()
        } else {
            // Re-emit state so UI reflects the removed account
            _state.value = disconnectedState()
        }
    }

    /**
     * The zero-argument, local-only `deleteAccount()` of earlier releases. The
     * name now means server-side deletion, so this fails to compile rather than
     * quietly doing something else.
     */
    @Deprecated(
        "deleteAccount() only forgot the account on this device. Use forgetAccount(accountId) for that, or " +
            "deleteAccount(confirmation) to delete the account on the server.",
        level = DeprecationLevel.ERROR,
    )
    @Suppress("UNUSED")
    fun deleteAccount(): Nothing =
        throw UnsupportedOperationException("deleteAccount() was removed; use forgetAccount(accountId) or deleteAccount(confirmation)")

    /**
     * Permanently delete this account (`POST /user/session/delete-begin`, then
     * `DELETE /user/session`).
     *
     * A fresh passkey assertion from [stepUp] and the typed [confirmation]
     * authorise it; the assertion is valid for two minutes and single use.
     * The default [stepUp] asks this wallet's own passkey provider.
     *
     * Only on [DeleteAccountResult.Deleted], [DeleteAccountResult.CleanupPending]
     * and [DeleteAccountResult.OperatorRequired] is the device wiped (see
     * [wipeLocalState]); every other result, including
     * [DeleteAccountResult.RetryNeeded], leaves all local data in place.
     *
     * @param confirmation what the user typed; must be [DELETE_ACCOUNT_CONFIRMATION]
     *   exactly, and is checked before any request is made.
     * @throws AuthException when no session is active.
     */
    suspend fun deleteAccount(
        confirmation: String,
        stepUp: StepUpAuthenticator = StepUpAuthenticator { authProvider.authenticate(it) },
    ): DeleteAccountResult {
        if (confirmation != DELETE_ACCOUNT_CONFIRMATION) return DeleteAccountResult.ConfirmationRequired(null)
        val client = apiClient ?: throw AuthException(NOT_LOGGED_IN)
        val challenge = when (val begin = client.deleteAccountBegin()) {
            is DeleteAccountBegin.Ready -> begin.challenge
            is DeleteAccountBegin.NoPasskey -> return DeleteAccountResult.NoPasskey(begin.message)
            is DeleteAccountBegin.Forbidden -> return DeleteAccountResult.InsufficientScope(begin.message)
            is DeleteAccountBegin.SessionRevoked -> return DeleteAccountResult.SessionRevoked(begin.message)
            is DeleteAccountBegin.NotFound -> return DeleteAccountResult.NotFound(begin.message)
        }
        val assertion = try {
            stepUp.assert(challenge.options)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "Account deletion: step-up assertion unavailable")
            return DeleteAccountResult.StepUpUnavailable(e.message)
        }
        // Sent - and its outcome dispatched to wipeLocalState() - under
        // NonCancellable. BackendApiClient.deleteAccount() runs OkHttp's
        // blocking execute() inside withContext(Dispatchers.IO), which
        // already completes regardless of this coroutine's cancellation
        // state: the server can fully delete the account before this code
        // resumes. Only the handoff of that result back to a meanwhile-
        // cancelled caller was itself cancellable, which would otherwise
        // discard an already-Deleted/CleanupPending/OperatorRequired outcome
        // as a bare CancellationException - leaving the account gone
        // server-side with this device never wiped, and no way to retry
        // (the account no longer exists to authenticate against). Keeping
        // begin/step-up cancellable above is fine: nothing irreversible has
        // happened there yet.
        return withContext(kotlinx.coroutines.NonCancellable) {
            when (val outcome = client.deleteAccount(challenge.challengeId, assertion, confirmation)) {
                DeleteAccountOutcome.Deleted -> DeleteAccountResult.Deleted(wipeLocalState())
                DeleteAccountOutcome.CleanupPending -> DeleteAccountResult.CleanupPending(wipeLocalState())
                DeleteAccountOutcome.OperatorRequired -> DeleteAccountResult.OperatorRequired(wipeLocalState())
                is DeleteAccountOutcome.RetryNeeded -> DeleteAccountResult.RetryNeeded(outcome.message)
                is DeleteAccountOutcome.StepUpRequired -> DeleteAccountResult.StepUpRequired(outcome.message)
                is DeleteAccountOutcome.StepUpFailed -> DeleteAccountResult.StepUpFailed(outcome.message)
                is DeleteAccountOutcome.StepUpExpired -> DeleteAccountResult.StepUpExpired(outcome.message)
                is DeleteAccountOutcome.ConfirmationRequired -> DeleteAccountResult.ConfirmationRequired(outcome.message)
                is DeleteAccountOutcome.SessionRevoked -> DeleteAccountResult.SessionRevoked(outcome.message)
                is DeleteAccountOutcome.NotFound -> DeleteAccountResult.NotFound(outcome.message)
            }
        }
    }

    /**
     * Add a passkey to the signed-in account (`POST /user/session/webauthn/register-begin`,
     * then `register-finish`), the way the web wallet's Settings page does.
     *
     * An account that already has a passkey needs one of them to authorise the
     * addition: [authorizer] answers that assertion (by default with this
     * wallet's own passkey provider) and is asked first, so declining it creates
     * nothing. Then the new passkey is created, its PRF output wraps the
     * keystore's main key, and passkey, assertion and the updated private data
     * go to the backend in one request. The keystore and local account cache
     * change only once the backend accepted it.
     *
     * The authenticator that creates the new passkey must support PRF, else the
     * result is [AddPasskeyResult.PrfUnsupported].
     *
     * @param nickname the user's name for the new passkey.
     * @throws AuthException when no session is active.
     */
    suspend fun addPasskey(
        nickname: String,
        authorizer: StepUpAuthenticator = StepUpAuthenticator { authProvider.authenticate(it) },
    ): AddPasskeyResult {
        require(nickname.isNotBlank() && nickname.length <= 256) { "nickname must be 1-256 characters" }
        val client = apiClient ?: throw AuthException(NOT_LOGGED_IN)
        if (!keystore.isUnlocked) return AddPasskeyResult.WalletLocked(null)
        // Captured before ANY of the suspending ceremony steps below,
        // including the unknown-ETag refresh immediately below - not just
        // before the finish() network call: [keystore] and [authProvider]
        // are long-lived fields reused across sessions (a logout/login does
        // not replace them, only lock/unlock or mutate their "last" state),
        // so a session switch landing during authorization, creation or that
        // refresh would otherwise either keep going against the NEW
        // session's live keystore/authProvider state, or (for the refresh)
        // write the OLD session's fetched container into a sessionStore that
        // by then belongs to the new one. [sessionChanged] is re-checked
        // after every one of them; see [sessionGeneration]'s doc comment for
        // why this counter identifies "which session" the same way it does
        // for the self-driven re-login.
        val initiatingGeneration = sessionGeneration
        fun sessionChanged() = sessionGeneration != initiatingGeneration || isDestroyed

        if (client.privateDataEtag == null) {
            // This account's cached session may predate persisted ETags
            // entirely (SessionStore.privateDataETag and the restore into a
            // freshly built client are both new in this feature set) - an
            // existing installation upgrading can reach here with a real
            // backend version but no known value for it. Enrolling against
            // an unknown version is exactly the hazard If-Match exists to
            // prevent, so refuse rather than guess: fetch private data to
            // populate a known-current ETag (and refresh the local cache)
            // for the retry this asks for, instead of silently enrolling
            // with no concurrency protection at all. [initiatingGeneration]
            // guards the write: a logout/login racing this suspending fetch
            // must not let its response land in the session now scoped
            // there instead of the one this call started for.
            return try {
                fetchPrivateData(initiatingGeneration)
                AddPasskeyResult.RetryNeeded("Refreshed the private data version - please retry")
            } catch (e: WalletException) {
                AddPasskeyResult.RetryNeeded(e.message)
            }
        }

        val challenge = when (val begin = client.passkeyRegisterBegin()) {
            is AddPasskeyBegin.Ready -> begin.challenge
            is AddPasskeyBegin.Forbidden -> return AddPasskeyResult.InsufficientScope(begin.message)
            is AddPasskeyBegin.SessionRevoked -> return AddPasskeyResult.SessionRevoked(begin.message)
        }
        if (sessionChanged()) return AddPasskeyResult.SessionRevoked("Session changed before the passkey could be added")
        val authorization = challenge.authorization?.let { options ->
            try {
                authorizer.assert(options)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                Timber.w(e, "Add passkey: authorising assertion unavailable")
                return AddPasskeyResult.AuthorizerUnavailable(e.message)
            }
        }
        if (sessionChanged()) return AddPasskeyResult.SessionRevoked("Session changed before the passkey could be added")

        val prfSalt = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val hkdfSalt = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val hkdfInfo = HKDF_INFO.toByteArray(Charsets.UTF_8)
        val created = try {
            authProvider.register(challenge.createOptions.copy(prfSalt = prfSalt))
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "Add passkey: creating the passkey failed")
            return AddPasskeyResult.PasskeyCreationUnavailable(e.message)
        }
        if (sessionChanged()) {
            // The just-created local credential record may already belong to
            // whatever authProvider/keystore state now reflects a DIFFERENT,
            // now-active session: discard it by its own captured id (never
            // "whatever was last", which could by now be someone else's
            // credential - see [rollbackLocalCredential]) and touch nothing
            // else of this wallet's current state.
            rollbackLocalCredential(created.credentialId)
            return AddPasskeyResult.SessionRevoked("Session changed before the passkey could be added")
        }
        // A missing PRF result at CREATION is not conclusive: some
        // authenticators only evaluate the PRF extension during an
        // ASSERTION, never during the creation ceremony itself. Treating
        // that as PrfUnsupported right away would both report a false
        // negative and orphan the passkey this call just created (no local
        // rollback ran yet, so it may also already exist server-side/on the
        // authenticator with no usable PRF-wrapped key). So retry with an
        // assertion against the credential this ceremony just made, using
        // the same salt and the creation RP ID, before giving up.
        val prfOutput = created.prfOutput ?: extractLastPrfOutput() ?: try {
            authProvider.getPrfOutput(created.credentialId, prfSalt, challenge.createOptions.rpId)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "Add passkey: PRF assertion fallback after creation also failed")
            null
        }
        if (sessionChanged()) {
            rollbackLocalCredential(created.credentialId)
            return AddPasskeyResult.SessionRevoked("Session changed before the passkey could be added")
        }
        if (prfOutput == null) {
            rollbackLocalCredential(created.credentialId)
            return AddPasskeyResult.PrfUnsupported("PRF not supported by authenticator - cannot encrypt wallet data")
        }

        // preparePrfKey(), finish() and the local commit all run as ONE
        // privateDataWriteMutex-held operation (not just the commit): an
        // earlier version prepared and acquired the lock only after
        // finish() returned, which left three gaps - (1) a second
        // addPasskey() could prepare its own container snapshot before
        // either call's finish() committed, so whichever finished SECOND
        // would carry an If-Match that is valid (the backend's latest ETag,
        // only advanced by the first call's own finish()) but a container
        // snapshot taken BEFORE the first call's entry existed, silently
        // dropping it; (2) a concurrent sync could run between finish()
        // succeeding and the lock being acquired here, uploading an older
        // snapshot that the backend would then (wrongly) keep over the one
        // finish() just wrote; (3) a cancellation arriving in that window
        // would skip the local commit despite the backend having already
        // accepted the enrollment. Preparing under the lock closes (1): the
        // snapshot can then only be taken after any earlier holder's own
        // commit has updated the keystore's live state. Holding the lock
        // across finish() itself closes (2); wrapping the actual local
        // writes in NonCancellable closes (3), since by the time they run
        // the backend has unconditionally committed to this passkey and the
        // local state must catch up regardless of what cancelled the
        // caller.
        return try {
            privateDataWriteMutex.withLock {
                // Read explicitly, rather than through finish()'s own
                // ifMatch default parameter (which would read the client's
                // CURRENT etag at ITS call time, several suspending steps
                // below): both are equivalent here, since nothing else can
                // touch it while this coroutine holds the lock, but reading
                // it up front keeps that invariant visible at the call site.
                val ifMatch = client.privateDataEtag
                val prepared = try {
                    keystore.preparePrfKey(created.credentialId, prfOutput.first, prfSalt, hkdfSalt, hkdfInfo)
                } catch (e: kotlinx.coroutines.CancellationException) {
                    // preparePrfKey suspends on the keystore's own internal
                    // mutex and can be cancelled while waiting for it (or
                    // simply throw, for a KeystoreManager implementation
                    // that doesn't support this at all) - either way the
                    // credential this ceremony already created must not be
                    // left as an orphan with no rollback.
                    rollbackLocalCredential(created.credentialId)
                    throw e
                } catch (e: Exception) {
                    rollbackLocalCredential(created.credentialId)
                    throw e
                }
                if (sessionChanged()) {
                    rollbackLocalCredential(created.credentialId)
                    return@withLock AddPasskeyResult.SessionRevoked("Session changed before the passkey could be committed")
                }
                // Sent - and its outcome read - under NonCancellable.
                // sendRawWithEtag() runs OkHttp's blocking execute() inside
                // withContext(Dispatchers.IO): that call already completes
                // regardless of this coroutine's cancellation state (plain
                // blocking code does not observe it), so the backend either
                // never receives the request or has already fully processed
                // it by the time execute() returns - only the HANDOFF of
                // that result back to this (possibly meanwhile cancelled)
                // suspended call is itself cancellable, and would otherwise
                // surface as a plain CancellationException indistinguishable
                // from "never sent". That previously made the catch below
                // delete a credential the backend had in fact just accepted.
                // Wrapping the call so its real outcome is always what is
                // observed here does not change when the request is sent or
                // how long it can run; it only stops a result that already
                // exists from being thrown away. Rollback below now only
                // ever runs for an outcome that genuinely was not an
                // acceptance (a rejection, conflict, or a real network
                // failure, meaning the backend was never reached at all).
                val outcome = try {
                    withContext(kotlinx.coroutines.NonCancellable) {
                        client.passkeyRegisterFinish(
                            challengeId = challenge.challengeId,
                            credential = created,
                            nickname = nickname,
                            privateData = prepared.container,
                            authorization = authorization,
                            ifMatch = ifMatch,
                        )
                    }
                } catch (e: Exception) {
                    rollbackLocalCredential(created.credentialId)
                    throw e
                }
                if (outcome !is AddPasskeyOutcome.Added) rollbackLocalCredential(created.credentialId)
                if (outcome is AddPasskeyOutcome.Added && sessionChanged()) {
                    Timber.w("Add passkey: discarding a completion for a session that ended while it was in flight")
                    rollbackLocalCredential(created.credentialId)
                    return@withLock AddPasskeyResult.SessionRevoked("Session changed before the new passkey could be committed")
                }
                when (outcome) {
                    is AddPasskeyOutcome.Added -> {
                        withContext(kotlinx.coroutines.NonCancellable) {
                            keystore.commitPrfKey(prepared)
                            sessionStore.privateDataJwe = String(prepared.container, Charsets.UTF_8)
                            persistPrivateDataEtag()
                            recordAddedPasskey(created.credentialId, prfSalt, nickname)
                        }
                        AddPasskeyResult.Added(outcome.credentialId)
                    }
                    is AddPasskeyOutcome.AuthorizationRequired -> AddPasskeyResult.AuthorizationRequired(outcome.message)
                    is AddPasskeyOutcome.AuthorizationFailed -> AddPasskeyResult.AuthorizationFailed(outcome.message)
                    is AddPasskeyOutcome.RetryNeeded -> AddPasskeyResult.RetryNeeded(outcome.message)
                    is AddPasskeyOutcome.PrivateDataConflict -> AddPasskeyResult.PrivateDataConflict(null)
                    is AddPasskeyOutcome.RegistrationRejected -> AddPasskeyResult.RegistrationRejected(outcome.message)
                    is AddPasskeyOutcome.SessionRevoked -> AddPasskeyResult.SessionRevoked(outcome.message)
                }
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            // Reaches here only for a cancellation while still SUSPENDED
            // WAITING for privateDataWriteMutex itself (before the block
            // above runs at all, so none of its own rollback paths do
            // either): finish() was never even sent, so there is no
            // accepted enrollment to preserve, unlike the NonCancellable
            // call inside the lock above.
            rollbackLocalCredential(created.credentialId)
            throw e
        }
    }

    /** Remembers the new passkey in the local account cache so a cached login can offer it. */
    private fun recordAddedPasskey(credentialId: ByteArray, prfSalt: ByteArray, nickname: String) {
        val accountId = accountRegistry.activeAccountId ?: return
        val account = accountRegistry.findAccount(accountId) ?: return
        val id = b64UrlEncode(credentialId)
        if (account.passkeys.any { it.credentialId == id }) return
        accountRegistry.upsertAccount(
            account.copy(passkeys = account.passkeys + CachedPasskey(id, b64Encode(prfSalt), nickname)),
        )
    }

    /**
     * Erase everything this device holds for the user: keystore keys and
     * credentials, presentation records, session and account registry,
     * transaction log, caches, WSCD choices, local passkeys and the DC API
     * registry. Every store is cleared even if an earlier one fails; the
     * failures are reported, not thrown.
     *
     * This is the one place that lists the wallet's persistent stores, so a
     * new store is added here and nowhere else. Keys held by an external
     * authenticator (for example a FIDO2 security key) cannot be erased from
     * here.
     */
    private suspend fun wipeLocalState(): LocalWipeReport = withContext(kotlinx.coroutines.NonCancellable) {
        val steps = listOf(
            // Contents first, while the keystore is still unlocked.
            LocalWipeStep("keystore.credentials") { if (keystore.isUnlocked) keystore.clearCredentials() },
            LocalWipeStep("keystore.presentationRecords") { if (keystore.isUnlocked) keystore.clearPresentationRecords() },
            // A WscdKeystoreAdapter's Signer can hold private key material
            // of its own (e.g. the softkey plugin, in Rust-process memory)
            // outside anything clearCredentials()/lock() touches - without
            // this, clearing and locking the default keystore left those
            // keys behind while the report claimed a complete wipe. Never
            // touches a fido2/r2ps-backed key; see resetLocalKeys()'s doc
            // comment. Unconditional, NOT guarded by isUnlocked: that flag
            // reflects only credentialsKeystore's own lock state (see
            // WscdKeystoreAdapter.isUnlocked/lock()), so an already-locked
            // keystore's signer can still hold live keys this must reach.
            LocalWipeStep("keystore.localKeys") { keystore.resetLocalKeys() },
            LocalWipeStep("credentialStore") { credentialStore.clear() },
            // Drops the engine, tokens and the in-memory key material (keys, WSCD state, PRF-derived main key).
            LocalWipeStep("session") { endSessionLocallyAwaited() },
            LocalWipeStep("authServerTokenCache") { authServerClient.clearTokenCache() },
            LocalWipeStep("authServerCookies") { authServerClient.clearCookies() },
            LocalWipeStep("keystore") { keystore.lock() },
            // Every OTHER configured manager: unlockAvailableKeystores()
            // unlocks all of config.availableKeystores, so they can hold
            // decrypted credentials and PRF-derived keys just like the
            // default [keystore] - wiping only the default left them behind
            // while the report claimed a complete wipe. Every manager is
            // still attempted even if an earlier one fails.
            LocalWipeStep("availableKeystores") {
                val seen = mutableSetOf(keystore)
                val failures = mutableListOf<Pair<String, Exception>>()
                config.availableKeystores?.forEach { (id, manager) ->
                    if (seen.add(manager)) {
                        try {
                            if (manager.isUnlocked) manager.clearCredentials()
                        } catch (e: Exception) {
                            failures += "$id.credentials" to e
                        }
                        try {
                            if (manager.isUnlocked) manager.clearPresentationRecords()
                        } catch (e: Exception) {
                            failures += "$id.presentationRecords" to e
                        }
                        try {
                            // Unconditional, NOT guarded by isUnlocked - see
                            // the default keystore's own "keystore.localKeys"
                            // step's doc comment for why.
                            manager.resetLocalKeys()
                        } catch (e: Exception) {
                            failures += "$id.localKeys" to e
                        }
                        try {
                            manager.lock()
                        } catch (e: Exception) {
                            failures += "$id.lock" to e
                        }
                    }
                }
                if (failures.isNotEmpty()) {
                    throw IllegalStateException(
                        "Failed to wipe ${failures.size} availableKeystores operation(s): " +
                            failures.joinToString { it.first },
                        failures.first().second,
                    )
                }
            },
            LocalWipeStep("sessionStore") { sessionStore.clearAll() },
            LocalWipeStep("accountRegistry") {
                accountRegistry.clear()
                accountRegistry.activeAccountId = null
            },
            LocalWipeStep("transactionLog") { transactionLogStore.clear() },
            LocalWipeStep("trustDecisionCache") { trustDecisionCache.clear() },
            LocalWipeStep("wscdSelectionPolicy") { wscdSelectionPolicy.clearAll() },
            LocalWipeStep("displayMetadataCache") { (displayMetadataCache as? FileFetchCache)?.clear() },
            LocalWipeStep("pickerIconCache") { PickerIconCache(activity.applicationContext).clear() },
            LocalWipeStep("dcApiRegistry") { SirosCredentialRegistry.clear(activity.applicationContext) },
            LocalWipeStep("localPasskeys") { (authProvider as? LocalAuthProvider)?.deleteAllCredentials() },
            LocalWipeStep("presentationHistory") { _presentationHistory.clear() },
        )
        val report = runLocalWipe(steps)
        // Not disconnectedState(): that re-reads accountRegistry, which this
        // wipe just cleared (and may have failed to, above) - an unreadable
        // store there would throw OUTSIDE runLocalWipe's own per-step
        // handling, losing the whole AccountGone result (and this report)
        // for a store that is, deliberately, now empty either way.
        _state.value = WalletState.Disconnected()
        Timber.i("Account deleted; local state wiped (${report.failures.size} failure(s))")
        report
    }

    // ── Passkey Management ──────────────────────────────────────────

    /**
     * Passkeys registered for the active account.
     * Returns from the local AccountRegistry cache (not the backend).
     */
    fun listPasskeys(): List<CachedPasskey> {
        val active = accountRegistry.activeAccountId ?: return emptyList()
        return accountRegistry.findAccount(active)?.passkeys ?: emptyList()
    }

    /**
     * Rename a passkey (local only — updates the AccountRegistry).
     */
    fun renamePasskey(credentialId: String, nickname: String) {
        val active = accountRegistry.activeAccountId ?: return
        val account = accountRegistry.findAccount(active) ?: return
        val updated = account.copy(
            passkeys = account.passkeys.map {
                if (it.credentialId == credentialId) it.copy(nickname = nickname) else it
            }
        )
        accountRegistry.upsertAccount(updated)
    }

    // ── Wallet instance lifecycle (SID-AUTH-06) ─────────────────────

    /**
     * This user's wallet instances in the current tenant, from the backend
     * (`GET /user/session/instances`). One instance per installation; match an
     * instance to a passkey via [WalletInstance.credentialId] when present.
     * Requires a backend with go-wallet-backend#319; older backends answer 404,
     * surfaced as [org.siros.sdk.auth.BackendApiException].
     */
    suspend fun listWalletInstances(): List<WalletInstance> {
        val client = apiClient ?: throw AuthException(NOT_LOGGED_IN)
        // Best-effort: [thisInstanceId] reads the WIA this session already
        // holds, so fetch one when there is none yet rather than returning a
        // list in which no row can be marked "this device". A failure here
        // must not fail the listing - ensureWalletInstanceAttestation()
        // already swallows its own errors and returns null.
        if (thisInstanceId == null) ensureWalletInstanceAttestation()
        val self = thisInstanceId
        return client.listWalletInstances().map {
            it.copy(isThisDevice = self != null && it.id == self)
        }
    }

    /**
     * This installation's wallet instance id: the JWK thumbprint of its
     * instance key, which is what the backend registers an instance under and
     * what this SDK already sends as `wallet_instance_id`. Null until this
     * session has obtained a Wallet Instance Attestation (the value is read
     * from its `cnf.jkt`); [listWalletInstances] fetches one if needed, so
     * reading this right after it is the reliable order.
     */
    val thisInstanceId: String? get() = instanceKeyThumbprint()

    // ── Lifecycle refusals and the cut-off re-login (SID-AUTH-06) ───

    /**
     * True while the SDK's own single re-login (after a token cut-off or a
     * lifecycle write) is running - the guard that makes it happen exactly
     * once, so the 401s that re-login itself may provoke cannot start another.
     */
    @Volatile
    private var reloginInProgress: Boolean = false

    /**
     * The cached account whose passkey answered one login's WebAuthn ceremony,
     * once that is known.
     *
     * A lifecycle refusal has to name the account it is about before anything
     * local may be forgotten, and the account active before a login is not it:
     * a login offers every account's passkeys at once (see [loginCandidates]),
     * so which wallet was refused is decided by the credential the
     * authenticator returns, not by whoever was signed in before.
     *
     * One instance per [login] call, never a field on the wallet: two logins
     * running at once would otherwise overwrite each other's answer, and the
     * loser could forget an account the refusal was never about. Null means
     * the refusal names no account, and then nothing is forgotten.
     */
    private class RefusedAccount {
        @Volatile
        var id: String? = null
    }

    /**
     * Which session this wallet currently holds. Bumped whenever one ends
     * ([logout], [destroy]) or a new one is established (a successful
     * [login]/[register]).
     *
     * It is what makes the self-driven re-login *once per session* rather than
     * once per call: requests issued before a cut-off complete long after it,
     * still holding the same [AuthTokens], and each of their 401s re-enters
     * [handleReauthenticationRequired]. Without a generation, every one of
     * those arriving after [endSelfDrivenRelogin] would start another
     * re-login. It also lets [reloginAfterCutOff] notice that the caller
     * logged out or destroyed the wallet while it was tearing the old session
     * down, instead of resurrecting a session the user ended.
     */
    @Volatile
    private var sessionGeneration: Int = 0

    /**
     * Whether a self-driven re-login has already been run for the current
     * [sessionGeneration]. Cleared by [bumpSessionGeneration].
     *
     * A boolean rather than "the generation it was last run for": the tests
     * build this class with `Unsafe.allocateInstance`, which skips field
     * initializers, so a sentinel like `-1` would come up equal to a
     * zero-valued generation and refuse every re-login.
     */
    @Volatile
    private var reloginDoneForGeneration: Boolean = false

    /**
     * Set by [destroy]. The state is left untouched there (a destroyed wallet
     * is not a logged-out one), so without this a re-authentication signal
     * from a coroutine still unwinding could pass the guard and log back in
     * after the host tore the wallet down.
     */
    @Volatile
    private var isDestroyed: Boolean = false

    /**
     * Claims the right to run the SDK's own re-login, at most once per
     * session. Refuses when one is already running, when one has already been
     * run for this session generation (late 401s from requests issued before
     * the cut-off), or when the wallet no longer believes it has a session to
     * replace - after a logout, an error or a lifecycle block, a silent
     * WebAuthn prompt is never the right answer.
     *
     * @return the session generation the re-login is replacing, or null when
     *   it must not run.
     */
    @Synchronized
    private fun beginSelfDrivenRelogin(): Int? {
        if (isDestroyed) return null
        if (reloginInProgress) return null
        if (reloginDoneForGeneration) return null
        if (!hasReplaceableSession()) return null
        reloginDoneForGeneration = true
        reloginInProgress = true
        return sessionGeneration
    }

    /** Whether the current state describes a session worth replacing. */
    private fun hasReplaceableSession(): Boolean = when (_state.value) {
        is WalletState.Ready,
        is WalletState.FlowActive,
        is WalletState.KeystoreLocked -> true
        // Deliberately NOT Connecting: that is also where the initial [login]
        // and [resumeSession] sit before their own session setup finishes, and
        // a 401 from /auth/token fires onSessionRejected immediately. Treating
        // it as replaceable would let a second WebAuthn ceremony start
        // underneath the first and race its state, its API client and its
        // keystore. There is no session to replace until one is established.
        is WalletState.Connecting,
        is WalletState.Disconnected,
        is WalletState.Error,
        is WalletState.LifecycleBlocked -> false
    }

    /**
     * Ends the current session generation. Call whenever a session ends or is
     * replaced.
     */
    @Synchronized
    private fun bumpSessionGeneration() {
        presentationLinks?.releaseInFlight()
        sessionGeneration += 1
        reloginDoneForGeneration = false
        // A zkp_req signing waiting on the user belongs to the session that just ended or was replaced.
        stopAllZkSigning()
    }

    @Synchronized
    private fun endSelfDrivenRelogin() {
        reloginInProgress = false
    }

    /**
     * Drop everything the backend's lifecycle cut-off just invalidated - the
     * cached tokens, the API client built on them and the engine WebSocket,
     * which the backend re-checks at every flow start - and log in once.
     * [login] itself routes the outcome: a lifecycle `403` to
     * [WalletState.LifecycleBlocked], a success to [WalletState.Ready], and
     * anything else to [WalletState.Error].
     */
    private suspend fun reloginAfterCutOff(generation: Int) {
        // This session's issuance material goes with its connections and keystore, whether or not the replacement login
        // succeeds (a login that ends in WalletState.Error leaves no new connection to replace it).
        blindIssuance.clear()
        // Cancels every coroutine of this cut-off session's own connection - see connectionScope's doc comment - before
        // the window between this teardown and the eventual connectEngine/connectViaWmp call inside login() below.
        connectionScope?.cancel()
        // A flow id of this cut-off session reused by the replacement login must not inherit its consent - see the doc comment.
        clearPerFlowAuthorizationState()
        engineStateJob?.cancel()
        engineStateJob = null
        engineSession?.disconnect()
        engineSession = null
        // The WMP transport holds its own live WebSocket, and the backend
        // re-checks the cut-off at every flow start - leaving it connected
        // would keep a socket authenticated by a token the backend has already
        // stopped accepting, and the next connect would overwrite the
        // reference without ever closing it. clearPerFlowAuthorizationState above already bumped consentEpoch before this.
        wmpPeer?.close()
        wmpPeer = null
        wmpMainUrls = null
        // The invite-backend peers die with the session too: their tokens are
        // the wallet's, minted against a session that is ending here.
        joinPeers.values.forEach { peer ->
            try {
                peer.close()
            } catch (_: Exception) {
            }
        }
        joinPeers.clear()
        joinPeerUrls.clear()
        joinGroups.clear()
        joinGroupNames.clear()
        // The store dies with the session (the logout/relogin path): the
        // cursors too, so the next login re-reads from the top.
        wmpMessageStore.clear()
        credentialNotifier = null
        apiClient = null
        authTokens.clear()
        // AuthServerClient caches access tokens independently of AuthTokens,
        // and a token minted before the cut-off is refused with 401 however
        // fresh it looks. Clear it explicitly - logout() would clear it too
        // but ends the session first, which is the opposite of what a
        // re-login needs.
        authServerClient.clearTokenCache()
        // Lock the key material too, the way logout() does. The session is
        // already gone server-side; if the replacement login then fails (a
        // cancelled passkey ceremony, no network, or a lifecycle refusal) the
        // wallet must not be left holding an unlocked keystore whose
        // credentials are still signable. A successful login() unlocks it
        // again as part of its normal path.
        keystore.lock()
        // The teardown above suspends (the WMP peer's close, the token-cache
        // clears), and the caller may have logged out or destroyed the wallet
        // in the meantime. Logging back in then would resurrect a session the
        // user explicitly ended - and race the asynchronous AS logout.
        if (sessionGeneration != generation) {
            Timber.i("Self-driven re-login abandoned: the session it was replacing is already gone")
            return
        }
        login(accountRegistry.activeAccountId ?: sessionStore.activeAccountId)
        // The check above cannot be atomic with the call - [login] is a long
        // suspending operation and [logout]/[destroy] are synchronous and can
        // land anywhere inside it. So undo rather than prevent: a session
        // established after the user ended the one it was replacing is torn
        // down again here, which is the outcome they asked for.
        if ((sessionGeneration != generation + 1 || isDestroyed) && _state.value is WalletState.Ready) {
            Timber.i("Self-driven re-login undone: the session it replaced was ended while it ran")
            endSessionLocally()
            _state.value = disconnectedState()
        }
    }

    /**
     * The lifecycle refusal [error] (or one of its causes) reports, or null
     * when it is not one. The AS carries the code as
     * [AuthException.errorCode] and how far it reaches as
     * [AuthException.serverScope]; the causes are walked because login paths
     * wrap failures in [WalletException].
     *
     * Both are read from the *same* exception, so a refusal never borrows the
     * scope of an unrelated one further down the chain.
     */
    private fun lifecycleRefusalOf(error: Throwable?): WalletLifecycleRefusal? {
        var current = error
        var depth = 0
        while (current != null && depth++ < 8) {
            val refusal = when (val e = current) {
                is AuthException -> WalletLifecycleRefusal.fromRefusal(e.errorCode, e.serverScope)
                // The backend emits the same refusal body from the wallet API
                // (`internal/api/handlers.go`) as from the AS passkey endpoint,
                // and a wallet-API failure surfaces as a BackendApiException
                // carrying the raw body. Reading only one of the two emitters
                // would let a refusal met on a wallet-API call fall through to a
                // generic error instead of the blocked state.
                is BackendApiException ->
                    WalletLifecycleRefusal.fromRefusal(e.apiErrorCode(), e.apiRefusalScope())
                else -> null
            }
            if (refusal != null) return refusal
            current = current.cause
        }
        return null
    }

    /** The server's user-facing explanation carried by [error], if any. */
    private fun lifecycleMessageOf(error: Throwable?): String? {
        var current = error
        var depth = 0
        while (current != null && depth++ < 8) {
            when (val e = current) {
                is AuthException -> e.serverMessage?.let { return it }
                is BackendApiException -> e.apiRefusalMessage()?.let { return it }
                else -> Unit
            }
            current = current.cause
        }
        return null
    }

    /**
     * Enter [WalletState.LifecycleBlocked].
     *
     * What survives depends on how far the refusal reaches, which the backend
     * says in the `scope` field and nowhere else - `WALLET_REVOKED` answers
     * both a single revoked instance and a deactivated wallet.
     *
     * [WalletLifecycleRefusal.SUSPENDED] and [WalletLifecycleRefusal.REVOKED]
     * are about **this installation's instance only**. Under the EUDI
     * specifications revoking one wallet unit ends that unit and nothing else,
     * so the user's other devices, passkeys and keys must be left alone: the
     * SDK ends the session, keeps the cached account, shows the backend's own
     * explanation and leaves re-enrollment to the user.
     *
     * [WalletLifecycleRefusal.DEACTIVATED] is the one refusal that reaches the
     * whole wallet: every instance has been revoked and the server-side data
     * erased, so there is nothing left to log in to and the cached account is
     * forgotten as well. A backend that sends no scope never produces it - the
     * refusal degrades to [WalletLifecycleRefusal.REVOKED] and nothing local is
     * lost.
     *
     * [deleteAccount] forgets everything too, but there the caller asked for it.
     */
    private suspend fun enterLifecycleBlocked(
        reason: WalletLifecycleRefusal,
        message: String?,
        refusedAccountId: String?,
    ) {
        Timber.w("Wallet lifecycle refusal: $reason — ${message ?: "(no message from the backend)"}")
        val deactivatedAccountId =
            if (reason == WalletLifecycleRefusal.DEACTIVATED) refusedAccountId else null
        if (reason == WalletLifecycleRefusal.DEACTIVATED && deactivatedAccountId == null) {
            // A deactivation whose account the caller could not name. It happens
            // when a login offered every account's passkeys and was refused
            // before this SDK could tell which one answered: the ceremony's
            // credential is what says whose wallet it was, and without it
            // forgetting anything would be a guess at the user's expense.
            Timber.w("Wallet deactivated but the account could not be identified: keeping every cached account")
        }
        // End the session either way - nothing this installation holds can be
        // used until someone else acts - but keep the account (see this
        // function's doc comment for why REVOKED is not licence to forget it),
        // and do not schedule the remote DELETE: a retry after the instance is
        // reactivated reuses the same AS session cookie, and the DELETE could
        // land after its loginFinish. See [endSessionLocally].
        endSessionLocally()
        // [endSessionLocally] clears [AuthTokens], but [AuthServerClient] keeps
        // its own cache: a backend token minted just before the 403 arrived
        // (during the private-data fetch or the engine connect) would otherwise
        // be served straight back to the retry without the AS ever being asked,
        // and it is already cut off. Awaited here, so it cannot race the retry
        // the app may make the moment this state is published.
        try {
            authServerClient.clearTokenCache()
        } catch (e: Exception) {
            Timber.w(e, "Clearing the AS token cache failed (non-fatal)")
        }
        // The wallet is gone server-side: its private data is erased, so the
        // vault this account's passkey decrypts no longer exists and offering
        // it on the login screen would only produce the same refusal. Removed
        // directly rather than through [forgetAccount], which logs out and
        // would schedule the remote session DELETE this path deliberately
        // avoids (see [endSessionLocally]).
        deactivatedAccountId?.let {
            Timber.i("Wallet deactivated server-side: forgetting cached account")
            accountRegistry.removeAccount(it)
        }
        _state.value = WalletState.LifecycleBlocked(
            reason = reason,
            message = message,
            cachedAccounts = accountRegistry.listLoginableAccounts(),
        )
        scope.launch { eventListener?.onWalletLifecycleBlocked(reason, message) }
    }

    /**
     * Route [error] into [WalletState.LifecycleBlocked] when it is a
     * SID-AUTH-06 refusal. Returns true when it handled the error, so callers
     * can leave their own error handling untouched for everything else.
     *
     * [refusedAccountId] is the account the refused operation was for, and the
     * caller must capture it when that operation *starts* rather than leaving
     * this to read whichever account happens to be active when the refusal
     * lands. The two differ exactly where it is most costly: a login offers
     * every account's passkeys at once, so the account signed in beforehand
     * is not necessarily the one being refused, and a deactivation is the one
     * refusal that throws local state away. Null when the caller cannot say,
     * and then nothing is forgotten.
     */
    private suspend fun handleLifecycleRefusal(error: Throwable?, refusedAccountId: String?): Boolean {
        val reason = lifecycleRefusalOf(error) ?: return false
        enterLifecycleBlocked(reason, lifecycleMessageOf(error), refusedAccountId)
        return true
    }

    /** Set a listener for events that require user interaction (credential picker, etc.). */
    fun setEventListener(listener: WalletEventListener) {
        eventListener = listener
    }

    /**
     * Governs whether a successful presentation exhausts the credential
     * instance it used (see [CredentialUtils.eligibleInstances]). Defaults
     * to [CredentialConsumptionPolicy.NEVER_CONSUME] so existing behavior
     * doesn't change until a host app opts in. This is core wallet policy,
     * not a UI-only preference - the host app is responsible for persisting
     * the user's choice across restarts and setting it here on startup.
     */
    var credentialConsumptionPolicy: CredentialConsumptionPolicy = CredentialConsumptionPolicy.NEVER_CONSUME

    /**
     * Register a new user with a passkey.
     *
     * This single call:
     * 1. Gets a registration challenge from the backend.
     * 2. Creates a passkey via the system UI (with PRF extension).
     * 3. Derives an encryption key from the PRF output.
     * 4. Initialises an empty encrypted keystore.
     * 5. Sends the encrypted keystore to the backend as `privateData`.
     * 6. Opens the engine WebSocket.
     *
     * @param displayName the user's display name for the passkey.
     * @throws WalletException if registration fails.
     * @throws IllegalArgumentException if displayName is blank or too long.
     */
    suspend fun register(displayName: String) {
        require(displayName.isNotBlank() && displayName.length <= 256) {
            "displayName must be 1-256 characters"
        }
        _state.value = WalletState.Connecting
        // See logout()'s identical reset: this enrollment gets its own
        // instance key, so any WIA still cached from an earlier account must
        // not be what identifies this device afterwards.
        cachedWia = null
        cachedWiaExpiresAt = 0
        try {
            ensureAuthMode()
            when (authMode) {
                AuthMode.LEGACY_AS -> legacyRegister(displayName)
                else -> newAsRegister(displayName)
            }
        } catch (e: SirosException) {
            Timber.e(e, "Registration failed")
            rollbackLocalCredential()
            _state.value = WalletState.Error(e.message ?: "Registration failed")
        } catch (e: Exception) {
            Timber.e(e, "Registration failed")
            rollbackLocalCredential()
            _state.value = WalletState.Error(e.message ?: "Registration failed")
            throw WalletException("Registration failed", e)
        }
    }

    private suspend fun newAsRegister(displayName: String) {
        // This salt (and [result.prfOutput] it produces) is what the
        // account's encryption key depends on forever after. It doesn't
        // need to be deterministic or regenerable on its own: unlike
        // [accountRegistry]'s purely local, on-device cache,
        // [finishRegistration] persists it into the server-synced
        // container's own `PrfKeyInfo.prfSalt` field (see
        // [KeystoreManager.unlock]'s prfSalt parameter), so any device that
        // can fetch this account's privateData can recover it later even
        // with an empty local cache - see newAsLogin's recovery path.
        val prfSalt = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val hkdfSalt = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val hkdfInfo = HKDF_INFO.toByteArray(Charsets.UTF_8)

        // Step 1: Get challenge from AS
        val challengeResponse = authServerClient.registerBegin()
        val challengeId = challengeResponse["challengeId"]?.jsonPrimitive?.contentOrNull
            ?: throw WalletException("Missing challengeId in register begin response")
        val createOptions = challengeResponse["createOptions"]?.jsonObject
            ?: throw WalletException("Missing createOptions")
        val publicKey = createOptions["publicKey"]?.jsonObject
            ?: throw WalletException("Missing publicKey in createOptions")

        val rpObj = publicKey["rp"]?.jsonObject
            ?: throw WalletException("Missing rp in publicKey")
        val rpId = rpObj["id"]?.jsonPrimitive?.contentOrNull ?: throw WalletException("Missing rp.id")
        val rpName = rpObj["name"]?.jsonPrimitive?.contentOrNull ?: rpId
        val challenge = WebAuthnAuthClient.decodeBase64Url(publicKey["challenge"]?.jsonPrimitive?.contentOrNull
            ?: throw WalletException(MISSING_CHALLENGE))
        val userObj = publicKey["user"]?.jsonObject
            ?: throw WalletException("Missing user in publicKey")
        val userId = WebAuthnAuthClient.decodeBase64Url(userObj["id"]?.jsonPrimitive?.contentOrNull
            ?: throw WalletException("Missing user.id"))
        val userName = userObj["name"]?.jsonPrimitive?.contentOrNull ?: displayName

        // Step 2: Create credential via platform AuthProvider
        val result = authProvider.register(
            org.siros.sdk.auth.RegisterOptions(
                rpId = rpId,
                rpName = rpName,
                userId = userId,
                userName = userName,
                userDisplayName = displayName,
                challenge = challenge,
                prfSalt = prfSalt,
            )
        )

        // Step 3: Complete registration with AS
        val credentialJson = kotlinx.serialization.json.buildJsonObject {
            put("id", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.credentialId)))
            put("rawId", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.credentialId)))
            put("type", kotlinx.serialization.json.JsonPrimitive("public-key"))
            put("response", kotlinx.serialization.json.buildJsonObject {
                put("attestationObject", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.attestationObject)))
                put("clientDataJSON", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.clientDataJSON)))
            })
        }
        val session = authServerClient.registerFinish(
            challengeId = challengeId,
            credential = credentialJson,
            displayName = displayName,
        )
        Timber.i("Registration successful: ${session.uuid}")

        val credId = extractLastCredentialId()
            ?: throw WalletException("No credential ID after registration")
        val prfOutput = extractLastPrfOutput()
            ?: throw WalletException("PRF not supported by authenticator — cannot encrypt wallet data")

        finishRegistration(
            userId = session.uuid,
            displayName = session.displayName,
            givenDisplayName = displayName,
            credId = credId,
            prfOutput = prfOutput,
            prfSalt = prfSalt,
            hkdfSalt = hkdfSalt,
            hkdfInfo = hkdfInfo,
            appToken = null,
        )
    }

    private suspend fun legacyRegister(displayName: String) {
        // See newAsRegister's identical pattern/comment on this salt.
        val prfSalt = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val hkdfSalt = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val hkdfInfo = HKDF_INFO.toByteArray(Charsets.UTF_8)

        val session = legacyAuthClient.register(displayName = displayName, prfSalt = prfSalt)
        Timber.i("Legacy registration successful: ${session.uuid}")

        val credId = extractLastCredentialId()
            ?: throw WalletException("No credential ID after registration")
        val prfOutput = extractLastPrfOutput()
            ?: throw WalletException("PRF not supported by authenticator — cannot encrypt wallet data")

        finishRegistration(
            userId = session.uuid,
            displayName = session.displayName,
            givenDisplayName = displayName,
            credId = credId,
            prfOutput = prfOutput,
            prfSalt = prfSalt,
            hkdfSalt = hkdfSalt,
            hkdfInfo = hkdfInfo,
            appToken = session.appToken,
        )
    }

    /**
     * Unlocks the default keystore with an empty container, exports it, and unlocks every other
     * available keystore from THAT container, as login does. Unlocking them with an empty one gave
     * each its own, never-saved root, so a holder commitment derived through one of them differed
     * from the default keystore's and from what the same wallet derives after its next login.
     * Returns the exported container (null when the keystore cannot export).
     */
    internal suspend fun initialiseKeystoresForNewAccount(
        prfOutput: ByteArray,
        credId: ByteArray,
        hkdfSalt: ByteArray,
        hkdfInfo: ByteArray,
        prfSalt: ByteArray,
    ): ByteArray? {
        keystore.unlock(prfOutput, ByteArray(0), hkdfSalt, hkdfInfo, prfSalt)
        keystore.setCredentialId(credId)
        val encryptedContainer = try {
            keystore.exportEncryptedContainer()
        } catch (_: UnsupportedOperationException) { null }
        unlockAvailableKeystores(prfOutput, encryptedContainer ?: ByteArray(0), hkdfSalt, hkdfInfo, prfSalt)
        return encryptedContainer
    }

    private suspend fun finishRegistration(
        userId: String,
        displayName: String?,
        givenDisplayName: String,
        credId: ByteArray,
        prfOutput: PrfOutput,
        prfSalt: ByteArray,
        hkdfSalt: ByteArray,
        hkdfInfo: ByteArray,
        appToken: String?,
    ) {
        // Derive key and initialise empty keystore
        val encryptedContainer = initialiseKeystoresForNewAccount(prfOutput.first, credId, hkdfSalt, hkdfInfo, prfSalt)

        // Register account in the persistent registry (survives logout)
        val accountId = "${config.tenantId}:${userId}"
        accountRegistry.upsertAccount(CachedAccount(
            userId = userId,
            tenantId = config.tenantId,
            displayName = givenDisplayName,
            backendUrl = config.backendUrl,
            passkeys = listOf(CachedPasskey(
                credentialId = b64UrlEncode(credId),
                prfSalt = b64Encode(prfSalt),
            )),
            hkdfSalt = b64Encode(hkdfSalt),
            hkdfInfo = b64Encode(hkdfInfo),
        ))
        accountRegistry.activeAccountId = accountId

        // Scope session store to this account
        sessionStore.activeAccountId = accountId
        sessionStore.userId = userId
        sessionStore.displayName = displayName ?: givenDisplayName
        sessionStore.tenantId = config.tenantId
        sessionStore.credentialId = b64UrlEncode(credId)
        sessionStore.prfSalt = b64Encode(prfSalt)
        sessionStore.hkdfSalt = b64Encode(hkdfSalt)
        sessionStore.hkdfInfo = b64Encode(hkdfInfo)
        encryptedContainer?.let {
            sessionStore.privateDataJwe = String(it, Charsets.UTF_8)
        }

        if (appToken != null) {
            setupApiClient(AuthSession(appToken = appToken, uuid = userId, displayName = displayName))
            legacyAppToken = appToken
            sessionStore.appToken = appToken
        } else {
            setupApiClientWithTokens()
        }
        syncPrivateDataToBackend()

        // Connect engine with anonymous token (new AS) or app token (legacy AS)
        // A new session: see [sessionGeneration].
        connectEngineForNewSession()
        _state.value = WalletState.Ready(
            userId = userId,
            displayName = displayName ?: givenDisplayName,
            credentials = credentialStore.getAll(),
        )
    }

    /**
     * Login with an existing passkey.
     *
     * This single call:
     * 1. Gets a login challenge from the backend.
     * 2. Authenticates via the system passkey UI (with PRF extension).
     * 3. Derives the encryption key from the PRF output.
     * 4. Downloads the encrypted keystore (`privateData`) from the backend.
     * 5. Unlocks the keystore.
     * 6. Opens the engine WebSocket.
     */
    /**
     * @param accountId if given, log in as this specific cached account
     *   (e.g. the user tapped "Welcome back, <name>") - the WebAuthn ceremony
     *   is scoped to just that account's own passkey(s). If null, every
     *   loginable account's passkeys are offered as candidates via WebAuthn's
     *   `prf.evalByCredential` extension (see [loginCandidates]), since which
     *   one the user actually authenticates with is only known once the
     *   discoverable-credential ceremony completes.
     */
    suspend fun login(accountId: String? = null) {
        // Scoped to this attempt so concurrent logins cannot answer for one
        // another; see [RefusedAccount].
        val refused = RefusedAccount()
        _state.value = WalletState.Connecting
        // See logout()'s identical reset: a WIA still cached from another
        // account (or from before a re-enrollment) must not be what identifies
        // this device once this login resolves.
        cachedWia = null
        cachedWiaExpiresAt = 0
        try {
            ensureAuthMode()
            if (accountId != null) {
                sessionStore.activeAccountId = accountId
            } else {
                restoreActiveAccountForLogin()
            }
            when (authMode) {
                AuthMode.LEGACY_AS -> legacyLogin(accountId, refused)
                else -> newAsLogin(accountId, refused)
            }
        } catch (e: SirosException) {
            // A SID-AUTH-06 refusal is a state, not an error: this passkey's
            // wallet instance is suspended or revoked, or the wallet was
            // deactivated, and retrying the same login changes nothing until
            // someone else acts.
            if (handleLifecycleRefusal(e, refused.id)) return
            Timber.e(e, "Login failed")
            _state.value = WalletState.Error(e.message ?: "Login failed")
        } catch (e: Exception) {
            if (handleLifecycleRefusal(e, refused.id)) return
            Timber.e(e, "Login failed")
            _state.value = WalletState.Error(e.message ?: "Login failed")
            throw WalletException("Login failed", e)
        }
    }

    /**
     * Ensure [sessionStore] has *some* account scoped before login, purely so
     * reads made before the WebAuthn ceremony resolves (e.g. UI state) have
     * something sensible to show - [scopeSessionStoreToCredential] is what
     * actually matters for correctness, since it re-scopes to whichever
     * account the ceremony resolves to. Falls back to the single loginable
     * account when there's exactly one, since [logout] clears
     * [AccountRegistry.activeAccountId] and there's nothing else to restore
     * from at that point.
     */
    private fun restoreActiveAccountForLogin() {
        if (sessionStore.activeAccountId != null) return
        accountRegistry.activeAccountId?.let {
            sessionStore.activeAccountId = it
            return
        }
        accountRegistry.listLoginableAccounts().singleOrNull()?.let {
            sessionStore.activeAccountId = it.accountId
        }
    }

    /**
     * Build (credentialId, prfSalt) pairs for every passkey login should
     * offer as a candidate - mirrors WebAuthn's `prf.evalByCredential`
     * extension (see [org.siros.sdk.auth.AuthenticateOptions.prfSaltsByCredential],
     * and wallet-frontend's `makeAssertionPrfExtensionInputs`). Scoped to
     * just [accountId]'s own passkeys when given; otherwise every loginable
     * account's passkeys are offered, so the platform authenticator can
     * evaluate PRF with the right salt no matter which credential the user
     * picks, all within one ceremony - no fixed/shared salt, no guessing the
     * account in advance, no second prompt.
     */
    private fun loginCandidates(accountId: String?): List<Pair<ByteArray, ByteArray>> {
        val accounts = accountId?.let { listOfNotNull(accountRegistry.findAccount(it)) }
            ?: accountRegistry.listLoginableAccounts()
        return accounts.flatMap { account ->
            account.passkeys.mapNotNull { passkey ->
                if (passkey.prfSalt.isBlank()) return@mapNotNull null
                b64UrlDecode(passkey.credentialId) to b64Decode(passkey.prfSalt)
            }
        }
    }

    /**
     * Scope [sessionStore] to whichever cached account owns [credId], now
     * that the login ceremony has resolved which credential was actually
     * used. [finishLogin] reads sessionStore.hkdfSalt/hkdfInfo before it
     * derives an accountId from the server's confirmed userId, so this must
     * run before that call, or the wrong (or a freshly-generated, WRONG)
     * salt gets used to derive the decryption key and the correctly-resolved
     * PRF output from [loginCandidates] ends up wasted.
     */
    private fun scopeSessionStoreToCredential(credId: ByteArray) {
        accountForCredential(credId)?.let { sessionStore.activeAccountId = it }
    }

    /** The cached account whose passkey list contains [credId], if any. */
    private fun accountForCredential(credId: ByteArray): String? {
        val credIdB64url = b64UrlEncode(credId)
        return accountRegistry.listAccounts()
            .find { acc -> acc.passkeys.any { it.credentialId == credIdB64url } }
            ?.accountId
    }

    private suspend fun newAsLogin(accountId: String?, refused: RefusedAccount) {
        val prfCandidates = loginCandidates(accountId)

        // Step 1: Get challenge from AS
        val challengeResponse = authServerClient.loginBegin()
        val challengeId = challengeResponse["challengeId"]?.jsonPrimitive?.contentOrNull
            ?: throw WalletException("Missing challengeId in login begin response")
        val getOptions = challengeResponse["getOptions"]?.jsonObject
            ?: throw WalletException("Missing getOptions")
        val publicKey = getOptions["publicKey"]?.jsonObject
            ?: throw WalletException("Missing publicKey in getOptions")

        val rpId = publicKey["rpId"]?.jsonPrimitive?.contentOrNull
            ?: throw WalletException("Missing rpId")
        val challenge = WebAuthnAuthClient.decodeBase64Url(publicKey["challenge"]?.jsonPrimitive?.contentOrNull
            ?: throw WalletException(MISSING_CHALLENGE))

        // Step 2: Authenticate via platform AuthProvider
        val result = authProvider.authenticate(
            org.siros.sdk.auth.AuthenticateOptions(
                rpId = rpId,
                challenge = challenge,
                prfSaltsByCredential = prfCandidates.ifEmpty { null },
            )
        )

        // Which cached account just answered. Recorded before the AS is asked,
        // because the AS's answer may be a lifecycle refusal that has to say
        // whose wallet it was about. Nothing sets it if the ceremony never
        // ran, and then a refusal names no account. See [RefusedAccount].
        refused.id = accountForCredential(result.credentialId)

        // Step 3: Complete login with AS
        val credentialJson = kotlinx.serialization.json.buildJsonObject {
            put("id", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.credentialId)))
            put("rawId", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.credentialId)))
            put("type", kotlinx.serialization.json.JsonPrimitive("public-key"))
            put("response", kotlinx.serialization.json.buildJsonObject {
                put("authenticatorData", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.authenticatorData)))
                put("clientDataJSON", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.clientDataJSON)))
                put("signature", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.signature)))
                result.userHandle?.let { put("userHandle", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(it))) }
            })
        }
        val session = authServerClient.loginFinish(
            challengeId = challengeId,
            credential = credentialJson,
        )
        Timber.i("Login successful: ${session.uuid}")

        val credId = extractLastCredentialId()
            ?: throw WalletException("No credential ID after login")
        scopeSessionStoreToCredential(credId)

        // Set up API client with AuthTokens - needed before fetchPrivateData
        // below, in the recovery branch this login may need to take.
        setupApiClientWithTokens()

        val recovered = resolveLoginPrfOutput(credId, rpId)
        finishLogin(
            session.uuid,
            session.displayName,
            credId,
            recovered.prfOutput,
            recovered.recoveredPrfSalt,
            recovered.recoveredHkdfSalt,
            recovered.recoveredHkdfInfo,
            recovered.prefetchedPrivateData,
        )
    }

    private suspend fun legacyLogin(accountId: String?, refused: RefusedAccount) {
        val prfCandidates = loginCandidates(accountId)
        // The legacy client performs the ceremony and the finish inside one
        // call, so it reports the credential itself the moment the ceremony
        // resolves. Reading the provider's last-credential field afterwards
        // would not do: it is shared mutable state, so a concurrent login
        // could overwrite it between this ceremony and this refusal, and the
        // account this names is the one a deactivation deletes.
        val session = legacyAuthClient.login(
            prfSaltsByCredential = prfCandidates.ifEmpty { null },
            onCredentialResolved = { credId -> refused.id = accountForCredential(credId) },
        )
        Timber.i("Legacy login successful: ${session.uuid}")

        val credId = extractLastCredentialId()
            ?: throw WalletException("No credential ID after login")
        scopeSessionStoreToCredential(credId)
        val rpId = legacyAuthClient.lastRpId
            ?: throw WalletException("Missing rpId after login")

        setupApiClient(session)
        legacyAppToken = session.appToken
        sessionStore.appToken = session.appToken

        val recovered = resolveLoginPrfOutput(credId, rpId)
        finishLogin(
            session.uuid,
            session.displayName,
            credId,
            recovered.prfOutput,
            recovered.recoveredPrfSalt,
            recovered.recoveredHkdfSalt,
            recovered.recoveredHkdfInfo,
            recovered.prefetchedPrivateData,
        )
    }

    /** [resolveLoginPrfOutput]'s result - see its own doc comment. */
    private data class RecoveredLoginPrf(
        val prfOutput: PrfOutput,
        val recoveredPrfSalt: ByteArray? = null,
        val recoveredHkdfSalt: ByteArray? = null,
        val recoveredHkdfInfo: ByteArray? = null,
        val prefetchedPrivateData: ByteArray? = null,
    )

    /**
     * extractLastPrfOutput() is non-null exactly when loginCandidates(credId)
     * included this credential - i.e. this device's local account cache
     * already had the right salt on hand for the single evalByCredential
     * ceremony [newAsLogin]/[legacyLogin] just ran. When it's null - most
     * commonly because that local cache was wiped (reinstall, app data
     * cleared, device migration) while the credential itself is perfectly
     * intact in the platform authenticator - recover the real salt from the
     * account's own server-synced privateData container (every PrfKeyInfo
     * entry there carries the exact salt + hkdfSalt/hkdfInfo this credential
     * was registered with, keyed by credentialId - see
     * [KeystoreManager.unlock]'s prfSalt parameter), then spend one more
     * ceremony (one extra tap) getting the real PRF output for it, rather
     * than treating an otherwise-healthy passkey as permanently unusable.
     */
    private suspend fun resolveLoginPrfOutput(credId: ByteArray, rpId: String): RecoveredLoginPrf {
        extractLastPrfOutput()?.let { return RecoveredLoginPrf(prfOutput = it) }
        val privateData = fetchPrivateData()
        val prfKeyInfo = EncryptedContainer.parse(privateData).prfKeys
            .firstOrNull { it.credentialId.contentEquals(credId) }
            ?: throw WalletException("PRF not supported by authenticator — cannot decrypt wallet data")
        val prfOutput = try {
            authProvider.getPrfOutput(credId, prfKeyInfo.prfSalt, rpId)
        } catch (e: AuthException) {
            throw WalletException("PRF not supported by authenticator — cannot decrypt wallet data", e)
        }
        return RecoveredLoginPrf(
            prfOutput = prfOutput,
            recoveredPrfSalt = prfKeyInfo.prfSalt,
            recoveredHkdfSalt = prfKeyInfo.hkdfSalt,
            recoveredHkdfInfo = prfKeyInfo.hkdfInfo,
            prefetchedPrivateData = privateData,
        )
    }

    private suspend fun finishLogin(
        userId: String,
        displayName: String?,
        credId: ByteArray,
        prfOutput: PrfOutput,
        // Non-null exactly when this login recovered PRF from the account's
        // own privateData container (see newAsLogin/legacyLogin) because the
        // local account cache didn't have this credential on file. These
        // are the exact values that credential's own PrfKeyInfo entry was
        // registered with - not a guess - so they take priority over
        // whatever's in [sessionStore] (stale, or simply absent on a device
        // that never completed a normal login for this account). Writing
        // them back into [accountRegistry] below heals that local cache so
        // the *next* login for this account is a normal one-tap
        // loginCandidates() match again, instead of needing this recovery
        // ceremony every time.
        recoveredPrfSalt: ByteArray? = null,
        recoveredHkdfSalt: ByteArray? = null,
        recoveredHkdfInfo: ByteArray? = null,
        prefetchedPrivateData: ByteArray? = null,
    ) {
        val privateData = prefetchedPrivateData ?: fetchPrivateData()

        val params = resolveLoginPrfParams(
            privateData = privateData,
            credId = credId,
            recovered = if (recoveredPrfSalt != null && recoveredHkdfSalt != null && recoveredHkdfInfo != null) {
                PrfParams(recoveredPrfSalt, recoveredHkdfSalt, recoveredHkdfInfo)
            } else null,
            storedPrfSalt = sessionStore.prfSalt?.let { b64Decode(it) },
            storedHkdfSalt = sessionStore.hkdfSalt?.let { b64Decode(it) },
            storedHkdfInfo = sessionStore.hkdfInfo?.let { b64Decode(it) },
            defaultHkdfInfo = HKDF_INFO.toByteArray(Charsets.UTF_8),
        )
        val hkdfSalt = params.hkdfSalt
        val hkdfInfo = params.hkdfInfo
        val prfSaltBytes = params.prfSalt

        keystore.unlock(prfOutput.first, privateData, hkdfSalt, hkdfInfo, prfSaltBytes)
        unlockAvailableKeystores(prfOutput.first, privateData, hkdfSalt, hkdfInfo, prfSaltBytes)

        // Scope session store to this account
        val accountId = "${config.tenantId}:${userId}"
        sessionStore.activeAccountId = accountId
        accountRegistry.activeAccountId = accountId
        sessionStore.userId = userId
        sessionStore.displayName = displayName
        sessionStore.tenantId = config.tenantId
        sessionStore.credentialId = b64UrlEncode(credId)
        sessionStore.prfSalt = b64Encode(prfSaltBytes)
        sessionStore.hkdfSalt = b64Encode(hkdfSalt)
        sessionStore.hkdfInfo = b64Encode(hkdfInfo)

        if (recoveredPrfSalt != null) {
            val existing = accountRegistry.findAccount(accountId)
            val healedPasskey = CachedPasskey(
                credentialId = b64UrlEncode(credId),
                prfSalt = b64Encode(recoveredPrfSalt),
            )
            val passkeys = existing?.passkeys.orEmpty()
                .filterNot { it.credentialId == healedPasskey.credentialId } + healedPasskey
            accountRegistry.upsertAccount(
                (existing ?: CachedAccount(
                    userId = userId,
                    tenantId = config.tenantId,
                    displayName = displayName ?: "",
                    backendUrl = config.backendUrl,
                    hkdfSalt = recoveredHkdfSalt?.let { b64Encode(it) } ?: "",
                    hkdfInfo = recoveredHkdfInfo?.let { b64Encode(it) } ?: "",
                )).copy(passkeys = passkeys)
            )
        }

        // Connect engine with anonymous token (new AS) or app token (legacy AS)
        // A new session: a cut-off met on THIS one deserves its own
        // self-driven re-login, and the 401s of the session it replaced no
        // longer do. See [sessionGeneration].
        connectEngineForNewSession()
        _state.value = WalletState.Ready(
            userId = userId,
            displayName = displayName,
            credentials = credentialStore.getAll(),
        )
        hydrateReloadedCredentials()
        reloadPresentationHistory()
        // Warm the issuer catalog (list and metadata) while the user is still on the home screen.
        issuerCatalog.refreshInBackground(issuerCatalogScopeKey())
    }

    /**
     * After loading credentials from a reimported private-data container
     * (fresh login here, or [unlockKeystore] after [resumeSession]), re-fetch
     * VCTM/MDDL display metadata and re-derive issuedAt/expiresAt for any
     * credential that's missing them.
     *
     * privatedata-spec's container format doesn't persist `metadata`/
     * `issuedAt`/`expiresAt` at all - wallet-frontend's own schema
     * (`WalletSessionEventNewCredential`) has no such fields either, since it
     * re-fetches/derives this live rather than snapshotting it into the
     * encrypted container. Without this, a freshly-reimported credential
     * would display with no VCTM styling/claim labels or expiry indefinitely
     * (metadata is never null for a credential saved earlier in the same
     * session, only for one just reconstructed from a container).
     *
     * ### Never a spinner for nothing
     *
     * Because this runs on every login, a type whose document can't be
     * fetched used to cost the user a network round-trip and a loading
     * indicator on its card on every launch. Two things fix that:
     *
     * 1. The fetchers share [displayMetadataCache], which remembers misses
     *    with backoff. While a retry isn't due, `fetch` returns null at once
     *    with no network.
     * 2. When no document is available, a synthesised
     *    [CredentialUtils.buildFallbackMetadata] is persisted on the
     *    credential (marked [CredentialMetadata.HYDRATION_FALLBACK]) so the
     *    UI has non-null metadata to render the flat layout from
     *    immediately. A fallback still counts as "needs hydration": it is
     *    replaced by real metadata the moment a later fetch succeeds.
     *
     * Credentials are hydrated concurrently (capped at
     * [HYDRATION_PARALLELISM]) so one slow issuer doesn't hold up the rest,
     * but [WalletState.Ready] is re-emitted exactly once at the end, as
     * before. Fire-and-forget: never blocks login/unlock.
     */
    private fun hydrateReloadedCredentials() {
        scope.launch {
            val candidates = credentialStore.getAll().filter { it.metadata?.isFallback != false }
            if (candidates.isEmpty()) return@launch
            val gate = Semaphore(HYDRATION_PARALLELISM)
            val updates = candidates
                .map { cred -> async { gate.withPermit { hydrateOne(cred) } } }
                .awaitAll()
                .filterNotNull()
            if (updates.isEmpty()) return@launch
            updates.forEach { credentialStore.save(it) }
            val fallbacks = updates.count { it.metadata?.isFallback == true }
            Timber.i(
                "Hydrated ${updates.size}/${candidates.size} reloaded credentials " +
                    "(${updates.size - fallbacks} from issuer documents, $fallbacks fallback)",
            )
            val current = _state.value
            if (current is WalletState.Ready) {
                _state.value = current.copy(credentials = credentialStore.getAll())
            }
        }
    }

    /**
     * One credential's share of [hydrateReloadedCredentials]: the credential
     * with whatever could be (re)derived applied, or null when nothing
     * changed - so an existing fallback whose retry isn't due yet is not
     * re-saved on every launch.
     */
    private suspend fun hydrateOne(cred: StoredCredential): StoredCredential? {
        val issuerIdent = cred.credentialIssuerIdentifier
        val configId = cred.credentialConfigurationId
        val canFetch = !issuerIdent.isNullOrBlank() && !configId.isNullOrBlank()
        // Only synthesise a fallback when there is no metadata at all; an
        // existing fallback stays as it is until a real document replaces it.
        fun fallbackIfNone(): CredentialMetadata? =
            if (cred.metadata == null) CredentialUtils.buildFallbackMetadata(cred) else null

        if (cred.format == "mso_mdoc") {
            // mdoc has no JWT iat/exp claims to re-derive here (ISO 18013-5
            // validity lives in the MSO's validityInfo, inside issuerAuth -
            // deliberately not parsed by this wallet, see MdocCbor's doc
            // comment: MSO parsing is a verifier-side concern this holder
            // doesn't need). Only metadata (via MDDLSchema) is re-hydrated.
            val mddlSchema = if (canFetch) {
                try {
                    mddlSchemaFetcher.fetch(
                        issuerUrl = issuerIdent!!,
                        scope = configId!!,
                        // The docType is parseable from the credential's own
                        // MSO, so the registry-first strategy can run - and
                        // the cache key then matches what issuance wrote.
                        vct = CredentialUtils.parseMdocDocument(cred)?.docType,
                        registryUrl = registryUrl,
                    )
                } catch (e: Exception) {
                    Timber.w(e, "Failed to re-fetch MDDL schema for reloaded credential ${cred.id}")
                    null
                }
            } else {
                null
            }
            val metadata = mddlSchema?.let {
                CredentialUtils.buildMdocMetadata(
                    offer = CredentialOffer(
                        credentialConfigurationId = configId!!,
                        credentialIssuerIdentifier = issuerIdent!!,
                        credentialName = cred.format,
                        issuerName = issuerIdent,
                        format = cred.format,
                    ),
                    mddlSchema = it,
                )
            } ?: fallbackIfNone()
            return metadata?.let { cred.copy(metadata = it) }
        }

        // A JWP (or anything else that isn't `<jwt>~...`) has no parseable
        // payload here; it still gets a VCTM attempt and a fallback rather
        // than being skipped and left spinning.
        val payload = CredentialUtils.parseJwtPayload(cred.raw)
        val issuedAt = payload?.get("iat")?.jsonPrimitive?.longOrNull
        val expiresAt = payload?.get("exp")?.jsonPrimitive?.longOrNull
        val vct = payload?.get("vct")?.jsonPrimitive?.contentOrNull
        val vctm = if (canFetch) {
            try {
                vctmFetcher.fetch(
                    issuerUrl = issuerIdent!!,
                    scope = configId!!,
                    vct = vct,
                    registryUrl = registryUrl,
                )
            } catch (e: Exception) {
                Timber.w(e, "Failed to re-fetch VCTM for reloaded credential ${cred.id}")
                null
            }
        } else {
            null
        }
        val metadata = vctm?.let {
            CredentialUtils.buildMetadata(
                offer = CredentialOffer(
                    credentialConfigurationId = configId ?: "",
                    credentialIssuerIdentifier = issuerIdent ?: "",
                    credentialName = cred.format,
                    issuerName = issuerIdent ?: "",
                    format = cred.format,
                ),
                vctm = it,
                rawCredential = cred.raw,
            )
        } ?: fallbackIfNone()
        val newIssuedAt = issuedAt ?: cred.issuedAt
        val newExpiresAt = expiresAt ?: cred.expiresAt
        if (metadata == null && newIssuedAt == cred.issuedAt && newExpiresAt == cred.expiresAt) return null
        return cred.copy(
            metadata = metadata ?: cred.metadata,
            issuedAt = newIssuedAt,
            expiresAt = newExpiresAt,
        )
    }

    /**
     * Resolves which auth flow to use from [WalletConfig.useLegacyAuth]
     * alone - no longer auto-detected by probing the backend. See that
     * field's doc comment for why: every backend this SDK talks to already
     * runs the new AS, so the probe was pure per-connect overhead, and an
     * explicit config gate is more auditable than an implicit runtime guess
     * for something this security-sensitive anyway.
     */
    private fun ensureAuthMode() {
        if (authMode == AuthMode.UNKNOWN) {
            authMode = if (config.useLegacyAuth) AuthMode.LEGACY_AS else AuthMode.NEW_AS
            Timber.i("Auth mode for ${config.backendUrl} (tenant=${config.tenantId}): $authMode")
        }
    }

    /**
     * Disconnect from the wallet backend, lock the keystore,
     * and clear session data.
     */
    fun logout() {
        endSessionLocally()
        // Ending the server session too is what makes this a logout rather
        // than a local teardown. Fire-and-forget is safe *here* because the
        // wallet then sits on the login screen: any login that follows is a
        // deliberate user action far removed from this DELETE. It is NOT safe
        // on the lifecycle-blocked path, where the app may retry within
        // milliseconds - see [endSessionLocally].
        scope.launch {
            try {
                authServerClient.logout()
            } catch (e: Exception) {
                Timber.w(e, "AS logout failed (non-fatal)")
            }
        }
        _state.value = disconnectedState()
        Timber.i("Logged out")
    }

    /**
     * Everything [logout] does except ending the server session: drop the
     * engine, the WMP peer, the API client, the cached tokens, the keystore
     * and the account-scoped session, and end this session's generation.
     *
     * The lifecycle-blocked path uses this rather than [logout]. A suspended
     * instance is reactivated from another device and the app then retries
     * [login], which reuses the same AS session cookie - an unawaited
     * `DELETE /auth/session` from the block could land *after* that
     * `loginFinish` and invalidate the session the retry had just
     * established. There is also nothing to end: the backend has already
     * refused this installation.
     */
    private fun endSessionLocally() {
        val peer = endSessionLocallyCommon()
        closeWmpPeer(peer)
        scope.launch {
            try {
                authTokens.clear()
            } catch (e: Exception) {
                Timber.w(e, "Clearing cached tokens failed (non-fatal)")
            }
        }
    }

    /**
     * [endSessionLocally] for [wipeLocalState]: the WMP peer close and the
     * token-cache clear are awaited here instead of being fired on [scope],
     * and neither exception is swallowed, so [runLocalWipe] can report the
     * "session" step as failed rather than returning while that cleanup is
     * still in flight - or silently dropped - after a wipe claims it is
     * complete. Not used by [logout] or the lifecycle-blocked path, which
     * document why fire-and-forget is correct for them.
     */
    private suspend fun endSessionLocallyAwaited() {
        val peer = endSessionLocallyCommon()
        peer?.close()
        authTokens.clear()
    }

    /**
     * The teardown [endSessionLocally] and [endSessionLocallyAwaited] share.
     * Returns the WMP peer captured BEFORE the field is nulled (the old
     * asynchronous `wmpPeer?.close()` read it AFTER and so never closed it),
     * leaving how it is closed - and awaited or not - to the caller.
     */
    private fun endSessionLocallyCommon(): org.siros.sdk.transport.wmp.WmpPeer? {
        // Presentations still waiting for an answer belong to the session that ends here.
        presentationLinks?.releaseInFlight()
        // A zkp_req signing still waiting on the user belongs to the session that ends here: nothing of it may act on a later one.
        stopAllZkSigning()
        // Cancels every coroutine of this ended session's own connection - see connectionScope's doc comment.
        connectionScope?.cancel()
        // A flow id of this ended session reused by a later one must not inherit its consent - see the doc comment.
        clearPerFlowAuthorizationState()
        engineStateJob?.cancel()
        engineStateJob = null
        engineSession?.disconnect()
        engineSession = null
        val peer = wmpPeer
        wmpPeer = null
        credentialNotifier = null
        // The response keys and everything opened with them are session material: gone with the session, synchronously,
        // not at the next connection (a wallet that stays logged out never makes one).
        blindIssuance.clear()
        dropAllHolderCommitments()
        // The issuer catalog belongs to the session's user: unreadable from here on, the stored copy removed in the background.
        issuerCatalog.clearMemory()
        kotlinx.coroutines.CoroutineScope(Dispatchers.IO).launch { issuerCatalog.clearStore() }
        keystore.lock()
        sessionStore.clear()  // clears active account's session only
        accountRegistry.activeAccountId = null
        apiClient = null
        legacyAppToken = null
        // The WIA cache is wallet-wide but the instance key it attests is
        // account-scoped, so a WIA kept across a logout would answer
        // [thisInstanceId] (and `wallet_instance_id`) with the PREVIOUS
        // account's thumbprint for the next one. It is cheap to reissue.
        cachedWia = null
        cachedWiaExpiresAt = 0
        // This session is over: a 401 still in flight from it must not be
        // taken for a cut-off worth re-logging in from, and a self-driven
        // re-login suspended in the old session's teardown must abandon
        // rather than resurrect what the user just ended.
        bumpSessionGeneration()
        return peer
    }

    /**
     * Resume a previous session without requiring a new WebAuthn assertion.
     *
     * Uses stored `appToken` + `refreshToken` from the previous login.
     * If the stored token is expired, it will be refreshed automatically.
     * Falls back to [WalletState.Disconnected] if no session is stored.
     *
     * Call this on app startup before showing the login screen.
     */
    suspend fun resumeSession() {
        // Restore the active account ID so the session store reads the right data
        val activeId = accountRegistry.activeAccountId
        if (activeId != null) {
            sessionStore.activeAccountId = activeId
        }
        val userId = sessionStore.userId
        if (userId == null) {
            Timber.d("No stored session to resume")
            return
        }
        _state.value = WalletState.Connecting
        try {
            ensureAuthMode()
            val displayName = sessionStore.displayName

            if (authMode == AuthMode.LEGACY_AS) {
                // Legacy mode: verify the stored appToken is still valid by fetching account info
                val storedAppToken = sessionStore.appToken
                if (storedAppToken.isNullOrBlank()) {
                    Timber.i("No stored legacy appToken, need re-login")
                    sessionStore.clear()
                    _state.value = disconnectedState()
                    return
                }
                legacyAppToken = storedAppToken
                setupApiClient(AuthSession(appToken = storedAppToken, uuid = userId, displayName = displayName))
                try {
                    apiClient?.getAccountInfo()
                } catch (e: Exception) {
                    Timber.i("Legacy session invalid, need re-login")
                    sessionStore.clear()
                    apiClient = null
                    legacyAppToken = null
                    _state.value = disconnectedState()
                    return
                }
            } else {
                // Set up the API client using AuthTokens (session cookie handles auth)
                setupApiClientWithTokens()

                // Verify the session is still valid by requesting a backend token
                try {
                    authTokens.ensureBackendToken()
                } catch (e: AuthException) {
                    if (handleLifecycleRefusal(e, activeId)) return
                    Timber.i("Session cookie expired, need re-login")
                    sessionStore.clear()
                    apiClient = null
                    _state.value = disconnectedState()
                    return
                }
            }

            // Unlock keystore from stored private data if available
            val storedJwe = sessionStore.privateDataJwe
            val hkdfSalt = sessionStore.hkdfSalt?.let { b64Decode(it) }
            val hkdfInfo = sessionStore.hkdfInfo?.let { b64Decode(it) }

            // Connect the engine with the appropriate token
            connectEngineWithToken()

            if (storedJwe != null && hkdfSalt != null && hkdfInfo != null) {
                _state.value = WalletState.KeystoreLocked(
                    userId = userId,
                    displayName = displayName,
                )
                Timber.i("Session resumed for user $userId (keystore locked — call unlockKeystore())")
            } else {
                _state.value = WalletState.Ready(
                    userId = userId,
                    displayName = displayName,
                    credentials = emptyList(),
                )
                // Same reason as unlockKeystore's identical call: this path also lands directly in Ready, so without
                // it the issuer catalog is never scheduled for a refresh here, and a stale persisted snapshot (or an
                // empty one) can sit unrefreshed until something else happens to trigger a read.
                issuerCatalog.refreshInBackground(issuerCatalogScopeKey())
                Timber.i("Session resumed for user $userId (no private data)")
            }
        } catch (e: SirosException) {
            if (handleLifecycleRefusal(e, activeId)) return
            Timber.e(e, "Session resume failed")
            _state.value = disconnectedState()
        } catch (e: Exception) {
            if (handleLifecycleRefusal(e, activeId)) return
            Timber.e(e, "Session resume failed")
            _state.value = disconnectedState()
        }
    }

    /**
     * Unlock the keystore after a session resume.
     *
     * Call this when the wallet is in [WalletState.KeystoreLocked].
     * Triggers a WebAuthn assertion (biometric prompt) to obtain the PRF
     * output needed to decrypt the keystore and credentials.
     *
     * After a successful unlock the state transitions to [WalletState.Ready].
     */
    suspend fun unlockKeystore() {
        val current = _state.value
        if (current !is WalletState.KeystoreLocked) {
            Timber.w("unlockKeystore called but state is $current")
            return
        }
        // The session this unlock belongs to, captured before anything can end
        // it, so a lifecycle refusal met here names the right account.
        val refusedAccountId = accountRegistry.activeAccountId
        try {
            val storedPrfSalt = sessionStore.prfSalt?.let { b64Decode(it) }
            // Per-credential salts for every passkey this account has
            // locally cached (mirrors [loginCandidates]/the full-login path):
            // a resumed unlock also offers "any selectable passkey" at the OS
            // level, and sessionStore.prfSalt/hkdfSalt only ever hold ONE
            // passkey's values (whichever was active when the session was
            // last persisted). Without evalByCredential, picking a passkey
            // added later gets its PRF evaluated with an earlier passkey's
            // salt, and HKDF derivation below would then also use the wrong
            // wrapping parameters unless resolved from the ANSWERING
            // credential's own container entry - which this candidate list is
            // also used to identify.
            val unlockCandidates = loginCandidates(accountRegistry.activeAccountId ?: sessionStore.activeAccountId)
            // Which passkey answered, and for which RP: the stored salt only
            // fits the stored passkey (see [resolveUnlockPrf]).
            var answeredCredId: ByteArray? = null
            var answeredRpId: String? = null
            val ceremonyPrfOutput = if (authMode == AuthMode.LEGACY_AS) {
                // Legacy backend: re-authenticate via the wallet-backend endpoint
                val session = legacyAuthClient.login(
                    prfSalt = storedPrfSalt,
                    prfSaltsByCredential = unlockCandidates.ifEmpty { null },
                )
                legacyAppToken = session.appToken
                sessionStore.appToken = session.appToken
                answeredCredId = extractLastCredentialId()
                answeredRpId = legacyAuthClient.lastRpId
                extractLastPrfOutput()
                    ?: throw WalletException("PRF not available from authenticator")
            } else {
                // New AS: use AS login flow to get PRF output via biometric assertion
                val challengeResponse = authServerClient.loginBegin()
                val challengeId = challengeResponse["challengeId"]?.jsonPrimitive?.contentOrNull
                    ?: throw WalletException("Missing challengeId")
                val getOptions = challengeResponse["getOptions"]?.jsonObject
                    ?: throw WalletException("Missing getOptions")
                val publicKey = getOptions["publicKey"]?.jsonObject
                    ?: throw WalletException("Missing publicKey")
                val rpId = publicKey["rpId"]?.jsonPrimitive?.contentOrNull
                    ?: throw WalletException("Missing rpId")
                val challenge = WebAuthnAuthClient.decodeBase64Url(publicKey["challenge"]?.jsonPrimitive?.contentOrNull
                    ?: throw WalletException(MISSING_CHALLENGE))

                val result = authProvider.authenticate(
                    org.siros.sdk.auth.AuthenticateOptions(
                        rpId = rpId,
                        challenge = challenge,
                        prfSalt = storedPrfSalt,
                        prfSaltsByCredential = unlockCandidates.ifEmpty { null },
                    )
                )

                // Complete login with AS (also refreshes the session cookie)
                val credentialJson = kotlinx.serialization.json.buildJsonObject {
                    put("id", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.credentialId)))
                    put("rawId", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.credentialId)))
                    put("type", kotlinx.serialization.json.JsonPrimitive("public-key"))
                    put("response", kotlinx.serialization.json.buildJsonObject {
                        put("authenticatorData", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.authenticatorData)))
                        put("clientDataJSON", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.clientDataJSON)))
                        put("signature", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(result.signature)))
                        result.userHandle?.let { put("userHandle", kotlinx.serialization.json.JsonPrimitive(WebAuthnAuthClient.encodeBase64Url(it))) }
                    })
                }
                authServerClient.loginFinish(challengeId = challengeId, credential = credentialJson)

                // Same reason as finishLogin's identical assignment: this is
                // also a completed passkey ceremony, and a session resumed
                // from an older SDK (or one whose stored id went stale) would
                // otherwise reach WIA generation with no `credential_id` to
                // bind the instance to. The store is already scoped to the
                // resumed account here.
                sessionStore.credentialId = b64UrlEncode(result.credentialId)
                answeredCredId = result.credentialId
                answeredRpId = rpId

                extractLastPrfOutput()
                    ?: throw WalletException("PRF not available from authenticator")
            }

            val storedJwe = sessionStore.privateDataJwe
            val privateData = storedJwe?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
            // The salt the ceremony actually evaluated PRF with for the
            // credential that answered: its own entry in [unlockCandidates]
            // when evalByCredential found one (the normal case for any
            // passkey, old or newly added), else [storedPrfSalt] (the
            // single-salt fallback CredentialManagerAuthProvider itself falls
            // back to when no candidates were supplied).
            val answeredPrfSalt = answeredCredId
                ?.let { id -> unlockCandidates.firstOrNull { it.first.contentEquals(id) }?.second }
                ?: storedPrfSalt
            val unlock = resolveUnlockPrf(
                privateData = privateData,
                credId = answeredCredId,
                rpId = answeredRpId,
                ceremonyPrfSalt = answeredPrfSalt,
                ceremonyPrfOutput = ceremonyPrfOutput,
                storedHkdfSalt = sessionStore.hkdfSalt?.let { b64Decode(it) },
                storedHkdfInfo = sessionStore.hkdfInfo?.let { b64Decode(it) },
                defaultHkdfInfo = HKDF_INFO.toByteArray(Charsets.UTF_8),
                reEvaluate = { id, salt, rp -> authProvider.getPrfOutput(id, salt, rp) },
            )
            keystore.unlock(unlock.prfOutput.first, privateData, unlock.hkdfSalt, unlock.hkdfInfo)
            unlockAvailableKeystores(unlock.prfOutput.first, privateData, unlock.hkdfSalt, unlock.hkdfInfo)

            _state.value = WalletState.Ready(
                userId = current.userId,
                displayName = current.displayName,
                credentials = credentialStore.getAll(),
            )
            hydrateReloadedCredentials()
            reloadPresentationHistory()
            issuerCatalog.refreshInBackground(issuerCatalogScopeKey())
            Timber.i("Keystore unlocked after session resume")
        } catch (e: KeystoreException) {
            Timber.e(e, "Keystore unlock failed: corrupt container")
            _state.value = WalletState.Error(e.message ?: "Keystore unlock failed")
        } catch (e: AuthException) {
            if (handleLifecycleRefusal(e, refusedAccountId)) return
            Timber.e(e, "Keystore unlock failed: authentication error")
            _state.value = WalletState.Error(e.message ?: "Authentication failed")
        } catch (e: SirosException) {
            if (handleLifecycleRefusal(e, refusedAccountId)) return
            Timber.e(e, "Keystore unlock failed")
            _state.value = WalletState.Error(e.message ?: "Keystore unlock failed")
        } catch (e: Exception) {
            if (handleLifecycleRefusal(e, refusedAccountId)) return
            Timber.e(e, "Keystore unlock failed")
            _state.value = WalletState.Error(e.message ?: "Keystore unlock failed")
        }
    }

    /**
     * Release all resources held by this wallet instance.
     *
     * Call this when the host Activity is destroyed or the wallet is
     * no longer needed. After calling [destroy], this instance must
     * not be used again — create a new one with [create].
     */
    fun destroy() {
        // Same reason as logout()'s: a self-driven re-login still suspended in
        // the old session's teardown must not log back in after the host has
        // torn this wallet down. The flag is what stops a *later* signal - the
        // state is deliberately left as it was (a destroyed wallet is not a
        // logged-out one), so it would otherwise still look replaceable.
        isDestroyed = true
        org.siros.sdk.credentials.CredentialDisclosureGuard.unregister(this)
        bumpSessionGeneration()
        activity.applicationContext.unregisterComponentCallbacks(memoryPressureCallbacks)
        circuitCatalogRefreshJob?.cancel()
        issuerCatalog.clearMemory()
        kotlinx.coroutines.CoroutineScope(Dispatchers.IO).launch { issuerCatalog.clearStore() }
        circuitCatalogNetworkCallback?.let {
            try {
                (activity.applicationContext.getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager)
                    ?.unregisterNetworkCallback(it)
            } catch (e: Exception) {
                Timber.w(e, "circuit catalog refresh: unregistering the connectivity callback failed")
            }
        }
        releaseAllZkProvers()
        engineSession?.disconnect()
        engineSession = null
        closeWmpPeer(wmpPeer)
        wmpPeer = null
        credentialNotifier = null
        blindIssuance.clear()
        dropAllHolderCommitments()
        keystore.lock()
        apiClient = null
        // connectionScope has its own standalone SupervisorJob (see its doc comment), so it is NOT a child of
        // supervisorJob below and would otherwise keep running after this instance is torn down.
        connectionScope?.cancel()
        supervisorJob.cancel()
        Timber.i("Wallet instance destroyed")
    }

    /**
     * The DIIP profile version this wallet targets when it speaks
     * [InteropProfile.DIIP] - see [DiipProfile]. Read from
     * [WalletConfig.diipProfile]; defaults to the newest this SDK implements.
     */
    val diipProfile: DiipProfile get() = config.diipProfile

    /**
     * The OID4VCI `authorization_details` to start this issuance with, from
     * the offer already resolved into [activeOffer].
     *
     * DIIP requires a Wallet to be able to ask for a credential configuration
     * this way as well as by `scope`. This SDK never builds the Authorization
     * Request - the engine does, for every transport - so the wallet states
     * the intent and the engine forwards it (see
     * `FlowStartMessage.authorizationDetails`). wallet-frontend makes the same
     * split for the same reason, and the two have to agree: same engine, same
     * issuers.
     *
     * Null when the offer could not be resolved, which leaves the `scope` path
     * exactly as it was.
     */
    private fun authorizationDetailsForActiveOffer(): List<AuthorizationDetail>? =
        AuthorizationDetails.build(activeOffer?.credentialConfigurationId)

    /**
     * The interoperability profile this wallet speaks with [issuer] when
     * nothing else decides - see [InteropProfile].
     *
     * A per-Issuer override wins over the wallet-wide default. The match is
     * by prefix so that a `credential_issuer` with a path under a configured
     * base counts, and the longest configured prefix wins so a specific entry
     * is not shadowed by a broader one. This is an escape hatch for an Issuer
     * whose metadata is wrong, not the normal path: see [holderBindingFor].
     */
    fun interopProfileFor(issuer: String?): InteropProfile {
        if (issuer == null) return config.interopProfile
        return config.issuerInteropProfiles.entries
            .filter { matchesIssuer(issuer, it.key) }
            .maxByOrNull { it.key.length }
            ?.value
            ?: config.interopProfile
    }

    /**
     * Whether [issuer] is [configured] or a path under it.
     *
     * Compared as URLs, not as strings. A string prefix test matches
     * `https://issuer.example.evil` against an override for
     * `https://issuer.example` - a different domain handed another issuer's
     * configuration - and `https://issuer.example@evil.com/x` too, where the
     * part that looks like the configured issuer is only userinfo and the real
     * host is someone else's. Both are the same bug wearing different clothes:
     * whoever controls the matched string controls which profile is used.
     *
     * So: scheme, host and port must be equal, the path must be the configured
     * one or a segment under it, and a URL carrying userinfo never matches -
     * a legitimate `credential_issuer` has none, and accepting one only
     * reopens the trick above.
     */
    /** The port a URI actually addresses: the explicit one, else the scheme's default. */
    private fun effectivePort(uri: java.net.URI): Int = when {
        uri.port != -1 -> uri.port
        uri.scheme.equals("https", ignoreCase = true) -> 443
        uri.scheme.equals("http", ignoreCase = true) -> 80
        else -> -1
    }

    private fun matchesIssuer(issuer: String, configured: String): Boolean = try {
        val a = java.net.URI(issuer).normalize()
        val b = java.net.URI(configured).normalize()
        val sameOrigin = a.userInfo == null && b.userInfo == null &&
            a.scheme.equals(b.scheme, ignoreCase = true) &&
            a.host.equals(b.host, ignoreCase = true) &&
            // Effective ports, not the literal ones: URI.getPort() is -1 when
            // the port is implicit, so comparing directly makes
            // `https://issuer.example` and `https://issuer.example:443` look
            // like different issuers and silently drops the override.
            effectivePort(a) == effectivePort(b)
        if (!sameOrigin) {
            false
        } else {
            val base = b.path.orEmpty().trimEnd('/')
            val path = a.path.orEmpty().trimEnd('/')
            path == base || (base.isEmpty() && path.isNotEmpty()) || path.startsWith("$base/")
        }
    } catch (e: Exception) {
        Timber.w(e, "Ignoring an unparseable issuer override")
        false
    }

    /**
     * How the Holder's key should be named in an OID4VCI proof to [issuer] -
     * the one thing HAIP and DIIP genuinely disagree about, and something
     * OID4VCI makes a per-issuance choice.
     *
     * **Negotiated, not configured.** The Issuer's own
     * `cryptographic_binding_methods_supported` for the configuration being
     * issued says which identifier it can verify, so a wallet holding
     * credentials from a HAIP ecosystem and a DIIP ecosystem shapes each
     * proof to its Issuer without anyone choosing a profile. A user cannot
     * reasonably be asked which of two interoperability profiles an issuer
     * they just scanned belongs to, and does not have to be.
     *
     * The configured profile is only the fallback, for an Issuer that
     * advertises nothing usable - and [config]'s per-Issuer override the
     * escape hatch above that, for one that advertises the wrong thing.
     *
     * Handed to [KeystoreManager.generateProof] so the keystore never has to
     * know about issuers.
     */
    fun holderBindingFor(issuer: String?): HolderBinding {
        // An explicit per-Issuer override comes first. It exists precisely for
        // an Issuer whose metadata advertises the wrong thing, so letting the
        // metadata win would leave it with nothing to override.
        issuerOverrideFor(issuer)?.let { override ->
            Timber.d("Holder binding for ${issuer ?: "the active issuer"}: ${override.holderBinding} (configured override)")
            return override.holderBinding
        }

        // The offer's identifier and the one the proof is being signed for are
        // compared the way an override is, not as raw strings: the same issuer
        // routinely writes itself with and without a trailing slash, or with
        // an explicit :443. Treating those as different issuers would discard
        // what the Issuer advertised and fall back to the configured profile -
        // silently sending a DIIP-only Issuer the HAIP proof shape.
        val advertised = activeOffer
            ?.takeIf { sameAdvertisedIssuer(it.credentialIssuerIdentifier, issuer) }
            ?.cryptographicBindingMethodsSupported
        HolderBinding.negotiate(advertised)?.let { negotiated ->
            Timber.d("Holder binding for ${issuer ?: "the active issuer"}: $negotiated (advertised: $advertised)")
            return negotiated
        }
        return config.interopProfile.holderBinding
    }

    /**
     * Whether the active offer's issuer is the one a proof is being signed
     * for. A null [issuer] means the caller did not say, in which case the
     * active offer is the only issuance in flight and does apply.
     */
    private fun sameAdvertisedIssuer(offerIssuer: String?, issuer: String?): Boolean {
        if (issuer == null) return true
        if (offerIssuer == null) return false
        if (offerIssuer == issuer) return true
        return matchesIssuer(issuer, offerIssuer)
    }

    /** The configured override for [issuer], if a specific one was set. */
    private fun issuerOverrideFor(issuer: String?): InteropProfile? {
        if (issuer == null) return null
        return config.issuerInteropProfiles.entries
            .filter { matchesIssuer(issuer, it.key) }
            .maxByOrNull { it.key.length }
            ?.value
    }

    /**
     * Resolves the DIDs this wallet encounters, for Issuer and Verifier
     * identities.
     *
     * `did:jwk` resolves offline - the key is the identifier. Everything else
     * goes to the backend, which delegates to go-trust: which document is
     * authoritative for an identifier is a trust decision, and it belongs to
     * the deployment's trust registry rather than to this wallet fetching
     * whatever a domain serves.
     */
    val didResolver: DidResolver = DidResolver(
        profile = config.diipProfile,
        delegate = { did -> apiClient?.resolveDid(did) },
    )

    /**
     * Runs DIIP's Validity and Revocation Algorithm. One per wallet
     * instance, so the Token Status List it fetches is fetched once and
     * shared by every credential pointing into it.
     */
    private val credentialStatusEvaluator = CredentialStatusEvaluator(
        statusListClient = TokenStatusListClient(
            httpGet = ::fetchPublicUrl,
            resolveIssuerKey = ::resolveIssuerSigningKey,
        ),
        clockToleranceSeconds = config.clockToleranceSeconds,
    )

    /** Cached statuses, so a UI can read one without re-running the algorithm per frame. */
    private val credentialStatuses = java.util.concurrent.ConcurrentHashMap<Long, CredentialStatus>()

    /**
     * Evaluate one credential's status - its validity window, then the
     * issuer's Token Status List.
     *
     * The result is cached; [refreshCredentialStatuses] re-runs it. A status
     * list that cannot be reached leaves the credential [CredentialStatus.VALID]
     * rather than hiding it, which is what keeps the wallet usable offline.
     */
    suspend fun credentialStatus(credential: StoredCredential): CredentialStatus {
        // A credential whose validity data will not parse is not a valid one.
        // Collapsing the parse failure into "no claims" and then into VALID
        // let malformed - or deliberately malformed - MSO content skip both
        // the validity window and the revocation check entirely.
        val claims = try {
            CredentialUtils.parseValidityClaims(credential)
        } catch (e: Exception) {
            Timber.w(e, "Could not read validity claims from credential ${credential.id}")
            credentialStatuses[credential.id] = CredentialStatus.UNKNOWN
            return CredentialStatus.UNKNOWN
        } ?: return CredentialStatus.VALID

        // An mdoc's normalised claims carry no `iss`, so the credential's own
        // stored issuer identifier is what binds its Status List Token to an
        // issuer. Without it that check is skipped for every mdoc.
        val status = credentialStatusEvaluator.evaluate(
            claims,
            credentialIssuer = credential.credentialIssuerIdentifier,
        )
        credentialStatuses[credential.id] = status
        return status
    }

    /**
     * The last known status of a credential, without network access or
     * re-evaluation - for synchronous call sites such as a Compose render.
     * [CredentialStatus.VALID] until [refreshCredentialStatuses] has run.
     */
    fun cachedCredentialStatus(credentialId: Long): CredentialStatus =
        credentialStatuses[credentialId] ?: CredentialStatus.VALID

    /** Re-evaluate every held credential, and return the statuses by credential id. */
    suspend fun refreshCredentialStatuses(): Map<Long, CredentialStatus> {
        val statuses = credentialStore.getAll().associate { it.id to credentialStatus(it) }
        credentialStatuses.keys.retainAll(statuses.keys)
        return statuses
    }

    /**
     * Fetch a URL that belongs to a third party - an issuer's Status List
     * Token, named by a URI inside the credential itself.
     *
     * Only documents whose location the credential already states, never DID
     * resolution: which document is authoritative for an identifier is
     * go-trust's decision (see [didResolver]). The Status List Token's own
     * signing key is still resolved through that path, so fetching the list
     * is not a trust decision - an unverifiable one is reported as an
     * unavailable status, not as a valid credential.
     *
     * These carry NO wallet credentials: attaching this wallet's bearer token
     * or tenant id to a request at an arbitrary domain would leak them (see
     * [fetchTypeMetadataUrl] for the same rule).
     */
    private suspend fun fetchPublicUrl(url: String, headers: Map<String, String> = emptyMap()): String? =
        withContext(Dispatchers.IO) {
            runCatching { followPublicRedirects(url, headers) }.getOrElse {
                Timber.d(it, "Could not fetch $url")
                null
            }
        }

    /**
     * Fetch [url], following redirects by hand so that every hop is checked by
     * [isPublicFetchAllowed], not just the first.
     *
     * Returns null as soon as a hop would go somewhere the rule refuses, or
     * when the chain runs longer than [MAX_PUBLIC_REDIRECTS] - a redirect loop
     * is not something to keep walking.
     */
    private fun followPublicRedirects(url: String, headers: Map<String, String>): String? {
        var next: String? = url
        repeat(MAX_PUBLIC_REDIRECTS + 1) {
            val current = next ?: return null
            if (!isPublicFetchAllowed(current)) {
                Timber.d("Refusing to fetch $current: third-party fetches are HTTPS only, without userinfo")
                return null
            }
            val builder = Request.Builder().url(current).get()
            headers.forEach { (name, value) -> builder.header(name, value) }
            thirdPartyHttpClient.newCall(builder.build()).execute().use { response ->
                if (response.isRedirect) {
                    // Resolved against the current URL, since a Location may be
                    // relative - and then checked on the next turn of the loop.
                    next = response.header("Location")
                        ?.let { response.request.url.resolve(it)?.toString() }
                    return@use
                }
                return if (response.isSuccessful) response.body?.string() else null
            }
        }
        Timber.d("Refusing to follow more than $MAX_PUBLIC_REDIRECTS redirects from $url")
        return null
    }

    /**
     * The client third-party fetches go out on: [httpClient] with its cookie
     * jar and any authenticators removed.
     *
     * Not attaching an `Authorization` header is not enough on its own to say
     * a request carries no wallet credentials. The shared client holds an
     * [org.siros.sdk.auth.InMemoryCookieJar], and a cookie set by one of this
     * wallet's own hosts would ride along to a third-party domain that
     * happens to match - a credential leak that no call site can see, because
     * nothing at the call site mentions cookies.
     *
     * Redirects are off as well. [isPublicFetchAllowed] checks the URL this
     * wallet asks for, but OkHttp follows redirects by default, so without
     * this a status-list or metadata URL could answer with a 302 to somewhere
     * the rule would have refused - `http://`, or an `https://user@host/` that
     * makes a host look like one it is not - and serve the JWKS or the status
     * token from there. `followSslRedirects(false)` alone only covers the
     * cross-protocol half of that.
     *
     * Following them by hand instead keeps one predicate for the first request
     * and every hop after it: a rule enforced only on the first request is not
     * a rule. See [followPublicRedirects].
     */
    private val thirdPartyHttpClient: OkHttpClient by lazy {
        httpClient.newBuilder()
            .cookieJar(okhttp3.CookieJar.NO_COOKIES)
            .authenticator(okhttp3.Authenticator.NONE)
            .cache(null)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }

    /**
     * The signing key an issuer publishes, for verifying a Status List Token
     * it signed. Only DID-identified issuers are answered here - DIIP
     * identifies Issuers by `did:jwk` or `did:web`, and a status list signed
     * by anything else carries its own `x5c` or goes unverified (which the
     * reader reports as an unavailable status, never as a valid one).
     */
    /**
     * The signing key an HTTPS-identified Issuer publishes, from its SD-JWT VC
     * issuer metadata (`jwks`, or `jwks_uri`).
     *
     * Most Issuers are identified by an HTTPS URL rather than a DID, so
     * without this the Token Status List could never be verified for them and
     * every revocation check would degrade to "unavailable" - which this SDK
     * deliberately treats as usable, so revocation would silently never apply.
     *
     * This is not a trust decision and does not pretend to be one. The path is
     * derived from the Issuer's own identifier, so there is no choice of
     * authority to make - unlike DID method resolution, which is go-trust's
     * (see [didResolver]). Whether this Issuer is trusted at all is answered
     * by the issuer trust list, the same as for the credential itself; all
     * this does is obtain the key that Issuer publishes under its own name.
     *
     * The well-known suffix moves with the profile: SD-JWT VC renamed it
     * between drafts, so it comes from [DiipProfile.sdJwtVcIssuerMetadataPath]
     * rather than being hardcoded. Both spellings are tried, since an issuer
     * pinned to the other draft is common.
     */
    private suspend fun resolveHttpsIssuerSigningKey(issuer: String, kid: String?): com.nimbusds.jose.jwk.JWK? {
        // Case-insensitively, the way isPublicFetchAllowed parses it: URI
        // schemes are case-insensitive, so rejecting `HTTPS://issuer.example`
        // here would leave that issuer's status list unverifiable and its
        // revocation silently never applied.
        if (!issuer.startsWith("https://", ignoreCase = true)) return null
        val base = issuer.trimEnd('/')
        val paths = linkedSetOf(
            config.diipProfile.sdJwtVcIssuerMetadataPath,
            "/.well-known/jwt-vc-issuer",
            "/.well-known/vc-issuer",
        )
        for (path in paths) {
            val body = fetchPublicUrl("$base$path") ?: continue
            val keys = runCatching { issuerJwks(body) }.getOrNull() ?: continue
            selectIssuerKey(keys, kid)?.let { return it }
        }
        return null
    }

    /** The JWK set an SD-JWT VC issuer metadata document points at, inline or by reference. */
    private suspend fun issuerJwks(metadataBody: String): List<com.nimbusds.jose.jwk.JWK>? {
        val metadata = json.parseToJsonElement(metadataBody).jsonObject
        (metadata["jwks"] as? JsonObject)?.let { inline ->
            return com.nimbusds.jose.jwk.JWKSet.parse(inline.toString()).keys
        }
        val uri = metadata["jwks_uri"]?.jsonPrimitive?.contentOrNull ?: return null
        val body = fetchPublicUrl(uri) ?: return null
        return com.nimbusds.jose.jwk.JWKSet.parse(body).keys
    }

    @Suppress("unused") // referenced through the TokenStatusListClient below
    private suspend fun resolveIssuerSigningKey(issuer: String, kid: String?): com.nimbusds.jose.jwk.JWK? {
        // Any syntactically valid DID goes to the resolver, which delegates
        // whatever is not did:jwk to go-trust. Testing DidMethod.of here would
        // make an issuer identified by a method this SDK does not name - did:ebsi,
        // say - fall through to the HTTPS branch, where it resolves to nothing:
        // its status list would then never verify, and revocation for it would
        // silently never apply.
        if (DidMethod.methodName(issuer) != null) {
            val document = didResolver.resolve(issuer).documentOrNull ?: return null
            val jwk = document.findPublicKey(kid, DidRelationship.ASSERTION_METHOD) ?: return null
            return runCatching { com.nimbusds.jose.jwk.JWK.parse(jwk.toString()) }.getOrNull()
        }
        return resolveHttpsIssuerSigningKey(issuer, kid)
    }

    /**
     * Get credentials, excluding expired ones.
     *
     * The expiry test, in order: the record's `expiresAt` (the SD-JWT `exp`
     * at issuance), else — for an mdoc, whose `expiresAt` is never set — the
     * MSO's own `validUntil` read live from the credential's bytes (#451's
     * follow-up: an expired nym_auth credential was offered because its
     * record's `expiresAt` was null and the null-expiry fail-open branch
     * kept it; the mdoc's expiry lives in the MSO validityInfo, not the
     * record). Unknown on both counts: still offered, never hidden.
     *
     * @param includeExpired when true, returns all credentials including expired.
     */
    suspend fun getCredentials(includeExpired: Boolean = false): List<StoredCredential> {
        val all = credentialStore.getAll()
        if (includeExpired) return all
        val now = System.currentTimeMillis() / 1000
        return all.filter { cred ->
            val exp = cred.expiresAt ?: CredentialUtils.mdocValidUntilEpochSeconds(cred)
            exp == null || exp > now
        }
    }

    /**
     * Sign an mDoc DeviceResponse for an ISO 18013-5 proximity (BLE)
     * presentation - the local, engine-free counterpart to the redirect/
     * DC-API presentation paths (`handleSignRequest`/`handleWmpSignRequest`),
     * since proximity presentation has no wallet-backend/engine round trip
     * at all: the reader IS the counterpart, connected directly over BLE.
     *
     * @param credentialId the [StoredCredential.id] of the mdoc credential to present.
     * @param disclosedClaims element identifiers to disclose (see [DeviceRequestParser.DocRequest.disclosedClaims]).
     * @param sessionTranscriptBytes the proximity `SessionTranscript` bytes, from `ProximitySessionTranscript.build`.
     * @return CBOR-encoded DeviceResponse bytes.
     */
    suspend fun signMdocPresentationForProximity(
        credentialId: Long,
        disclosedClaims: List<String>?,
        sessionTranscriptBytes: ByteArray,
    ): ByteArray = zkSigningMutex.withLock {
        // The same lock as every other path that consumes a credential instance (DC API, the engine's zkp_req redirect route): the
        // eligibility check, the signing and the use record are one step, so a redirect waiting on its consent dialog cannot present
        // the single copy that this proximity presentation also uses.
        val credential = credentialStore.getById(credentialId)
            ?: throw WalletException("Credential not found: $credentialId")
        val allInstances = credentialStore.getAll().filter { it.batchId == credential.batchId }
        if (eligibleInstances(allInstances).none { it.id == credentialId }) {
            throw WalletException("No eligible copies of this credential remain - renew it to get more")
        }
        val response = keystore.signMdocPresentationForProximity(
            credentialBytes = CredentialUtils.decodeMdocRawBytes(credential),
            disclosedClaims = disclosedClaims,
            sessionTranscriptBytes = sessionTranscriptBytes,
            kid = credential.kid,
        )
        recordPresentation(PresentationRecord(
            id = randomUint32Id(),
            flowId = "proximity-${java.util.UUID.randomUUID()}",
            credentialIds = listOf(credentialId),
            credentialNames = listOfNotNull(credential.metadata?.name),
            requestedClaims = disclosedClaims ?: emptyList(),
            timestamp = System.currentTimeMillis(),
        ))
        response
    }

    /**
     * Fetch the list of available credential issuers from the backend.
     *
     * Requires an active session (call after [login] or [register]).
     * Each [IssuerEntry] contains the issuer URL; call [getAvailableCredentials]
     * to discover what credentials each issuer offers.
     */
    suspend fun getIssuers(): List<IssuerEntry> = withContext(Dispatchers.IO) {
        val client = apiClient ?: throw WalletException(NOT_CONNECTED)
        val response = client.getIssuers()
        // Backend user API returns a plain JSON array, admin API wraps in {"issuers": [...]}
        val arr = when (response) {
            is kotlinx.serialization.json.JsonArray -> response
            is kotlinx.serialization.json.JsonObject ->
                response["issuers"]?.jsonArray
                    ?: response["data"]?.jsonArray
                    ?: throw WalletException("Unexpected issuer list format")
            else -> throw WalletException("Unexpected issuer response type")
        }
        arr.map { json.decodeFromJsonElement(IssuerEntry.serializer(), it) }
            .filter { it.visible }
    }

    /**
     * Fetch OpenID4VCI credential issuer metadata for a given issuer URL.
     *
     * Prefers the backend proxy (which caches metadata and handles
     * internal network access). Falls back to a direct HTTP call if
     * no authenticated session is available.
     */
    suspend fun getIssuerMetadata(
        issuerUrl: String,
        credentialTypes: List<String> = emptyList(),
    ): IssuerMetadata = resolveIssuerMetadata(issuerUrl, credentialTypes).metadata

    /**
     * Issuer metadata together with what the backend concluded about it.
     *
     * [entitlement] is null when the backend was not consulted - see
     * [resolveIssuerMetadata] - and a null entitlement means "not checked",
     * never "checked and fine".
     */
    data class ResolvedIssuerMetadata(
        val metadata: IssuerMetadata,
        val entitlement: IssuerEntitlement? = null,
        val trusted: Boolean? = null,
        /**
         * The issuer's REGISTERED OAuth client id (the backend issuer
         * registry's `registered_issuer.client_id`), when the backend
         * resolved it. The OID4VCI authorization-code flow's `client_id`: a
         * registered issuer's AS rejects the unregistered fallback (the
         * wallet's redirect_uri) - the WMP flow start relays this into the
         * engine's params (the engine's own `client_id` member, the same
         * source the legacy backend read from its registry).
         */
        val registeredClientId: String? = null,
    )

    /**
     * Resolve issuer metadata, preferring the backend so the document arrives
     * authenticated rather than merely fetched.
     *
     * The backend verifies the signed_metadata JWS, evaluates the signer
     * against the trust registry, and reports whether the provider is
     * registered to issue [credentialTypes] (ARF section 6.6.2.3). Doing this
     * wallet-side would mean a second certificate-handling implementation in
     * every SDK language, kept in sync by hand.
     *
     * Falls back to fetching the well-known document directly when there is no
     * authenticated session. That path returns metadata that is parsed but not
     * authenticated, so [ResolvedIssuerMetadata.entitlement] is left null and
     * callers must not read the absence of findings as a pass.
     */
    suspend fun resolveIssuerMetadata(
        issuerUrl: String,
        credentialTypes: List<String> = emptyList(),
    ): ResolvedIssuerMetadata = withContext(Dispatchers.IO) {
        val client = apiClient
        if (client != null) {
            try {
                val resolved = client.resolveIssuer(issuerUrl, credentialTypes)
                val metadataJson = resolved["context"]?.jsonObject?.get("trust_metadata")?.jsonObject
                if (metadataJson != null) {
                    return@withContext ResolvedIssuerMetadata(
                        metadata = json.decodeFromJsonElement(IssuerMetadata.serializer(), metadataJson),
                        entitlement = resolved["issuer_entitlement"]?.let {
                            json.decodeFromJsonElement(IssuerEntitlement.serializer(), it)
                        },
                        trusted = resolved["decision"]?.jsonPrimitive?.booleanOrNull,
                        registeredClientId = resolved["registered_issuer"]?.jsonObject
                            ?.get("client_id")?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() },
                    )
                }
                Timber.w("Backend resolve returned no metadata for $issuerUrl; falling back to a direct fetch")
            } catch (e: Exception) {
                // A backend that is unreachable must not make issuance
                // impossible, but the caller has to be able to tell that the
                // checks did not run - hence a null entitlement below.
                Timber.w(e, "Backend resolve failed for $issuerUrl; falling back to a direct fetch")
            }
        }

        val url = issuerUrl.trimEnd('/') + "/.well-known/openid-credential-issuer"
        val request = Request.Builder().url(url).get().build()
        val response = httpClient.newCall(request).execute()
        val body = response.body?.string()
            ?: throw WalletException("Empty metadata response from $issuerUrl")
        if (!response.isSuccessful) {
            throw WalletException("Metadata fetch failed: ${response.code}")
        }
        ResolvedIssuerMetadata(json.decodeFromString(IssuerMetadata.serializer(), body))
    }

    /**
     * The backend's entitlement decision for one credential configuration, or
     * null if it could not be obtained.
     *
     * Null means "not checked", and a check that could not run must not block
     * issuance - the same distinction the backend draws between "revoked" and
     * "could not determine". Making issuance depend on this round-trip
     * succeeding would turn a backend outage into an outage for every issuer.
     */
    private suspend fun issuerEntitlementFor(issuerUrl: String, configurationId: String): IssuerEntitlement? =
        resolveIssuerMetadataForStart(issuerUrl, configurationId)?.entitlement

    private suspend fun resolveIssuerMetadataForStart(issuerUrl: String, configurationId: String): ResolvedIssuerMetadata? =
        try {
            resolveIssuerMetadata(issuerUrl, listOf(configurationId))
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "Could not obtain an entitlement decision for $issuerUrl; proceeding unchecked")
            null
        }

    /**
     * Refuse issuance when the backend says the provider is not registered to
     * issue what it is offering.
     *
     * Mirrors the guard the DC API verifier path already applies: a decision is
     * computed and then acted on, rather than computed and ignored. Warn mode
     * reports findings while leaving [IssuerEntitlement.allowed] true, so this
     * only throws when the deployment has asked it to.
     */
    private fun enforceIssuerEntitlement(issuerUrl: String, entitlement: IssuerEntitlement?) {
        if (entitlement == null || entitlement.allowed) {
            if (entitlement != null && entitlement.findings.isNotEmpty()) {
                Timber.w(
                    "Issuer $issuerUrl has entitlement findings (mode=${entitlement.mode}): " +
                        entitlement.findings.joinToString { "${it.code}: ${it.message}" },
                )
            }
            return
        }
        val reasons = entitlement.findings.joinToString { "${it.code}: ${it.message}" }
        throw WalletException("Issuer '$issuerUrl' is not registered to issue this credential: $reasons")
    }

    /**
     * The credential type this flow was authorised to receive, or null if the
     * wallet never resolved one.
     *
     * This is the type whose metadata was fetched, whose WSCD requirement was
     * applied, and which the issuer's registration was checked against - the
     * same chain [resolveEffectiveKeystoreForIssuance] keys on. The credential
     * configuration ID is deliberately NOT a fallback here: it is an
     * OID4VCI-internal identifier, not a credential type, so comparing a `vct`
     * against it would fail every time and refuse legitimate issuance.
     */
    private fun authorisedCredentialType(format: String): String? =
        if (format == "mso_mdoc") {
            // The offer first: it is what the entitlement check was run
            // against, and unlike the resolved schema it is present even when
            // metadata resolution failed. Taking only the resolved metadata
            // would make this check a no-op in exactly the situation where the
            // wallet knows least about the credential.
            activeOffer?.doctype ?: activeMddlSchema?.doctype
        } else {
            activeOffer?.vct ?: activeVctm?.vct
        }

    /**
     * Refuse a credential whose issuer pinned its type metadata to something
     * other than what the wallet resolved.
     *
     * SD-JWT VC Type Metadata lets the credential carry `vct#integrity`, a
     * digest over the type metadata document. It exists so the *issuer* decides
     * what a credential type means. Without checking it, whoever serves the
     * registry decides how the credential is displayed and which claims it is
     * understood to carry - independently of the issuer who vouched for it, and
     * even for a type the issuer is legitimately registered to issue.
     *
     * Only checked when the credential asks for it. A credential with no
     * `vct#integrity` is not making a claim about its metadata, so there is
     * nothing to disagree with.
     */
    private suspend fun verifyVctIntegrity(
        format: String,
        payload: JsonObject,
        offer: org.siros.sdk.credentials.CredentialOffer?,
        document: org.siros.sdk.credentials.VctmDocument?,
    ): VctIntegrityCheck {
        if (format == "mso_mdoc") return VctIntegrityCheck.ACCEPTED
        val expected = payload["vct#integrity"]?.jsonPrimitive?.contentOrNull
            ?: return VctIntegrityCheck.ACCEPTED

        if (document != null && Integrity.matches(document.raw.toByteArray(Charsets.UTF_8), expected)) {
            return VctIntegrityCheck.ACCEPTED
        }

        // What was resolved before issuance is not what the issuer signed over
        // - or nothing was resolved at all. Both are ordinary: the document may
        // have been cached before the issuer changed it, or fetched from a
        // source serving a different copy, and a cached failure can outlive the
        // fix for it. So resolve again, this time directed by the pin, and let
        // the credential through if the issuer's own document can still be
        // found. Only a wallet that cannot find it anywhere refuses.
        val resolved = try {
            offer?.let { offer ->
                vctmFetcher.fetchDocument(
                    issuerUrl = offer.credentialIssuerIdentifier,
                    scope = offer.credentialConfigurationId,
                    vct = offer.vct,
                    registryUrl = registryUrl,
                    expectedIntegrity = expected,
                )
            }
        } catch (e: Exception) {
            Timber.w(e, "Re-resolving type metadata against the issuer's vct#integrity failed")
            null
        }

        if (resolved != null) {
            Timber.i("Type metadata re-resolved to the document the issuer pinned")
            return VctIntegrityCheck(refreshed = resolved)
        }

        if (document == null) {
            // Nothing was applied, so nothing was tampered with - but say so,
            // because a credential asking to be checked and not being checked
            // is exactly the state this method exists to make visible.
            Timber.w("Credential pinned vct#integrity but no type metadata could be resolved to check it against")
            return VctIntegrityCheck.ACCEPTED
        }

        Timber.e("Type metadata for '${document.vctm.vct}' does not match the issuer's vct#integrity")
        return VctIntegrityCheck(reason = "The issuer's type metadata does not match what it published")
    }

    /**
     * What [verifyVctIntegrity] decided: a refusal [reason], or the document a
     * re-resolution settled on when one happened.
     *
     * The refreshed document is handed back rather than written into
     * [activeVctm]/[activeVctmDocument] on the way past. [verifyVctIntegrity]
     * suspends on the network, and [resetIssuanceGuards] - which a cancelled
     * flow or a logout calls - clears those fields and lets a new issuance
     * populate them in the meantime. A write there would then be the *old*
     * flow overwriting the new flow's metadata with its own pinned document.
     * The caller applies it to the one credential it is storing, which is the
     * only thing the re-resolution was ever about: it answers "is THIS
     * credential's pinned document findable", not "what should the wallet now
     * believe about the flow".
     */
    private data class VctIntegrityCheck(
        val reason: String? = null,
        val refreshed: org.siros.sdk.credentials.VctmDocument? = null,
    ) {
        companion object {
            val ACCEPTED = VctIntegrityCheck()
        }
    }

    /**
     * Refuse a credential whose declared type is not the one this flow was
     * authorised to receive.
     *
     * Every earlier decision in the issuance path - the issuer's entitlement
     * under ARF section 6.6.2.3, which type metadata to apply, which WSCD to
     * use - was made about the type the issuer *advertised*. None of them
     * looked at what actually arrived. Without this, an issuer entitled to one
     * attestation type could deliver another and have every one of those
     * decisions stand, made about the wrong credential.
     *
     * Returns a failure reason, or null when the credential is acceptable.
     * A type that could not be determined on either side is not a mismatch:
     * as everywhere else in this path, a check that could not run must not
     * become a refusal.
     */
    private fun verifyIssuedType(format: String, raw: String): String? {
        val authorised = authorisedCredentialType(format) ?: return null
        val declared = CredentialUtils.declaredType(format, raw) ?: return null
        if (declared == authorised) return null
        Timber.e("Issuer delivered type '$declared' for an offer authorised as '$authorised'")
        return "Issuer delivered a '$declared' credential, but this offer was for '$authorised'"
    }

    /**
     * In-memory cache for this session's Wallet Instance Attestation (WIA) -
     * refetched when missing or close to expiry (see
     * [ensureWalletInstanceAttestation]). Not persisted across app restarts:
     * cheap to reissue given a challenge round trip, unlike the instance KEY
     * itself ([SessionStore.instanceKeyId]), which must stay stable.
     */
    private var cachedWia: String? = null
    private var cachedWiaExpiresAt: Long = 0

    /**
     * Get (creating once, on first use) this wallet installation's persistent
     * OAuth Client Attestation instance key ID - see [SessionStore.instanceKeyId].
     */
    private suspend fun ensureInstanceKeyId(): String {
        // The recorded id is trusted only once confirmed live in the
        // keystore: a value that predates the fix persisting the key itself
        // (see below) - or, for a hardware-backed plugin, one simply
        // evicted/rotated out from under this wallet - would otherwise be
        // returned and reused forever, with every sign_client_auth for it
        // failing "Key not found" for the rest of this account's life. Not
        // just first use after that fix shipped: ANY loss of the underlying
        // key, by any cause, is self-healed the same way, here, rather than
        // needing its own special case.
        sessionStore.instanceKeyId?.let { existing ->
            if (keystore.listKeys().any { it.keyId == existing }) {
                // Re-mark on every restore, not only on generation: a keystore sharing one key pool with ordinary
                // credential proofs (see KeystoreManager.markInstanceKey) remembers this only in memory, so a process
                // restart must re-establish it before any credential issuance can run.
                keystore.markInstanceKey(existing)
                return existing
            }
            Timber.w("Instance key $existing is recorded but missing from the keystore; regenerating")
        }
        // First use has to be serialised. Two callers arriving together - an
        // engine `request_attestation` and a Devices listing, say - would
        // otherwise each generate an ES256 key and each persist it, and
        // whichever lost the race would already have published a WIA for a key
        // the store no longer names. The instance id the backend knows would
        // then disagree with the one this wallet proves, breaking later PoPs
        // and [WalletInstance.isThisDevice].
        // The account it is for is captured first: [SessionStore.instanceKeyId]
        // is account-scoped, so a logout/login that switches accounts while a
        // generation is in flight must not let it persist the old account's
        // key into the new account's scope - that would attest the new account
        // under the wrong lifecycle identity.
        val account = sessionStore.activeAccountId
        return instanceKeyMutex.withLock {
            // Re-check: a caller that was waiting here may have persisted (and
            // confirmed live) one, or healed a stale one away.
            val current = sessionStore.instanceKeyId
            if (current != null && keystore.listKeys().any { it.keyId == current }) {
                keystore.markInstanceKey(current)
                current
            } else {
                val keyId = generateInstanceKey()
                if (sessionStore.activeAccountId != account) {
                    // Same discipline as rotateInstanceKey's analogous check: the unused key and any pending evidence
                    // it registered are discarded, not left behind - otherwise an account switch racing first-use
                    // generation (challenge fetch, hardware key generation) can repeat on every interrupted attempt
                    // and accumulate orphaned keys in finite hardware storage. runCatching because the keystore may
                    // already be locked (a logout can race this too), in which case there is nothing more to clean up.
                    if (pendingInstanceKeyEvidence?.keyId == keyId) pendingInstanceKeyEvidence = null
                    runCatching { keystore.deleteKey(keyId) }
                    throw WalletException("Account changed while generating the wallet instance key")
                }
                sessionStore.instanceKeyId = keyId
                // The id alone surviving in SessionStore is not enough: for
                // the software ("softkey") WSCD plugin, the key this id
                // names only ever lives in that plugin's own process memory
                // (see WscdKeystoreAdapter's class doc comment) until it's
                // folded into the exported container and synced - without
                // this, the id a cold start recalls here would name a key
                // that process restart already lost, and every later
                // sign_client_auth/DPoP request for it would fail with
                // "Key not found" forever (go-wallet-backend's engine has
                // no way to recover from that - it just hangs waiting for a
                // DPoP proof that can never arrive). A hardware-backed
                // plugin's key persists on its own, so this is a no-op for
                // those - see [WscdKeystoreAdapter.exportEncryptedContainer].
                persistAndSyncKeystore()
                keyId
            }
        }
    }

    /** Serialises first-use instance-key creation; see [ensureInstanceKeyId]. */
    private val instanceKeyMutex = Mutex()

    /** Serialises whole WIA acquisitions; see [ensureWalletInstanceAttestation]. */
    private val wiaMutex = Mutex()

    /**
     * Serialises every writer of the account's private-data container
     * (export/merge, backend sync, local commit) - [addPasskey]'s commit and
     * [syncPrivateDataToBackend] (so also [persistAndSyncKeystore] and
     * anything else that funnels through it). Without this, two private-data
     * mutations racing on the same session (addPasskey finishing while an
     * unrelated credential change is also syncing, for example) can
     * interleave their read-modify-write and have the later network response
     * silently overwrite the earlier one's write with a stale snapshot, even
     * though each individually behaved correctly.
     */
    private val privateDataWriteMutex = Mutex()

    /**
     * Obtain (fetching + caching, refreshing before expiry) a Wallet Instance
     * Attestation for this wallet instance from this wallet's own backend
     * (draft-ietf-oauth-attestation-based-client-auth-10 §3.1 / CS-04 §7.1.2):
     * request a single-use challenge, sign a PoP JWT over it with the
     * instance key, and exchange both for a WIA JWT.
     *
     * Best-effort: returns null on any failure (network, backend not
     * configured for WIA, etc.) rather than throwing - a missing/unavailable
     * client attestation must never block issuance, since not every backend
     * deployment enables this feature.
     */
    private suspend fun ensureWalletInstanceAttestation(): String? {
        val fastNow = System.currentTimeMillis() / 1000
        cachedWia?.let { wia -> if (cachedWiaExpiresAt - fastNow > 60) return wia }
        // The WHOLE acquisition is one critical section (cache recheck, evidence consumption, retries, key replacement, cache
        // publication): two callers must never use one key while the other replaces it and caches a WIA for the deleted key.
        return wiaMutex.withLock { acquireWalletInstanceAttestation() }
    }

    private suspend fun acquireWalletInstanceAttestation(budget: RotationBudget = RotationBudget(1)): String? {
        val now = System.currentTimeMillis() / 1000
        cachedWia?.let { wia -> if (cachedWiaExpiresAt - now > 60) return wia }
        return try {
            val client = apiClient ?: return null
            // The session this attestation is being fetched for; see where it
            // is published below.
            val generation = sessionGeneration
            // The account this acquisition is for: a key replacement it triggers touches only THIS account's key.
            val account = sessionStore.activeAccountId
            val firstKeyId = ensureInstanceKeyId()
            // Instance-key evidence (Android Keystore): a key generated for challenge C has to be used with exactly that C.
            val pending = takePendingInstanceKeyEvidence(firstKeyId)
            // The backend already declared this very key NOT_QUALIFYING: no new request (a fresh challenge without evidence would
            // just be sent for a key it refused) until the key is replaced.
            if (firstKeyId == refusedInstanceKeyId) throw WalletException("The backend refused this instance key's evidence; no WIA until it is replaced")
            val wia = obtainWia(client, firstKeyId, pending, account, generation, budget)
            // Only publish a WIA that still belongs to the session that asked
            // for it. This function suspends several times, and a logout,
            // account switch or new login landing in that window resets the
            // cache; storing afterwards would make [thisInstanceId] and
            // currentWalletInstanceId() answer with the PREVIOUS account's
            // thumbprint for the new session. The caller still gets its own
            // result - it is only the cache that is refused.
            if (sessionGeneration == generation) {
                cachedWia = wia
                cachedWiaExpiresAt = CredentialUtils.parseJwtPayload(wia)
                    ?.get("exp")?.jsonPrimitive?.longOrNull ?: (now + 300)
            }
            wia
        } catch (e: Exception) {
            Timber.w(e, "Failed to obtain Wallet Instance Attestation")
            null
        }
    }

    /**
     * Instance-key evidence whose key was generated for [challenge] and has not been used for a WIA yet.
     *
     * @param fetchedAtMillis When the challenge was FETCHED (before hardware key generation, which can take seconds
     *   for StrongBox plus attestation) - the fallback staleness clock when [serverExpiresAtMillis] is unavailable.
     *   Starting the clock only after key generation finishes would undercount a challenge's true age by however
     *   long generation took, letting an already-expired challenge pass the local freshness check.
     * @param serverExpiresAtMillis The backend's own `expires_at` for the challenge (epoch seconds, converted to
     *   millis), when it sent one - authoritative over [fetchedAtMillis]'s local heuristic.
     */
    private class PendingInstanceKeyEvidence(
        val keyId: String,
        val challenge: String,
        val fetchedAtMillis: Long,
        val serverExpiresAtMillis: Long?,
    ) {
        /** True once the server's own expiry has passed, or (without one) the local fallback window has. */
        fun isStale(now: Long): Boolean = now >= (serverExpiresAtMillis ?: (fetchedAtMillis + INSTANCE_KEY_CHALLENGE_FRESH_MS))
    }

    @Volatile
    private var pendingInstanceKeyEvidence: PendingInstanceKeyEvidence? = null

    private fun takePendingInstanceKeyEvidence(keyId: String): PendingInstanceKeyEvidence? {
        val p = pendingInstanceKeyEvidence ?: return null
        pendingInstanceKeyEvidence = null
        return p.takeIf { it.keyId == keyId }
    }

    /**
     * Whether [ensureAndroidKeystorePluginRegistered] has already registered the `android-keystore` WSCD plugin on
     * [keystore]'s own [WscdManager] this process - registering twice on the same [keystore] is neither needed nor
     * supported (see [WscdManager.registerAndroidKeystorePlugin]'s "at most once per process" contract). Guarded only
     * by [instanceKeyMutex] (every caller below already holds it), not its own lock.
     */
    @Volatile
    private var androidKeystorePluginRegistered = false

    /**
     * Registers the `android-keystore` WSCD plugin on [wscd] (a no-op after the first successful call) so
     * [WscdManager.generateAndroidKeystoreKeyWithChallenge] - and, afterwards, plain [KeystoreManager.sign]/
     * [KeystoreManager.attestationChain]/[KeystoreManager.listKeys]/[KeystoreManager.generateDPoPProof] on the very
     * same [keystore] - can reach the key it makes. Registering on [keystore] itself (never a separate signer
     * instance) is what makes the key immediately usable through every other call site in this class, which all
     * read/write keys through [keystore] alone.
     */
    private fun ensureAndroidKeystorePluginRegistered(wscd: WscdManager) {
        if (!androidKeystorePluginRegistered) {
            wscd.registerAndroidKeystorePlugin()
            androidKeystorePluginRegistered = true
        }
    }

    /**
     * Generates this installation's instance key. When the keystore can bind a key to an attestation challenge - a WSCD-backed
     * [keystore] (via the `android-keystore` plugin, [WscdManager.generateAndroidKeystoreKeyWithChallenge] - the fixed, forced
     * path real Android Key Attestation always uses, independent of whichever WSCD plugin the deployment has selected for
     * ordinary credential keys) or, for a [keystore] that is itself a challenge-capable [Signer] outside the WSCD/UniFFI
     * bridge ([org.siros.sdk.keystore.Signer.supportsAttestedKeyGeneration]) - the WIA challenge C is fetched FIRST and the key
     * is generated for SHA-256("siros-instance-key-v1" || C), and remembered so the next WIA uses that very C with the key's
     * chain; otherwise (or when the challenge cannot be fetched, or generation fails for any reason - no hardware support, an
     * emulator with no Keystore attestation, ...) a plain key, exactly as before, and no evidence.
     */
    private suspend fun generateInstanceKey(): String {
        val wscd = keystore as? WscdManager
        val attestedCapable = wscd != null || keystore.supportsAttestedKeyGeneration
        if (attestedCapable && (evidenceBlockedAt == null || evidenceBlockedAt != deviceStateFingerprint())) {
            try {
                val challengeResponse = apiClient?.requestWIAChallenge()
                val c = challengeResponse?.get("challenge")?.jsonPrimitive?.contentOrNull
                if (c != null) {
                    // Captured here, before hardware key generation - see PendingInstanceKeyEvidence's doc comment.
                    val fetchedAt = instanceKeyClock()
                    val serverExpiresAt = challengeResponse["expires_at"]?.jsonPrimitive?.longOrNull?.let { it * 1000 }
                    val challengeHash = InstanceKeyEvidence.challengeHash(c)
                    val keyId = if (wscd != null) {
                        ensureAndroidKeystorePluginRegistered(wscd)
                        wscd.generateAndroidKeystoreKeyWithChallenge(challengeHash)
                    } else {
                        keystore.generateAttestedKey("ES256", challengeHash)
                    }
                    pendingInstanceKeyEvidence = PendingInstanceKeyEvidence(keyId, c, fetchedAt, serverExpiresAt)
                    keystore.markInstanceKey(keyId)
                    return keyId
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                Timber.w(e, "Attested instance key generation failed, using a plain key")
            }
        }
        return keystore.generateKey("ES256").also { keystore.markInstanceKey(it) }
    }

    /**
     * Replaces the instance key [oldKeyId] (one key per challenge: a failed attempt needs a NEW key and challenge). Only when, UNDER
     * the key mutex, the account and session this acquisition started for are still the active ones and the recorded key is still
     * [oldKeyId]: account A's failure after a switch to B must never generate into, or overwrite, B's key. Returns the new key id.
     */
    private suspend fun rotateInstanceKey(oldKeyId: String, account: String?, generation: Int): String {
        fun stillOurs() = sessionStore.activeAccountId == account && sessionGeneration == generation && sessionStore.instanceKeyId == oldKeyId
        return instanceKeyMutex.withLock {
            if (!stillOurs()) throw WalletException("The session or its instance key changed; the instance key is left alone")
            val keyId = generateInstanceKey()
            // Generation suspended (the challenge fetch, the key itself): the session may have changed meanwhile. The unused
            // replacement and its pending evidence are discarded, and nothing of the other account is touched.
            if (!stillOurs()) {
                if (pendingInstanceKeyEvidence?.keyId == keyId) pendingInstanceKeyEvidence = null
                runCatching { keystore.deleteKey(keyId) }
                throw WalletException("The session or its instance key changed while the replacement was generated; it was discarded")
            }
            sessionStore.instanceKeyId = keyId
            persistAndSyncKeystore()
            retireInstanceKey(oldKeyId, account, generation)
            keyId
        }
    }

    /** Instance keys handed out for DPoP in this process: tokens are bound to them, so they are never deleted. */
    private val dpopBoundInstanceKeys: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    /**
     * Retention rule: a replaced instance key is deleted ONLY when nothing can still refer to it, that is when it was never used for
     * DPoP in this process, no stored refresh token names it as its `dpop_key_id`, and no stored credential names it as its `kid`
     * (with the adapter as the default keystore and `freshKey = false`, `WscdKeystoreAdapter.generateProofWithJsonClaims` can pick
     * the instance key as a credential's own holder key - deleting it then would permanently break that credential's presentation).
     * Otherwise it is retained (it is not the instance key any more, it is only kept for those references). The bound is one key per
     * such reference plus the keys of this process; the settled ordering ([settledInstanceKeyId]) means a key only rotates before
     * DPoP ever used it, so in practice a key a token references is not rotated at all.
     *
     * [account]/[generation] are the ownership [rotateInstanceKey] confirmed just before calling this: [persistAndSyncKeystore] can
     * wait on the backend for a while, so they are re-checked here, before AND after reading the refresh-token/credential snapshot
     * used to decide retention. A switch to another account in that window means the snapshot just read may be the NEW account's,
     * not [oldKeyId]'s - never delete on a cross-account snapshot; the key is retained instead (best-effort cleanup, never a wrong
     * deletion).
     */
    private suspend fun retireInstanceKey(keyId: String, account: String?, generation: Int) {
        fun stillOurs() = sessionStore.activeAccountId == account && sessionGeneration == generation
        if (!stillOurs()) {
            Timber.i("The account/session changed while retiring the replaced instance key; it is retained rather than checked against another account's data")
            return
        }
        val referencedByDpop = keyId in dpopBoundInstanceKeys || exportCredentialRefreshTokens().values.any { it.dpopKeyId == keyId }
        val referencedByCredential = getCredentials(includeExpired = true).any { it.kid == keyId }
        if (!stillOurs()) {
            Timber.i("The account/session changed while reading retention references for the replaced instance key; it is retained")
            return
        }
        if (referencedByDpop || referencedByCredential) {
            Timber.i("The replaced instance key is still referenced by a DPoP-bound token or a stored credential; it is retained")
            return
        }
        try {
            keystore.deleteKey(keyId)
        } catch (e: Exception) {
            Timber.w(e, "The replaced instance key could not be deleted")
        }
    }

    /**
     * The instance key for DPoP and PoP use, AFTER its initial attestation has been settled: a key that was just generated with
     * pending evidence completes (or gives up) its WIA acquisition first, which is where a key may still be replaced, so a proof is
     * never signed with a key that can still rotate. Best-effort like every WIA step.
     */
    private suspend fun settledInstanceKeyId(): String = wiaMutex.withLock {
        // Under the WIA lock, always: an in-flight acquisition (which may still replace the key) finishes first, even when its pending
        // marker has already been consumed; this caller then sees the FINAL key.
        val first = ensureInstanceKeyId()
        if (pendingInstanceKeyEvidence?.keyId == first && first != refusedInstanceKeyId) acquireWalletInstanceAttestation()
        ensureInstanceKeyId()
    }

    /** The one rotation an acquisition (or an explicit retry) may spend, shared by every path that replaces the instance key. */
    private class RotationBudget(var left: Int) {
        fun spend(): Boolean = if (left > 0) { left--; true } else false
    }

    /** The instance key the backend declared NOT_QUALIFYING: no acquisition re-sends it (with a fresh challenge and no evidence) until it is replaced. */
    @Volatile
    private var refusedInstanceKeyId: String? = null

    /** The device state at the time the backend declared this device's instance-key evidence not qualifying (in memory: cleared by a restart). */
    @Volatile
    private var evidenceBlockedAt: String? = null

    /** What the host's device looks like for the purpose of "has anything changed that could now qualify": OS build and security patch. */
    internal var deviceStateFingerprint: () -> String = { android.os.Build.FINGERPRINT + "|" + android.os.Build.VERSION.SECURITY_PATCH }

    /**
     * Tries instance-key attestation again after the backend found the device's evidence NOT_QUALIFYING. Allowed only when the device
     * state changed since (a new OS build or security patch); the app restarting also clears the block (it is in memory). Never loops:
     * one explicit call is one new key and challenge. Returns whether a new attempt was made; the WIA stays best-effort.
     */
    suspend fun retryInstanceKeyAttestation(): Boolean = wiaMutex.withLock {
        val blocked = evidenceBlockedAt
        if (blocked != null && blocked == deviceStateFingerprint()) return@withLock false
        if (!keystore.supportsAttestedKeyGeneration) return@withLock false
        val account = sessionStore.activeAccountId
        val generation = sessionGeneration
        val old = sessionStore.instanceKeyId ?: return@withLock false
        try {
            // Eligibility, cache invalidation, rotation and acquisition are ONE critical section: no in-flight acquisition can cache
            // a WIA for the retired key, and the stale cache is dropped BEFORE the key is replaced.
            cachedWia = null
            cachedWiaExpiresAt = 0
            rotateInstanceKey(old, account, generation)
            evidenceBlockedAt = null
            refusedInstanceKeyId = null
            // This call's one key is the replacement above: the acquisition may not make a second.
            acquireWalletInstanceAttestation(RotationBudget(0))
            true
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w("Instance-key attestation retry failed (${e.javaClass.simpleName})")
            false
        }
    }

    /** Overridable clock for the freshness of a pending challenge (tests). */
    internal var instanceKeyClock: () -> Long = System::currentTimeMillis

    /**
     * The WIA for [keyId]. With evidence pending for it, the key's chain goes along; a refused or unjudgeable chain (or a challenge
     * that went stale before it could be used) is retried ONCE with a NEW key and a new challenge, an old backend that does not
     * know the evidence type is retried at once without it (its challenge was not consumed), and anything else propagates (the
     * caller treats a missing WIA as best-effort).
     */
    private suspend fun obtainWia(client: BackendApiClient, keyId: String, pending: PendingInstanceKeyEvidence?, account: String?, generation: Int, budget: RotationBudget): String {
        var key = keyId
        var evidence = pending
        while (true) {
            if (evidence != null && evidence.isStale(instanceKeyClock())) {
                // The challenge is single use and short lived: do not spend it, replace the key. Checked on every
                // loop iteration, not just once before it starts - a replacement challenge can itself go stale
                // before use (slow key generation, slow persistence), and submitting it anyway would repeat the
                // very bug this check exists to prevent. The shared rotation budget (see the INVALID/UNAVAILABLE
                // case below) bounds how many times this can happen in one attempt.
                if (!budget.spend()) throw WalletException("The instance key challenge went stale and no replacement is left in this attempt")
                Timber.w("The instance key challenge went stale before use; replacing the key")
                key = rotateInstanceKey(key, account, generation)
                evidence = takePendingInstanceKeyEvidence(key)
                continue
            }
            val challenge = evidence?.challenge ?: client.requestWIAChallenge()["challenge"]?.jsonPrimitive?.contentOrNull
                ?: throw WalletException("The backend gave no WIA challenge")
            val keyAttestation = evidence?.let { InstanceKeyEvidence.androidKey(keystore.attestationChain(key)) }
            try {
                return requestWia(client, key, challenge, keyAttestation)
            } catch (e: BackendApiException) {
                if (keyAttestation == null) throw e
                when (e.apiErrorCode()) {
                    ERROR_KEY_ATTESTATION_TYPE_UNSUPPORTED -> {
                        // The challenge is not consumed: the same attempt without evidence.
                        Timber.i("The backend does not know the instance-key evidence type; continuing without it")
                        return requestWia(client, key, challenge, null)
                    }
                    ERROR_KEY_ATTESTATION_NOT_QUALIFYING -> {
                        // Well formed but not good enough (a property of this device and build): a HARD failure for this key. No retry
                        // and no new key now; only the reason enum is logged. A new key is tried only after the device state changed.
                        val reason = e.keyAttestationNotQualifyingReason()
                        Timber.w("Instance-key evidence does not qualify: reason=$reason")
                        evidenceBlockedAt = deviceStateFingerprint()
                        refusedInstanceKeyId = key
                        throw e
                    }
                    ERROR_KEY_ATTESTATION_INVALID, ERROR_KEY_ATTESTATION_UNAVAILABLE -> {
                        // ONE shared budget: the stale-challenge replacement above, this retry and an explicit retry all draw on it.
                        if (!budget.spend()) throw e
                        Timber.w("Instance-key evidence was refused (${e.apiErrorCode()}); retrying once with a new key and challenge")
                        key = rotateInstanceKey(key, account, generation)
                        evidence = takePendingInstanceKeyEvidence(key)
                    }
                    else -> throw e
                }
            }
        }
    }

    /** One PoP-signed WIA request for [keyId] and [challenge], with [keyAttestation] when there is evidence. */
    private suspend fun requestWia(client: BackendApiClient, keyId: String, challenge: String, keyAttestation: kotlinx.serialization.json.JsonObject?): String {
        val pop = keystore.generateKeyProof(
                keyId = keyId,
                typ = "oauth-client-attestation-pop+jwt",
                // iss doesn't need to equal client_id for THIS PoP - it's
                // validated by our own backend (WIAService.validatePop only
                // checks iss is non-empty), unlike the per-issuer PoP built in
                // buildClientAttestationPoP. clientAttestationClientId() is
                // still a reasonable choice: consistent, and non-empty.
                issuer = clientAttestationClientId(),
                // Must match the backend's configured wallet_provider_uri, if
                // it enforces one (WIAService.validatePop only checks aud
                // when that's non-empty) - the base backend URL is the only
                // value discoverable client-side without a dedicated endpoint.
                audience = config.backendUrl,
                extraClaims = mapOf("nonce" to challenge),
            )
            // Best-effort, on its OWN try/catch (not the outer one): a
            // native-attestation failure must degrade to a plain
            // backend-attested WIA, not abort issuance entirely.
            val nativeAttestation = config.nativeAttestationProvider?.let { provider ->
                try {
                    val evidence = provider.generateEvidence(challenge, keyId)
                    buildJsonObject {
                        put("type", kotlinx.serialization.json.JsonPrimitive(evidence.type))
                        put("token", kotlinx.serialization.json.JsonPrimitive(evidence.token))
                        put("key_id", kotlinx.serialization.json.JsonPrimitive(evidence.keyId))
                        put("challenge", kotlinx.serialization.json.JsonPrimitive(evidence.challenge))
                    }
                } catch (e: kotlinx.coroutines.CancellationException) {
                    // Must propagate, not degrade to null - swallowing this
                    // breaks structured concurrency (e.g. the parent scope
                    // being cancelled during issuance would silently fail to
                    // stop this coroutine).
                    throw e
                } catch (e: Exception) {
                    Timber.w(e, "Native attestation evidence generation failed, continuing without it")
                    null
                }
            }
            // draft-ietf-oauth-attestation-based-client-auth-10: "the sub
            // claim MUST specify client_id value of the OAuth Client" -
            // confirmed via a real geneva2026.mdoc.online conformance run
            // that flagged sub=<instance jkt> as a FAIL.
            val clientId = clientAttestationClientId()
            // Links this instance to the passkey it logs in with, so
            // suspending or revoking the instance also refuses login with
            // that passkey (SID-AUTH-06, go-wallet-backend#319).
            val linkedCredentialId = sessionStore.credentialId?.takeIf { it.isNotBlank() }
            val wia = try {
                client.generateWIA(
                    pop = pop,
                    challenge = challenge,
                    clientId = clientId,
                    nativeAttestation = nativeAttestation,
                    credentialId = linkedCredentialId,
                    keyAttestation = keyAttestation,
                )
            } catch (e: BackendApiException) {
                // The passkey this session recorded is not one of the
                // caller's own (a session store carried over from another
                // account, a passkey deleted server-side). The first link
                // recorded for an instance wins, so never guess a different
                // id - drop the stale one and let the instance be attested
                // without a passkey link rather than losing the attestation.
                if (e.code != 403 || e.apiErrorCode() != ERROR_CREDENTIAL_NOT_OWNED || linkedCredentialId == null) throw e
                Timber.w(
                    "Backend refused the recorded passkey link (CREDENTIAL_NOT_OWNED) — " +
                        "clearing it and retrying the attestation without it"
                )
                sessionStore.credentialId = null
                client.generateWIA(
                    pop = pop,
                    challenge = challenge,
                    clientId = clientId,
                    nativeAttestation = nativeAttestation,
                    credentialId = null,
                    keyAttestation = keyAttestation,
                )
            }
        return wia
    }

    /**
     * The wallet_instance_id to send with a Key Attestation request: the
     * JWK Thumbprint (`cnf.jkt`) of the current session's WIA-issued
     * instance key, but only when that WIA's `attestation_source` is a
     * verified native platform attestation (ios_app_attest /
     * android_play_integrity) - go-wallet-backend's KA trust gate clamps to
     * K3 for anything else anyway, so there's no value in sending an ID that
     * won't lift the clamp, and every other failure mode (no WIA, WIA
     * disabled, non-native tier) must resolve to omitting the field exactly
     * like today's pre-this-change behavior.
     *
     * Peeks the existing WIA cache only - deliberately does NOT call
     * [ensureWalletInstanceAttestation] (real Copilot-review finding: that
     * would trigger a challenge+generateWIA network round trip, and retry it
     * on every backend key-attestation attempt in deployments where WIA is
     * unsupported/misconfigured, adding latency and log spam for a field
     * that's optional in the first place). A WIA obtained earlier this
     * session (e.g. during issuance) is still picked up; one that was never
     * fetched simply omits the field, exactly like today's behavior.
     */
    private fun currentWalletInstanceId(): String? {
        val now = System.currentTimeMillis() / 1000
        val wia = cachedWia?.takeIf { cachedWiaExpiresAt - now > 60 } ?: return null
        val nativeAttestationSources = setOf("ios_app_attest", "android_play_integrity")
        val payload = CredentialUtils.parseJwtPayload(wia) ?: return null
        val source = payload["attestation_source"]?.jsonPrimitive?.contentOrNull
        if (source !in nativeAttestationSources) return null
        return instanceKeyThumbprint()
    }

    /**
     * The JWK thumbprint of this installation's instance key - the id the
     * backend registers this wallet instance under, and the value
     * [currentWalletInstanceId] sends as `wallet_instance_id`. Read from the
     * `cnf.jkt` of the WIA this session already holds rather than recomputed,
     * so it is exactly the id the backend knows. Null when no unexpired WIA
     * has been obtained yet. Exposed as [thisInstanceId].
     */
    private fun instanceKeyThumbprint(): String? {
        val now = System.currentTimeMillis() / 1000
        val wia = cachedWia?.takeIf { cachedWiaExpiresAt - now > 60 } ?: return null
        return CredentialUtils.parseJwtPayload(wia)
            ?.get("cnf")?.jsonObject?.get("jkt")?.jsonPrimitive?.contentOrNull
    }

    /**
     * The OAuth `client_id` this wallet uses in OID4VCI/OID4VP flows.
     * Mirrors go-wallet-backend's `OID4VCIHandler.clientID` default
     * (`h.clientID = h.redirectURI`, OID4VCI §7.1's unregistered-client
     * convention). Used as the WIA's `sub`, and as the per-flow PoP `iss`
     * fallback only: the engine's `request_attestation` sign request carries
     * the flow's *effective* client_id (including any registered per-issuer
     * override the client can't otherwise see), which
     * [handleRequestAttestation] prefers.
     */
    private fun clientAttestationClientId(): String = config.redirectUri

    /**
     * Sign a per-flow OAuth Client Attestation PoP
     * (`oauth-client-attestation-pop+jwt`, draft-ietf-oauth-attestation-based-client-auth-10
     * §4.2) with this instance's key: `aud` = [asUrl] (the authorization
     * server the PAR/token request is sent to), `iss` = [clientId] (must equal
     * the WIA's `sub`), plus the AS's `challenge` when it publishes a
     * `challenge_endpoint` - see [fetchAttestationChallenge].
     *
     * Driven by the engine-requested `request_attestation` sign action, where
     * go-wallet-backend supplies [asUrl]/[clientId] itself after resolving the
     * issuer's metadata (its `SignActionRequestAttestation`) - see
     * [handleRequestAttestation].
     *
     * Best-effort: returns null on any failure rather than throwing.
     */
    private suspend fun buildClientAttestationPoP(asUrl: String, clientId: String): String? {
        return try {
            val challenge = fetchAttestationChallenge(asUrl)
            val keyId = settledInstanceKeyId()
            keystore.generateKeyProof(
                keyId = keyId,
                typ = "oauth-client-attestation-pop+jwt",
                issuer = clientId,
                audience = asUrl,
                extraClaims = challenge?.let { mapOf("challenge" to it) } ?: emptyMap(),
            )
        } catch (e: Exception) {
            Timber.w(e, "Failed to generate client attestation PoP")
            null
        }
    }

    /**
     * Answer the engine's `request_attestation` sign request
     * (go-wallet-backend `SignActionRequestAttestation`): the backend sends it
     * from `OID4VCIHandler.Execute` once it has resolved the issuer's
     * authorization server, whenever the flow_start carried no attestation,
     * with `params.audience` = that AS (the PoP `aud`) and `params.issuer` =
     * the flow's effective OAuth client_id (the PoP `iss`).
     *
     * ALWAYS sends exactly one sign_response: the WIA + PoP when available,
     * otherwise an empty one so the backend proceeds without wallet
     * attestation immediately - its `RequestSign` otherwise blocks the whole
     * issuance for its 3 minute `ErrSignTimeout` waiting on us. Never throws.
     */
    private suspend fun handleRequestAttestation(engine: WalletEngineSession, msg: SignRequestMessage) {
        val audience = msg.params.audience?.takeIf { it.isNotBlank() }
        val clientId = msg.params.issuer?.takeIf { it.isNotBlank() } ?: clientAttestationClientId()
        var wia: String? = null
        var pop: String? = null
        try {
            if (audience == null) {
                Timber.w("request_attestation for flow ${msg.flowId} carried no audience; declining")
            } else {
                wia = ensureWalletInstanceAttestation()
                if (wia == null) {
                    Timber.d("No Wallet Instance Attestation available for flow ${msg.flowId}; declining")
                } else {
                    pop = buildClientAttestationPoP(audience, clientId)
                }
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "Failed to resolve client attestation for flow ${msg.flowId}; declining")
        }
        val attested = wia != null && pop != null
        Timber.d("Sending request_attestation response for flow ${msg.flowId} (attested=$attested, aud=$audience, iss=$clientId)")
        engine.sendSignResponse(
            flowId = msg.flowId,
            messageId = msg.messageId,
            clientAttestation = if (attested) wia else null,
            clientAttestationPoP = if (attested) pop else null,
        )
    }

    /**
     * What one `sign_client_auth` request produced - see [buildClientAuth].
     * [keyId] is null when even naming the key failed, and also when a DPoP proof was asked for and could not be produced
     * (a key id without the proof is what the engine reports as "no DPoP proof"); the engine reads null as "action
     * unsupported" and falls back to its own DPoP key or reports a real reason.
     */
    private data class ClientAuthMaterial(
        val keyId: String?,
        val dpopProof: String?,
        val wia: String?,
        val pop: String?,
    )

    /**
     * What the engine asked for in one `sign_client_auth` (or legacy
     * `request_attestation`) sign request, transport-agnostic - the legacy
     * `SignRequestParams` and the WMP `SignSubFlowParams` both map onto it.
     * Null/blank members mean "not asked for".
     */
    private data class ClientAuthRequest(
        val keyIdHint: String? = null,
        val audience: String? = null,
        val issuer: String? = null,
        val htm: String? = null,
        val htu: String? = null,
        val dpopNonce: String? = null,
        val ath: String? = null,
    )

    /**
     * Produce the client authentication material the engine asked for in one
     * `sign_client_auth` sign request (go-wallet-backend#317), transport-
     * agnostic: [handleSignClientAuth] (legacy engine transport) and
     * [handleWmpSignRequest] (WMP) both call this.
     *
     * The key is this wallet's instance key ([ensureInstanceKeyId]) - the
     * same key [ensureWalletInstanceAttestation] binds as the WIA `cnf`, so
     * the DPoP-bound token and the attestation are bound to one key (EC TS03
     * §2.2.1.1). On a renewal the engine names the key it must be
     * ([keyIdHint], the `dpop_key_id` this wallet returned at issuance) and
     * that is used instead. A DPoP proof is produced when [htm]/[htu] are
     * given; a WIA and a **fresh** PoP (new `jti`, `aud` = [audience]) when
     * [audience] is given. Never throws: whatever could not be produced is
     * simply absent, and the engine decides what that means for the request
     * it was building (a missing DPoP proof fails it; missing attestation
     * proceeds unattested).
     */
    private suspend fun buildClientAuth(flowId: String, req: ClientAuthRequest): ClientAuthMaterial {
        val (keyIdHint, audience, issuer, htm, htu, dpopNonce, ath) = req
        val clientId = issuer?.takeIf { it.isNotBlank() } ?: clientAttestationClientId()
        var keyId: String? = null
        var dpopProof: String? = null
        var wia: String? = null
        var pop: String? = null
        var failure: String? = null
        val dpopAsked = !htm.isNullOrBlank() && !htu.isNullOrBlank()
        val hinted = !keyIdHint.isNullOrBlank()
        try {
            // The DPoP key is the wallet instance key of the DEFAULT keystore (the WIA's `cnf` key, see
            // ensureInstanceKeyId), and the proof is made in that same keystore; the keystore resolved for credential
            // key proofs (resolveEffectiveKeystoreForIssuance) is a different thing and is not involved.
            keyId = keyIdHint?.takeIf { it.isNotBlank() } ?: settledInstanceKeyId()
            if (dpopAsked) {
                // Tokens are about to be bound to this key: from here it is never deleted by a replacement.
                dpopBoundInstanceKeys += keyId
                dpopProof = keystore.generateDPoPProof(
                    keyId = keyId,
                    htm = htm!!,
                    htu = htu!!,
                    nonce = dpopNonce?.takeIf { it.isNotBlank() },
                    accessTokenHash = ath?.takeIf { it.isNotBlank() },
                )
            }
            if (!audience.isNullOrBlank()) {
                // A WIA/PoP attests whatever key is CURRENTLY the instance key (its cnf). A hinted key id (a renewal
                // passing the key an earlier token was bound to) can be a RETAINED, already-rotated-away key - see
                // retireInstanceKey's retention rule - in which case a freshly obtained WIA/PoP would attest the NEW
                // key while this call's DPoP proof (above) is signed with the OLD, hinted one: material an issuer that
                // requires the same key for both would reject outright. Attest only when the hinted key still IS the
                // current instance key; a hint for a retained, superseded key goes out unattested, like any other
                // best-effort WIA miss.
                val attestsCurrentKey = !hinted || keyId == ensureInstanceKeyId()
                if (attestsCurrentKey) {
                    wia = ensureWalletInstanceAttestation()
                    if (wia == null) {
                        Timber.d("No Wallet Instance Attestation available for flow $flowId; answering sign_client_auth unattested")
                    } else {
                        pop = buildClientAttestationPoP(audience, clientId)
                    }
                } else {
                    Timber.d(
                        "sign_client_auth for flow $flowId: DPoP key $keyId is a retained, non-current instance key; " +
                            "omitting attestation rather than attesting a different (the current) key",
                    )
                }
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // The class and a short message only: a keystore's messages name a key id or a state, never key material.
            failure = if (!keystore.isUnlocked) "keystore_locked (${e.javaClass.simpleName})" else "${e.javaClass.simpleName}: ${e.message?.take(120)}"
            Timber.w("sign_client_auth for flow $flowId failed part-way ($failure); answering with what was produced")
        }
        if (dpopAsked && dpopProof == null) {
            // A proof was ASKED for and there is none. Naming a key without a proof is what the engine reports as the
            // misleading "client returned no DPoP proof", so the key id is withheld too: the engine then treats the action
            // as unsupported (its own key) or reports a real reason, instead of failing the token exchange blind.
            Timber.w(
                "sign_client_auth for flow $flowId: a DPoP proof was asked for (htm=$htm) but could not be produced " +
                    "(reason=${failure ?: "no_proof_returned"}); answering WITHOUT a key id",
            )
            keyId = null
        }
        val attested = wia != null && pop != null
        Timber.d(
            "sign_client_auth for flow $flowId: key=$keyId dpop=${dpopProof != null} attested=$attested aud=$audience htm=$htm"
        )
        return ClientAuthMaterial(
            keyId = keyId,
            dpopProof = dpopProof,
            wia = if (attested) wia else null,
            pop = if (attested) pop else null,
        )
    }

    /**
     * Answer the engine's `sign_client_auth` sign request on the legacy engine
     * transport - see [buildClientAuth]. ALWAYS sends exactly one
     * sign_response, like [handleRequestAttestation].
     */
    private suspend fun handleSignClientAuth(engine: WalletEngineSession, msg: SignRequestMessage) {
        val p = msg.params
        val m = buildClientAuth(
            msg.flowId,
            ClientAuthRequest(
                keyIdHint = p.keyId,
                audience = p.audience,
                issuer = p.issuer,
                htm = p.htm,
                htu = p.htu,
                dpopNonce = p.dpopNonce,
                ath = p.ath,
            ),
        )
        engine.sendSignResponse(
            flowId = msg.flowId,
            messageId = msg.messageId,
            clientAttestation = m.wia,
            clientAttestationPoP = m.pop,
            dpopKeyId = m.keyId,
            dpopProof = m.dpopProof,
        )
    }

    /**
     * Fetch a fresh attestation challenge from [asUrl]'s own metadata-published
     * `challenge_endpoint` (draft-ietf-oauth-attestation-based-client-auth-10
     * §"Challenge Endpoint"), if it publishes one. Tries the OAuth 2.0
     * Authorization Server Metadata well-known path (RFC 8414) first, falling
     * back to the OIDC discovery path for ASes that only publish there.
     *
     * Returns null (never throws) if the AS doesn't publish a challenge
     * endpoint, or on any fetch failure - the `challenge` claim is optional
     * per spec, so its absence must never block attestation entirely.
     */
    private suspend fun fetchAttestationChallenge(asUrl: String): String? {
        val metadata = fetchOAuthServerMetadata(asUrl) ?: return null
        val challengeEndpoint = metadata["challenge_endpoint"]?.jsonPrimitive?.contentOrNull ?: return null
        return try {
            withContext(Dispatchers.IO) {
                val request = Request.Builder()
                    .url(challengeEndpoint)
                    .post("{}".toRequestBody("application/json".toMediaType()))
                    .build()
                httpClient.newCall(request).execute().use { response ->
                    val body = response.body?.string()
                    if (!response.isSuccessful || body == null) return@withContext null
                    json.parseToJsonElement(body).jsonObject["attestation_challenge"]
                        ?.jsonPrimitive?.contentOrNull
                }
            }
        } catch (e: Exception) {
            Timber.d(e, "No attestation challenge available from $challengeEndpoint")
            null
        }
    }

    private suspend fun fetchOAuthServerMetadata(asUrl: String): JsonObject? = withContext(Dispatchers.IO) {
        val base = asUrl.trimEnd('/')
        for (path in listOf("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration")) {
            try {
                val request = Request.Builder().url(base + path).get().build()
                httpClient.newCall(request).execute().use { response ->
                    val body = response.body?.string()
                    if (response.isSuccessful && body != null) {
                        return@withContext json.parseToJsonElement(body).jsonObject
                    }
                }
            } catch (e: Exception) {
                // Try the next well-known path.
            }
        }
        null
    }

    /**
     * Discover all available credentials across all visible issuers.
     *
     * Returns a flat list of [CredentialOffer] items ready for display in a
     * picker UI. Each item can be passed to [startIssuanceByOffer].
     */
    suspend fun getAvailableCredentials(): List<CredentialOffer> = issuerCatalog.get(issuerCatalogScopeKey())

    /**
     * The credential offers the wallet knows about and whether it is refreshing them: the cached list at once (also after a cold start,
     * from app-private storage), updated when a background refresh finishes. [getAvailableCredentials] and [refreshAvailableCredentials]
     * feed it. Scoped to the tenant, backend and signed-in user, and cleared on logout and [destroy].
     */
    val availableCredentials: kotlinx.coroutines.flow.StateFlow<AvailableCredentials> get() = issuerCatalog.state

    /**
     * Refresh the issuer list and every issuer's metadata now (per-issuer in parallel; an issuer that fails keeps its previous entry)
     * and return when done. Joins a refresh that is already running. [availableCredentials] updates when it finishes.
     */
    suspend fun refreshAvailableCredentials() = issuerCatalog.refresh(issuerCatalogScopeKey())

    /** The catalog is only ever read by the tenant, backend and user it was fetched for. */
    private fun issuerCatalogScopeKey(): String {
        val state = _state.value
        val userId = (state as? WalletState.Ready)?.userId ?: (state as? WalletState.FlowActive)?.userId
            ?: (state as? WalletState.KeystoreLocked)?.userId ?: ""
        return "${config.tenantId}|${config.backendUrl}|$userId"
    }

    /** Builds the issuer catalog over this wallet's backend client; internal so a test wallet can be given one. */
    internal fun newIssuerCatalog(catalogScope: CoroutineScope, store: IssuerCatalogStore): IssuerCatalog = IssuerCatalog(
        scope = catalogScope,
        store = store,
        fetchIssuers = { getIssuers() },
        fetchMetadata = { issuer ->
            withContext(Dispatchers.IO) { (apiClient ?: throw WalletException(NOT_CONNECTED)).getIssuerMetadata(issuer.id) }
        },
        buildOffers = { issuer, metadataJson ->
            val metadata = json.decodeFromJsonElement(IssuerMetadata.serializer(), metadataJson)
            metadata.credentialConfigurationsSupported.keys.mapNotNull {
                buildCredentialOfferFromMetadata(issuer.credentialIssuerIdentifier, it, metadata)
            }
        },
    )

    /**
     * Build a [CredentialOffer] (display name/logo/colors) for one credential
     * configuration from an issuer's already-fetched [IssuerMetadata], reading
     * the standard OID4VCI `credential_metadata.display` field (falling back to
     * the issuer's own top-level `display`). Shared by [getAvailableCredentials]
     * (lists every configuration a registered issuer supports) and
     * [startIssuance] (resolves display metadata for the single configuration
     * named in a scanned/deep-linked offer, including from issuers - e.g.
     * interop test issuers - never registered with this wallet).
     *
     * Returns null if `configId` isn't actually offered by this issuer.
     */
    /**
     * Records which auxiliary-data adapter the issuer's advertisement selects for ([issuerUrl], [configId]) so a response is read
     * with it. Returns false when the advertisement is malformed (the configuration is not offered; an earlier record is dropped,
     * so nothing is read with a stale adapter).
     *
     * NEVER overwrites the record for the pair [activeOffer] names: this is also called from catalog derivation (a cache read, a
     * background refresh - [IssuerCatalog]'s `buildOffers`), which can run for the SAME (issuer, configuration) an issuance is
     * ACTIVELY in flight for. Its completion handler ([wmpDeliveredMetadataRefusal] and the legacy engine equivalent) looks up this
     * map live, by the completion's own (issuer, configuration) - a catalog pass landing mid-flight must not swap the selection out
     * from under that validation (stale/incomplete metadata silently dropping a required-seed check and accepting a response that
     * should have been refused). The active issuance's own offer resolution already recorded the selection it relies on before
     * [activeOffer] was set; only a FOLLOW-ON catalog rebuild for that same pair is suppressed here, not the original recording.
     */
    private fun recordAuxiliarySelection(issuerUrl: String, configId: String, config: org.siros.sdk.credentials.CredentialConfiguration): Boolean {
        val selection = org.siros.sdk.credentials.AuxiliaryDataShapes.select(config)
        val activeForThisPair = activeOffer?.credentialIssuerIdentifier == issuerUrl && activeOffer?.credentialConfigurationId == configId
        if (!activeForThisPair) {
            when (selection) {
                org.siros.sdk.credentials.AuxiliarySelection.Malformed -> secretSeedAdvertised?.remove(issuerUrl to configId)
                is org.siros.sdk.credentials.AuxiliarySelection.Selected -> secretSeedAdvertised?.put(issuerUrl to configId, selection)
                org.siros.sdk.credentials.AuxiliarySelection.None -> secretSeedAdvertised?.remove(issuerUrl to configId)
            }
        }
        return selection != org.siros.sdk.credentials.AuxiliarySelection.Malformed
    }

    private fun buildCredentialOfferFromMetadata(issuerUrl: String, configId: String, metadata: IssuerMetadata): CredentialOffer? =
        buildCredentialOfferFromMetadata(issuerUrl, configId, metadata, record = true)

    private fun buildCredentialOfferFromMetadata(
        issuerUrl: String,
        configId: String,
        metadata: IssuerMetadata,
        /** False: the adapter selection is validated but NOT recorded (the caller records it after its own epoch check). */
        record: Boolean,
    ): CredentialOffer? {
        metadata.credentialConfigurationsSupported[configId] ?: return null
        val config = metadata.credentialConfigurationsSupported.getValue(configId)
        // A configuration that advertises a seed (names only) must have its response encrypted; one whose public
        // metadata carries anything else under that member (a seed value, say) is malformed: not offered.
        if (record) {
            if (!recordAuxiliarySelection(issuerUrl, configId, config)) return null
        } else if (org.siros.sdk.credentials.AuxiliaryDataShapes.select(config) is org.siros.sdk.credentials.AuxiliarySelection.Malformed) {
            return null
        }
        val issuerDisplay = metadata.display?.firstOrNull()
        val issuerName = issuerDisplay?.name
            ?: java.net.URI(issuerUrl).host
            ?: issuerUrl
        val credDisplay = config.credentialMetadata?.display?.firstOrNull()
        val credName = credDisplay?.name ?: configId
        return CredentialOffer(
            credentialConfigurationId = configId,
            credentialIssuerIdentifier = issuerUrl,
            credentialName = credName,
            credentialDescription = credDisplay?.description,
            issuerName = issuerName,
            format = config.format,
            vct = config.vct,
            doctype = config.doctype,
            backgroundColor = credDisplay?.backgroundColor
                ?: issuerDisplay?.backgroundColor,
            textColor = credDisplay?.textColor
                ?: issuerDisplay?.textColor,
            // `logo` is a small icon; `rendering` is OID4VCI's richer alternative - a `simple.logo` or a full SVG
            // card template (vc's `MetadataRendering`). A configuration that only publishes `rendering` (no flat
            // `logo`) used to fall back all the way to backgroundColor + an initial-letter badge: `rendering` had
            // no field to decode into at all, so it was silently dropped like any other unknown key, not cached or
            // ignored deliberately. [org.siros.sdk.credentials.logo.LogoSanitizer] already rasterizes an SVG card
            // template exactly like a logo (it is one, by this wallet's existing display convention - see
            // AddCredentialScreen's CredentialOfferRow comment), so no renderer change is needed, only decoding it.
            logoUri = credDisplay?.logo?.uri
                ?: credDisplay?.rendering?.simple?.logo?.uri
                ?: credDisplay?.rendering?.svgTemplates?.firstOrNull()?.uri,
            issuerLogoUri = issuerDisplay?.logo?.uri,
            cryptographicBindingMethodsSupported = config.cryptographicBindingMethodsSupported.orEmpty(),
        )
    }

    /**
     * Start an issuance flow for a specific credential offer.
     *
     * Constructs the OID4VCI credential_offer and sends it to the engine.
     *
     * @param replacesBatchId when set, this flow's completion supersedes an
     * existing batch (e.g. [renewCredential]'s fallback to full re-issuance
     * when no refresh_token is available) - the same batch-replacement/
     * attribute-diff logic in flow_complete that a silent [renewCredential]
     * triggers via `pendingRenewalSourceBatchId` applies here too, so the
     * old batch's credentials are deleted instead of left duplicated
     * alongside the newly-issued one.
     * @param zkInput what the holder contributes when the credential type
     * cannot be issued by the issuer alone - see [ZkIssuanceInput]. Null for
     * every ordinary credential.
     */
    suspend fun startIssuanceByOffer(
        offer: CredentialOffer,
        replacesBatchId: Long? = null,
        zkInput: ZkIssuanceInput? = null,
    ) {
        val engine = engineSession
        val peer = wmpPeer
        if (engine == null && peer == null) throw WalletException(NOT_CONNECTED)
        if (issuanceInFlight) {
            throw WalletException("Another issuance is already in progress")
        }
        issuanceInFlight = true
        pendingRenewalSourceBatchId = replacesBatchId
        activeZkIssuanceInput = zkInput
        val epoch = beginIssuanceStart()
        try {
            if (engine != null) connectEngineForIssuance(engine, epoch)
            advanceIssuanceStart(epoch, WalletState.FlowActive.STEP_CHECKING_ENTITLEMENT)
            // ARF section 6.6.2.3: before requesting issuance, check that the
            // provider registered for this credential type. Done here rather
            // than on the display paths, which deliberately swallow failures so
            // a missing card image cannot block issuance - a place that
            // swallows exceptions cannot also be where a refusal is decided.
            val resolvedForStart = resolveIssuerMetadataForStart(offer.credentialIssuerIdentifier, offer.credentialConfigurationId)
            // A cancelled attempt's late lookup must neither overwrite nor remove the adapter selection of a retry for the same
            // issuer and configuration: stop BEFORE the shared record is touched.
            advanceIssuanceStart(epoch, WalletState.FlowActive.STEP_CHECKING_ENTITLEMENT)
            // OUTSIDE the best-effort lookup above: a malformed current advertisement is a refusal, never swallowed.
            resolvedForStart?.metadata?.credentialConfigurationsSupported?.get(offer.credentialConfigurationId)?.let { cfg ->
                if (!recordAuxiliarySelection(offer.credentialIssuerIdentifier, offer.credentialConfigurationId, cfg)) {
                    throw WalletException(
                        AUX_DATA_ADVERTISEMENT_MALFORMED_MESSAGE,
                        errorCode = AUX_DATA_ADVERTISEMENT_MALFORMED_CODE,
                    )
                }
            }
            enforceIssuerEntitlement(offer.credentialIssuerIdentifier, resolvedForStart?.entitlement)
            advanceIssuanceStart(epoch, WalletState.FlowActive.STEP_PREPARING_ISSUANCE)

            // Lookup results stay local until the epoch is re-checked below: a
            // cancelled attempt must not publish into fields a newer attempt
            // now owns.
            val vctmDocument = try {
                vctmFetcher.fetchDocument(
                    issuerUrl = offer.credentialIssuerIdentifier,
                    scope = offer.credentialConfigurationId,
                    // The offer names the type, and the registry strategy needs
                    // it: without a vct the fetcher can only ask the issuer's
                    // own endpoint, so an issuer that resolves its types from a
                    // registry and does not republish them resolved to nothing.
                    vct = offer.vct,
                    registryUrl = registryUrl,
                )
            } catch (e: Exception) {
                Timber.w(e, "Failed to fetch VCTM for ${offer.credentialConfigurationId}")
                null
            }
            // The mdoc half of the same lookup. Previously fetched on demand in
            // resolveEffectiveKeystoreForIssuance and thrown away; kept now
            // because verifyIssuedType needs the authorised doctype at
            // flow_complete, and because the fetcher is cached this is the same
            // request that path already makes rather than an extra one.
            val mddlSchema = try {
                mddlSchemaFetcher.fetch(
                    issuerUrl = offer.credentialIssuerIdentifier,
                    scope = offer.credentialConfigurationId,
                    registryUrl = registryUrl,
                )
            } catch (e: Exception) {
                Timber.w(e, "Failed to fetch MDDL schema for ${offer.credentialConfigurationId}")
                null
            }
            advanceIssuanceStart(epoch, WalletState.FlowActive.STEP_STARTING_FLOW)
            activeOffer = offer
            activeVctmDocument = vctmDocument
            activeVctm = vctmDocument?.vctm
            activeMddlSchema = mddlSchema
            val credentialOffer = kotlinx.serialization.json.buildJsonObject {
                put("credential_issuer", kotlinx.serialization.json.JsonPrimitive(
                    offer.credentialIssuerIdentifier
                ))
                put("credential_configuration_ids", kotlinx.serialization.json.buildJsonArray {
                    add(kotlinx.serialization.json.JsonPrimitive(offer.credentialConfigurationId))
                })
                put("grants", kotlinx.serialization.json.buildJsonObject {
                    if (offer.preAuthorizedCode != null) {
                        put("urn:ietf:params:oauth:grant-type:pre-authorized_code",
                            kotlinx.serialization.json.buildJsonObject {
                                put("pre-authorized_code", kotlinx.serialization.json.JsonPrimitive(
                                    offer.preAuthorizedCode
                                ))
                                if (offer.txCode != null) {
                                    put("tx_code", kotlinx.serialization.json.buildJsonObject {
                                        put("input_mode", kotlinx.serialization.json.JsonPrimitive("text"))
                                    })
                                }
                            })
                    } else {
                        put("authorization_code", kotlinx.serialization.json.buildJsonObject {})
                    }
                })
            }
            if (engine != null) {
                markIssuanceStartSent(engine)
                engine.startIssuance(
                    offer = credentialOffer.toString(),
                    redirectUri = config.redirectUri.ifBlank { null },
                    authorizationDetails = authorizationDetailsForActiveOffer(),
                )
            } else {
                // The WMP start (siros-wallet-core): the offer OBJECT is the
                // by-value params form - the lenient one that carries the
                // wallet's own members beside the offer's, which a
                // redirect-based grant needs (the engine reads
                // redirect_uri/authorization_details from it). The flow id is
                // the wallet's own choice on this transport; the state adopts
                // it at the engine's first progress event.
                markIssuanceStartSentWmp()
                wmpIssuanceStartFlowId = wmpStartIssuance(
                    checkNotNull(peer),
                    offerObject = credentialOffer,
                    redirectUri = config.redirectUri.ifBlank { null },
                    authorizationDetails = authorizationDetailsForActiveOffer(),
                    registeredClientId = resolvedForStart?.registeredClientId,
                )
            }
        } catch (e: Exception) {
            // The flow was never registered server-side (no flow ID was ever
            // assigned), so nothing will ever arrive to clear
            // issuanceInFlight via the normal flow_complete/flow_error path -
            // clear it here instead, or a failed start would permanently
            // lock out every future issuance attempt for the rest of the
            // session. Also drops the pending flow state (see
            // failIssuanceStart); a cancelled start was already reset by
            // cancelCurrentFlow.
            throwUnlessStale(epoch, e)
        }
    }

    /**
     * The engine half of an issuance start, as two visible steps: reconnect
     * (see [ensureEngineConnected] for why every start reconnects) and wait for
     * the session. Token refresh, the socket handshake and the server's session
     * message are all in here and are the first of the silent seconds.
     */
    private suspend fun connectEngineForIssuance(engine: WalletEngineSession, epoch: Int) {
        advanceIssuanceStart(epoch, WalletState.FlowActive.STEP_CONNECTING_ENGINE)
        engine.forceReconnect()
        // Stop a superseded attempt before it touches shared bookkeeping.
        advanceIssuanceStart(epoch, WalletState.FlowActive.STEP_ESTABLISHING_SESSION)
        engine.awaitConnected()
    }

    /**
     * Renew a credential batch via OID4VCI's `refresh_token` grant
     * (credential re-issuance/renewal plan, Phase 2), using the
     * refresh_token/DPoP key durably captured for it in `privatedata`
     * (`S.credentialRefreshTokens` - see [exportCredentialRefreshTokens])
     * at the time it (or its most recent prior renewal) was issued.
     *
     * Throws [WalletException] if no renewal candidate is stored for
     * [batchId] - either it was never captured (the issuer didn't return a
     * refresh_token), or it's already been consumed/superseded.
     * `reissuanceKid` is left unset for now - the server-side
     * same-wallet-unit continuity mechanism (re-signing `generate_proof`
     * with the original credential's key) is tracked separately and not yet
     * wired into this call site.
     *
     * A renewal's flow_complete is handled by the exact same code path as a
     * fresh issuance's, which reads display metadata (logo/issuer
     * name/friendly credential name) off [activeOffer] - but a renewal
     * never parses a fresh credential_offer, so activeOffer would otherwise
     * be left null/stale from whatever the *previous* flow reset it to.
     * Re-fetch and rebuild it here from the stored issuer/config id so the
     * renewed card displays correctly rather than falling back to raw wire
     * values (e.g. the bare "mso_mdoc" format string instead of "mDL").
     */
    suspend fun renewCredential(batchId: Long) {
        val engine = engineSession
        val peer = wmpPeer
        if (engine == null && peer == null) throw WalletException(NOT_CONNECTED)
        if (engine != null) ensureEngineConnected(engine)
        val candidate = exportCredentialRefreshTokens()[batchId]
            ?: throw WalletException("No refresh_token stored for batch $batchId - it may not be renewable, or was already renewed")
        Timber.d("Starting renewal for batch=$batchId issuer=${candidate.credentialIssuerIdentifier}")
        try {
            val metadata = getIssuerMetadata(candidate.credentialIssuerIdentifier)
            activeOffer = buildCredentialOfferFromMetadata(
                candidate.credentialIssuerIdentifier,
                candidate.credentialConfigurationId,
                metadata,
            )
        } catch (e: Exception) {
            Timber.w(e, "Failed to refresh issuer metadata for renewal display; card will show raw format")
        }
        pendingRenewalSourceBatchId = batchId
        if (engine != null) {
            engine.startRenewal(
                refreshToken = candidate.refreshToken,
                credentialIssuer = candidate.credentialIssuerIdentifier,
                selectedCredentialConfigurationId = candidate.credentialConfigurationId,
                dpopJwk = candidate.dpopJwk,
                dpopKeyId = candidate.dpopKeyId,
            )
        } else {
            // The Rust engine's renewal form: the refresh_token grant with the
            // issuer and the configuration it renews, the relayed DPoP key
            // (or the client-held key's id), on the WMP flow start.
            wmpStartRenewal(checkNotNull(peer), candidate)
        }
    }

    /**
     * Start a credential issuance flow with a raw offer or URI.
     *
     * @param offerUri a credential_offer_uri or raw JSON credential_offer string.
     * @param zkInput what the holder contributes when the credential type
     * cannot be issued by the issuer alone - see [ZkIssuanceInput]. Null for
     * every ordinary credential.
     */
    suspend fun startIssuance(offerUri: String, zkInput: ZkIssuanceInput? = null) {
        val engine = engineSession
        val peer = wmpPeer
        if (engine == null && peer == null) throw WalletException(NOT_CONNECTED)
        if (issuanceInFlight) {
            throw WalletException("Another issuance is already in progress")
        }
        activeZkIssuanceInput = zkInput
        // Set unconditionally, before display-metadata resolution: every
        // branch below calls engine.startIssuance() regardless of whether
        // resolveOfferForDisplay() succeeds, so gating this on that result
        // would leave some real issuance flows unguarded.
        issuanceInFlight = true
        val epoch = beginIssuanceStart()
        try {
            if (engine != null) connectEngineForIssuance(engine, epoch)
            advanceIssuanceStart(epoch, WalletState.FlowActive.STEP_PREPARING_ISSUANCE)
            val redirectUri = config.redirectUri.ifBlank { null }
            val resolvedDisplay = resolveOfferForDisplay(offerUri)
            val displayOffer = resolvedDisplay?.offer
            val displayVctm = displayOffer?.let { offer ->
                try {
                    vctmFetcher.fetch(
                        issuerUrl = offer.credentialIssuerIdentifier,
                        scope = offer.credentialConfigurationId,
                        registryUrl = registryUrl,
                    )
                } catch (e: Exception) {
                    Timber.w(e, "Failed to fetch VCTM for ${offer.credentialConfigurationId}")
                    null
                }
            }
            // Lookup results are published only after the epoch re-check: a
            // cancelled attempt must not write into a newer attempt's fields.
            advanceIssuanceStart(epoch, WalletState.FlowActive.STEP_STARTING_FLOW)
            // Only now, with the epoch confirmed current, is the adapter selection published.
            if (resolvedDisplay != null && !resolvedDisplay.record()) {
                // The advertisement is malformed NOW: any earlier selection was cleared above, and the issuance is refused.
                throw WalletException(
                    AUX_DATA_ADVERTISEMENT_MALFORMED_MESSAGE,
                    errorCode = AUX_DATA_ADVERTISEMENT_MALFORMED_CODE,
                )
            }
            if (displayOffer != null) {
                activeOffer = displayOffer
                activeVctm = displayVctm
            }
            // OAuth Client Attestation is no longer resolved here: the engine
            // asks for it via a `request_attestation` sign request once it has
            // resolved the issuer's authorization server itself - see
            // handleRequestAttestation. That spares this side a second fetch
            // of a possibly single-use credential_offer_uri and a duplicate
            // authorization_servers/client_id discovery.
            if (engine != null) markIssuanceStartSent(engine) else markIssuanceStartSentWmp()
            when (val start = resolveIssuanceStart(offerUri)) {
                is IssuanceStart.Offer -> {
                    if (engine != null) {
                        engine.startIssuance(
                            offer = start.offer,
                            redirectUri = redirectUri,
                            authorizationDetails = authorizationDetailsForActiveOffer(),
                        )
                    } else {
                        // The by-value form: the offer OBJECT plus the wallet's
                        // members, exactly as startIssuanceByOffer's WMP branch.
                        val offerObject = try {
                            json.parseToJsonElement(start.offer).jsonObject
                        } catch (e: Exception) {
                            throw WalletException("The offer is neither an offer URI nor a JSON object")
                        }
                        wmpIssuanceStartFlowId = wmpStartIssuance(
                            checkNotNull(peer),
                            offerObject = offerObject,
                            redirectUri = redirectUri,
                            authorizationDetails = authorizationDetailsForActiveOffer(),
                        )
                    }
                }
                is IssuanceStart.CredentialOfferUri -> {
                    if (engine != null) {
                        engine.startIssuance(
                            credentialOfferUri = start.uri,
                            redirectUri = redirectUri,
                            authorizationDetails = authorizationDetailsForActiveOffer(),
                        )
                    } else {
                        // The reference form: the engine fetches the offer; the
                        // wallet's members ride beside the reference (the
                        // lenient by-value params form).
                        wmpIssuanceStartFlowId = wmpStartIssuance(
                            checkNotNull(peer),
                            offerObject = null,
                            credentialOfferUri = start.uri,
                            redirectUri = redirectUri,
                            authorizationDetails = authorizationDetailsForActiveOffer(),
                        )
                    }
                }
            }
        } catch (e: Exception) {
            // See startIssuanceByOffer's matching catch block: the flow was
            // never registered server-side, so nothing will ever clear
            // issuanceInFlight via the normal flow_complete/flow_error path.
            throwUnlessStale(epoch, e)
        }
    }

    /**
     * Resolve display metadata (name/logo/colors) for a scanned/deep-linked
     * credential offer, ahead of forwarding it to the engine.
     *
     * [activeOffer] was previously only ever set by [startIssuanceByOffer]
     * (the picker-driven path from [getAvailableCredentials]) - the QR/
     * deep-link entry point here never populated it, so every credential
     * issued that way (mdoc or SD-JWT, ours or a third-party issuer's) was
     * stored with no display metadata AND no recorded issuer/config
     * identifiers at all (both derive from [activeOffer] at storage time),
     * confirmed against a real geneva2026.mdoc.online mDL credential offer.
     *
     * Best-effort: returns null on any failure (unparseable offer, unreachable
     * issuer, issuer doesn't support the offered configuration) rather than
     * throwing - a missing display must never block issuance itself.
     */
    /** [offer] is null when the current advertisement is MALFORMED (not a lookup failure); [record] publishes (or, malformed, clears) the selection and says whether it is usable. */
    private class ResolvedOfferForDisplay(val offer: CredentialOffer?, val record: () -> Boolean)

    private suspend fun resolveOfferForDisplay(offerUri: String): ResolvedOfferForDisplay? {
        return try {
            val offerJson = extractOfferJson(offerUri) ?: return null
            val issuerUrl = offerJson["credential_issuer"]?.jsonPrimitive?.contentOrNull ?: return null
            val configId = offerJson["credential_configuration_ids"]?.jsonArray
                ?.firstOrNull()?.jsonPrimitive?.contentOrNull ?: return null
            val metadata = getIssuerMetadata(issuerUrl)
            // The adapter selection stays LOCAL here: the caller records it only after its own epoch check, so a lookup that completes
            // after a cancel and a retry cannot overwrite or remove the retry's selection.
            val config = metadata.credentialConfigurationsSupported[configId] ?: return null
            if (org.siros.sdk.credentials.AuxiliaryDataShapes.select(config) is org.siros.sdk.credentials.AuxiliarySelection.Malformed) {
                // Kept apart from "no display metadata": issuance must be refused (after the caller's epoch check), not started.
                return ResolvedOfferForDisplay(null) { recordAuxiliarySelection(issuerUrl, configId, config) }
            }
            val offer = buildCredentialOfferFromMetadata(issuerUrl, configId, metadata, record = false) ?: return null
            ResolvedOfferForDisplay(offer) { recordAuxiliarySelection(issuerUrl, configId, config) }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "Failed to resolve display metadata for offer")
            null
        }
    }

    /** Extract the raw `credential_offer` JSON object from any of the shapes [startIssuance] accepts. */
    private suspend fun extractOfferJson(offerUri: String): JsonObject? =
        when (val start = resolveIssuanceStart(offerUri)) {
            // Inline offer JSON (unpacked from a query parameter, or the raw
            // object itself). A URI the engine is left to interpret is not
            // JSON and yields nothing to display.
            is IssuanceStart.Offer -> try {
                json.parseToJsonElement(start.offer).jsonObject
            } catch (_: Exception) {
                null
            }
            is IssuanceStart.CredentialOfferUri -> fetchOfferJson(start.uri)
        }

    private suspend fun fetchOfferJson(uri: String): JsonObject? = withContext(Dispatchers.IO) {
        val request = Request.Builder().url(uri).get().build()
        httpClient.newCall(request).execute().use { response ->
            val body = response.body?.string()
            if (!response.isSuccessful || body == null) null else json.parseToJsonElement(body).jsonObject
        }
    }

    /**
     * Start a credential presentation flow.
     *
     * @param requestUri the OID4VP request URI.
     */
    suspend fun startPresentation(requestUri: String): Boolean {
        val engine = engineSession
        val peer = wmpPeer
        if (engine == null && peer == null) throw WalletException(NOT_CONNECTED)
        // The same link delivered again (an issuer's page re-firing its request on the way back, an intent delivered twice) is not a
        // new request: no second flow, no second consent screen. The caller is told (false) so it can clear a "starting" indicator.
        if (presentationLinks?.admit(requestUri, engine?.connectionGeneration ?: wmpConnectionGeneration) == false) {
            Timber.i("A presentation request identical to one started moments ago was delivered again; ignoring the duplicate")
            return false
        }
        try {
            if (peer != null) {
                // The WMP start (siros-wallet-core): the request URI as the
                // by-reference params form - the engine fetches the request
                // object; the transaction-data declaration rode the session's
                // capabilities, not the start. The flow id is the wallet's own.
                val declare = isTransactionDataEffectivelyEnabled
                engineFlowDeclaredTransactionData = declare
                presentationLinks?.rebind(requestUri, wmpConnectionGeneration)
                peer.startFlow(
                    flowType = org.siros.sdk.transport.wmp.openid4x.OID4FlowTypes.OID4VP,
                    flowId = wmpNewFlowId(),
                    params = openid4vpStartParams(requestUri),
                )
                return true
            }
            ensureEngineConnected(engine!!)
            val declare = isTransactionDataEffectivelyEnabled
            engineFlowDeclaredTransactionData = declare
            // The start is sent on the connection that is current NOW (ensureEngineConnected may have replaced it, which releases the
            // entries of the old one - including this one, hence the re-bind).
            presentationLinks?.rebind(requestUri, engine.connectionGeneration)
            engine.startPresentation(
                requestUri = requestUri,
                features = TransactionDataSupport.engineFeatures(declare),
            )
            return true
        } catch (e: Exception) {
            // A start that did not happen can be retried at once.
            presentationLinks?.release(requestUri)
            throw e
        }
    }

    // Nullable like [resumingFlowIds]: a test that builds a wallet without running initialisers leaves it null (no dedupe).
    private val presentationLinks: PresentationLinkLedger? = PresentationLinkLedger()

    /**
     * The final payload to hand back to the OS/browser for a W3C Digital
     * Credentials API presentation - Android's `PendingIntentHandler` (or
     * the equivalent on other platforms) wraps [responseJson] as the
     * `DigitalCredential`'s response data.
     *
     * For `response_mode=dc_api` (unencrypted): `{"vp_token": {...}}`.
     * For `response_mode=dc_api.jwt`: `{"response": "<jwe-compact>"}` per
     * OpenID4VP 1.0 Appendix A.3.2.
     */
    data class DCAPIPresentationResult(
        val responseJson: String,
        val credentialIds: List<Long>,
    )

    /**
     * Process an incoming W3C Digital Credentials API (DC API) OpenID4VP
     * presentation request entirely client-side - mirrors wallet-frontend's
     * proven architecture rather than the [startPresentation]/engine-relay
     * pattern: there is no `WalletEngineSession` involvement and no
     * DC-API-specific backend call. The only backend calls made are the SAME
     * generic trust-evaluation ([evaluateTrustDirect]) and presentation-history
     * persistence the redirect flow already uses (see task #74's revised
     * finding - go-wallet-backend needs no `origin:`/`dc_api.jwt`/
     * `OpenID4VPDCAPIHandover` support under this architecture).
     *
     * @param rawRequestJson the raw request data string from the OS/browser -
     *   either a raw OpenID4VP request JSON object (unsigned protocol
     *   variant) or `{"request": "<JWT>"}` (signed/multisigned JAR variant).
     * @param origin the browser/page origin that made the
     *   `navigator.credentials.get()` call, as verified by the platform
     *   (e.g. Android's Credential Manager) - NOT read from the request body,
     *   which is untrusted until the platform attests it.
     * @param selectedCredentialIds the credential ids the user picked in the OS picker, in the
     *   order of the selected credential set (Android reports them through
     *   `ProviderGetCredentialRequest.selectedEntryId` / `selectedCredentialSet`; the picker
     *   entries this SDK registers are `StoredCredential.id.toString()`). Only the `circuit_zk`
     *   branch uses it: it presents exactly the picked credential, never another one, and
     *   refuses (fail closed) if the pick is not a candidate of the request. For a request with
     *   several credential queries, each query uses the picked credential that is one of its
     *   own candidates; a query none of the picks matches is refused (nothing is presented for
     *   a credential the user did not pick). The pick is matched by id or
     *   by being another copy (same `batchId`) of the picked credential, so a one-time-use copy
     *   that is used up does not strand the user. Entries are not matched to queries by the
     *   picker's per-slot metadata (this SDK's matcher registers none), only by candidacy, so a
     *   credential that satisfies two queries is picked for both. For `circuit_zk`, `null` or empty
     *   is refused ([org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE]):
     *   nothing is chosen for the user, so pass the picker's ids. The plain, mdoc and
     *   legacy ZK paths ignore it and keep presenting via their own selection.
     * @throws WalletException if the user declines, or if not connected.
     * @throws TransactionDataError if a `transaction_data` request is refused or
     *   declined; nothing is signed.
     * @throws org.siros.sdk.wallet.dcapi.DCAPIRequestRefused for a `circuit_zk` request carrying
     *   `transaction_data`: the circuit path does not implement the transaction pipeline yet, so it
     *   is refused (limitation) rather than answered unvalidated.
     */
    suspend fun handleDCAPIRequest(
        rawRequestJson: String,
        origin: String,
        selectedCredentialIds: List<Long>? = null,
    ): DCAPIPresentationResult =
        // One presentation at a time across EVERY path that consumes a credential instance (this one, in all its formats, and the
        // engine's zkp_req redirect route): eligibility and the use record happen under the same lock.
        zkSigningMutex.withLock { handleDCAPIRequestSerialized(rawRequestJson, origin, selectedCredentialIds) }

    private suspend fun handleDCAPIRequestSerialized(
        rawRequestJson: String,
        origin: String,
        selectedCredentialIds: List<Long>?,
    ): DCAPIPresentationResult {
        val request = try {
            DCAPIRequestParser.parse(
                rawRequestJson,
                DCAPIRequestRules(
                    origin,
                    dcApiExpectedOriginsMode ?: ExpectedOriginsMode.OFF,
                    dcApiRequiresSignedRequest ?: DCAPIRequestRules.DEFAULT_REQUIRES_SIGNED_REQUEST,
                ),
            )
        } catch (e: org.siros.sdk.wallet.dcapi.DCAPIRequestRefused) {
            // Refused before trust evaluation or matching; names the protocol only.
            Timber.w("DC API request refused (protocol=${e.protocol})")
            throw e
        }

        // A circuit_zk request has its own branch; request hardening has passed above.
        if (circuitZkSupport != null && request.dcqlQuery != null &&
            DCAPIRequestRules.DEFAULT_REQUIRES_SIGNED_REQUEST(request.dcqlQuery)
        ) {
            return handleCircuitZkDcApi(request, origin, selectedCredentialIds.orEmpty())
        }

        // The DC API has no negotiation, so a request can carry
        // transaction_data at a wallet that never declared support. Refuse it
        // before any trust evaluation or signing: answering without the
        // transaction hashes would authorise a payment the user never saw.
        val consentHandler = currentCoroutineContext()[DcApiConsentHandler]?.handler
        val transactionDataEnabled = this.transactionDataEnabled && (consentHandler ?: transactionConsentHandler) != null
        // Refused (and logged) without evaluating trust or touching a credential.
        if (request.hasTransactionData && !transactionDataEnabled) refuseDcApiTransactionData(request, origin)

        // request.clientId is only cryptographically bound to anything when
        // the request is signed (keyMaterial != null, verified against the
        // JWS header's own key in DCAPIRequestParser) - for the unsigned
        // variant it's just a caller-supplied field in the untrusted request
        // body. Using it there let a malicious page set client_id to some
        // other, possibly-whitelisted verifier's identity and have trust
        // evaluated (and this presentation's history recorded) against that
        // spoofed identity instead of the platform-attested origin.
        val subjectId = if (request.keyMaterial != null) (request.clientId ?: origin) else origin
        val trustResult = try {
            evaluateTrustDirect(
                subjectId = subjectId,
                subjectType = "credential_verifier",
                keyMaterialType = when {
                    request.keyMaterial?.x5c != null -> "x5c"
                    request.keyMaterial?.jwk != null -> "jwk"
                    else -> null
                },
                x5c = request.keyMaterial?.x5c?.let { chain ->
                    kotlinx.serialization.json.buildJsonArray {
                        chain.forEach { add(kotlinx.serialization.json.JsonPrimitive(it)) }
                    }
                },
                jwk = request.keyMaterial?.jwk,
                context = null,
            )
        } catch (e: TrustEvaluationFailedClosedException) {
            // A refusal, or REMOTE_ONLY with an unreachable backend: fail closed, and not
            // answered by a stale positive. Log lines never carry the verifier id (circuit_zk).
            Timber.e("DC API trust evaluation failed closed (${e.javaClass.simpleName})")
            TrustResult(trusted = false, identifier = subjectId, reason = e.message)
        } catch (e: Exception) {
            // No stale answer stands in for a failed evaluation (see TrustDecisionCache).
            Timber.w("DC API trust evaluation failed (${e.javaClass.simpleName})")
            TrustResult(trusted = false, identifier = subjectId, reason = e.message)
        }

        // Unlike the QR/redirect flow, there is no engine round-trip here to
        // gate on (trust is evaluated and enforced entirely wallet-side) - a
        // request from an untrusted or trust-eval-failed verifier must be
        // rejected before any credential is matched or signed, not merely
        // have its trust result computed and ignored.
        if (!trustResult.trusted) {
            throw org.siros.sdk.wallet.dcapi.DCAPIPresentationDeclined(
                "Verifier '$subjectId' is not trusted: ${trustResult.reason ?: "no reason given"}",
                org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NOT_TRUSTED,
            )
        }

        // The candidates exclude the expired (getCredentials' filter): an
        // expired credential can never satisfy the sign step that follows
        // the consent - found on-device validating the SDK.
        val allCreds = getCredentials()
        val dcqlOutput = if (request.dcqlQuery != null) {
            CredentialMatcher.matchDcql(
                request.dcqlQuery, allCreds, zkSystemIds, circuitZkSupport,
                request.clientMetadata,
            )
        } else {
            CredentialMatcher.DcqlMatchOutput(
                queryResults = listOf(CredentialMatcher.MatchResult(
                    queryId = "_default", format = null, candidates = allCreds, requestedClaims = emptyList(),
                )),
                credentialSets = null,
                satisfiableOptions = emptyList(),
            )
        }
        val matchResults = dcqlOutput.queryResults
        // Until the circuit_zk presentation branch exists, a matched circuit_zk
        // request is answered with access-denied and nothing else: it must not
        // fall through to the plain or legacy mso_mdoc_zk paths below.
        // Likewise when nothing matched a request that has a circuit_zk query: the rulebook
        // allows access_denied with no description there, so the "no credential matches"
        // text below (which reaches the verifier) is never used for it.
        val candidates = matchResults.flatMap { it.candidates }.distinctBy { it.id }
        val circuitZkResults = matchResults.filter { CredentialUtils.isCircuitZkFormat(it.format) }
        // Any circuit_zk result still here (matched or not, alone or mixed with an ordinary query)
        // was not answered by the supported path: the whole request is refused, never partly answered.
        // The request-level flag, from the original queries, covers a circuit_zk query the matcher could not even
        // read into a result (no string id): it is still part of the request.
        if (circuitZkResults.isNotEmpty() || dcqlOutput.hasCircuitZkQuery) {
            Timber.w("DC API circuit_zk request not answered (protocol=${request.protocol})")
            throw org.siros.sdk.wallet.dcapi.DCAPIRequestRefused(
                request.protocol,
                if (candidates.isEmpty()) org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NO_MATCHING_CREDENTIAL else org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST,
            )
        }

        // Which query result actually governs each candidate - same
        // first-match selection used below when building tokens (a
        // credential id can appear as a candidate under more than one query,
        // e.g. one plain and one "mso_mdoc_zk", so this must be resolved
        // once and reused everywhere rather than re-derived with different
        // semantics in different places).
        val matchResultByCredentialId = candidates.associate { c ->
            c.id to matchResults.firstOrNull { r -> r.candidates.any { it.id == c.id } }
        }

        // Which candidates will actually be presented as a ZK proof (vs a
        // raw disclosure) for THIS request - a credential's stored format is
        // always plain "mso_mdoc" even under a ZK query (see
        // CredentialMatcher.matchesFormat), so this must come from the
        // MATCHED query's format, not the candidate's own. Derived from
        // [matchResultByCredentialId]'s first-match query per id, not from
        // "is this id a candidate under ANY zk query" - a credential that
        // also matches some other, non-zk query first would otherwise be
        // wrongly marked zk here even though the token-building loop below
        // (which also uses first-match) will actually raw-disclose it.
        // Feeds eligibleInstances below so
        // CredentialConsumptionPolicy.CONSUME_NON_ZKP actually distinguishes
        // the two, per that policy's own doc comment.
        val zkRequestedIds = matchResultByCredentialId
            .filterValues { it?.format?.equals("mso_mdoc_zk", ignoreCase = true) == true }
            .keys

        // Unlike the QR/redirect flow, credential selection and consent
        // already happened natively - the OS's own credential picker (see
        // DCAPIProviderRegistration/DCAPIGetCredentialActivity) showed the
        // matching registered entries and the user picked one before this
        // Activity was ever launched. Routing through eventListener's
        // interactive onCredentialSelectionRequired here would suspend
        // waiting for an in-app consent screen that this headless flow
        // never shows - and since that listener is registered globally on
        // the shared wallet instance (by MainActivity's WalletViewModel, for
        // the unrelated in-app flow) and stays registered even once
        // MainActivity is backgrounded, that wait would hang forever.
        val selectedIds = eligibleInstances(candidates) { it.id in zkRequestedIds }.map { it.id }

        if (selectedIds.isEmpty()) {
            throw org.siros.sdk.wallet.dcapi.DCAPIPresentationDeclined(
                if (candidates.isEmpty()) {
                    "No credential in the wallet matches the request"
                } else {
                    "No eligible copies of the requested credential remain - renew it to get more"
                },
                if (candidates.isEmpty()) org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NO_MATCHING_CREDENTIAL else org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE,
            )
        }

        // "origin:<value>" per OpenID4VP 1.0 Appendix A is only used for the
        // VP token audience claim at signing time - trust evaluation above
        // uses the bare origin, matching wallet-frontend's useOID4VPFlow.ts.
        val audience = "origin:$origin"
        val encryptionJwk = if (request.responseMode == "dc_api.jwt") {
            findEncryptionJwk(request.clientMetadata)
                ?: throw org.siros.sdk.wallet.dcapi.DCAPIPresentationDeclined(
                    "dc_api.jwt response_mode requires client_metadata.jwks with an encryption key",
                    org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST,
                )
        } else {
            null
        }
        val encryptionThumbprint = encryptionJwk?.computeThumbprint()?.toString()

        // Per OpenID4VP 1.0 (#response_parameters), vp_token's value for each
        // DCQL query id MUST be a JSON array of one or more Presentations -
        // even when `multiple` is omitted/false, the array MUST still
        // contain exactly one Presentation, never a bare string. A real bug,
        // confirmed via Multipaz's own server source
        // (multipaz-verifier-server's handleDcGetDataOpenID4VP does
        // `value.jsonArray.map{...}` for the openid4vp-v1-signed/-unsigned
        // protocol versions): putting a bare JsonPrimitive here threw inside
        // their server and surfaced as an opaque HTTP 500, with our own
        // wallet-side exchange having completed successfully - nothing on
        // our side ever saw an error.
        val scaPlan = if (request.hasTransactionData) {
            val answering = selectedIds.mapNotNull { id -> allCreds.find { it.id == id } }
                .groupBy { matchResultByCredentialId[it.id]?.queryId ?: "_default" }
            planDcApiTransactionData(
                request, origin, trustResult.entityName ?: subjectId, answering,
                matchResultByCredentialId.mapValues { (_, r) -> r?.requestedClaims?.mapNotNull { it.lastOrNull() }?.distinct() },
                consentHandler,
            )
        } else {
            null
        }
        val tokensByQueryId = linkedMapOf<String, MutableList<String>>()
        for (id in selectedIds) {
            val cred = allCreds.find { it.id == id } ?: continue
            val matchResult = matchResultByCredentialId[id]
            val queryId = matchResult?.queryId ?: "_default"
            val disclosedClaims = matchResult?.requestedClaims?.mapNotNull { it.lastOrNull() }

            val token = if (matchResult?.format?.equals("mso_mdoc_zk", ignoreCase = true) == true) {
                val credBytes = android.util.Base64.decode(
                    cred.raw, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                )
                // cred.kid is commonly null for a softkey-issued credential
                // with no explicit per-credential key binding (the plain,
                // non-ZK signMdocPresentation/-ForDCAPI paths tolerate this
                // via selectSigningKey's null-kid fallback to the only
                // available key) - keystore.sign() below needs an explicit
                // key id, so resolve the same default here rather than
                // treating a null kid as "no key exists". Resolved lazily
                // (checked only inside the signer lambda, not eagerly here):
                // a ZK system without a device-binding concept (Vega, unlike
                // Longfellow's real-witness-DeviceResponse construction)
                // never calls signer at all, so requiring a key up front
                // would spuriously fail a Vega presentation whenever no
                // signing key happens to be resolvable, even though nothing
                // in that flow ever needs one.
                val kid = cred.kid ?: keystore.listKeys().firstOrNull()?.keyId
                // Only bind a pseudonym when the verifier actually asked for
                // one - passing a non-null VerifierIdentity unconditionally
                // would make generateProof auto-add and disclose
                // "pairwise_pseudonym" even for requests that never asked
                // for it (see ZkProofSystem.generateProof's own doc comment).
                val wantsPseudonym = disclosedClaims?.contains(LongfellowZkProofSystem.PSEUDONYM_CLAIM) == true
                val verifierIdentity = if (wantsPseudonym) {
                    VerifierIdentity(clientId = subjectId, ppidContext = matchResult.ppidContext)
                } else {
                    null
                }
                val sessionTranscript = MdocDeviceResponseBuilder.buildDCAPISessionTranscript(
                    origin = origin,
                    nonce = request.nonce,
                    encryptionPublicJwkThumbprint = encryptionThumbprint,
                )
                val presented = try {
                    zkPresentation.present(
                        ZkMdocPresentation.Request(
                            credentialBytes = credBytes,
                            requestedSystems = matchResult.zkSystemTypes.orEmpty(),
                            sessionTranscript = sessionTranscript,
                            requestedClaims = disclosedClaims ?: emptyList(),
                            verifierIdentity = verifierIdentity,
                        ),
                        signer = { algorithm, data ->
                            require(algorithm == COSE_ALG_ES256) {
                                "This keystore signs ES256 only, proof system asked for COSE alg $algorithm"
                            }
                            keystore.sign(
                                requireNotNull(kid) { "No signing key available for credential $id - cannot generate a ZK proof for it" },
                                data,
                            )
                        },
                    )
                } catch (e: ZkMdocPresentation.NoMatchingProofSystem) {
                    throw org.siros.sdk.wallet.dcapi.DCAPIPresentationDeclined(
                        e.message ?: "No registered ZK proof system satisfies the request",
                        org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST,
                    )
                }
                android.util.Base64.encodeToString(
                    presented.deviceResponse, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                )
            } else if (cred.format == "mso_mdoc") {
                val credBytes = android.util.Base64.decode(
                    cred.raw, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                )
                val deviceResponse = keystore.signMdocPresentationForDCAPI(
                    credentialBytes = credBytes,
                    disclosedClaims = disclosedClaims,
                    nonce = request.nonce,
                    origin = origin,
                    encryptionPublicJwkThumbprint = encryptionThumbprint,
                    kid = cred.kid,
                )
                android.util.Base64.encodeToString(
                    deviceResponse, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                )
            } else {
                val binding = scaPlan?.bindingFor(queryId)
                if (binding != null) {
                    signScaVp(cred, disclosedClaims, request.nonce, audience, binding, scaPlan)
                } else {
                    keystore.signVpToken(
                        credential = cred.raw,
                        disclosedClaims = disclosedClaims,
                        nonce = request.nonce,
                        audience = audience,
                        kid = cred.kid,
                    )
                }
            }
            tokensByQueryId.getOrPut(queryId) { mutableListOf() }.add(token)
        }

        val finalResponseJson = buildDcApiResponseJson(request, tokensByQueryId.mapValues { (_, tokens) -> tokens.map { kotlinx.serialization.json.JsonPrimitive(it) } }, encryptionJwk)

        recordPresentation(PresentationRecord(
            id = randomUint32Id(),
            flowId = "dc-api-${java.util.UUID.randomUUID()}",
            verifierName = trustResult.entityName,
            credentialIds = selectedIds,
            credentialNames = selectedIds.mapNotNull { id -> allCreds.find { it.id == id }?.metadata?.name },
            requestedClaims = matchResults.flatMap { result ->
                result.requestedClaims.mapNotNull { path -> path.lastOrNull() }
            }.distinct(),
            zkProof = selectedIds.any { it in zkRequestedIds },
            timestamp = System.currentTimeMillis(),
        ))

        return DCAPIPresentationResult(responseJson = finalResponseJson, credentialIds = selectedIds)
    }

    /**
     * The final DC API response for [tokensByQueryId]: `vp_token`, the verifier's `state`, JWE for
     * `dc_api.jwt`, wrapped in the `{"protocol", "data"}` envelope. Shared by every DC API
     * presentation branch.
     */
    private fun buildDcApiResponseJson(
        request: org.siros.sdk.wallet.dcapi.DCAPIRequest,
        tokensByQueryId: Map<String, List<kotlinx.serialization.json.JsonElement>>,
        encryptionJwk: com.nimbusds.jose.jwk.JWK?,
    ): String {
        val vpTokenObj = kotlinx.serialization.json.buildJsonObject {
            for ((queryId, tokens) in tokensByQueryId) {
                put(queryId, kotlinx.serialization.json.buildJsonArray { tokens.forEach { add(it) } })
            }
        }

        val responseBody = kotlinx.serialization.json.buildJsonObject {
            put("vp_token", vpTokenObj)
            // The verifier's only means of correlating this response back to
            // the right authorization session - the response arrives via the
            // DC API callback, a wholly separate channel from the original
            // request, with no other correlator available. Omitting this
            // (a real bug: request.state was parsed but never echoed back)
            // left the verifier decrypting a JWE it had no way to attribute
            // to any session.
            request.state?.let { put("state", kotlinx.serialization.json.JsonPrimitive(it)) }
        }.toString()

        val responseData = if (request.responseMode == "dc_api.jwt") {
            // The verifier's declared alg/enc preference MUST be honored, not
            // silently overridden by our own defaults (OpenID4VP 1.0 #8.3) -
            // mirrors wallet-frontend's DCAPISession#encryptResponse
            // priority: the encryption key's own "alg" JWK member first,
            // then client_metadata's authorization_encrypted_response_alg/
            // _enc, falling back to ECDH-ES/A128GCM only if the verifier
            // declared neither.
            val alg = encryptionJwk!!.algorithm?.let { com.nimbusds.jose.JWEAlgorithm.parse(it.name) }
                ?: request.clientMetadata?.get("authorization_encrypted_response_alg")
                    ?.jsonPrimitive?.contentOrNull?.let { com.nimbusds.jose.JWEAlgorithm.parse(it) }
                ?: com.nimbusds.jose.JWEAlgorithm.ECDH_ES
            val enc = request.clientMetadata?.get("authorization_encrypted_response_enc")
                ?.jsonPrimitive?.contentOrNull?.let { com.nimbusds.jose.EncryptionMethod.parse(it) }
                ?: com.nimbusds.jose.EncryptionMethod.A128GCM
            val jwe = DCAPIResponseEncryption.encryptResponse(responseBody, encryptionJwk, alg, enc)
            kotlinx.serialization.json.buildJsonObject {
                put("response", kotlinx.serialization.json.JsonPrimitive(jwe))
            }
        } else {
            kotlinx.serialization.json.Json.parseToJsonElement(responseBody).jsonObject
        }

        // The platform's own reference wallet
        // (https://github.com/digitalcredentialsdev/CMWallet) wraps its
        // response in this exact {"protocol": ..., "data": {...}} envelope
        // before handing it to DigitalCredential() - the mirror image of the
        // {"requests": [{"protocol", "data"}]} envelope the request itself
        // arrives in (see DCAPIRequestParser). Returning the bare `data`
        // object on its own, as this code did before, leaves the platform
        // with no declared protocol to associate the response with; it
        // fails the exchange with a generic, non-diagnostic error rather
        // than a parse error.
        return kotlinx.serialization.json.buildJsonObject {
            put("protocol", kotlinx.serialization.json.JsonPrimitive(request.protocol))
            put("data", responseData)
        }.toString()
    }

    /**
     * The `circuit_zk` branch of [handleDCAPIRequest]: request hardening has
     * already passed (signed protocol, origin in `expected_origins`). Every
     * failure is a refusal - [org.siros.sdk.wallet.dcapi.DCAPIRequestRefused], which the DC API
     * activity answers to the verifier with `access_denied` and no description. Its
     * [org.siros.sdk.wallet.dcapi.DCAPIRequestRefused.reason] is a coarse category shown to the
     * USER only. Nothing here logs request contents or the verifier id.
     *
     * Trust is the policy decision point's answer alone: no local certificate
     * check and no trust cache, so an outage is a refusal.
     *
     * The flow has two phases around ONE consent. Phase 1 touches no secret: validation, trust, the user's
     * pick (required: nothing is chosen for them), the local age check, the verifier id, and the
     * [org.siros.sdk.credentials.ConsentItem]s the verifier would receive. Then the [PresentationConsentHandler]
     * is asked once for ALL queries. Only on `true` does phase 2 fetch the secret seed, sign and prove. A decline,
     * an exception, a timeout or a cancelled activity is a decline with no seed, signer or prover call; with no
     * handler at all the request is refused ([org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.CONSENT_UNAVAILABLE]).
     *
     * A request carrying `transaction_data` is refused (reason
     * [org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST]) before anything else: this
     * branch does not yet implement the transaction pipeline, and a proof must never be produced
     * for a transaction that was not validated and consented to. A request mixing `circuit_zk` and
     * other query formats is refused for its shape.
     */
    private suspend fun handleCircuitZkDcApi(
        request: org.siros.sdk.wallet.dcapi.DCAPIRequest,
        origin: String,
        selectedCredentialIds: List<Long>,
    ): DCAPIPresentationResult {
        fun refuse(step: String, reason: org.siros.sdk.wallet.dcapi.DCAPIRefusalReason): Nothing {
            Timber.w("DC API circuit_zk request refused (protocol=${request.protocol}, step=$step, reason=$reason)")
            throw org.siros.sdk.wallet.dcapi.DCAPIRequestRefused(request.protocol, reason)
        }
        // Fail closed: this branch has no transaction_data pipeline (validation, consent, hash binding), so a
        // request that carries transaction_data is never answered here - not even for a circuit_zk query alone.
        // Refused before trust evaluation or any credential access; the verifier gets the bare access_denied.
        if (request.hasTransactionData) refuse("transaction-data", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        val support = circuitZkSupport ?: refuse("disabled", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        val prover = circuitZkProver ?: defaultCircuitZkProverHolder.value
        val registry = verifierIdRegistry ?: refuse("no-sources", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        val query = request.dcqlQuery ?: refuse("no-query", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        // Consent is the wallet's own step, after the OS picker: with nobody to ask, the request is never answered.
        val consentHandler = currentCoroutineContext()[DcApiPresentationConsentHandler]?.handler ?: presentationConsentHandler
            ?: refuse("no-consent-handler", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.CONSENT_UNAVAILABLE)

        // Plan, validate, match. The candidates exclude the expired.
        val allCreds = getCredentials()
        val output = CredentialMatcher.matchDcql(query, allCreds, zkSystemIds, support, request.clientMetadata)
        val results = output.queryResults

        // Trust: the PDP only. The request is signed (the rules guarantee it), so its client id is bound to the key.
        val subjectId = request.clientId ?: origin
        val trust = try {
            evaluateTrustDirect(
                subjectId = subjectId,
                subjectType = "credential_verifier",
                keyMaterialType = when {
                    request.keyMaterial?.x5c != null -> "x5c"
                    request.keyMaterial?.jwk != null -> "jwk"
                    else -> null
                },
                x5c = request.keyMaterial?.x5c?.let { chain ->
                    kotlinx.serialization.json.buildJsonArray {
                        chain.forEach { add(kotlinx.serialization.json.JsonPrimitive(it)) }
                    }
                },
                jwk = request.keyMaterial?.jwk,
                // No verifier_id_type narrowing: the PDP returns every identifier it has and the wallet
                // picks by its own ordered list of supported types.
                context = null,
                allowLocalFallback = false,
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            refuse("trust-unavailable", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.TRUST_UNAVAILABLE)
        }
        if (!trust.trusted) refuse("trust", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NOT_TRUSTED)

        // A query of the request that produced no result (no string id) is still part of it: never answered without it.
        if (output.unparsedQueryCount > 0) refuse("query-shape", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        if (results.isEmpty() || results.any { !CredentialUtils.isCircuitZkFormat(it.format) }) refuse("query-shape", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        if (results.any { it.circuitZkPlan == null || it.candidates.isEmpty() }) refuse("no-match", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NO_MATCHING_CREDENTIAL)

        var encryptionJwk: com.nimbusds.jose.jwk.JWK? = null
        val answer = answerCircuitZkQueries(
            results = results,
            allCreds = allCreds,
            selectedCredentialIds = selectedCredentialIds,
            buildTranscript = {
                encryptionJwk = if (request.responseMode == "dc_api.jwt") {
                    findEncryptionJwk(request.clientMetadata) ?: refuse("no-encryption-key", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
                } else {
                    null
                }
                MdocDeviceResponseBuilder.buildDCAPISessionTranscript(
                    origin = origin,
                    nonce = request.nonce,
                    encryptionPublicJwkThumbprint = encryptionJwk?.computeThumbprint()?.toString(),
                )
            },
            trust = trust,
            verifierContext = VerifierIdContext(request, trust, origin),
            verifiedClientIdDisplayName = request.clientId?.takeIf { request.keyMaterial != null }?.let { ClientIdScheme.parse(it).displayName },
            attestedOrigin = origin,
            requestSigned = request.keyMaterial != null,
            support = support,
            prover = prover,
            registry = registry,
            consentHandler = consentHandler,
            refuse = ::refuse,
        )
        val tokensByQueryId = answer.tokensByQueryId
        val usedIds = answer.usedIds

        val finalResponseJson = buildDcApiResponseJson(request, tokensByQueryId, encryptionJwk)
        recordPresentation(PresentationRecord(
            id = randomUint32Id(),
            flowId = "dc-api-${java.util.UUID.randomUUID()}",
            verifierName = trust.entityName,
            credentialIds = usedIds,
            credentialNames = usedIds.mapNotNull { id -> allCreds.find { it.id == id }?.metadata?.name },
            // No claim names and no pseudonym: nothing is disclosed but a proof.
            requestedClaims = emptyList(),
            zkProof = true,
            timestamp = System.currentTimeMillis(),
        ))
        return DCAPIPresentationResult(responseJson = finalResponseJson, credentialIds = usedIds)
    }

    /** What [answerCircuitZkQueries] produced: the `vp_token` entries per query id (one presentation each) and the credentials used. */
    private class CircuitZkAnswer(val tokensByQueryId: Map<String, List<kotlinx.serialization.json.JsonElement>>, val usedIds: List<Long>)

    /**
     * The transport-neutral core of answering `circuit_zk` / `zkp_req` queries, shared by the DC API path
     * ([handleCircuitZkDcApi]) and the redirect / QR path through the engine ([handleCircuitZkEngineSignPresentation]): the
     * user's pick, the local pre-check, the verifier identity (resolved ONCE), the merge rule, ONE consent for all queries and only
     * then the secret seed, the signature and the proof, and the check of every response against its request. Every refusal goes through
     * [refuse], which each transport turns into its own decline. [buildTranscript] is called after the pick has been checked, so the
     * order of refusals does not depend on the transport.
     */
    private suspend fun answerCircuitZkQueries(
        results: List<CredentialMatcher.MatchResult>,
        allCreds: List<StoredCredential>,
        selectedCredentialIds: List<Long>,
        buildTranscript: () -> ByteArray,
        trust: TrustResult,
        verifierContext: VerifierIdContext,
        verifiedClientIdDisplayName: String?,
        attestedOrigin: String,
        requestSigned: Boolean,
        support: org.siros.sdk.credentials.CircuitZkSupport,
        prover: org.siros.sdk.keystore.CircuitZkProver,
        registry: VerifierIdRegistry,
        consentHandler: PresentationConsentHandler,
        refuse: (String, org.siros.sdk.wallet.dcapi.DCAPIRefusalReason) -> Nothing,
        /**
         * The credential chosen for each query (query id to credential id), when the transport states it (the engine's
         * `credentials_to_include`): every query then needs its own entry, answered with that credential (or a copy of its batch) and no
         * other, so a credential may answer several queries. Null for the DC API, whose picker reports plain ids (positional preference).
         */
        selectionByQuery: Map<String, Long>? = null,
        /** Asked right after the user answered: false (the flow, connection or session ended meanwhile) refuses before anything is proved. */
        stillValid: () -> Boolean = { true },
    ): CircuitZkAnswer {
        // No silent first-eligible: the credential that is proved is the one the user picked, and the consent
        // screen names it. A call that names none is refused, never read as "any".
        if (selectedCredentialIds.isEmpty()) refuse("no-pick", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
        // The user's pick: the credential ids, plus every other copy of the same credential (batch).
        val pickedBatches = selectedCredentialIds.mapNotNull { id -> allCreds.firstOrNull { it.id == id }?.batchId }.toSet()
        fun picked(c: StoredCredential) = c.id in selectedCredentialIds || (c.batchId != null && c.batchId in pickedBatches)
        // Fail closed: EVERY picked id must be a candidate of some query (an id that is unknown, unreadable
        // (the sentinel) or a candidate of none of them refuses the whole selection, so the matching subset
        // never authorises a response), and a pick listed twice is ambiguous.
        if (selectedCredentialIds.toSet().size != selectedCredentialIds.size) {
            refuse("selection-duplicate", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
        }
        if (selectedCredentialIds.any { id -> results.none { r -> r.candidates.any { it.id == id } } }) {
            refuse("selection-not-candidate", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
        }

        val transcript = buildTranscript()
        // Every function the wallet declared (and so described to the user) can also be presented.
        val presenterHandlers = circuitZkHandlerList()
        val presenterHandlersById = presenterHandlers.associateBy { it.functionId }
        val presenter = (keystore as? org.siros.sdk.keystore.HolderWitnessSource)
            ?.circuitZkPresenter(prover, support.circuits, support.validator, handlers = presenterHandlers, serving = support.serving)
            ?: org.siros.sdk.keystore.CircuitZkPresenter(prover, support.circuits, support.validator, NoWitnessProvider, handlers = presenterHandlers, serving = support.serving)
        presenter.withProofSystemPreference(config.zkProofSystemPreference)
        val today = java.time.LocalDate.now(java.time.ZoneOffset.UTC)

        // ── Phase 1: decide what would be presented. No secret is touched here: no seed, no signature, no proof. ──
        class Prepared(
            val queryId: String,
            val plan: org.siros.sdk.credentials.CircuitZkPlan,
            val cred: StoredCredential,
            val verifierId: String?,
            val context: String?,
            val needsSecretSeed: Boolean,
        )
        val prepared = mutableListOf<Prepared>()
        var resolvedVerifier: ResolvedVerifierId? = null
        for ((queryIndex, result) in results.withIndex()) {
            val plan = result.circuitZkPlan ?: refuse("no-plan", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            // Best effort for a multi-credential selection: when the picker reported one credential per
            // query, the one at this query's position goes first; otherwise picks keep their reported order.
            val pickedHere = if (selectionByQuery != null) {
                // An explicit choice per query: none stated is refused, and the choice must be a candidate of THAT query.
                val want = selectionByQuery[result.queryId] ?: refuse("query-without-pick", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
                val wantBatch = allCreds.firstOrNull { it.id == want }?.batchId
                result.candidates.filter { c -> c.id == want || (wantBatch != null && c.batchId == wantBatch) }
            } else result.candidates.filter(::picked).sortedBy { c ->
                val position = selectedCredentialIds.indexOf(c.id).let { if (it < 0) selectedCredentialIds.size else it }
                if (selectedCredentialIds.size == results.size && position == queryIndex) -1 else position
            }
            // A query the user's pick does not belong to is refused: the user consented to the credential they
            // picked, never to another one.
            if (pickedHere.isEmpty()) refuse("query-without-pick", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
            // The age predicate is checked here, against the credential's own birth_date: nothing leaves the
            // device, and the user is not asked to consent to something that will be refused.
            val satisfying = pickedHere.filter { circuitZkPredicatesHold(plan, it) }
            if (satisfying.isEmpty()) refuse("predicate-unsatisfiable", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
            // Every copy answers as a circuit proof, so CONSUME_NON_ZKP never counts a copy used for one as consumed.
            val cred = eligibleInstances(satisfying) { true }.firstOrNull() ?: refuse("no-eligible-copy", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
            // What answering the plan needs follows from its functions, asked of their handlers (nothing here names a
            // function): whether a verifier id is needed (the trust framework fixes the type, and the wallet takes the
            // first of its own ordered types that resolves; nothing resolving is a refusal, the resolved value is used
            // verbatim: only the PDP canonicalises it), the verifier context a function names, and whether the
            // issuer-delivered secret seed is needed (it is fetched in phase 2, after consent).
            val planHandlers = plan.functions.mapNotNull { f -> presenterHandlersById[f.id]?.let { f to it } }
            val needsVerifierId = planHandlers.any { (f, h) -> h.needsVerifierId(f) }
            // The verifier's identity is resolved ONCE per request and reused by every query, the consent and every proof: a source
            // that succeeds for one query and fails (or answers differently) for another must not make the scope of a pseudonym
            // differ from the identity the user was shown.
            val resolved = if (needsVerifierId) {
                resolvedVerifier ?: (registry.resolve(verifierContext) ?: refuse("verifier-id", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.VERIFIER_ID_UNAVAILABLE))
                    .also { resolvedVerifier = it }
            } else {
                null
            }
            val context = planHandlers.firstNotNullOfOrNull { (f, h) -> h.verifierContext(f) }
            val needsSecretSeed = planHandlers.any { (f, h) -> h.needsSecretSeed(f) }
            prepared += Prepared(result.queryId, plan, cred, resolved?.id, context, needsSecretSeed)
        }

        // The proofs of one request together reveal the intersection of their predicates on a claim. Queries answered
        // with the same credential (any copy of it) must still leave the minimum selectivity a function declares
        // (age_check: 365 days), else the request is refused. Functions that declare none have no merge rule.
        for ((_, group) in prepared.groupBy { it.cred.batchId ?: it.cred.id }) {
            if (!config.circuitZkPredicateFunctions.mergeRuleOk(group.map { it.plan })) {
                refuse("age-bounds-combined", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            }
        }

        // ── Consent: ONE call for the whole request, before anything is signed or proved. ──
        // What the verifier would receive; a function or config the consent cannot describe is refused, not hidden.
        val consentRequest = org.siros.sdk.credentials.ConsentRequests.build(
            queries = prepared.map { p ->
                org.siros.sdk.credentials.ConsentRequests.Query(
                    p.plan,
                    org.siros.sdk.credentials.CredentialRef(p.cred.metadata?.name, p.cred.metadata?.issuer?.name),
                    p.verifierId,
                    p.cred.metadata?.claims.orEmpty(),
                    ((p.plan.raw["meta"] as? JsonObject)?.get("doctype_value") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull,
                )
            },
            trust = org.siros.sdk.credentials.ConsentRequests.Trust(
                entityName = trust.entityName,
                framework = trust.framework,
                identifier = trust.identifier,
                intermediaryRisk = (trust.context?.get("intermediary_risk") as? kotlinx.serialization.json.JsonPrimitive)?.booleanOrNull == true,
            ),
            verifiedClientIdDisplayName = verifiedClientIdDisplayName,
            attestedOrigin = attestedOrigin,
            verifierIdType = resolvedVerifier?.type,
            requestSigned = requestSigned,
            today = today,
            locale = java.util.Locale.getDefault().toLanguageTag(),
            predicates = config.circuitZkPredicateFunctions,
            profileItems = { function, verifierId, day, claims, namespace ->
                (presenterHandlersById[function.id] as? org.siros.sdk.keystore.CircuitZkProfileFunctionHandler)
                    ?.consentItems(function, verifierId, day, claims, namespace)
            },
        ) ?: refuse("consent-items", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        if (!askPresentationConsent(consentHandler, consentRequest)) refuse("consent-declined", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.USER_DECLINED)
        if (!stillValid()) refuse("ended", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.USER_DECLINED)

        // ── Phase 2: the user agreed. Only now is the secret seed fetched and anything signed or proved. ──
        val tokensByQueryId = linkedMapOf<String, List<kotlinx.serialization.json.JsonElement>>()
        val usedIds = mutableListOf<Long>()
        for (p in prepared) {
            val cred = p.cred
            val kid = cred.kid ?: keystore.listKeys().firstOrNull()?.keyId
            // The presenter verifies the seed against ssc, and this copy is zeroed whatever happens.
            val secretSeed = if (p.needsSecretSeed) credentialSecretSeedSource.secretSeed(cred.id) else null
            val presented = try {
                presenter.present(
                    org.siros.sdk.keystore.CircuitZkPresenter.Request(
                        credentialBytes = Base64.getUrlDecoder().decode(cred.raw),
                        plan = p.plan,
                        verifierId = p.verifierId,
                        verifierContext = p.context,
                        sessionTranscript = transcript,
                        secretSeed = secretSeed,
                        // The issuer exactly as stored at issuance: the device seed (and so psc) depends on it.
                        issuer = cred.credentialIssuerIdentifier,
                    ),
                    signer = { algorithm, data ->
                        require(algorithm == COSE_ALG_ES256) { "This keystore signs ES256 only" }
                        keystore.sign(requireNotNull(kid) { "No signing key available" }, data)
                    },
                )
            } catch (e: org.siros.sdk.keystore.CircuitZkError) {
                refuse("presenter", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.PROOF_FAILED)
            } finally {
                secretSeed?.fill(0)
            }
            // The `circuit_zk` response shape: the query's entry is an ARRAY of presentation OBJECTS. The wallet checks what it
            // built against the request (shape, offered circuit, handles, results, x5chain limits) and never sends a response
            // a verifier must refuse; an invalid one is a refusal, nothing is sent.
            val entry = listOf<kotlinx.serialization.json.JsonElement>(presented.json)
            val checked = p.plan.copy(raw = JsonObject(p.plan.raw + ("id" to kotlinx.serialization.json.JsonPrimitive(p.queryId))))
            // Check EVERY occurrence before collapsing ids for the shared response validator: two functions
            // may share an id but have different handles and handler-declared result metadata.
            val predicateResultIds = mutableSetOf<String>()
            for (function in p.plan.functions) {
                val kind = try {
                    (presenterHandlersById[function.id] as? org.siros.sdk.keystore.CircuitZkProfileFunctionHandler)
                        ?.resultKind(function)
                } catch (_: Exception) {
                    refuse("response-metadata", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.PROOF_FAILED)
                }
                when (kind) {
                    org.siros.sdk.keystore.CircuitZkResultKind.PREDICATE_TRUE -> predicateResultIds += function.id
                    org.siros.sdk.keystore.CircuitZkResultKind.PSEUDONYM -> Unit
                    null -> refuse("response-invalid", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.PROOF_FAILED)
                }
            }
            val verdict = org.siros.sdk.credentials.CircuitZkResponseValidator.validate(
                checked,
                JsonObject(mapOf(p.queryId to kotlinx.serialization.json.JsonArray(entry))).toString(),
                predicateResultIds,
            )
            if (verdict != null) {
                Timber.w("circuit_zk response failed its own check (${verdict.code})")
                refuse("response-invalid", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.PROOF_FAILED)
            }
            tokensByQueryId[p.queryId] = entry
            usedIds += cred.id
        }
        return CircuitZkAnswer(tokensByQueryId, usedIds)
    }

    /**
     * The local satisfiability pre-check of [plan] for [credential]: whether every declared predicate function
     * holds for the credential's own claims ([org.siros.sdk.credentials.PredicateFunctions.precheck]). Local only:
     * nothing is sent anywhere. A credential that cannot be read does not satisfy; a function or claim path the
     * reader cannot judge is skipped (the prover decides), never guessed.
     */
    private fun circuitZkPredicatesHold(plan: org.siros.sdk.credentials.CircuitZkPlan, credential: StoredCredential): Boolean {
        val document = try {
            org.siros.sdk.credentials.mdoc.MdocCbor.parseStoredCredential(Base64.getUrlDecoder().decode(credential.raw))
        } catch (e: Exception) {
            return false
        }
        return config.circuitZkPredicateFunctions.precheck(plan, org.siros.sdk.credentials.PredicateFunctions.mdocReader(document))
    }

    /**
     * Asks the user. A handler that throws, is cancelled from its own scope, or does not answer in time is a
     * decline, never consent; only the wallet's own coroutine being cancelled propagates. Nothing of the
     * request is logged.
     */
    private suspend fun askPresentationConsent(
        handler: PresentationConsentHandler,
        request: org.siros.sdk.credentials.PresentationConsentRequest,
    ): Boolean = try {
        kotlinx.coroutines.withTimeoutOrNull(presentationConsentTimeoutMillis ?: PRESENTATION_CONSENT_TIMEOUT_MILLIS) {
            handler.confirm(request)
        } == true
    } catch (e: kotlinx.coroutines.CancellationException) {
        currentCoroutineContext().ensureActive()
        Timber.w("The presentation consent handler was cancelled; treating it as declined")
        false
    } catch (e: Throwable) {
        if (e is VirtualMachineError) throw e
        Timber.w("The presentation consent handler failed (${e.javaClass.simpleName}); treating it as declined")
        false
    }

    /**
     * No wallet-held private input: used when the keystore cannot derive seeds. It supplies nothing for
     * any need; the presenter takes a `secret_seed` from the request, never from a provider.
     */
    private object NoWitnessProvider : org.siros.sdk.keystore.CircuitZkWitnessProvider {
        override fun witness(
            function: org.siros.sdk.credentials.CircuitZkFunction,
            needs: Set<org.siros.sdk.keystore.CircuitZkWitnessKind>,
            credentialType: String,
            issuer: String?,
        ): org.siros.sdk.keystore.CircuitZkFunctionWitness? =
            if (needs.isEmpty()) org.siros.sdk.keystore.CircuitZkFunctionWitness() else null

        override fun privateSeedMatches(credentialType: String, issuer: String?, psc: ByteArray) = false
    }

    /** Carries the per-request consent handler of [handleDCAPIRequest]'s overload. */
    private class DcApiConsentHandler(val handler: TransactionConsentHandler) : kotlin.coroutines.AbstractCoroutineContextElement(Key) {
        companion object Key : kotlin.coroutines.CoroutineContext.Key<DcApiConsentHandler>
    }

    /** Carries the per-request `circuit_zk` presentation consent handler of [handleDCAPIRequest]'s overload. */
    private class DcApiPresentationConsentHandler(val handler: PresentationConsentHandler) : kotlin.coroutines.AbstractCoroutineContextElement(Key) {
        companion object Key : kotlin.coroutines.CoroutineContext.Key<DcApiPresentationConsentHandler>
    }

    /**
     * As [handleDCAPIRequest], with [consentHandler] showing a payment
     * confirmation (`transaction_data`) for this request in place of
     * [transactionConsentHandler], and, optionally, [presentationConsentHandler] asking for
     * consent to a `circuit_zk` presentation in place of the wallet-level
     * [SirosWallet.presentationConsentHandler]. The DC API activity passes handlers that
     * show a dialog in the activity itself, because the app's own screens
     * are not in front of the user during a DC API request.
     */
    suspend fun handleDCAPIRequest(
        rawRequestJson: String,
        origin: String,
        consentHandler: TransactionConsentHandler,
        selectedCredentialIds: List<Long>? = null,
        presentationConsentHandler: PresentationConsentHandler? = null,
    ): DCAPIPresentationResult {
        var context: kotlin.coroutines.CoroutineContext = DcApiConsentHandler(consentHandler)
        if (presentationConsentHandler != null) context += DcApiPresentationConsentHandler(presentationConsentHandler)
        return withContext(context) { handleDCAPIRequest(rawRequestJson, origin, selectedCredentialIds) }
    }

    /**
     * As [handleDCAPIRequest], with [presentationConsentHandler] asking for consent to a `circuit_zk`
     * presentation for this request in place of the wallet-level [SirosWallet.presentationConsentHandler].
     * A distinct name, not an overload: two functional-interface parameters of one shape would make a
     * positional lambda ambiguous with the transaction-consent overload.
     */
    suspend fun handleDCAPIRequestWithPresentationConsent(
        rawRequestJson: String,
        origin: String,
        presentationConsentHandler: PresentationConsentHandler,
        selectedCredentialIds: List<Long>? = null,
    ): DCAPIPresentationResult =
        withContext(DcApiPresentationConsentHandler(presentationConsentHandler)) {
            handleDCAPIRequest(rawRequestJson, origin, selectedCredentialIds)
        }

    /** Refuses (and logs) a DC API request carrying `transaction_data` this wallet is not set up to process. */
    private suspend fun refuseDcApiTransactionData(request: org.siros.sdk.wallet.dcapi.DCAPIRequest, origin: String) {
        processTransactionData(
            org.siros.sdk.wallet.transaction.TransactionDataRequest(
                entries = runCatching { dcApiTransactionEntries(request) }.getOrNull().orEmpty(),
                responseMode = request.responseMode,
                credentials = emptyMap(),
                verifier = origin,
                requestSigned = request.keyMaterial != null,
            ),
            declared = false,
        )
    }

    /** Validates and obtains consent for a DC API request's `transaction_data` (after trust and credential selection). */
    private suspend fun planDcApiTransactionData(
        request: org.siros.sdk.wallet.dcapi.DCAPIRequest,
        origin: String,
        verifier: String,
        answering: Map<String, List<org.siros.sdk.credentials.StoredCredential>>,
        disclosedClaimsById: Map<Long, List<String>?>,
        consentHandler: TransactionConsentHandler?,
    ): org.siros.sdk.wallet.transaction.ScaPresentationPlan {
        val entries = try {
            dcApiTransactionEntries(request)
        } catch (e: TransactionDataError) {
            transactionCoordinator(consentHandler).recordUnreadable(origin, e)
            throw e
        }
        return processTransactionData(
            org.siros.sdk.wallet.transaction.TransactionDataRequest(
                entries = entries,
                responseMode = request.responseMode,
                credentials = answering,
                verifier = verifier,
                requestSigned = request.keyMaterial != null,
                disclosures = answering.flatMap { (queryId, creds) ->
                    creds.map { c ->
                        org.siros.sdk.wallet.transaction.DisclosureInput(queryId, c.metadata?.name, disclosedClaimsById[c.id])
                    }
                },
            ),
            declared = true,
            consentOverride = consentHandler,
        )
    }

    /** The `transaction_data` strings of a DC API request; anything but an array of strings is an invalid entry. */
    private fun dcApiTransactionEntries(
        request: org.siros.sdk.wallet.dcapi.DCAPIRequest,
    ): List<org.siros.sdk.wallet.transaction.TransactionDataEntry> =
        (request.transactionData as? kotlinx.serialization.json.JsonArray)?.map { el ->
            (el as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { it.isString }?.content
                ?.let { raw -> org.siros.sdk.wallet.transaction.TransactionDataEntry(raw) }
                ?: throw TransactionDataError(
                    org.siros.sdk.credentials.TransactionDataReason.INVALID_ENTRY,
                    "A transaction_data entry is not a string",
                )
        } ?: throw TransactionDataError(
            org.siros.sdk.credentials.TransactionDataReason.INVALID_ENTRY,
            "transaction_data is not an array",
        )

    /** Find the verifier's response-encryption key (`use: "enc"`) from DC API `client_metadata.jwks`. */
    private fun findEncryptionJwk(clientMetadata: kotlinx.serialization.json.JsonObject?): com.nimbusds.jose.jwk.JWK? {
        val keys = clientMetadata
            ?.get("jwks")?.jsonObject
            ?.get("keys")?.let { it as? kotlinx.serialization.json.JsonArray }
            ?: return null
        val jwkObj = keys.map { it.jsonObject }
            .firstOrNull { it["use"]?.jsonPrimitive?.contentOrNull == "enc" }
            ?: keys.map { it.jsonObject }.firstOrNull()
            ?: return null
        return com.nimbusds.jose.jwk.JWK.parse(jwkObj.toString())
    }

    /**
     * Force a fresh engine WebSocket connection before starting a new flow,
     * rather than trusting a connection that may have gone idle since the last
     * one. Mirrors [completeAuthorization]'s existing zombie-connection handling
     * (see [WalletEngineSession.forceReconnect]'s doc comment) - the same failure
     * mode isn't unique to the post-OAuth-redirect gap: a connection left open
     * across a backend restart or any other silent network drop can look
     * connected (no onClosing/onFailure fired yet) while actually discarding
     * every send. Confirmed live: [startIssuanceByOffer] sent a flow_start over
     * such a connection with no exception, no engine-side log, and no trace of
     * the message ever reaching the backend.
     */
    private suspend fun ensureEngineConnected(engine: WalletEngineSession) {
        engine.forceReconnect()
        engine.awaitConnected()
    }

    /**
     * Perform identity verification via a plugin provider and automatically start
     * credential issuance with the resulting offer.
     *
     * This is the primary integration point for IDV flows (FaceTec, iProov, etc.).
     * The provider handles all capture UI and backend communication; this method
     * bridges the IDV result into the standard OID4VCI issuance flow.
     *
     * @param provider An [IdentityVerificationProvider] implementation.
     * @param activity The hosting Activity for presenting the IDV UI.
     * @throws IDVException if verification fails.
     * @throws WalletException if issuance fails.
     */
    suspend fun verifyIdentityAndIssue(
        provider: org.siros.sdk.idv.IdentityVerificationProvider,
        activity: android.app.Activity,
    ) {
        if (!provider.isAvailable()) {
            throw org.siros.sdk.idv.IDVException.Unavailable(
                "${provider.name} is not available on this device"
            )
        }
        val result = provider.startVerification(activity)
        startIssuance(result.credentialOfferURI)
    }

    /**
     * Cancel an in-progress flow and return the wallet to the Ready state.
     *
     * If there is an active flow, sends a decline message to the backend.
     * If no flow is active, simply resets to Ready state.
     *
     * [resetIssuanceGuards] is called unconditionally, not just inside the
     * [WalletState.FlowActive] branch - a slow/unresponsive issuer (real
     * case: an interop test issuer that timed out) leaves the wallet in
     * [WalletState.Ready] the whole time [startIssuance]/[startIssuanceByOffer]
     * is awaiting the engine's first progress message, since the engine
     * doesn't assign (and report) a flow ID until then. The old
     * FlowActive-only guard meant cancelling during exactly that window did
     * nothing at all - not even a local reset - permanently stranding
     * [issuanceInFlight] at `true` and blocking every subsequent issuance
     * attempt until the app process was killed. This call is a no-op if no
     * issuance was ever in flight, so it's always safe to call from here.
     */
    fun cancelCurrentFlow() {
        // Only the cancelled presentation is released (its flow, or a start no flow was reported for); answered links keep their window.
        (_state.value as? WalletState.FlowActive)?.flowId?.let { presentationLinks?.releaseFlow(it) }
        presentationLinks?.releaseUnassociated()
        // Invalidate any start still suspended in network work: it stops at its
        // next step instead of sending the engine a flow that was cancelled.
        issuanceStartEpoch.incrementAndGet()
        val current = _state.value
        if (current is WalletState.FlowActive) {
            // A pending state has no engine flow yet, so there is nothing to
            // cancel server-side or to discard.
            if (current.isPending) {
                // The engine may already have the start without having named a
                // flow yet; its first event will be cancelled when it arrives.
                if (issuanceStartSent) {
                    issuanceStartSession?.let {
                        abandonedStarts.add(AbandonedStart(System.currentTimeMillis(), it, issuanceStartGeneration))
                    }
                }
                // The WMP start's flow id (the wallet's own choice, registered
                // server-side the moment the start POST landed): cancel it there
                // too - without this, a Cancel during the start spinner left the
                // engine's flow running (found driving the GDC issuance).
                val wmpStartId = wmpIssuanceStartFlowId
                if (wmpStartId != null) {
                    wmpIssuanceStartFlowId = null
                    val cancelPeer = wmpPeer
                    if (cancelPeer != null) {
                        scope.launch {
                            try {
                                cancelPeer.cancelFlow(wmpStartId, "user_cancelled")
                            } catch (e: Exception) {
                                Timber.w(e, "Cancelling the pending WMP start $wmpStartId server-side failed")
                            }
                        }
                    }
                }
            } else {
                // Whatever this flow still sends (typically its cancellation error)
                // must not act on a retry that starts before the socket is replaced.
                abandonedFlowIds.add(current.flowId)
                dropHolderCommitments(current.flowId)
                stopZkSigning(current.flowId, refuse = true)
                try {
                    // Either transport cancels server-side; whichever is live.
                    engineSession?.cancelFlow(current.flowId)
                    val peerToCancel = wmpPeer
                    if (peerToCancel != null) {
                        scope.launch {
                            try {
                                peerToCancel.cancelFlow(current.flowId, "user_cancelled")
                            } catch (e: Exception) {
                                Timber.w("Cancelling flow $current.flowId on the WMP peer failed (${e.javaClass.simpleName})")
                            }
                        }
                    }
                } catch (e: Exception) {
                    Timber.w(e, "Failed to send cancel to backend")
                }
                // A cancelled issuance produces no credential, so anything the
                // holder committed for it is unusable from here on.
                discardZkIssuancePreparation(current.flowId)
                blindIssuance.drop(current.flowId)
            }
            _state.value = readyState(current.userId, current.displayName, current.credentials)
        }
        resetIssuanceGuards()
    }

    /**
     * Complete an OAuth authorization flow after the user has approved in the browser.
     *
     * Call this from your app's deep link handler when the browser redirects
     * back with `code` and `state` query parameters.
     *
     * The original flow's WebSocket session very often will not still be alive at this
     * point - Android backgrounds/throttles the app for however long the user spends in
     * the external browser/Custom Tab completing the OAuth login, and the engine's
     * WebSocket session (and with it, all server-side flow state) commonly dies within
     * seconds of the browser taking over. This resumes on a brand-new, stateless
     * flow_start (auth_code + code_verifier + the original credential_offer) instead of
     * a flow_action on the possibly-gone original flow_id - the same resume contract the
     * web client and native-android-wrapper already rely on (see go-wallet-backend's
     * `resumeWithAuthCode`, which re-derives everything else from what's supplied here).
     *
     * Also forces a fresh engine WebSocket connection first (see
     * [WalletEngineSession.forceReconnect]) rather than trusting the existing one:
     * confirmed live that a connection left idle across the background/browser gap
     * can become a "zombie" that still accepts local sends but never actually
     * delivers them, silently losing the resumed flow's trust-evaluation reply (the
     * backend then fails the flow 2 minutes later with a wait timeout that never
     * reaches the app either, since the same dead connection can't deliver that
     * error back either - see [WalletEventListener.onFlowError] for how a genuine
     * failure here gets surfaced instead).
     *
     * @param flowId The flow ID from [WalletEventListener.onAuthorizationRequired].
     * @param code The authorization code from the redirect.
     * @param state The state parameter from the redirect (for CSRF validation).
     * @param iss The authorization response's `iss` (RFC 9207) from the
     *   redirect URL, when it carried one. The legacy stateless resume sends
     *   it beside the state — the backend requires it when the AS's policy
     *   demands (go-wallet-backend's missing-iss branch). The WMP resume
     *   ignores it (the engine holds the transaction server-side).
     */
    fun completeAuthorization(flowId: String, code: String, state: String, iss: String? = null) {
        val engineOrPeerMissing = engineSession == null && wmpPeer == null
        if (engineOrPeerMissing) throw WalletException(NOT_CONNECTED)
        val peer = wmpPeer
        val legacyEngine = engineSession
        // Peek, don't remove yet - removing before the CSRF check below meant
        // a mismatched (attacker-supplied) state consumed the real, still-
        // pending context, so any later, legitimate completion attempt for
        // the same flowId would fall through to the no-context branch below,
        // which sends the flow action straight through with no CSRF check
        // at all. Only remove once the check actually passes.
        val pending = pendingAuthorizations[flowId]
        if (pending == null) {
            Timber.w("No saved resume context for flow $flowId; falling back to same-session completion")
            sendSameSessionAuthorizationCompletion(flowId, code, state, peer, legacyEngine)
            return
        }
        if (pending.state != state) {
            throw WalletException("Authorization state mismatch for flow $flowId (possible CSRF)")
        }
        pendingAuthorizations.remove(flowId)
        // A callback for a SUPERSEDED attempt (cancelled, or a newer issuance began since this authorization was saved) resumes nothing:
        // not reconnecting, not borrowing the newer attempt's offer context.
        if (pending.issuanceEpoch >= 0 && pending.issuanceEpoch != issuanceStartEpoch.get()) {
            Timber.w("Authorization callback for flow $flowId ignored: its issuance attempt was cancelled or superseded")
            return
        }
        if (peer != null) {
            // The WMP resume (siros-wallet-core): the engine stashed the PKCE
            // verifier and the offer context server-side at its
            // authorization_required progress, and the flow never ended locally
            // (no socket was replaced), so the resume is ONE action on the
            // ORIGINAL flow id - no reconnect, no re-sent flow_start, no new
            // flow id. The completion (or error) arrives on the SSE stream.
            Timber.i("Resuming authorization of flow $flowId after the browser: sending the authorize action on the original flow")
            resumeAuthorizationOverWmp(peer, flowId, code, state)
            return
        }
        // The legacy path from here (a WMP peer returned above): the engine session must exist.
        val engine = checkNotNull(legacyEngine) { NOT_CONNECTED }
        // The resume owns the issuance from here until it completes or fails: the original flow's guards may have been reset (it was ended
        // locally), and without them a second issuance could replace the offer before the resumed flow requests its proof.
        issuanceInFlight = true
        Timber.i("Resuming authorization of flow $flowId after the browser: reconnecting the engine WebSocket (was ${engine.state.value}) and sending a new, stateless flow_start; the engine will answer under a new flow id")
        resumingFlowIds?.add(flowId)
        val resumeEpoch = issuanceStartEpoch.get()
        val resumeSession = sessionGeneration
        scope.launch {
            try {
                engine.forceReconnect()
                engine.awaitConnected()
                Timber.i("Engine WebSocket reconnected (${engine.state.value}); sending the resume flow_start for flow $flowId")
                // The resumed flow needs the same offer context the first one had (the key-storage tier is decided from it); ending the
                // original flow locally cleared it.
                if (!restoreOfferContextForResume(pending.offerJson, resumeEpoch, resumeSession)) {
                    // Cancelled or superseded while the context was being resolved: nothing is sent for it.
                    resumingFlowIds?.remove(flowId)
                    // Not released here: a cancel has reset the guards already, and the attempt that superseded this one owns them now.
                    Timber.i("The resume of flow $flowId was cancelled or superseded before it was sent")
                    return@launch
                }
                // Client attestation for the resumed flow arrives the same way
                // as for a fresh one: go-wallet-backend's Execute() runs its
                // attestation setup before branching on msg.AuthCode, so it
                // sends us a `request_attestation` sign request on this resume
                // too (the token request - the one that actually needs it for
                // redirect-based authorization_code issuers - only ever happens
                // via this path). See handleRequestAttestation.
                // The resumed start is registered on ITS connection: if that socket is lost before the first reply, no flow id exists
                // for any sweep, so the connection-loss handlers release the guard through this.
                resumeStartGeneration = engine.connectionGeneration
                resumeStartFlowId = flowId
                engine.resumeIssuance(
                    offer = pending.offerJson,
                    redirectUri = pending.redirectUri,
                    authCode = code,
                    codeVerifier = pending.codeVerifier,
                    authorizationContext = pending.authorizationContext,
                    // The legacy stateless resume MUST carry the redirect's
                    // state (and iss when present): the backend compares
                    // msg.State against the original transaction's — the
                    // SDK's own check above passed against the saved context,
                    // and dropping it here answered AUTHORIZATION_FAILED
                    // "state parameter mismatch (possible CSRF)" server-side
                    // (the state-mismatch report, 2026-12-03). The WMP resume
                    // above needs neither: its action payload carries the
                    // state, and the engine holds the transaction itself.
                    authorizationResponse = WalletEngineSession.AuthorizationResponse(state = state, iss = iss),
                )
            } catch (e: Exception) {
                resumingFlowIds?.remove(flowId)
                if (issuanceStartEpoch.get() == resumeEpoch) resetIssuanceGuards()
                Timber.e(e, "Failed to resume authorization for flow $flowId (engine WebSocket ${engine.state.value})")
                eventListener?.onFlowError(flowId, e.message ?: "Failed to resume authorization")
            }
        }
    }

    /**
     * The no-context fallback of [completeAuthorization] (an older backend
     * that never sent the authorization_context): the completion as a plain
     * flow action on the ORIGINAL flow id — WMP's authorize spelling when a
     * peer exists, the legacy "authorization_complete" spelling otherwise.
     * Extracted for [completeAuthorization]'s cognitive-complexity budget
     * (Sonar S3776, the resume-state PR).
     */
    private fun sendSameSessionAuthorizationCompletion(
        flowId: String,
        code: String,
        state: String,
        peer: org.siros.sdk.transport.wmp.WmpPeer?,
        legacyEngine: WalletEngineSession?,
    ) {
        val payload = buildJsonObject {
            put("code", kotlinx.serialization.json.JsonPrimitive(code))
            put("state", kotlinx.serialization.json.JsonPrimitive(state))
        }
        if (peer != null) {
            // The WMP-native action name; the engine's adapter also accepts
            // the legacy "authorization_complete" spelling.
            scope.launch {
                try {
                    peer.sendFlowAction(flowId, org.siros.sdk.transport.wmp.openid4x.OID4Action.AUTHORIZE, payload)
                } catch (e: Exception) {
                    Timber.e(e, "Sending the authorization completion for flow $flowId failed")
                    eventListener?.onFlowError(flowId, e.message ?: "Failed to complete authorization")
                }
            }
        } else {
            checkNotNull(legacyEngine).sendFlowAction(flowId, "authorization_complete", payload)
        }
    }

    /**
     * The WMP resume of [completeAuthorization]: the engine stashed the PKCE
     * verifier and the offer context server-side at its
     * authorization_required progress, so the resume is ONE authorize action
     * on the ORIGINAL flow id — the state rides the action payload.
     * Extracted for [completeAuthorization]'s cognitive-complexity budget
     * (Sonar S3776, the resume-state PR).
     */
    private fun resumeAuthorizationOverWmp(
        peer: org.siros.sdk.transport.wmp.WmpPeer,
        flowId: String,
        code: String,
        state: String,
    ) {
        resumingFlowIds?.add(flowId)
        scope.launch {
            try {
                peer.sendFlowAction(
                    flowId,
                    org.siros.sdk.transport.wmp.openid4x.OID4Action.AUTHORIZE,
                    buildJsonObject {
                        put("code", kotlinx.serialization.json.JsonPrimitive(code))
                        put("state", kotlinx.serialization.json.JsonPrimitive(state))
                    },
                )
            } catch (e: Exception) {
                resumingFlowIds?.remove(flowId)
                Timber.e(e, "Failed to resume authorization for flow $flowId")
                eventListener?.onFlowError(flowId, e.message ?: "Failed to resume authorization")
            }
        }
    }

    /**
     * Delete a credential by ID.
     * Also syncs the updated keystore to the backend.
     */
    suspend fun deleteCredential(credentialId: Long) {
        val deletedBatchId = credentialStore.getAll().find { it.id == credentialId }?.batchId
        credentialStore.delete(credentialId)
        // privatedata-spec §6.1.2: deleting the entity an extension entry
        // names must delete the entry. Left behind, BBS holder state is a
        // long-lived secret belonging to a credential that no longer exists
        // - and it is a secret worth deleting, since it is exactly what
        // would undo the blinding.
        bbsHolderStateVault?.remove(credentialId.toString())
        // If that was the last instance of its batch, its refresh_token
        // entry (if any) is now orphaned - privatedata-spec §6.2 requires
        // it not linger pointing at a batch that no longer exists.
        deletedBatchId?.let { batchId ->
            if (credentialStore.getAll().none { it.batchId == batchId }) {
                removeCredentialRefreshToken(batchId)
            }
        }
        val current = _state.value
        if (current is WalletState.Ready) {
            _state.value = current.copy(credentials = credentialStore.getAll())
        }
        persistAndSyncKeystore()
    }

    // ── Internal wiring ─────────────────────────────────────────────

    private val supervisorJob = SupervisorJob()
    private val scope = CoroutineScope(Dispatchers.Main + supervisorJob)
    private val sessionStore = SessionStore(activity)
    private val accountRegistry = AccountRegistry(activity)
    private val authProvider = createAuthProvider(activity, config)
    // The profile has to reach the default keystore, or a wallet configured
    // for DIIP generates keys with no did:jwk identity and then silently falls
    // back to a HAIP-shaped proof - the configuration would look applied and
    // do nothing. A host-supplied keystore carries its own profile.
    private val keystore: KeystoreManager =
        config.keystore ?: JweKeystore(profile = config.interopProfile)

    /**
     * WSCD hardware-key lifecycle (enroll/rotate/destroy) and
     * additional-plugin registration (FIDO2 rawSign, R2PS remote HSM) -
     * `null` unless [keystore] is WSCD-backed (see [WscdKeystoreAdapter]).
     * The default JWE-encrypted keystore has no such concept.
     */
    val wscdManager: WscdManager? get() = keystore as? WscdManager

    /**
     * Static feature availability - lets a consumer gate its own UI
     * without probing by side effect (e.g. attempting a WSCD plugin
     * registration and catching the resulting exception). Reflects what's
     * *configured*, not runtime plugin-registration state the app already
     * controls itself (e.g. whether FIDO2 specifically has been
     * registered on [wscdManager]).
     */
    val capabilities: WalletCapabilities
        get() = WalletCapabilities(
            nativeAttestation = config.nativeAttestationProvider != null,
            wscd = wscdManager != null,
        )

    private val credentialStore: CredentialStore =
        config.credentialStore ?: KeystoreBackedCredentialStore(keystore)
    private val json = Json { ignoreUnknownKeys = true }
    private val httpClient = config.httpClient ?: OkHttpClient()

    /**
     * Client for the go-zk-circuits catalog service (see
     * [WalletConfig.zkCircuitUrls]'s doc comment) - discovers/downloads the
     * ZK-proof circuit artifacts [zkProofSystemRegistry]'s systems consume.
     * Exposed publicly (unlike most of this class's internal clients) so a
     * consumer can inspect/prefetch circuits directly if it wants to.
     */
    val zkCircuitClient: ZkCircuitClient = ZkCircuitClient(
        sources = config.zkCircuitUrls,
        httpClient = httpClient,
        // Circuits are immutable and tens of megabytes: fetched and verified
        // once per device, then served from disk - including with no
        // network, which a proximity presentation has to survive. Under
        // cacheDir rather than files: nothing here is user data, the OS may
        // evict it under pressure, and re-downloading is the only cost.
        cacheDir = java.io.File(activity.applicationContext.cacheDir, "siros-zk-circuits"),
    )

    /**
     * The container-backed store [BbsHolderStateVault] writes, or `null`
     * when this wallet's keystore does not own a container.
     *
     * `null` is not a degraded mode to work around: BBS holder state cannot
     * be reconstructed, so a wallet that cannot persist it must not issue a
     * BBS credential in the first place. [zkIssuanceExtras] refuses rather
     * than committing to messages it will be unable to present.
     */
    private val bbsHolderStateVault: BbsHolderStateVault? =
        (keystore as? org.siros.sdk.keystore.ExtensionStore)?.let { BbsHolderStateVault(it) }

    /**
     * Resolves a stored credential's BBS state for [BbsProofSystem].
     *
     * The proof system keys on the JWP itself, since that is all it has at
     * presentation time; the container keys on credential id, since §6.1.1
     * requires an entry key to name an entity the wallet tracks. This is the
     * join between the two.
     */
    private val bbsHolderStateStore = object : org.siros.sdk.credentials.BbsHolderStateStore {
        override suspend fun stateFor(issuedJwp: String): org.siros.sdk.credentials.BbsHolderState? {
            val vault = bbsHolderStateVault ?: return null
            val credential = credentialStore.getAll().firstOrNull { it.raw == issuedJwp } ?: return null
            return vault.get(credential.id.toString())
        }
    }

    /**
     * ZK presentation of mdoc credentials - every proof system this wallet
     * can satisfy a verifier's `"mso_mdoc_zk"` DCQL request with, assembled
     * once here and usable without this wallet: see [ZkMdocPresentation] for
     * why the assembly is a public type of its own. The registry tries each
     * system in order via [ZkProofSystem.matchingSpec] until one claims the
     * request, so ordering only matters when two systems could both match
     * the same spec (not the case today - Vega and Longfellow declare
     * disjoint `system` ids). BBS is registered alongside because its
     * holder state lives in this wallet's keystore - only when the
     * deployment declares BBS credential types (see
     * [WalletConfig.bbsCredentialTypes]); the set is a constructor argument
     * rather than something derived from what is stored because the
     * issuance half needs it before any credential of that type exists.
     */
    val zkPresentation: ZkMdocPresentation = ZkMdocPresentation.standard(
        circuitClient = zkCircuitClient,
        extra = buildList {
            if (config.bbsCredentialTypes.isNotEmpty()) {
                add(
                    org.siros.sdk.credentials.BbsProofSystem(
                        holderState = bbsHolderStateStore,
                        supportedVcts = config.bbsCredentialTypes,
                    ),
                )
            }
        },
        // See WalletConfig.vegaProfilingEnabled's doc comment for the file
        // location and why external-files (not internal) storage is used.
        vegaProfilingSink = if (config.vegaProfilingEnabled) {
            org.siros.sdk.keystore.VegaProfilingFileSink(
                java.io.File(activity.applicationContext.getExternalFilesDir(null), "vega_profiling.jsonl"),
            )
        } else {
            null
        },
    )

    private val zkProofSystemRegistry: ZkProofSystemRegistry get() = zkPresentation.registry

    /**
     * Drops the resident ZK prover (100+ MB of native memory) the moment the
     * app's UI is no longer visible, and under any memory pressure at all.
     * TRIM_MEMORY_UI_HIDDEN is the closest Android signal to "left the
     * foreground" that needs no lifecycle dependency; the prover is
     * reloaded from the on-device circuit cache on the next proof. A proof
     * in flight finishes first (see [ZkProverResidency.release]).
     */
    private val memoryPressureCallbacks = object : android.content.ComponentCallbacks2 {
        override fun onTrimMemory(level: Int) {
            if (level >= android.content.ComponentCallbacks2.TRIM_MEMORY_UI_HIDDEN) {
                releaseAllZkProvers()
            }
        }

        override fun onConfigurationChanged(newConfig: android.content.res.Configuration) = Unit

        @Deprecated("Deprecated in Java")
        override fun onLowMemory() {
            releaseAllZkProvers()
        }
    }.also { activity.applicationContext.registerComponentCallbacks(it) }

    /**
     * Keeps the circuit cache in step with the catalog (see [org.siros.sdk.credentials.ZkCircuitCatalogRefresher]):
     * a refresh at start, one every six hours and one when a network becomes available, only while `circuit_zk` is on.
     * A circuit the catalog retires is expunged from the cache and from resident prover memory. Background, fail-soft,
     * no UI; offline it changes nothing.
     */
    private val circuitCatalogRefresher = org.siros.sdk.credentials.ZkCircuitCatalogRefresher(
        zkCircuitClient,
        onRetired = { d ->
            zkPresentation.onCircuitRetired(d)
            if (defaultCircuitZkProverHolder.isInitialized()) defaultCircuitZkProverHolder.value.onCircuitRetired(d)
        },
        // A catalog-backed circuit table follows the catalog.
        onManifest = { manifest ->
            (config.circuitZkCircuits as? org.siros.sdk.credentials.CatalogCircuitZkCircuitSource)
                ?.update(manifest, defaultCircuitZkProverHolder.value::declaredFunctions)
        },
    )
    init {
        // Offline start: the circuits of the descriptors cached from earlier runs, until a manifest is fetched.
        if (config.circuitZk) {
            (config.circuitZkCircuits as? org.siros.sdk.credentials.CatalogCircuitZkCircuitSource)?.let { source ->
                try {
                    source.update(zkCircuitClient.knownDescriptors().values.filter { it.isActive() }, defaultCircuitZkProverHolder.value::declaredFunctions)
                } catch (e: Exception) {
                    Timber.w("Seeding the circuit table from the cache failed (${e.javaClass.simpleName})")
                }
            }
        }
    }
    private val circuitCatalogRefreshJob: kotlinx.coroutines.Job? =
        if (config.circuitZk) circuitCatalogRefresher.launchIn(scope) else null
    private val circuitCatalogNetworkCallback: android.net.ConnectivityManager.NetworkCallback? =
        if (config.circuitZk) {
            try {
                val callback = object : android.net.ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: android.net.Network) {
                        scope.launch { circuitCatalogRefresher.requestRefresh() }
                    }
                }
                (activity.applicationContext.getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager)
                    ?.registerDefaultNetworkCallback(callback)?.let { callback }
            } catch (e: Exception) {
                // No ACCESS_NETWORK_STATE permission, say: the periodic refresh still runs.
                Timber.w(e, "circuit catalog refresh: no connectivity callback")
                null
            }
        } else {
            null
        }

    /**
     * The zero-knowledge systems this wallet can prove with.
     *
     * Exposed because registration with the OS credential picker happens
     * before any request exists: a wallet declaring what it can do has nothing
     * to be asked about yet, so the registry's request-shaped `resolve` cannot
     * answer it. Identifiers only - see [ZkProofSystemRegistry.systemIds] for
     * why specific circuits are deliberately not claimed here.
     */
    val zkSystemIds: List<String> get() = zkProofSystemRegistry.systemIds

    /**
     * What the holder contributes to the issuance currently in flight, set
     * by whichever [startIssuance]/[startIssuanceByOffer] began it.
     *
     * Scoped the same way [activeOffer] is - one issuance runs at a time
     * (`issuanceInFlight` enforces it), so a single slot is the whole state.
     */
    private var activeZkIssuanceInput: ZkIssuanceInput? = null

    /**
     * Preparations produced during a sign request, by flow id.
     *
     * Kept past the request because the wallet is not finished with them:
     * `accept()` on the preparation is the only place a mis-issued
     * credential is caught, and the state it returns is what makes the
     * credential presentable at all. Keyed by flow rather than held in one
     * slot so a completion arriving for a superseded flow cannot consume
     * another flow's blinding factor.
     */
    private val zkPreparationsByFlow =
        java.util.concurrent.ConcurrentHashMap<String, org.siros.sdk.credentials.ZkIssuancePreparation>()

    /**
     * Drop [flowId]'s preparation, unconsumed, because the flow it belongs
     * to has ended.
     *
     * A preparation holds material that must not outlive its flow - for BBS
     * the secret prover blind behind the commitment. This is the only place
     * one is removed: [acceptZkIssuedCredential] deliberately leaves it,
     * because the credential loop enters that path at all only while the
     * flow still has a preparation, and dropping it mid-batch would send
     * every later credential down the ordinary validation branch. Left in
     * the map past the flow, though, it would sit in memory for the life of
     * the process and gain one entry per issuance, so every terminal path
     * calls this the way every one of them already calls
     * [resetIssuanceGuards].
     *
     * Not folded into [resetIssuanceGuards] itself because this is
     * flow-scoped and that is not: `flow_complete` calls the reset *before*
     * the credential loop's results are reported, and the preparation has
     * to survive that far.
     */
    private fun discardZkIssuancePreparation(flowId: String?) {
        if (flowId == null) return
        if (zkPreparationsByFlow.remove(flowId) != null) {
            Timber.d("Discarded unconsumed ZK issuance preparation for flow $flowId")
        }
    }

    /**
     * Runs the holder's half of issuance and returns what the credential
     * request must carry, or `null` when this flow needs nothing.
     *
     * `null` is the answer for almost every issuance: it means no registered
     * proof system claims the credential type being issued, or the caller
     * supplied no [ZkIssuanceInput]. Both transports call this at the same
     * point - the `generate_proof` sign request, the wallet's one turn to
     * speak before the credential request goes out - so a flow behaves the
     * same whichever transport carries it.
     */
    private suspend fun zkIssuanceExtras(flowId: String): kotlinx.serialization.json.JsonObject? {
        val input = activeZkIssuanceInput ?: return null
        val offer = activeOffer ?: return null
        val credentialType = org.siros.sdk.credentials.CredentialTypeRef(
            format = org.siros.sdk.credentials.CredentialFormat.JWP,
            typeId = activeVctm?.vct ?: offer.credentialConfigurationId,
        )
        val participant = zkProofSystemRegistry.issuanceParticipant(credentialType) ?: run {
            Timber.i("No ZK issuance participant for $credentialType - issuing without a holder commitment")
            return null
        }
        // Refuse rather than commit to messages whose blinding factor has
        // nowhere durable to live. Presenting needs that factor and it
        // cannot be recomputed, so proceeding here would produce a
        // credential that is issued, stored, and permanently unusable.
        if (bbsHolderStateVault == null) {
            throw WalletException(
                "Cannot issue a ${credentialType.typeId} credential: this wallet's keystore does not own " +
                    "a private-data container, so the holder state it requires could not be persisted",
            )
        }
        // Same reasoning, one step later in the flow: without the issuer's
        // key the credential that comes back cannot be checked against what
        // was committed, and checking it is the wallet's only chance to
        // notice the issuer signed something else. Refusing here costs an
        // argument; refusing after issuance costs a credential.
        if (input.issuerPublicKey == null) {
            throw WalletException(
                "Cannot issue a ${credentialType.typeId} credential: ZkIssuanceInput carries no " +
                    "issuerPublicKey, so what the issuer returns could not be verified against the commitment",
            )
        }
        val preparation = participant.prepare(
            holderClaimsJson = input.holderClaimsJson,
            keybindPublicKeys = input.keybindPublicKeys,
            signer = input.signer ?: NoKeybindSigner,
        )
        val extras = kotlinx.serialization.json.buildJsonObject {
            preparation.credentialRequestFields.forEach { (member, encodedValue) ->
                // Already-encoded JSON, parsed rather than re-encoded: these
                // values are covered by the commitment proof, and a
                // round trip through a second encoder is how the two ends
                // stop agreeing about what was signed.
                put(member, json.parseToJsonElement(encodedValue))
            }
        }
        // Registered only once the request members it belongs to exist. A
        // participant returning something `parseToJsonElement` rejects
        // means no sign response goes out and no credential ever arrives
        // for this flow - and the throw leaves the sign request before any
        // of the terminal paths that call [discardZkIssuancePreparation],
        // so a preparation stored ahead of this point would hold its
        // commitment secret with nothing left to consume or drop it.
        zkPreparationsByFlow[flowId] = preparation
        Timber.i(
            "Prepared ${participant.systemId} issuance for flow $flowId " +
                "(${input.keybindPublicKeys.size} key binding key(s))",
        )
        return extras
    }

    /**
     * Checks an issued JWP against what was committed and persists the state
     * that makes it presentable, returning the id to store it under.
     *
     * `null` means do not store this credential. That is deliberate and the
     * whole point of the method: a blind BBS credential that fails this
     * check is not a credential with a problem, it is bytes the issuer
     * signed over something other than what the wallet committed to. Storing
     * it would hide a mis-issuance until the first presentation failed, with
     * nothing left pointing at the cause.
     *
     * @param index this credential's position in the issued batch. One
     *   commitment authorises exactly one credential, so anything past the
     *   first is refused rather than accepted against a preparation that
     *   does not describe it.
     */
    private suspend fun acceptZkIssuedCredential(
        flowId: String,
        issuedJwp: String,
        index: Int,
    ): Long? {
        // Peeked rather than taken: the same preparation has to be visible
        // for every entry in the batch, so the refusal below can tell a
        // second credential apart from a first one.
        val preparation = zkPreparationsByFlow[flowId] ?: return null
        val issuerPublicKey = activeZkIssuanceInput?.issuerPublicKey ?: run {
            Timber.e("Flow $flowId has a ZK preparation but no issuer public key to check the result against")
            return null
        }
        if (index > 0) {
            Timber.e(
                "Flow $flowId returned more than one credential for a single commitment - " +
                    "refusing credential $index, which no commitment authorised",
            )
            return null
        }
        // The cast names BBS, unlike the issuance half, because what happens
        // next is BBS-specific all the way down: the state is typed, and the
        // namespace it lands in is `org.siros.bbs`. Generalising this is
        // worth doing when there is a second participant to generalise over,
        // not before.
        val bbs = preparation as? org.siros.sdk.credentials.BbsIssuancePreparation ?: run {
            Timber.e("Flow $flowId prepared a ${preparation.javaClass.simpleName} this wallet cannot accept")
            return null
        }
        val vault = bbsHolderStateVault ?: run {
            Timber.e("Flow $flowId has no container to persist holder state into")
            return null
        }
        val state = try {
            bbs.accept(issuedJwp, issuerPublicKey)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.e(e, "Issued credential for flow $flowId does not match what this wallet committed to")
            return null
        }
        val credentialId = randomUint32Id()
        vault.put(credentialId.toString(), state)
        // Deliberately still in the map. The caller enters this method at all
        // only while the flow has a preparation, so removing it here would
        // send every later entry in the same batch down the ordinary
        // JWT-validation branch instead - which is exactly the "no commitment
        // authorised this" case the `index > 0` refusal above exists to catch,
        // and it would be stored rather than refused. The preparation is
        // dropped once the whole flow is done, by
        // [discardZkIssuancePreparation] on the flow's terminal path.
        Timber.i("Accepted BBS credential $credentialId for flow $flowId and persisted its holder state")
        return credentialId
    }

    /**
     * Stands in for a signer on an unbound issuance, where there are no key
     * binding keys and so nothing is ever signed.
     *
     * Throwing rather than returning empty bytes: reaching this would mean a
     * key binding key slipped through without a signer, and a credential
     * bound to a key with a bogus proof is worse than a failed issuance.
     * [ZkIssuanceInput]'s own `init` already rejects that combination, so
     * this is the second of two guards, not the only one.
     */
    private object NoKeybindSigner : org.siros.sdk.credentials.ZkWitnessSigner {
        override suspend fun sign(algorithm: Long, data: ByteArray): ByteArray =
            throw IllegalStateException(
                "a key binding key was committed without a signer to prove possession of it",
            )
    }

    /** Stores trust evaluation results keyed by flow ID for use in credential selection UI. */
    private val lastTrustResults = mutableMapOf<String, TrustResult>()

    /**
     * DCQL [CredentialMatcher.MatchResult]s from this flow's match_request,
     * keyed by flow ID - populated in the `matchRequests()` collector below,
     * consumed by the `sign_presentation` handler so it can tell whether a
     * matched credential's originating query requested `"mso_mdoc_zk"` (and
     * if so, which [CredentialMatcher.MatchResult.zkSystemTypes]/
     * [CredentialMatcher.MatchResult.ppidContext] to use) - the stored
     * credential's own format is always plain `"mso_mdoc"`, so that alone
     * can never signal this. Mirrors [handleDCAPIRequest]'s in-scope
     * `matchResults` local, just persisted across the match/sign round trip
     * since the WS-engine protocol has no wire field to carry it instead.
     * Removed once consumed or once the flow reaches a terminal state.
     */
    private val pendingMatchResultsByFlow = mutableMapOf<String, List<CredentialMatcher.MatchResult>>()

    /** The verifier's `client_metadata` of a `zkp_req` request, per flow, from its match request (the plans were made with it). */
    private val circuitZkClientMetadataByFlow = mutableMapOf<String, JsonObject>()

    /**
     * What this wallet itself reported consenting to for a flow, exactly as sent in the `consent` flow action - see
     * [ConsentGuard]'s doc comment for why `sign_presentation`'s `credentials_to_include` must be checked against this rather
     * than trusted as the engine round-trips it. PEEKED (never removed) by a sign handler: more than one `sign_presentation`
     * can arrive for a flow (a retried request, several queries signed one at a time). Removed only in [clearFlowMatchState].
     */
    private val consentRecordsByFlow = mutableMapOf<String, ConsentRecord>()

    /**
     * Fires [ZkMdocPresentation.prewarmVega] for every ZK-eligible match as
     * soon as a verifier's request names its claims - well before the user
     * has approved anything, let alone before `sign_presentation` arrives -
     * so the ~1.2s `prep_prove` cost (see [VegaProofSystem.prewarm]'s doc
     * comment) lands during the consent screen's dead time instead of the
     * live proving path. Pure speculative optimization: fire-and-forget,
     * every failure mode swallowed, and a miss here just means the next
     * real [ZkMdocPresentation.present] call pays the cost itself, exactly
     * as if this was never called at all.
     *
     * Only the first candidate per query is warmed - with more than one
     * eligible copy of a credential, which one the user (or this wallet's
     * own consumption policy) ends up picking isn't known yet, and warming
     * every copy would multiply this by the candidate count for a benefit
     * that only ever pays off for whichever one is actually selected.
     */
    private fun prewarmZkMatches(matchResults: List<CredentialMatcher.MatchResult>) {
        for (result in matchResults) {
            val zkSystems = result.zkSystemTypes ?: continue
            val candidate = result.candidates.firstOrNull() ?: continue
            val disclosedClaims = result.requestedClaims.mapNotNull { it.lastOrNull() }
            scope.launch {
                try {
                    val credBytes = android.util.Base64.decode(
                        candidate.raw, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                    )
                    zkPresentation.prewarmVega(
                        ZkMdocPresentation.Request(
                            credentialBytes = credBytes,
                            requestedSystems = zkSystems,
                            sessionTranscript = ByteArray(0),
                            requestedClaims = disclosedClaims,
                        )
                    )
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Timber.d(e, "ZK prep-prove prewarm failed for credential ${candidate.id} - the real presentation will just run it fresh")
                }
            }
        }
    }

    /**
     * The flow ids whose authorization was just resumed. The resume is a brand-new, stateless `flow_start`, so the engine
     * answers under a NEW flow id; [noteFlowId] pairs the first unknown id it sees with the oldest of these, for the log
     * (and [flowContinuations]). Nothing here is state the flow depends on.
     */
    private val resumingFlowIds: java.util.concurrent.ConcurrentLinkedQueue<String>? = java.util.concurrent.ConcurrentLinkedQueue()

    /** New flow id -> the flow id it resumed; logging only. */
    private val flowContinuations: MutableMap<String, String>? = java.util.concurrent.ConcurrentHashMap()

    /** The connection generation a resumed authorization's `flow_start` was sent on, until the engine's first reply (null otherwise). */
    private var resumeStartGeneration: Int? = null
    private var resumeStartFlowId: String? = null

    /**
     * A resumed start whose connection is gone before any reply can never be answered: its issuance guard is released and the app is told
     * (once) that the flow it was waiting on is lost. [lostUpTo] is the newest connection generation that is gone.
     */
    private fun endResumedStartLost(lostUpTo: Int) {
        val generation = resumeStartGeneration ?: return
        if (generation > lostUpTo) return
        val flowId = resumeStartFlowId
        resumeStartGeneration = null
        resumeStartFlowId = null
        flowId?.let { resumingFlowIds?.remove(it) }
        resetIssuanceGuards()
        if (flowId != null) eventListener?.onFlowError(flowId, FLOW_LOST_MESSAGE)
        val current = _state.value
        if (current is WalletState.FlowActive && (current.isPending || current.flowId == flowId)) {
            _state.value = readyState(current.userId, current.displayName, current.credentials)
        }
    }

    private fun noteFlowId(flowId: String) {
        // The engine's first reply for the resumed start: it is on record now (as a flow), no longer a pending start.
        if (resumeStartGeneration != null && resumingFlowIds?.peek() != null) {
            resumeStartGeneration = null
            resumeStartFlowId = null
        }
        // The first event of a flow tells which in-flight presentation link it belongs to (by the connection it arrived on).
        engineSession?.let { presentationLinks?.associate(flowId, it.connectionGeneration) }
        val resuming = resumingFlowIds ?: return
        val continuations = flowContinuations ?: return
        val old = resuming.peek() ?: return
        if (flowId == old || continuations.containsKey(flowId)) return
        resuming.poll()
        continuations[flowId] = old
        // The original flow is superseded by the resumed one: a later reconnect must not sweep it as "lost" either.
        flowConnectionGeneration.remove(old)
        Timber.i("Flow $old (authorization resumed after the browser) continues as NEW flow $flowId")
    }

    /** Resume context for in-progress OAuth authorizations, keyed by flow ID - see [PendingAuthorization]. */
    private val pendingAuthorizations = mutableMapOf<String, PendingAuthorization>()

    /** Persistent trust cache for degraded-mode operation. */
    private val trustDecisionCache = TrustDecisionCache(config.trustDecisionCacheTtl)

    /**
     * Flow IDs that have already reached a terminal state (error or complete).
     *
     * The engine delivers flowProgress()/flowErrors()/flowComplete() as separate
     * Flow collectors, so a trailing informational progress message (e.g.
     * "trust_evaluated", sent right after the error that already failed the
     * flow) can arrive just after the error and would otherwise flip [_state]
     * back to [WalletState.FlowActive] with no further messages ever coming to
     * move it back to Ready - a permanently stuck spinner. Guards against that
     * without depending on specific step names.
     */
    private val terminatedFlowIds = mutableSetOf<String>()

    /**
     * The exact issuer string a flow's holder commitment (`org.siros.psc`) was
     * derived for, from the engine's sign request. It is what the credential must
     * be stored under: presentation derives the same commitment from the stored
     * issuer identifier, so a credential stored without it, or under another
     * spelling, could never be presented. Kept independently of display-metadata
     * resolution (which may leave [activeOffer] null). Removed when the flow ends.
     */
    private val pscIssuerByFlow = java.util.concurrent.ConcurrentHashMap<String, String>()

    /** The Auxiliary Data v0.1 commitments sent in a flow's key proofs, until its completion is checked against them (then zeroed). */
    private val holderCommitmentsByFlow = java.util.concurrent.ConcurrentHashMap<String, List<org.siros.sdk.credentials.HolderCommitment>>()

    private fun takeHolderCommitments(flowId: String?): List<org.siros.sdk.credentials.HolderCommitment> =
        flowId?.let { holderCommitmentsByFlow.remove(it) }.orEmpty()

    private fun dropHolderCommitments(flowId: String) {
        holderCommitmentsByFlow.remove(flowId)?.forEach { it.commitment.fill(0) }
    }

    /** Session end (logout, destroy): nothing recorded for any flow outlives it. */
    private fun dropAllHolderCommitments() {
        holderCommitmentsByFlow.keys.toList().forEach { dropHolderCommitments(it) }
    }

    /**
     * The response-encryption keys of in-flight issuances and what the wallet opened with them. The engine never
     * holds a credential, a delivered seed or a `vp_token`: this wallet generates the key the issuer encrypts to,
     * opens the issuer's JWE itself, and builds the encrypted `direct_post.jwt` response. Forgotten when the flow
     * ends, is cancelled, or the connection is replaced.
     */
    private val blindIssuance = BlindIssuance()

    /**
     * Report a flow-terminating failure immediately (e.g. a keystore/WSCD
     * exception raised while handling a sign request) instead of leaving
     * the flow to die silently until the engine's own reply timeout fires.
     *
     * Confirmed necessary via live hardware testing: a real FIDO2
     * `CTAP2_ERR_PIN_INVALID` thrown from [generateProofsForRequest] was
     * only ever logged (`Timber.e`) by the sign-request collector's catch
     * block - nothing told the engine or [eventListener] the operation had
     * failed, so the UI stayed on "Access token received" for the ~20
     * seconds it took the engine's own timeout to notice no response ever
     * arrived and report a generic "Signing failed" itself. This reports
     * the real error the moment it's caught instead.
     */
    private suspend fun reportSignFailure(flowId: String, message: String, notifyError: Boolean = true) {
        // A local failure ends the presentation without an answer: its link is retryable at once.
        presentationLinks?.releaseFlow(flowId)
        terminatedFlowIds.add(flowId)
        clearFlowMatchState(flowId)
        if (notifyError) eventListener?.onFlowError(flowId, message)
        // A sign-request failure during issuance (e.g. the FIDO2 PIN_INVALID
        // this was written for) is a client-side termination of that
        // issuance flow - the engine's own flow_complete/flow_error will
        // never arrive for it, so this must clear issuanceInFlight itself or
        // every future issuance attempt would be permanently blocked. A
        // no-op for a presentation sign-request failure, which never sets
        // these fields.
        resetIssuanceGuards()
        blindIssuance.drop(flowId)
        discardZkIssuancePreparation(flowId)
        val current = _state.value
        val userId = (current as? WalletState.FlowActive)?.userId
            ?: (current as? WalletState.Ready)?.userId ?: ""
        val displayName = (current as? WalletState.FlowActive)?.displayName
            ?: (current as? WalletState.Ready)?.displayName
        _state.value = WalletState.Ready(
            userId = userId,
            displayName = displayName,
            credentials = credentialStore.getAll(),
        )
    }
    /**
     * On-device, cross-launch cache of VCTM/MDDL documents AND of the fact
     * that a document could not be fetched (see [FileFetchCache] and
     * [org.siros.sdk.credentials.FetchBackoff]). Without it, every login
     * re-ran every failed type-metadata fetch - [hydrateReloadedCredentials]
     * runs on each login because the private-data container never persists
     * `metadata` - and each failure was a visible spinner on the card.
     * Application context: this outlives any one Activity.
     */
    private val displayMetadataCache: org.siros.sdk.credentials.FetchCache =
        FileFetchCache(activity.applicationContext)

    /** Stale-while-revalidate cache of the issuer list, issuer metadata and the offers derived from them (see [IssuerCatalog]). */
    private val issuerCatalog: IssuerCatalog = newIssuerCatalog(scope, FileIssuerCatalogStore(activity.applicationContext))

    private val vctmFetcher = VctmFetcher(
        httpGet = ::fetchTypeMetadataUrl,
        persistentCache = displayMetadataCache,
        revalidateScope = scope,
    )
    private val mddlSchemaFetcher = MddlSchemaFetcher(
        httpGet = ::fetchTypeMetadataUrl,
        persistentCache = displayMetadataCache,
        revalidateScope = scope,
    )

    /**
     * Base URL for go-wallet-backend's credential-type registry service (see
     * [WalletConfig.registryUrl]'s doc comment), passed to every
     * [vctmFetcher]/[mddlSchemaFetcher] call so the registry-first resolution
     * strategy can run. Uses [config]'s explicit override when set, otherwise
     * derives it from [WalletConfig.backendUrl] - the common case, since the
     * registry route is mounted under `/registry` on the same host as the
     * rest of go-wallet-backend's public API.
     */
    private val registryUrl: String
        get() = config.registryUrl ?: "${config.backendUrl.trimEnd('/')}/registry"

    /**
     * Shared `httpGet` for [vctmFetcher]/[mddlSchemaFetcher]'s strategies.
     *
     * Registry-service requests (URL targeting [registryUrl]) carry the same
     * `X-Tenant-ID`/`Authorization` headers as every other authenticated
     * go-wallet-backend call (see [BackendApiClient.addCommonHeaders]) - the
     * registry's `RequireAuth` gate is deployment-dependent (the test
     * environment happens to have it off; production might not), and it
     * should carry the same tenant-routing header every other backend call
     * does regardless.
     *
     * Issuer-direct (`<issuerUrl>/type-metadata/<scope>`) and well-known
     * (`.well-known/vct/...`) fallback requests hit arbitrary third-party
     * issuer domains and must NEVER receive these headers - leaking the
     * wallet's own bearer token / tenant ID to an external issuer would be a
     * real security bug. That's why the headers are attached here, gated on
     * the target URL actually being [registryUrl], rather than unconditionally
     * in the shared closure both fetchers use for every strategy.
     */
    private suspend fun fetchTypeMetadataUrl(url: String): String? {
        val request = Request.Builder().url(url).get()
        val registryBase = registryUrl.trimEnd('/')
        if (url.startsWith(registryBase)) {
            request.header("X-Tenant-ID", config.tenantId)
            val token = try {
                legacyAppToken ?: authTokens.ensureBackendToken().raw
            } catch (e: Exception) {
                Timber.w(e, "fetchTypeMetadataUrl: no token source for registry request — sending unauthenticated")
                null
            }
            if (token != null) {
                request.header("Authorization", "Bearer $token")
            }
        }
        val response = httpClient.newCall(request.build()).execute()
        return if (response.isSuccessful) response.body?.string() else null
    }

    /**
     * Resolves which [config].availableKeystores entry (if any) should back
     * a given credential-issuance key batch - see [WscdSelectionPolicy]'s
     * doc comment for the full resolution order. Constructing this
     * unconditionally is harmless: it's only ever consulted (in
     * [resolveEffectiveKeystoreForIssuance]) when [config].availableKeystores
     * is non-empty, so a caller that never sets that field never triggers
     * any TOFU read/write or prompting.
     */
    private val wscdSelectionPolicy = buildWscdSelectionPolicy(
        config,
        SessionStoreWscdTofuStore(sessionStore),
        SessionStoreWscdUserOverrideStore(sessionStore),
    )

    /**
     * The active account's persisted WSCD TOFU mapping (see
     * [WscdSelectionPolicy]'s doc comment), keyed by
     * `"issuer|credentialType"` -> plugin ID - exposed read-only so a
     * host-app settings screen can display it without reaching into SDK
     * internals ([SessionStore] is `internal`). Empty when no active
     * account or no choices have been persisted yet.
     */
    fun wscdTofuMapping(): Map<String, String> = wscdSelectionPolicy.tofuMapping()

    /**
     * Forget one persisted WSCD TOFU choice - a "forget this choice"
     * settings-screen affordance. The next credential-issuance batch for
     * that (issuer, credentialType) pair re-resolves from scratch (see
     * [WscdSelectionPolicy.resolve]'s doc comment).
     */
    fun clearWscdTofuMapping(issuer: String, credentialType: String) =
        wscdSelectionPolicy.clearTofuMapping(issuer, credentialType)

    /** Forget every persisted WSCD TOFU choice for the active account. */
    fun clearAllWscdTofuMappings() = wscdSelectionPolicy.clearAllTofuMappings()

    /**
     * Explicitly set a per-(issuer, credentialType) user override, e.g. "for
     * this issuer, always use my YubiKey even though a software key would
     * suffice" - a deliberate preference, distinct from [wscdTofuMapping]'s
     * auto-remembered ambiguous-choice outcome (see
     * [WscdSelectionPolicy.setUserOverride]'s doc comment). Only ever
     * RAISES the effective tier used: [WscdSelectionPolicy.resolve] still
     * requires the overridden plugin to meet the credential type's declared
     * requirement, falling through to the rest of its resolution order
     * otherwise (e.g. if the requirement was later raised past what this
     * plugin provides, or the plugin was unregistered).
     */
    fun setUserOverride(issuer: String, credentialType: String, pluginId: String) =
        wscdSelectionPolicy.setUserOverride(issuer, credentialType, pluginId)

    /** Forget one persisted per-(issuer, credentialType) user override. */
    fun clearUserOverride(issuer: String, credentialType: String) =
        wscdSelectionPolicy.clearUserOverride(issuer, credentialType)

    /**
     * Every persisted per-(issuer, credentialType) user override, keyed by
     * `"issuer|credentialType"` -> plugin ID - for a host-app settings
     * screen, kept separate from [wscdTofuMapping] so the UI can distinguish
     * "what I was asked and picked" from "what I've explicitly locked in".
     */
    fun currentUserOverrides(): Map<String, String> = wscdSelectionPolicy.currentUserOverrides()

    /**
     * Explicitly set the single global user override - "always use this
     * plugin for every issuer/credential type", unless a more specific
     * [setUserOverride] entry also applies (which wins first).
     */
    fun setGlobalUserOverride(pluginId: String) = wscdSelectionPolicy.setGlobalUserOverride(pluginId)

    /** Forget the persisted global user override, if any. */
    fun clearGlobalUserOverride() = wscdSelectionPolicy.clearGlobalUserOverride()

    /** The persisted global user override, or `null` if none set. */
    fun currentGlobalUserOverride(): String? = wscdSelectionPolicy.currentGlobalUserOverride()

    /**
     * A hardware-backed WSCD plugin's persisted key metadata, synced via
     * privatedata (see [WscdKeystoreAdapter.exportWscdCredentialsState]'s
     * doc comment) - `null` before any key has ever been exported for this
     * plugin. The host app should pass this to
     * [WscdManager.registerFido2PluginWithState] instead of
     * [WscdManager.registerFido2Plugin] whenever it's non-null, so a key
     * enrolled on ANY device sharing this account - not just the one that
     * originally enrolled it - stays addressable. Deliberately NOT backed by
     * device-local storage: CTAP2 roaming authenticators (e.g. a YubiKey)
     * are enrolled once but usable from any device.
     */
    suspend fun wscdCredentials(pluginId: String): String? =
        (keystore as? WscdKeystoreAdapter)?.exportWscdCredentialsState()?.get(pluginId)

    /**
     * Record a WSCD plugin's freshly-exported key metadata (see
     * [WscdManager.exportFido2State]) and sync it to the backend, so it
     * survives to the next [wscdCredentials] call on any device sharing
     * this account. Call after every enrollment/key-generation that could
     * have changed the plugin's state.
     */
    suspend fun saveWscdCredentials(pluginId: String, state: String) {
        (keystore as? WscdKeystoreAdapter)?.setWscdCredentialsState(pluginId, state)
        persistAndSyncKeystore()
    }

    /**
     * Every credential batch's durable OID4VCI renewal candidate
     * (`S.credentialRefreshTokens` - privatedata-spec §6.2), unlike
     * [wscdCredentials] this applies regardless of which concrete
     * [KeystoreManager] backs [keystore] - both the default [JweKeystore]
     * and [WscdKeystoreAdapter] (which internally delegates to its own
     * [JweKeystore] for credential/privatedata storage, separately from
     * whatever WSCD backs key signing) expose it.
     */
    private suspend fun exportCredentialRefreshTokens(): Map<Long, CredentialRefreshTokenEntry> =
        (keystore as? JweKeystore)?.exportCredentialRefreshTokens()
            ?: (keystore as? WscdKeystoreAdapter)?.exportCredentialRefreshTokens()
            ?: emptyMap()

    private suspend fun setCredentialRefreshToken(batchId: Long, entry: CredentialRefreshTokenEntry) {
        (keystore as? JweKeystore)?.setCredentialRefreshToken(batchId, entry)
        (keystore as? WscdKeystoreAdapter)?.setCredentialRefreshToken(batchId, entry)
    }

    /** Whether the active keystore can hold `S.credentials[].metadata` (the two shipped container keystores). */
    private fun keystoreCanHoldCredentialMetadata(): Boolean =
        keystore is JweKeystore || keystore is WscdKeystoreAdapter

    /** The function handlers answering a `circuit_zk` plan, including every registered profile. */
    private val circuitZkHandlers: Map<String, org.siros.sdk.keystore.CircuitZkFunctionHandler>
        get() = circuitZkHandlerList().associateBy { it.functionId }

    /** (issuer, configuration) pairs whose issuer metadata advertised a seed: their response must be encrypted. */
    private val secretSeedAdvertised: MutableMap<Pair<String, String>, org.siros.sdk.credentials.AuxiliarySelection.Selected>? =
        java.util.concurrent.ConcurrentHashMap()

    /** What the issuer advertised for the configuration: the adapter to read its response with, never one sniffed from the response. */
    private fun auxiliarySelection(issuer: String?, configurationId: String?): org.siros.sdk.credentials.AuxiliarySelection.Selected? =
        if (issuer == null || configurationId == null) null else secretSeedAdvertised?.get(issuer to configurationId)

    private fun isSecretSeedAdvertised(issuer: String?, configurationId: String?): Boolean =
        auxiliarySelection(issuer, configurationId)?.advertisement?.toWallet?.isNotEmpty() == true

    /**
     * Stores [entries] (verbatim) as credential [id]'s delivered metadata. True when there was nothing to
     * store or it was stored. On failure the just-stored credential is deleted and false is returned: a
     * credential whose delivered secret could not be kept is not kept either. Logs no value.
     */
    private suspend fun attachDeliveredMetadata(id: Long, entries: kotlinx.serialization.json.JsonArray?): Boolean {
        if (entries == null) return true
        return try {
            (keystore as? JweKeystore)?.setCredentialMetadata(id, entries)
                ?: (keystore as? WscdKeystoreAdapter)?.setCredentialMetadata(id, entries)
                ?: throw KeystoreException("Keystore cannot hold credential metadata")
            true
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.e("Storing delivered credential metadata failed (${e.javaClass.simpleName})")
            try {
                credentialStore.delete(id)
            } catch (d: kotlinx.coroutines.CancellationException) {
                throw d
            } catch (d: Exception) {
                Timber.e("Rolling back a credential after a metadata failure failed (${d.javaClass.simpleName})")
            }
            false
        }
    }

    /**
     * Fails an issuance whose delivered metadata was refused: nothing was stored. Reports the failure to
     * the issuer through the active transport's notification path (once per `notification_id`, no value in
     * it), resets the issuance state and surfaces the error. Without a `notification_id` there is no channel
     * to the issuer: the issuance still fails locally and the error says so.
     */
    private suspend fun rejectDeliveredMetadata(
        flowId: String,
        notificationIds: List<String>,
        refusal: DeliveredMetadataRefusal,
        /** The WMP transport reports through its peer; null uses the engine [credentialNotifier]. */
        sendFailure: (suspend (flowId: String, notificationId: String) -> Unit)? = null,
        /** Where and what was wrong (a claim path and a shape, never a value), when the refusal has one. */
        detail: String? = null,
    ) {
        val ids = notificationIds.distinct()
        Timber.e("Flow $flowId refused: delivered credential metadata rejected (${refusal.name})")
        val notifier = credentialNotifier
        val canReport = sendFailure != null || notifier != null
        if (sendFailure != null) {
            ids.forEach { id -> sendFailure(flowId, id) }
        } else if (notifier != null) {
            ids.forEach { id ->
                notifier.sendCredentialNotification(
                    flowId = flowId,
                    notificationId = id,
                    event = CredentialNotificationEvent.FAILURE,
                    eventDescription = "credential_metadata_rejected",
                )
            }
        }
        val reported = canReport && ids.isNotEmpty()
        val reason = "The issuer's delivered credential data was rejected: ${refusal.text}" + (detail?.let { " ($it)" } ?: "") +
            if (reported) "" else " (the issuer could not be notified: no notification channel)"
        // The superseded batch of a renewal stays: nothing replaced it.
        pendingRenewalSourceBatchId = null
        resetIssuanceGuards()
        blindIssuance.drop(flowId)
        discardZkIssuancePreparation(flowId)
        eventListener?.onFlowError(flowId, reason)
        val current = _state.value
        val userId = (current as? WalletState.FlowActive)?.userId ?: (current as? WalletState.Ready)?.userId ?: ""
        val displayName = (current as? WalletState.FlowActive)?.displayName ?: (current as? WalletState.Ready)?.displayName
        _state.value = WalletState.Ready(userId = userId, displayName = displayName, credentials = credentialStore.getAll())
    }

    /**
     * The refusal (and the recoverable `notification_id`s) for a `wmp.flow.complete` result whose
     * delivered `credential_metadata` is refused by [DeliveredCredentialMetadata.check]; null when it is
     * acceptable or absent. An undecodable `credentials` array is refused as malformed (fail closed).
     */
    internal fun wmpDeliveredMetadataRefusal(
        flowId: String,
        result: kotlinx.serialization.json.JsonObject?,
    ): Pair<DeliveredMetadataRefusal, List<String>>? = wmpDeliveredMetadataCheck(flowId, result).refusal

    /**
     * [wmpDeliveredMetadataCheck]'s answer: the refusal (null when the delivery
     * is clean), the FILLED per-entry batch (ready for
     * [handleWmpIssuanceComplete] to store), and the verdict's Accept
     * `entries` — the wrapped response-level `credential_metadata`, exactly
     * what the keystore's delivered-metadata store and [KeystoreSecretSeedSource]
     * expect (issue #428: they were computed by the check and dropped before,
     * so every WMP-issued credential silently lost its seed and every
     * ssc-based presentation refused at WITNESS).
     */
    internal class WmpDeliveredMetadataCheck(
        val refusal: Pair<DeliveredMetadataRefusal, List<String>>?,
        val entries: List<kotlinx.serialization.json.JsonObject>,
        val delivered: kotlinx.serialization.json.JsonArray?,
    )

    /**
     * The delivered-metadata gate AND filler (issue #398's batch store): a
     * refusal - or `null` beside the FILLED per-entry credentials, ready for
     * [handleWmpIssuanceComplete] to store, AND the verdict's delivered
     * entries (issue #428: the wrapped `credential_metadata` — dropped before,
     * so the seed never reached the container). The entries' `credential`
     * members are the wallet's own decrypted response's (an encrypted batch:
     * the engine relays envelopes, the wallet opens them), the flow-level
     * `refresh_token`/`dpop_jwk`/`notification_id` members riding along -
     * everything [handleWmpIssuanceComplete] reads, nothing invented.
     */
    internal fun wmpDeliveredMetadataCheck(
        flowId: String,
        result: kotlinx.serialization.json.JsonObject?,
    ): WmpDeliveredMetadataCheck {
        val decoded = try {
            org.siros.sdk.transport.wmp.openid4x.FlowCompleteResult.decode(result)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            return WmpDeliveredMetadataCheck(DeliveredMetadataRefusal.MALFORMED to emptyList<String>(), emptyList(), null)
        }
        // decode()'s only null yield is a null result object, which the callers
        // gate before here - but the type is nullable, so the check stays explicit
        // rather than an elvis (SonarCloud S6619 flagged the elvis; the null
        // branch is the compiler's requirement).
        if (decoded == null) {
            return WmpDeliveredMetadataCheck(null, emptyList(), null)
        }
        // An encrypted issuance's credentials and metadata are the wallet's own decrypted response, never the engine's.
        val opened = if (decoded.credentialResponseEncrypted) {
            blindIssuance.take(flowId)
                ?: return WmpDeliveredMetadataCheck(DeliveredMetadataRefusal.RESPONSE_UNAVAILABLE to emptyList<String>(), emptyList(), null)
        } else {
            null
        }
        val engineCreds = decoded.credentials.orEmpty().ifEmpty {
            // The single-`credential` completion (the legacy view, an engine
            // without the batch): its flow-level member stands as a one-entry
            // batch (issue #428 - the gate ran only for the `credentials`
            // array before, so this path stored without it).
            val single = (result?.get("credential") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                ?: return@ifEmpty emptyList()
            listOf(
                org.siros.sdk.transport.wmp.openid4x.CredentialResult(
                    format = if ('.' !in single && '~' !in single) "mso_mdoc" else "vc+sd-jwt",
                    credential = single,
                    notificationId = (result?.get("notification_id") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull,
                ),
            )
        }
        // A key was offered for this flow: a plain completion carrying credentials is an error, never accepted (the caller drops the key after).
        if (opened == null && engineCreds.isNotEmpty() && blindIssuance.wasOffered(flowId)) {
            return WmpDeliveredMetadataCheck(DeliveredMetadataRefusal.PLAIN_RESPONSE to engineCreds.mapNotNull { it.notificationId }, emptyList(), null)
        }
        if (opened != null && opened.credentials.size != engineCreds.size) {
            return WmpDeliveredMetadataCheck(DeliveredMetadataRefusal.RESPONSE_UNAVAILABLE to listOfNotNull(opened.notificationId), emptyList(), null)
        }
        val creds = if (opened == null) {
            engineCreds
        } else {
            // The notification_id is the one in the response the wallet decrypted (null when it had none), never the frame's:
            // the engine never saw it, and a frame-supplied id must not stand in for a missing one.
            engineCreds.mapIndexed { i, c -> c.copy(credential = opened.credentials[i], notificationId = opened.notificationId) }
        }
        // The completion's advertisement lookup: the wallet's OWN start keys it
        // — never a completion member. The engine's batch completions carry
        // NO credential_issuer (the entry objects name their
        // credential_configuration_id alone), so keying on
        // decoded.credentialIssuer answered null and the lookup missed EVERY
        // clean seed delivery — NAMESPACE_ABSENT, "the delivered secret
        // does not match what the issuer advertised" (the realeyes wall,
        // 2026-11-20 23:46Z). The wallet's activeOffer IS the record of
        // what it started — the same (issuer, configuration) the start path
        // recorded the advertisement under; the completion's flow id (the
        // caller's) is this check's own scope.
        val wmpIssuer = activeOffer?.credentialIssuerIdentifier
        val wmpConfigurationId = activeOffer?.credentialConfigurationId
        val sentCommitments = takeHolderCommitments(flowId)
        val verdict = DeliveredCredentialMetadata.check(
            response = opened ?: PlainDeliveredResponse(decoded.credentialMetadata),
            credentials = creds.map { DeliveredCredential(it.format, it.credential, it.notificationId) },
            canStoreSecret = keystoreCanHoldCredentialMetadata(),
            advertised = isSecretSeedAdvertised(wmpIssuer, wmpConfigurationId),
            shape = auxiliarySelection(wmpIssuer, wmpConfigurationId)?.shape ?: org.siros.sdk.credentials.AuxiliaryDataV01,
            advertisement = auxiliarySelection(wmpIssuer, wmpConfigurationId)?.advertisement,
            holderCommitments = sentCommitments,
        )
        sentCommitments.forEach { it.commitment.fill(0) }
        val refusal = (verdict as? DeliveredMetadataVerdict.Refuse)
            ?.let { it.reason to creds.mapNotNull { c -> c.notificationId } }
        if (refusal != null) return WmpDeliveredMetadataCheck(refusal, emptyList(), null)
        // The Accept's `entries` (issue #428): the wrapped response-level
        // `credential_metadata` — the secret seed's opening among them —
        // exactly what [attachDeliveredMetadata] stores and the seed source
        // reads. Gated on the keystore's ability to hold it (the legacy
        // collector's `canStoreDelivered` rule); a secret that cannot be
        // kept was already refused by the check (NO_STORAGE), so this is
        // the display-only members' gate.
        val delivered = (verdict as? DeliveredMetadataVerdict.Accept)?.entries
            ?.takeIf { keystoreCanHoldCredentialMetadata() }
        // Clean: the entries, FILLED with the wallet's own decrypted
        // response's credentials (plain deliveries are already filled), the
        // flow-level members merged in - the storable batch.
        val entries = creds.map { cred ->
            kotlinx.serialization.json.buildJsonObject {
                put("credential", kotlinx.serialization.json.JsonPrimitive(cred.credential))
                cred.notificationId?.let { put("notification_id", kotlinx.serialization.json.JsonPrimitive(it)) }
                (result?.get("refresh_token") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                    ?.let { put("refresh_token", kotlinx.serialization.json.JsonPrimitive(it)) }
                (result?.get("dpop_jwk") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                    ?.let { put("dpop_jwk", kotlinx.serialization.json.JsonPrimitive(it)) }
            }
        }
        return WmpDeliveredMetadataCheck(null, entries, delivered)
    }

    /**
     * The verifier-key thumbprint of an OpenID4VP session transcript. For `direct_post.jwt` there is ONE source: the key the response is
     * encrypted to (`response_encryption.jwk`); an engine-supplied `verifier_jwk_thumbprint` that differs is refused, never preferred.
     * Without response encryption the engine's value is used as before.
     */
    internal fun transcriptThumbprint(params: org.siros.sdk.transport.engine.SignRequestParams): String? {
        val encryption = params.responseEncryption ?: return params.verifierJwkThumbprint
        val own = AuthorizationResponseEncryption.jwkThumbprint(encryption.jwk)
        val engines = params.verifierJwkThumbprint
        if (!engines.isNullOrEmpty() && engines != own) {
            throw WalletException("The verifier key thumbprint the engine sent is not the one of the key the response is encrypted to")
        }
        return own
    }

    /** What an engine completion becomes once the credentials it left empty are filled from the wallet's own response. */
    private sealed class EncryptedCompletion {
        /** [message] carries every credential; [opened] is the decrypted response, null for a plain (unencrypted) issuance. */
        class Filled(val message: FlowCompleteMessage, val opened: OpenedIssuance?) : EncryptedCompletion()

        /** The wallet holds no usable decrypted response for an encrypted completion: nothing is invented. */
        class Unavailable(
            val notificationIds: List<String>,
            val refusal: DeliveredMetadataRefusal = DeliveredMetadataRefusal.RESPONSE_UNAVAILABLE,
        ) : EncryptedCompletion()
    }

    /**
     * The response of a plain issuance: nothing encrypted, and only the display-only members (`display`, `claims`) the engine
     * relayed, which the frame decoder already restricted to that allowlist. Never a seed.
     */
    private class PlainDeliveredResponse(
        override val credentialMetadata: org.siros.sdk.transport.ResponseCredentialMetadata? = null,
    ) : DeliveredResponseMetadata {
        override val credentialMetadataEncryptedResponse: Boolean = false
    }

    /**
     * An encrypted completion ([FlowCompleteMessage.credentialResponseEncrypted]) pairs entry i with the i-th
     * credential of the response this wallet opened; a count mismatch, or no such response, is
     * [EncryptedCompletion.Unavailable]. The wallet's `notification_id` fills entries the engine left without one.
     */
    private fun fillEncryptedCompletion(msg: FlowCompleteMessage): EncryptedCompletion {
        if (!msg.credentialResponseEncrypted) {
            // A key was offered for this flow, so the completion must be encrypted: plaintext credentials are an ERROR, never accepted.
            val offered = blindIssuance.wasOffered(msg.flowId)
            // A plain completion never reads the key an optional encryption offer left behind.
            blindIssuance.drop(msg.flowId)
            if (offered && !msg.credentials.isNullOrEmpty()) {
                return EncryptedCompletion.Unavailable(msg.credentials.orEmpty().mapNotNull { it.notificationId }, DeliveredMetadataRefusal.PLAIN_RESPONSE)
            }
            return EncryptedCompletion.Filled(msg, null)
        }
        val opened = blindIssuance.take(msg.flowId) ?: return EncryptedCompletion.Unavailable(emptyList())
        val entries = msg.credentials.orEmpty()
        if (entries.size != opened.credentials.size) {
            return EncryptedCompletion.Unavailable(listOfNotNull(opened.notificationId))
        }
        val filled = msg.copy(
            credentials = entries.mapIndexed { i, c ->
                c.copy(credential = opened.credentials[i], notificationId = opened.notificationId)
            },
        )
        filled.connectionGeneration = msg.connectionGeneration
        return EncryptedCompletion.Filled(filled, opened)
    }

    private suspend fun removeCredentialRefreshToken(batchId: Long) {
        (keystore as? JweKeystore)?.removeCredentialRefreshToken(batchId)
        (keystore as? WscdKeystoreAdapter)?.removeCredentialRefreshToken(batchId)
    }

    /**
     * Exposes [authProvider] as a [WscdAutoEnrollHint] when it implements
     * one - `null` otherwise (e.g. a host-supplied [AuthProvider] that
     * doesn't). Intended use: right after a successful [login], the host
     * app checks `wscdAutoEnrollHint()?.suggestsWscdCapableDevice()` to
     * decide whether to offer enrolling the just-used login credential as a
     * WSCD signing device - see that interface's doc comment for why this
     * is a hint requiring a real (offered, not automatic) enrollment
     * attempt to confirm, not a guarantee.
     */
    fun wscdAutoEnrollHint(): WscdAutoEnrollHint? = authProvider as? WscdAutoEnrollHint

    // New AS-based auth
    private val authServerClient = AuthServerClient(
        context = activity,
        baseUrl = config.backendUrl,
        tenantId = config.tenantId,
    )
    private val legacyAuthClient = WebAuthnAuthClient(
        baseUrl = config.backendUrl,
        tenantId = config.tenantId,
        authProvider = authProvider,
        httpClient = httpClient,
        json = json,
    )

    private enum class AuthMode { UNKNOWN, NEW_AS, LEGACY_AS }
    private var authMode: AuthMode = AuthMode.UNKNOWN
    private var legacyAppToken: String? = null

    private val authTokens = AuthTokens(authServerClient, config.tenantId).apply {
        onSessionRejected = { handleReauthenticationRequired() }
    }

    /**
     * Fires whenever ANY code path determines the current session is no
     * longer valid and can't be silently refreshed - repeated REST 401s
     * ([AuthTokens.onSessionRejected]) or the engine WebSocket's token
     * refresh failing before a reconnect ([WalletEngineSession.State.REAUTH_REQUIRED],
     * observed via [engineStateJob]). Notifies the host app via
     * [WalletEventListener.onReauthenticationRequired] - distinct from
     * [WalletEventListener.onFlowError] - so it can route straight to a
     * login screen instead of surfacing a generic error message, then logs
     * out to put the SDK's own state in sync with that.
     *
     * Dispatches onto [scope] (Main) rather than calling the listener inline:
     * [AuthTokens.onSessionRejected] can fire this from whatever thread detected
     * the rejection (e.g. a background REST call), and [WalletEventListener]'s
     * contract promises every callback runs on the main thread.
     */
    private fun handleReauthenticationRequired() {
        Timber.w("Re-authentication required — session/token refresh failed")
        val generation = beginSelfDrivenRelogin()
        if (generation == null) {
            Timber.d("Ignoring re-authentication signal: one re-login already ran for this session, or there is none to replace")
            return
        }
        scope.launch {
            try {
                // The host hook stays: apps that drive their own prompt still
                // get told, and it fires before the SDK's attempt so a host
                // that routes to its login screen sees the same ordering as
                // before this change.
                eventListener?.onReauthenticationRequired()
                // A cut-off (SID-AUTH-06) looks exactly like an expired
                // session from here; the difference only shows in the login
                // that follows, which is refused with WALLET_SUSPENDED /
                // WALLET_REVOKED. Attempt it once - never in a loop - so the
                // state machine converges without host code.
                reloginAfterCutOff(generation)
            } catch (e: Exception) {
                Timber.e(e, "Self-driven re-login after a session cut-off failed")
                if (_state.value !is WalletState.LifecycleBlocked) logout()
            } finally {
                endSelfDrivenRelogin()
            }
        }
    }

    private val _presentationHistory = mutableListOf<PresentationRecord>()

    /** Presentation history — most recent first. */
    val presentationHistory: List<PresentationRecord> get() = _presentationHistory.toList()

    /**
     * Filters [instances] down to the ones this wallet's own
     * [credentialConsumptionPolicy] and [presentationHistory] currently
     * consider eligible (i.e. not yet consumed), AND whose bound signing
     * key still actually exists in [keystore] - the same computation this
     * class performs internally before every presentation, exposed as a
     * convenience so consent/selection UI doesn't need to thread policy,
     * history, and live key availability through
     * [CredentialUtils.eligibleInstances] itself.
     *
     * The key-availability half of this check exists because a real,
     * recurring bug (found via live proximity-presentation testing) let a
     * credential whose signing key was silently lost (e.g. a sync that
     * never folded a software key into the persisted container - see
     * privatedata-spec#1/siros-wscd-manager#68 for the deeper architectural
     * fix) keep reporting "available" under
     * [CredentialConsumptionPolicy.NEVER_CONSUME] forever, right up until a
     * live presentation attempt failed deep inside key selection with no
     * user-facing signal at all.
     *
     * @param isZkPresentation Per-candidate: will THIS presentation be a ZK
     * proof? Callers that know the matched query's format (the DC API path)
     * pass it so [CredentialConsumptionPolicy.CONSUME_NON_ZKP] can tell ZK
     * from raw; the default falls back to the stored format, which is never
     * ZK - see [CredentialUtils.eligibleInstances].
     */
    suspend fun eligibleInstances(
        instances: List<StoredCredential>,
        isZkPresentation: ((StoredCredential) -> Boolean)? = null,
    ): List<StoredCredential> {
        val keyIds = availableKeyIds()
        return if (isZkPresentation == null) {
            CredentialUtils.eligibleInstances(instances, credentialConsumptionPolicy, presentationHistory, keyIds)
        } else {
            CredentialUtils.eligibleInstances(
                instances,
                credentialConsumptionPolicy,
                presentationHistory,
                keyIds,
                isZkPresentation,
            )
        }
    }

    /**
     * The `kid`s this wallet's keystore can currently sign with - exposed so
     * consent/selection UI (e.g. `PresentationConsentScreen`'s exhausted-
     * query precheck) can compute eligibility ahead of time, in a
     * `LaunchedEffect`/`produceState`, without needing a full
     * [eligibleInstances] round trip per candidate list.
     */
    suspend fun availableKeyIds(): Set<String> = keystore.listKeys().map { it.keyId }.toSet()

    /**
     * Record a new presentation: adds it to the in-memory history and
     * persists it into the encrypted container (privatedata-spec's
     * `S.presentations[]`) so [CredentialUtils.groupForDisplay]'s
     * remaining-copies count survives an app restart instead of resetting
     * to the full batch size every time - mirrors [deleteCredential]'s
     * persist-after-mutation pattern.
     */
    private suspend fun recordPresentation(record: PresentationRecord) {
        _presentationHistory.add(0, record)
        if (keystore.isUnlocked) {
            keystore.savePresentationRecord(record.id, json.encodeToString(PresentationRecord.serializer(), record))
            persistAndSyncKeystore()
        }
        checkRenewThresholds(record.credentialIds)
    }

    /**
     * Per-credential-configuration-id override for [CredentialUtils.RENEW_THRESHOLD]
     * (plan §4.3: "near-expiry threshold is a per-credential user
     * preference," not a global constant). Not durably persisted in this
     * pass - callers wanting persistence across restarts should re-set this
     * on wallet construction from their own settings store, matching how
     * [credentialConsumptionPolicy] itself is currently handled.
     */
    var renewThresholds: MutableMap<String, Int> = mutableMapOf()

    private fun renewThresholdFor(credentialConfigurationId: String?): Int =
        credentialConfigurationId?.let { renewThresholds[it] } ?: CredentialUtils.RENEW_THRESHOLD

    /**
     * After [consumedCredentialIds] were just presented (see
     * [recordPresentation]), check whether any of their batches dropped to
     * or below its renew threshold and fire [WalletEventListener.onCredentialNearExpiry]
     * if so - the proactive-renewal trigger (plan §4.3).
     */
    private suspend fun checkRenewThresholds(consumedCredentialIds: List<Long>) {
        val allCredentials = credentialStore.getAll()
        val affectedBatchIds = consumedCredentialIds
            .mapNotNull { id -> allCredentials.find { it.id == id }?.batchId }
            .distinct()
        for (batchId in affectedBatchIds) {
            val batchInstances = allCredentials.filter { it.batchId == batchId }
            val representative = batchInstances.find { it.instanceId == 0 } ?: batchInstances.firstOrNull() ?: continue
            val threshold = renewThresholdFor(representative.credentialConfigurationId)
            val eligible = eligibleInstances(batchInstances)
            if (eligible.size <= threshold) {
                eventListener?.onCredentialNearExpiry(representative, eligible.size, threshold)
            }
        }
    }

    /** Reload presentation history from the encrypted container after unlock. */
    private suspend fun reloadPresentationHistory() {
        _presentationHistory.clear()
        _presentationHistory.addAll(
            keystore.getAllPresentationRecords().values.mapNotNull { raw ->
                try {
                    json.decodeFromString(PresentationRecord.serializer(), raw)
                } catch (e: Exception) {
                    Timber.w(e, "Failed to deserialize presentation record")
                    null
                }
            }.sortedByDescending { it.timestamp }
        )
    }

    private var apiClient: BackendApiClient? = null
        set(value) {
            // A new, dropped or logged-out backend connection must not inherit
            // decisions the previous one obtained.
            field = value
            trustDecisionCache.clear()
        }

    /** Every `/v1/evaluate` call goes through here; see [TrustDecisionCache]. */
    private suspend fun evaluateTrustCached(client: BackendApiClient, request: JsonObject): JsonObject =
        // The client's identity is part of the key: a call that captured an old
        // client before logout/re-login can then neither answer nor populate
        // entries for the new client, whatever the interleaving.
        trustDecisionCache.getOrEvaluate("${System.identityHashCode(client)}:${TrustDecisionCache.keyFor(request)}") {
            client.evaluateTrust(request)
        }
    private var engineSession: WalletEngineSession? = null
    /** Collects [engineSession]'s state to catch [WalletEngineSession.State.REAUTH_REQUIRED]
     *  transitions from the automatic background reconnect loop, which never
     *  goes through [WalletEngineSession.awaitConnected] - cancelled/replaced
     *  whenever a new engine session is created (see [connectEngine]) or on
     *  [logout], since a raw StateFlow collector doesn't complete on its own
     *  just because the engine's internal scope was cancelled. */
    private var engineStateJob: kotlinx.coroutines.Job? = null
    /** Transport-independent notifier for OID4VCI §10 events. */
    private var credentialNotifier: CredentialNotifier? = null
    private var eventListener: WalletEventListener? = null
    private var activeOffer: CredentialOffer? = null
    private var activeVctm: Vctm? = null

    /**
     * The bytes [activeVctm] was parsed from, kept so `vct#integrity` can be
     * checked against the document as served rather than a re-serialisation.
     */
    private var activeVctmDocument: org.siros.sdk.credentials.VctmDocument? = null
    private var activeMddlSchema: org.siros.sdk.credentials.MddlSchema? = null
    /**
     * Set by [renewCredential] right before firing the renewal flow_start,
     * so the next flow_complete knows to replace this batchId's entries
     * instead of appending a new batch alongside them. Assumes a single
     * in-flight renewal at a time - real per-flow lineage tracking would
     * need to key this by flow ID for correctness under concurrent flows
     * (see task tracking this as a known simplification).
     */
    private var pendingRenewalSourceBatchId: Long? = null
    /**
     * True while an issuance flow is in flight (from [startIssuanceByOffer]/
     * [startIssuance] until its flow_complete/flow_error arrives).
     *
     * [activeOffer]/[activeVctm]/[activeAttestedKeyIds] are ambient fields,
     * not keyed by flow ID - the engine's [WalletEngineSession.startIssuance]
     * doesn't return a flow ID synchronously (the server only assigns one,
     * reported back asynchronously in the flow's first progress message), so
     * there's no ID available at the moment these fields are written to key
     * them by. Starting a second issuance before the first one's
     * flow_complete/flow_error arrives would silently read/write the wrong
     * flow's offer/VCTM/attested-key-IDs (real bug found via code review:
     * this data ends up in [StoredCredential.kid], so a race here binds the
     * wrong signing key to the wrong credential type). Guarding against a
     * second concurrent issuance turns that into a loud, catchable error
     * instead of silent cross-contamination.
     */
    private var issuanceInFlight = false

    /**
     * Identifies the current issuance start attempt, so a start that is still
     * suspended in network work (engine connect, entitlement check, metadata
     * fetch) notices that [cancelCurrentFlow] ran in the meantime and does not
     * go on to send the engine a flow the user already cancelled.
     */
    private val issuanceStartEpoch = java.util.concurrent.atomic.AtomicInteger(0)

    /** True once the current start has sent `flow_start` but no engine flow id has arrived yet. */
    @Volatile
    private var issuanceStartSent = false

    /** Session and connection generation the current start's `flow_start` was sent on. */
    @Volatile
    private var issuanceStartSession: WalletEngineSession? = null
    @Volatile
    private var issuanceStartGeneration = 0

    private fun markIssuanceStartSent(engine: WalletEngineSession) {
        issuanceStartSession = engine
        issuanceStartGeneration = engine.connectionGeneration
        issuanceStartSent = true
    }

    /**
     * Starts that were cancelled after `flow_start` went out, as the times they
     * were cancelled. The engine assigns the flow id only in its first progress
     * event, so the cancelled flow can only be identified when that event
     * arrives: the first unknown flow id after such a cancel (events are
     * ordered per session) is cancelled server-side and its events are ignored.
     * Entries expire so a start the engine never acted on cannot swallow a
     * later, legitimate flow.
     */
    private val abandonedStarts = java.util.concurrent.CopyOnWriteArrayList<AbandonedStart>()

    /**
     * A start cancelled after `flow_start` went out, scoped to the connection
     * ([WalletEngineSession.connectionGeneration]) of the session it was sent on
     * (generations restart with each session, so the session is part of the key): only that
     * connection's first unknown flow can be its reply, so whatever arrives on
     * a later connection (a retry's, a presentation's) is never mistaken for it,
     * and a buffered stale reply is still recognised after the reconnect.
     */
    private data class AbandonedStart(
        val time: Long,
        val session: WalletEngineSession,
        val generation: Int,
    )
    /** The zkp_req signing of a flow that waits on the user (consent), so a cancelled or ended flow can stop it. */
    private class ZkSignJob(val job: kotlinx.coroutines.Job, val messageId: String?, val connection: Int)
    private val zkSignJobsByFlow = java.util.concurrent.ConcurrentHashMap<String, ZkSignJob>()
    private val zkSigningMutex = kotlinx.coroutines.sync.Mutex()

    /** Ends every pending zkp_req signing without refusing (the engine session is gone): used when the session ends. */
    private fun stopAllZkSigning() {
        val all = zkSignJobsByFlow.values.toList()
        zkSignJobsByFlow.clear()
        all.forEach { it.job.cancel() }
    }

    /**
     * Ends a flow's pending zkp_req signing: nothing is proved or sent for it afterwards, and (when [refuse]) the sign request it
     * was answering is refused, which ends the engine's signing wait instead of leaving it to its timeout.
     */
    private fun stopZkSigning(flowId: String, refuse: Boolean) {
        val pending = zkSignJobsByFlow.remove(flowId) ?: return
        if (!pending.job.isActive) return
        pending.job.cancel()
        if (refuse) {
            try {
                engineSession?.sendSignRefusal(flowId, pending.messageId, "cancelled")
            } catch (e: Exception) {
                Timber.w("Failed to send the sign refusal for a cancelled flow (${e.javaClass.simpleName})")
            }
        }
    }

    private val abandonedFlowIds: MutableSet<String> =
        java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap())

    /**
     * Whether an engine event belongs to a flow the user already cancelled
     * (see [abandonedStarts]); when it is the first event of such a flow,
     * cancels it on the engine and remembers its id.
     */
    private fun isAbandonedFlowEvent(engine: WalletEngineSession, flowId: String?, generation: Int): Boolean {
        val now = System.currentTimeMillis()
        abandonedStarts.removeAll { now - it.time > ABANDONED_START_TTL_MS }
        if (flowId == null) {
            // An error that names no flow can still be the cancelled start's reply:
            // its session and connection generation say so. There is no flow to
            // cancel and nothing to remember; the marker is simply used up.
            val marker = abandonedStarts.firstOrNull { it.session === engine && it.generation == generation }
                ?: return false
            abandonedStarts.remove(marker)
            return true
        }
        if (flowId in abandonedFlowIds) return true
        val current = _state.value
        val known = (current as? WalletState.FlowActive)?.takeIf { !it.isPending }?.flowId == flowId ||
            flowId in terminatedFlowIds
        if (known) return false
        val marker = abandonedStarts.firstOrNull { it.session === engine && it.generation == generation }
            ?: return false
        abandonedStarts.remove(marker)
        abandonedFlowIds.add(flowId)
        terminatedFlowIds.add(flowId)
        try {
            marker.session.cancelFlow(flowId)
        } catch (e: Exception) {
            Timber.w(e, "Failed to cancel abandoned flow $flowId")
        }
        return true
    }

    /**
     * Publish the synchronous pre-engine state of an issuance start: the first
     * thing a start call does, before any network work, so a host can show the
     * flow screen at once instead of leaving the user looking at whatever was
     * behind it for however long the engine connect, entitlement check and
     * metadata fetches take (several seconds on a mobile network, with no
     * engine progress event possible until all of that is done).
     *
     * Only from [WalletState.Ready]: from any other state the start proceeds as
     * before without a visible flow state. Returns this attempt's epoch.
     */
    private fun beginIssuanceStart(): Int {
        val epoch = issuanceStartEpoch.incrementAndGet()
        issuanceStartSent = false
        val current = _state.value
        if (current is WalletState.Ready) {
            _state.value = WalletState.FlowActive(
                userId = current.userId,
                displayName = current.displayName,
                flowId = WalletState.FlowActive.PENDING_FLOW_ID,
                flowType = WalletState.FlowActive.FLOW_TYPE_ISSUANCE,
                status = WalletState.FlowActive.STEP_INITIALIZING,
                credentials = current.credentials,
            )
        }
        return epoch
    }

    /**
     * Advance the pre-engine step, and stop a start that was cancelled while
     * it was suspended. [cancelCurrentFlow] has already reset the wallet, so a
     * cancelled start only has to unwind - it must not touch state again, which
     * by now may belong to a newer attempt.
     */
    private fun advanceIssuanceStart(epoch: Int, step: String) {
        if (issuanceStartEpoch.get() != epoch) {
            throw kotlinx.coroutines.CancellationException("Issuance start cancelled")
        }
        val current = _state.value
        if (current is WalletState.FlowActive && current.isPending && current.status != step) {
            _state.value = current.copy(status = step)
            // A synchronous collector of the state may have cancelled while it
            // was published; stop before the caller goes on to send anything.
            if (issuanceStartEpoch.get() != epoch) {
                throw kotlinx.coroutines.CancellationException("Issuance start cancelled")
            }
        }
    }

    /**
     * Failure path of a start: a current attempt restores [WalletState.Ready]
     * and rethrows [e]; an attempt that was cancelled meanwhile unwinds
     * silently with a [kotlinx.coroutines.CancellationException], so a late
     * network failure cannot surface as an error over the user's cancel or a
     * newer attempt. The cancelled attempt leaves state alone - the cancel
     * already reset it and it may now belong to a newer attempt.
     */
    private fun throwUnlessStale(epoch: Int, e: Exception): Nothing {
        if (issuanceStartEpoch.get() != epoch) {
            throw kotlinx.coroutines.CancellationException("Issuance start cancelled").apply { initCause(e) }
        }
        failIssuanceStart(epoch)
        throw e
    }

    /**
     * A start that failed before any flow could complete: clear THIS
     * attempt's state so the host is not left on a spinner that nothing
     * will ever clear. The exception itself is the error; this only
     * restores [WalletState.Ready].
     *
     * The state may no longer be the pending placeholder: the engine's
     * own progress events (parsing_offer, the trust report) can arrive
     * before the start's error and adopt the real flow id, so
     * [WalletState.FlowActive.isPending] is false by the time the failure
     * lands (found on the realeyes demo: an issuance error mid-flow left
     * the wallet on the flow screen forever - the guard skipped the reset
     * exactly because progress had moved the state forward). The id this
     * attempt chose ([wmpIssuanceStartFlowId], recorded before the start)
     * identifies the dead attempt either way; a flow state that is
     * neither the placeholder nor this attempt's id belongs to something
     * else (a running presentation) and is left alone.
     */
    private fun failIssuanceStart(epoch: Int) {
        issuanceInFlight = false
        pendingRenewalSourceBatchId = null
        activeOffer = null
        activeVctm = null
        activeZkIssuanceInput = null
        val current = _state.value
        if (current is WalletState.FlowActive &&
            (current.isPending || current.flowId == wmpIssuanceStartFlowId)
        ) {
            _state.value = readyState(current.userId, current.displayName, current.credentials)
        }
        wmpIssuanceStartFlowId = null
    }

    /**
     * Key IDs generated for the current batch's Key Attestation proof, in the
     * SAME order they were submitted as `attested_keys` - an OID4VCI issuer
     * mints credential N in the response bound to `attested_keys[N]`'s public
     * key (per the batch-issuance convention this attestation flow already
     * follows, see [requestBackendKeyAttestation]'s doc comment), so
     * `StoredCredential.kid` for the credential at [StoredCredential.instanceId]
     * `i` must be `activeAttestedKeyIds[i]` - without this, every signing
     * operation had no way to know which of the N generated keys a given
     * batch credential was actually bound to, and silently used an arbitrary
     * one (see [WscdKeystoreAdapter.selectSigningKey]'s doc comment).
     */
    private var activeAttestedKeyIds: List<String>? = null

    /**
     * Clear the ambient issuance-in-progress guard fields, unconditionally.
     *
     * Every terminal path for an issuance attempt must call this - a
     * flow_complete/flow_error from the engine, a client-side termination
     * (e.g. [reportSignFailure]), a synchronous start failure, or the user
     * cancelling before the engine ever assigned a flow ID at all (see
     * [cancelCurrentFlow]'s doc comment for why that last case is real and
     * not just defensive: without it, cancelling a slow/unresponsive
     * issuer - before any [WalletState.FlowActive] state is ever reached -
     * left [issuanceInFlight] stuck `true` forever, since nothing else was
     * left running to clear it, permanently blocking every future issuance
     * attempt until the app process was killed).
     *
     * Also clears [pendingRenewalSourceBatchId]: a renewal attempt (silent
     * or the full-reissuance fallback) that fails or is cancelled before its
     * own flow_complete arrives must not leave this set - otherwise the
     * NEXT, unrelated successful issuance's flow_complete would find it
     * still set and incorrectly delete that stale batch's credentials.
     */
    private fun resetIssuanceGuards() {
        issuanceEpoch++
        activeOffer = null
        activeVctm = null
        activeVctmDocument = null
        activeMddlSchema = null
        activeAttestedKeyIds = null
        issuanceInFlight = false
        pendingRenewalSourceBatchId = null
        // The holder's contribution belongs to the flow that carried it. A
        // later issuance that supplies none must not silently inherit this
        // one's claims and commit to them.
        activeZkIssuanceInput = null
        // (The response key and opened response are per FLOW and dropped by flow id where a flow ends: this global reset also runs
        // for a presentation, which must not take an unrelated in-flight issuance's key with it.)
    }

    /**
     * Extract the last credential ID from the auth provider, regardless of type.
     */
    private fun extractLastCredentialId(): ByteArray? = when (authProvider) {
        is LocalAuthProvider -> authProvider.lastCredentialId
        is CredentialManagerAuthProvider -> authProvider.lastCredentialId
        else -> null
    }

    /**
     * Roll back a locally-stored credential after a failed registration.
     * Prevents orphaned passkeys from appearing in the "Welcome back" picker.
     *
     * @param credentialId when given, forgets exactly this credential
     *   ([LocalAuthProvider.forgetCredential]) rather than whatever the
     *   provider's mutable "last registration" currently points at - that
     *   shared state can be overwritten by any OTHER register/authenticate
     *   call on the same provider (e.g. a second account logging in while
     *   this one's addPasskey is still in flight), so "last" may no longer
     *   be the credential this call is trying to undo. [addPasskey] always
     *   passes its own captured id; callers with no such race to worry about
     *   (e.g. [register]'s own failure path) can omit it.
     */
    private fun rollbackLocalCredential(credentialId: ByteArray? = null) {
        if (authProvider is LocalAuthProvider) {
            if (credentialId != null) {
                authProvider.forgetCredential(credentialId)
            } else {
                authProvider.rollbackLastRegistration()
            }
        }
    }

    /**
     * Extract the last PRF output from the auth provider, regardless of type.
     */
    private fun extractLastPrfOutput(): PrfOutput? = when (authProvider) {
        is LocalAuthProvider -> authProvider.lastPrfOutput
        is CredentialManagerAuthProvider -> authProvider.lastPrfOutput
        else -> null
    }

    private fun setupApiClient(session: AuthSession) {
        Timber.d("setupApiClient: legacy authenticated session established")
        apiClient = BackendApiClient(config.backendUrl, config.tenantId, httpClient = httpClient).apply {
            setAppToken(session.appToken)
            // Restore the private-data ETag this account last persisted (see
            // [persistPrivateDataEtag]) - a brand-new client otherwise starts
            // with none, even across a mere process restart where the cached
            // container is still current. sessionStore is already scoped to
            // the right account by every caller of this method.
            restorePrivateDataEtag(sessionStore.privateDataETag)
        }
    }

    private fun setupApiClientWithTokens() {
        Timber.d("setupApiClient: using AuthTokens for automatic token management")
        apiClient = BackendApiClient(config.backendUrl, config.tenantId, httpClient = httpClient).apply {
            setAuthTokens(authTokens)
            restorePrivateDataEtag(sessionStore.privateDataETag)
        }
    }

    /**
     * Persists the API client's current [BackendApiClient.privateDataEtag]
     * alongside the cached container ([SessionStore.privateDataJwe]), so
     * [setupApiClient]/[setupApiClientWithTokens] can restore it into a fresh
     * client after a process restart instead of leaving it null (see
     * [BackendApiClient.restorePrivateDataEtag]). Call after any successful
     * fetch or write of private data.
     */
    private fun persistPrivateDataEtag() {
        sessionStore.privateDataETag = apiClient?.privateDataEtag
    }

    /**
     * Fetch this account's encrypted private-data container from the
     * backend. An empty result means the backend explicitly reported no
     * `privateData` field - a genuinely new account with nothing stored yet
     * - and callers (see [finishLogin]) treat that as license to initialize
     * a brand-new, empty keystore.
     *
     * A transient failure (network blip, backend 5xx) must NOT be folded
     * into that same empty-result case: a returning user hitting a
     * momentary outage would otherwise look identical to a new user, get
     * unlocked against a freshly-generated empty container, and then have
     * that empty container synced BACK to the backend on the very next
     * mutation - silently overwriting their real data with nothing.
     * Confirmed as a real gap via code review, not yet an observed
     * incident. Network/API errors are re-thrown instead so login fails
     * loudly and the user can retry once the backend is reachable again.
     *
     * @param expectedGeneration when given, the fetched container and ETag
     *   are written into [sessionStore] only if [sessionGeneration] still
     *   equals it once the (suspending, network-bound) fetch returns. A
     *   caller that started this fetch for one session must not let a
     *   logout/login racing the response land that session's container in
     *   the DIFFERENT session now scoped there - see [addPasskey]'s unknown-
     *   ETag branch, the first caller that needed this. Null (the default)
     *   preserves the original unconditional-write behaviour for callers
     *   that run before any session is scoped yet (login/recovery).
     */
    private suspend fun fetchPrivateData(expectedGeneration: Int? = null): ByteArray {
        val client = apiClient ?: throw WalletException("Not authenticated")
        try {
            val response = client.getPrivateData()
            val pdElement = response["privateData"]
            if (pdElement != null) {
                // Backend returns {"privateData": {"$b64u": "base64url-encoded-container"}}
                val containerBytes = when (pdElement) {
                    is kotlinx.serialization.json.JsonObject -> {
                        val b64u = pdElement["\$b64u"]?.jsonPrimitive?.content
                        if (b64u != null) {
                            b64UrlDecode(b64u)
                        } else {
                            // Container is inline JSON
                            pdElement.toString().toByteArray(Charsets.UTF_8)
                        }
                    }
                    is kotlinx.serialization.json.JsonPrimitive -> {
                        // Plain string (legacy or direct JWE)
                        pdElement.content.toByteArray(Charsets.UTF_8)
                    }
                    else -> ByteArray(0)
                }
                if (containerBytes.isNotEmpty() &&
                    (expectedGeneration == null || sessionGeneration == expectedGeneration)
                ) {
                    sessionStore.privateDataJwe = String(containerBytes, Charsets.UTF_8)
                    persistPrivateDataEtag()
                }
                return containerBytes
            }
            return ByteArray(0)
        } catch (e: NetworkException) {
            throw WalletException("Could not fetch private data (network): ${e.message}", e)
        } catch (e: BackendApiException) {
            throw WalletException("Could not fetch private data (HTTP ${e.code}): ${e.message}", e)
        }
    }

    /**
     * POSTs the cached container to the backend. Caller MUST already hold
     * [privateDataWriteMutex] - this does not acquire it itself, so it
     * composes with other locked steps (an export, a local write) as one
     * atomic operation instead of each separately racing the others. See
     * [syncPrivateDataToBackend] (the locking entry point for a standalone
     * sync), [persistAndSyncKeystore] and [addPasskey].
     */
    private suspend fun syncPrivateDataToBackendLocked() {
        val client = apiClient ?: return
        val containerJson = sessionStore.privateDataJwe ?: return
        try {
            // Send the full container JSON as the POST body,
            // matching the wallet-frontend's format.
            val body = Json.parseToJsonElement(containerJson).jsonObject
            client.updatePrivateData(body)
            persistPrivateDataEtag()
            Timber.d("Private data synced to backend")
        } catch (e: Exception) {
            Timber.e(e, "Failed to sync private data to backend")
            eventListener?.onFlowError("sync", "Private data sync failed: ${e.message}")
        }
    }

    /** Locking entry point for a standalone sync; see [syncPrivateDataToBackendLocked]. */
    private suspend fun syncPrivateDataToBackend() = privateDataWriteMutex.withLock { syncPrivateDataToBackendLocked() }

    /**
     * Persist the current keystore state to local storage and sync to backend.
     *
     * Called after any credential mutation to minimise the data-loss window.
     *
     * The export, the local cache write and the backend sync run as one
     * [privateDataWriteMutex]-held operation: exporting first and acquiring
     * the lock only for the sync (as an earlier version of this did) leaves
     * a window where a concurrent writer's export could be based on a
     * snapshot from before this one's local write, and whichever POST lands
     * last would silently win regardless of which export was newer.
     */
    private suspend fun persistAndSyncKeystore() {
        if (!keystore.isUnlocked) return
        try {
            privateDataWriteMutex.withLock {
                val container = keystore.exportEncryptedContainer()
                sessionStore.privateDataJwe = String(container, Charsets.UTF_8)
                syncPrivateDataToBackendLocked()
            }
        } catch (e: UnsupportedSchemaVersionException) {
            // The container was written by a client with a newer (or an unmigrated older)
            // schema. Nothing was stored locally and nothing was uploaded, so the backend's
            // copy is intact; changes made in this session are not persisted until the SDK
            // is updated. Reported as its own error, not as a generic sync failure.
            Timber.w(e, "Private data not persisted: unsupported schema version")
            eventListener?.onFlowError(
                "sync",
                "Private data not saved, it uses a version this app does not support: ${e.message}",
            )
        } catch (e: Exception) {
            // Unlike syncPrivateDataToBackend's own catch, this previously
            // only logged - a credential saved just before this failed would
            // silently never reach local storage or the backend, vanishing
            // on the next app restart/lock with no signal anywhere that it
            // happened.
            Timber.e(e, "Failed to persist keystore")
            eventListener?.onFlowError("sync", "Failed to persist keystore: ${e.message}")
        }
    }

    /**
     * Connect the engine using a backend token from the AS (new AS) or the
     * authenticated app token (legacy AS). The anonymous token is scoped to
     * `tac="rl"` for registry-style reads only - the engine session needs
     * `insert` for OID4VCI issuance, so it must use the fully-scoped backend
     * token, not the anonymous one (go-wallet-backend#264 made the missing
     * `insert` scope a hard server-side rejection for `oid4vci` flow_start,
     * not just a documentation note).
     */
    /**
     * What a registration or a login does once it has a token: connect the engine, THEN end the previous session generation. The
     * callbacks of the connections made here must therefore never be bound to [sessionGeneration] (it changes right after): the
     * WMP profile is bound to [consentEpoch] instead.
     */
    private suspend fun connectEngineForNewSession() {
        connectEngineWithToken()
        bumpSessionGeneration()
    }

    private suspend fun connectEngineWithToken() {
        val token = legacyAppToken ?: authTokens.ensureBackendToken().raw
        if (config.useWmpProtocol) {
            connectViaWmp(token)
        } else {
            connectEngine(token)
        }
    }

    // ── WMP Protocol Path ─────────────────────────────────────────────

    private var wmpPeer: org.siros.sdk.transport.wmp.WmpPeer? = null

    /**
     * The main endpoint's URLs (issue #77's endpoint surface): captured at
     * the connect site (the legacy WS URL, or the provider's send/sse URLs,
     * or "local") so [connectedWmpEndpoints] can report them — the peer
     * itself carries only the session state.
     */
    private var wmpMainUrls: Pair<String, String?>? = null

    /**
     * The join peers (issue #77, an invite's OWN backend): one per backend a
     * scanned invitation named — the nonce exists THERE, not on the wallet's
     * configured engine. Keyed by the invitation's provider URL; closed on
     * logout with the main peer.
     */
    private val joinPeers =
        java.util.concurrent.ConcurrentHashMap<String, org.siros.sdk.transport.wmp.WmpPeer>()

    /** The join peers' URLs, keyed the same as [joinPeers] ([connectedWmpEndpoints] reports them). */
    private val joinPeerUrls =
        java.util.concurrent.ConcurrentHashMap<String, Pair<String, String>>()

    /**
     * The joined GROUPS (issue #77): each invited backend's provider URL →
     * the GROUP session id its invitation named (the inviter's session —
     * [WmpGroupMessage.from]'s counterpart: the wallet's messages to the
     * group name it as `to`). Captured at the consume ([consumeInvitation]
     * reads it off the invitation's `session_id`) and cleared with the
     * peers on teardown.
     */
    private val joinGroups =
        java.util.concurrent.ConcurrentHashMap<String, String>()

    /**
     * The joined groups' display NAMES (issue #77): each invited backend's
     * provider URL → the group's label (the invitation's `label` — the
     * backend-signed group name, wmp-mcp's `group_name`). The group-centric
     * UI renders it ([WmpEndpointInfo.groupName]); empty/absent on the
     * invitation falls back to a Signal-style two-word mint
     * ([mintGroupDisplayName] — readable without trusting a provider
     * string), never raw ids on the card.
     */
    private val joinGroupNames =
        java.util.concurrent.ConcurrentHashMap<String, String>()

    /**
     * The connected WMP backends (issue #77's endpoint surface): the wallet's
     * configured engine plus every backend a scanned invitation named — the
     * sample apps render the list, the SDK owns the tracking. A join backend
     * whose connect is still running reports `state = connecting`.
     */
    fun connectedWmpEndpoints(): List<WmpEndpointInfo> {
        val out = mutableListOf<WmpEndpointInfo>()
        wmpPeer?.let { peer ->
            out.add(
                WmpEndpointInfo(
                    origin = WmpEndpointInfo.ORIGIN_ENGINE,
                    providerUrl = null,
                    sendUrl = wmpMainUrls?.first ?: "unknown",
                    sseUrl = wmpMainUrls?.second,
                    state = peer.state.value.name.lowercase(),
                    sessionId = peer.currentSessionId,
                    caps = peer.currentCapabilities?.keys?.toList() ?: emptyList(),
                ),
            )
        }
        for ((provider, peer) in joinPeers) {
            val urls = joinPeerUrls[provider]
            out.add(
                WmpEndpointInfo(
                    origin = WmpEndpointInfo.ORIGIN_INVITATION,
                    providerUrl = provider,
                    sendUrl = urls?.first ?: "unknown",
                    sseUrl = urls?.second,
                    state = peer.state.value.name.lowercase(),
                    sessionId = peer.currentSessionId,
                    groupId = joinGroups[provider],
                    groupName = joinGroupNames[provider],
                    caps = peer.currentCapabilities?.keys?.toList() ?: emptyList(),
                ),
            )
        }
        return out
    }

    // ── Issue #77: the message read surface (the group inbox) ──────────

    /**
     * The poll mutex: one `wmp.message.poll` round at a time. The reply path
     * (`replyToGroup` → `refreshWmpMessages`) and the live ping path
     * (`groupMessageEvents` → the collector) both poll — concurrent polls
     * both read the SAME cursor, both answer the same new messages, and the
     * app's inbox doubled every reply (found on-device: one "test" typed,
     * two "test" echoed). Serialized, the second caller re-reads the cursor
     * the first advanced and answers only what is newer.
     */
    private val wmpPollMutex = Mutex()

    /** Every WMP peer this wallet holds right now: the main engine plus every invited backend. */
    private fun allWmpPeers(): List<Pair<String, org.siros.sdk.transport.wmp.WmpPeer>> {
        val out = mutableListOf<Pair<String, org.siros.sdk.transport.wmp.WmpPeer>>()
        wmpPeer?.let { out.add(WmpEndpointInfo.ORIGIN_ENGINE to it) }
        for ((provider, peer) in joinPeers) out.add(provider to peer)
        return out
    }

    /** Snapshot of a joined backend for persistence after an app restart. */
    fun wmpJoinRecord(provider: String): WmpJoinRecord? {
        val peer = joinPeers[provider] ?: return null
        val urls = joinPeerUrls[provider] ?: return null
        val sessionId = peer.currentSessionId ?: return null
        val token = peer.currentResumptionToken ?: return null
        val asClient = joinAsClients[provider]
        return WmpJoinRecord(
            providerUrl = provider,
            sendUrl = urls.first,
            sseUrl = urls.second,
            sessionId = sessionId,
            resumptionToken = token,
            groupId = joinGroups[provider],
            groupName = joinGroupNames[provider],
            asClientId = asClient?.first,
            asClientSecret = asClient?.second,
        )
    }

    /** Restore a persisted group after an app restart (resumption token, no nonce reuse). */
    suspend fun resumeWmpJoin(record: WmpJoinRecord): Boolean {
        // HTTPS sessions belong to the authenticated principal, not to the
        // bearer string. Reuse the join's registered client so its renewed
        // token still names that principal; a fresh DCR registration is a
        // DIFFERENT principal and gets the spec's indistinguishable -31000.
        val asClient = record.asClientId?.takeIf { it.isNotBlank() }?.let { id ->
            record.asClientSecret?.takeIf { it.isNotBlank() }?.let { secret -> id to secret }
        }
        if (asClient != null) joinAsClients[record.providerUrl] = asClient

        // Records from before client persistence have no principal to reuse.
        // Let the deployment front supply the invitation-join principal (the
        // wmp-mcp public wallet door's behavior) instead of inventing a fresh
        // DCR principal that cannot own the old session.
        var useJoinBearer = asClient != null
        val transport = org.siros.sdk.transport.wmp.WmpHttpSseTransport(
            sendUrl = record.sendUrl,
            sseUrl = record.sseUrl,
            tokenProvider = {
                if (useJoinBearer) joinBearerFor(record.providerUrl) else null
            },
        )
        val peer = createWmpPeerFromTransport(transport, org.siros.sdk.transport.wmp.WmpSessionConfig())
        return try {
            try {
                peer.resume(record.sessionId, record.resumptionToken)
            } catch (e: Exception) {
                // An invitation front may have substituted its own anonymous
                // principal on the nonce-bearing create. That substitution is
                // invisible to the SDK, so the stored DCR principal is refused
                // on resume even though it was presented on the join. The same
                // hole appears when the front's AS registry was wiped (a
                // redeploy): the stored client's mint fails, the bearer falls
                // back to the wallet's OWN token, and a strict engine refuses
                // the foreign issuer (-31002 "Not authorized") just as it
                // refuses an unknown principal (-31000 "Session not found" —
                // wmp-transport §4.3.1 makes the two indistinguishable
                // server-side, but a foreign-issuer refusal names itself).
                // Retry once without Authorization; the front then supplies
                // the SAME anonymous principal its proxy used at the join.
                // The resumption token remains mandatory either way.
                val refusal = e.message?.let {
                    it.contains("Session not found") || it.contains("Not authorized")
                } == true
                if (!useJoinBearer || !refusal) throw e
                Timber.i("WMP group resume retrying with the invitation principal for ${record.providerUrl}")
                useJoinBearer = false
                joinAsClients.remove(record.providerUrl)
                joinAsTokens.remove(record.providerUrl)
                peer.resume(record.sessionId, record.resumptionToken)
            }
            joinPeers[record.providerUrl] = peer
            joinPeerUrls[record.providerUrl] = record.sendUrl to record.sseUrl
            record.groupId?.let { joinGroups[record.providerUrl] = it }
            record.groupName?.let { joinGroupNames[record.providerUrl] = it }
            true
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            Timber.w(e, "WMP group resume failed for ${record.providerUrl}")
            false
        }
    }

    /**
     * Leave one invited backend's group — the reverse of the join: closes
     * that join peer's session (`wmp.session.close` — the backend releases
     * the session and its mailbox) and forgets the backend's join state.
     * The wallet's other joined backends and its engine session are
     * untouched. The invitation nonce is single-use and never replayable:
     * rejoining needs a fresh invite. The app removes its persisted record
     * so the next startup does not try to resume a closed session.
     *
     * Local state is dropped even when the close POST fails (the backend
     * sweeps the session at its TTL regardless); the failure is logged.
     */
    suspend fun leaveWmpJoin(provider: String) {
        val peer = joinPeers.remove(provider) ?: return
        joinPeerUrls.remove(provider)
        joinGroups.remove(provider)
        joinGroupNames.remove(provider)
        joinAsClients.remove(provider)
        joinAsTokens.remove(provider)
        try {
            peer.close("left_group")
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            Timber.w(e, "WMP group close failed for $provider - the local state is dropped regardless")
        }
    }

    /**
     * Pull the recent group messages (issue #77): one `wmp.message.poll`
     * per connected session — the engine's mailbox fan-out (`to` naming a
     * group expands to every member's box, handler.rs) lands them there;
     * the poll is the read. Each backend poll is independent (one
     * refusing does not fail the rest).
     *
     * The cursor: per backend:session, the last `wmp_message_id` a poll
     * answered — the next poll takes `since` from it (the engine answers
     * the entries AFTER that id). Serialized by [wmpPollMutex] so the
     * concurrent callers (the reply's refresh, the live ping's collector)
     * never both answer the same messages.
     */
    suspend fun pollGroupMessages(limit: Int = 50): List<WmpGroupMessage> =
        wmpPollMutex.withLock {
            val out = mutableListOf<WmpGroupMessage>()
        for ((backend, peer) in allWmpPeers()) {
            val sessionId = peer.currentSessionId ?: continue
            if (peer.state.value != org.siros.sdk.transport.wmp.WmpSessionState.ACTIVE) {
                Timber.d("WMP poll skipped $backend: state=${peer.state.value}")
                continue
            }
            try {
                val response = peer.call(
                    org.siros.sdk.transport.wmp.WmpMethods.MESSAGE_POLL,
                    kotlinx.serialization.json.buildJsonObject {
                        put("wmp", kotlinx.serialization.json.buildJsonObject {
                            put("version", kotlinx.serialization.json.JsonPrimitive("0.1"))
                            put("session_id", kotlinx.serialization.json.JsonPrimitive(sessionId))
                        })
                        put("since", kotlinx.serialization.json.JsonPrimitive(wmpMessageStore.cursor(backend, sessionId) ?: ""))
                        put("limit", kotlinx.serialization.json.JsonPrimitive(limit))
                    },
                )
                if (response.error != null) {
                    Timber.w("WMP poll $backend failed: ${response.error}")
                    continue
                }
                val result = response.result as? kotlinx.serialization.json.JsonObject ?: continue
                val messages = result["messages"] as? kotlinx.serialization.json.JsonArray ?: continue
                var last: String? = null
                for (element in messages) {
                    val envelope = element as? kotlinx.serialization.json.JsonObject ?: continue
                    val params = envelope["params"] as? kotlinx.serialization.json.JsonObject ?: continue
                    // The envelope the members receive carries the SENDER's
                    // params (the `to` the sender named — the group — never
                    // the engine's expansion): `from` is the sender's
                    // `wmp.session_id`, the text `body.text`.
                    val from = (
                        (params["wmp"] as? kotlinx.serialization.json.JsonObject)
                            ?.get("session_id") as? kotlinx.serialization.json.JsonPrimitive
                        )?.content
                    val text = (
                        (params["body"] as? kotlinx.serialization.json.JsonObject)
                            ?.get("text") as? kotlinx.serialization.json.JsonPrimitive
                        )?.content ?: continue
                    val id = (envelope["wmp_message_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
                    // The SELF-ECHO (found live in the Madrid loop): the
                    // engine's group fan-out expands `to: [group]` to every
                    // member INCLUDING the sender's own session, so the
                    // wallet's own send loops back as an "inbound" poll
                    // answer — the trace already recorded it at the send
                    // (outbound, [WmpGroupMessage.outbound]). The echo's
                    // envelope carries the SENDER's session id (the original
                    // params ride verbatim): from == this session = ours.
                    if (from == sessionId) {
                        if (id != null) last = id
                        continue
                    }
                    val message = WmpGroupMessage(
                        backend = backend,
                        sessionId = sessionId,
                        from = from,
                        text = text,
                        messageId = id,
                    )
                    // Every answered message appends (idempotent by the id
                    // when present) — the store IS the inbox.
                    wmpMessageStore.append(message)
                    out.add(message)
                    if (id != null) last = id
                }
                if (last != null) wmpMessageStore.setCursor(backend, sessionId, last)
            } catch (e: Exception) {
                // One backend's poll failing (a mid-recreate race, a network
                // blip) must not fail the rest — the next poll retries.
                android.util.Log.w("SirosWallet", "the group message poll on $backend failed: ${e.message}")
            }
        }
        out
    }

    /**
     * The wallet's group inbox (issue #77): the messages every session
     * holds, from the STORE (the app-supplied [WmpMessageStore] — its
     * persistence, its retention). The apps render this snapshot;
     * [pollGroupMessages] keeps it fresh.
     */
    fun wmpGroupInbox(limit: Int = 50): List<WmpGroupMessage> =
        allWmpPeers().flatMap { (backend, peer) ->
            val sessionId = peer.currentSessionId ?: return@flatMap emptyList<WmpGroupMessage>()
            wmpMessageStore.load(backend, sessionId, limit)
        }

    /**
     * The live group messages (issue #77): every connected session's
     * `wmp.message.deliver` ping → its mailbox poll → the typed messages.
     * The SSE ping carries no body — the poll ([pollGroupMessages]'s
     * cursor path) is the read.
     *
     * The peers are snapshotted when the flow is collected — a backend
     * joined AFTER the collection starts does not stream into it
     * (re-collect to pick it up; [pollGroupMessages] always sees every
     * current peer).
     */
    fun groupMessageEvents(): kotlinx.coroutines.flow.Flow<WmpGroupMessage> =
        kotlinx.coroutines.flow.channelFlow {
            for ((_, peer) in allWmpPeers()) {
                launch {
                    peer.messageDeliveries().collect {
                        // The ping fired: pull whatever landed since the last
                        // poll on THIS session (the cursor is per backend:session).
                        val messages = pollGroupMessages()
                        for (m in messages) send(m)
                    }
                }
            }
        }

    /**
     * The wallet's current WMP session id (issue #77): its OWN session — the
     * group a `join` invitation names (`createInvitation(purpose = "join",
     * sessionId = ...)`). Null when no session is live.
     */
    val currentWmpSessionId: String?
        get() = wmpPeer?.currentSessionId

    /**
     * The WMP transport's app token (issue #77): the same bearer the
     * session create carried — the invitation endpoint authenticates with
     * it. Set at [connectViaWmp]; null before the first connect or after
     * a teardown.
     */
    @Volatile
    private var wmpAppToken: String? = null

    /**
     * The invitation create's client (issue #77): a dedicated OkHttpClient
     * with a hard `callTimeout` — [INVITE_CREATE_TIMEOUT_MILLIS]'s coroutine
     * timeout cancels the call, but a cancelled coroutine whose socket lingers
     * (a slow-dripping answer past the timeout's uncancel) still parks an
     * OkHttp dispatcher thread until the call timeout kills the socket.
     * Never `OkHttpClient()` bare: a new client per call means a new
     * connection pool and a new thread pool per create.
     */
    private val inviteHttpClient: okhttp3.OkHttpClient by lazy {
        okhttp3.OkHttpClient.Builder()
            .callTimeout(INVITE_CREATE_TIMEOUT_MILLIS, java.util.concurrent.TimeUnit.MILLISECONDS)
            .build()
    }

    /**
     * The connection generation of the CURRENT WMP peer - connectViaWmp's own epoch
     * for it, the exact counterpart of a legacy engine session's
     * `connectionGeneration` (the presentation-link ledger keys on it). A peer
     * replacement bumps it; the ledger's entries of the replaced peer release.
     */
    @Volatile
    private var wmpConnectionGeneration: Int = 0

    /** Test seam: runs after a sign request has passed its liveness checks and before it is dispatched (to pause it there). */
    internal var signDispatchHook: (() -> Unit)? = null

    /**
     * Test seam: runs in `onMatchRequest` between `requireLive()` passing and the `ConsentTicket` being built from
     * `lifetime` - the one window go-wallet-backend#502 follow-up, issue #345's finding #1 is about (a true multi-thread
     * race between a volatile read and the next one is not reliably reproducible by timing alone; the same reasoning as
     * `Fido2EnrolmentSession.testHookBeforeInstall`). Null in production.
     */
    internal var wmpMatchTicketIssueHook: (() -> Unit)? = null

    /**
     * Test seam: runs in the legacy transport's `flowComplete()`/`flowErrors()` collectors, right before their
     * conditional `clearFlowMatchStateIfLive` call, to land a replacement/reconnect exactly there - a true race between
     * an already-dequeued message (past its own `collect {}` entry, with no further suspension before this call) and a
     * concurrent `connectEngine` call is not reliably reproducible by timing alone (same reasoning as
     * `wmpMatchTicketIssueHook`). Null in production.
     */
    internal var legacyCollectorClearHook: (() -> Unit)? = null

    /**
     * Test seam: runs in the legacy transport's `matchRequests()` collector, right before its [issueConsentTicket]-style
     * ticket is built from `engineEpoch`, to land a replacement/reconnect exactly in that window (the engine-side analog
     * of `wmpMatchTicketIssueHook` - same reasoning: a true race between message entry and ticket construction is not
     * reliably reproducible by timing alone). Null in production.
     */
    internal var engineMatchTicketIssueHook: (() -> Unit)? = null

    /** Test seam: replaces the display lookup of a resumed authorization's offer (the resolved offer, or null for a malformed advertisement, and its `record`). */
    internal var offerResolveHook: (suspend (String) -> Pair<CredentialOffer?, () -> Boolean>?)? = null

    /**
     * The wallet's answers to the LOCAL engine's asks - the same handlers the
     * remote engine reaches through the profile's typed-ask callbacks, carried
     * over the SDK's ask port (engine-switching.md: "the SDK's Host is the native
     * UI"). Built per [connectViaWmp] with THIS connection's own epoch: an ask
     * that arrives from an engine the wallet has since replaced is refused before
     * it allocates anything (the same liveness rule every WMP callback follows).
     */
    private inner class WalletEngineAskHandler(
        // THIS connection's own epoch, from connectViaWmp - never a separate consentEpoch read.
        private val lifetime: Int,
    ) : org.siros.sdk.transport.wmp.WmpEngineAskHandler {

        private fun requireLive() {
            if (isDestroyed || consentEpoch != lifetime) throw WalletException("This wallet session has ended")
        }

        override suspend fun requestSign(flowId: String, toSign: ByteArray, keyId: String?, algorithm: String): ByteArray {
            requireLive()
            return handleWmpProofSign(
                flowId,
                org.siros.sdk.transport.wmp.openid4x.EngineSignParams(
                    flowId = flowId,
                    toSign = toSign.map { it.toInt() and 0xff },
                    keyId = keyId,
                    algorithm = algorithm,
                ),
            )
        }

        override suspend fun requestSigningKey(flowId: String, keyId: String?): org.siros.sdk.transport.wmp.openid4x.EngineSigningKeyResult {
            requireLive()
            return handleWmpSigningKey(flowId, keyId)
        }

        override suspend fun requestMatch(flowId: String, params: kotlinx.serialization.json.JsonObject?): org.siros.sdk.transport.wmp.openid4x.MatchResult {
            requireLive()
            // The ticket this connection's OWN epoch issues - the same rule the
            // profile's onMatchRequest follows.
            return handleWmpMatchRequest(flowId, params, issueConsentTicket(flowId))
        }

        override suspend fun requestConsent(flowId: String, params: org.siros.sdk.transport.wmp.openid4x.EngineConsentParams): Boolean {
            requireLive()
            return handleWmpConsent(flowId, params)
        }

        override suspend fun requestTxCode(flowId: String): String {
            requireLive()
            return handleWmpTxCode(flowId)
        }

        override suspend fun openAuthorization(flowId: String, url: String) {
            requireLive()
            handleWmpAuthorizationAsk(flowId, url)
        }

        override suspend fun requestVp(flowId: String, params: org.siros.sdk.transport.wmp.openid4x.EngineVpParams): org.siros.sdk.transport.wmp.openid4x.EngineVpResult {
            requireLive()
            return handleWmpVpRequest(flowId, params, blindIssuance.epoch)
        }

        override suspend fun requestDpopProof(flowId: String, params: org.siros.sdk.transport.wmp.openid4x.EngineDpopProofParams): org.siros.sdk.transport.wmp.openid4x.EngineDpopProofResult {
            requireLive()
            return handleWmpDpopProof(flowId, params)
        }

        override suspend fun requestAttestation(flowId: String, params: org.siros.sdk.transport.wmp.openid4x.EngineAttestationParams): org.siros.sdk.transport.wmp.openid4x.EngineAttestationResult {
            requireLive()
            return handleWmpAttestation(flowId, params)
        }

        override fun onProgress(flowId: String, step: String, detail: String?) {
            if (isDestroyed || consentEpoch != lifetime) return
            // The local carrier has no SSE stream for the wallet's own UI: the
            // Host's progress relay feeds the same progress handling.
            scope.launch {
                try {
                    handleWmpProgress(flowId, step, detail?.let { kotlinx.serialization.json.buildJsonObject { put("message", kotlinx.serialization.json.JsonPrimitive(it)) } })
                } catch (e: kotlinx.coroutines.CancellationException) {
                    if (!currentCoroutineContext().isActive) throw e
                } catch (e: Exception) {
                    Timber.w(e, "Handling a local engine progress step failed")
                }
            }
        }
    }

    private suspend fun connectViaWmp(appToken: String) {
        // Issue #77: the invitation endpoint's bearer (createInvitation)
        // — the same token the transport's session create carries.
        wmpAppToken = appToken

        // Same leaked-connection hazard as connectEngine's engineSession -
        // tear down any prior live peer before replacing the reference (its callbacks end with it). Bumping the epoch
        // BEFORE closing the old peer (rather than after) leaves no window where a callback of the peer being replaced
        // could still see itself as current - see consentEpoch's and ConsentTicket's doc comments.
        // Cancels EVERY coroutine this wallet launched on behalf of the REPLACED peer's callbacks - see connectionScope's
        // doc comment - BEFORE anything else runs.
        connectionScope?.cancel()
        // THIS peer's own epoch, from clearPerFlowAuthorizationState's OWN return value (never a separate read
        // afterward - see its doc comment on why).
        val peerEpoch = clearPerFlowAuthorizationState()
        // THIS peer's own scope - see connectionScope's doc comment.
        val thisConnectionScope = CoroutineScope(scope.coroutineContext + SupervisorJob())
        connectionScope = thisConnectionScope
        wmpPeer?.close()
        blindIssuance.clear()

        // The engine base ladder, computed once for every mode: the
        // engineUrl override > the backend's well-known discovery > the
        // backend itself. The legacy branch connects to it; the HTTP_SSE
        // branch DERIVES the send/SSE endpoints from it when the fields
        // are left empty (an empty field means "derive", never a throw).
        val engineBaseUrl = (config.engineUrl
            ?: WalletConfig.discoverEngineUrl(config.backendUrl)
            ?: config.backendUrl).trimEnd('/')
        val providers = wmpConnectProviders(engineBaseUrl)
        if (providers.isEmpty()) {
            // The legacy Go engine's WebSocket - the historic path, unchanged,
            // and never part of the provider list (it is not a siros-wallet-core
            // engine; engineUrl > discovery > backendUrl).
            val wsUrl = engineBaseUrl.replace("http://", "ws://").replace("https://", "wss://") +
                "/api/v2/wallet?tenant_id=${config.tenantId}"
            val peer = createWmpPeer(wsUrl)
            wmpMainUrls = wsUrl to null
            connectWmpPeer(peer, appToken, peerEpoch, thisConnectionScope, legacy = true)
            Timber.i("Connected via WMP protocol (legacy Go engine)")
            return
        }
        connectFirstEngineProvider(providers, appToken, peerEpoch, thisConnectionScope)
    }

    /**
     * The prioritized engine providers ([WalletConfig.engineProviders]), or
     * the legacy single-mode mapping when none are configured. Each
     * provider is connected in order ([WalletConfig.engineConnectRetries]
     * attempts each) until one answers; a connected session is then PINNED
     * to that provider - failover never happens mid-flow.
     *
     * The transport kinds:
     *
     * - [WmpEngineProvider.RemoteHttpSse] (and HTTP_SSE legacy): the Rust
     *   engine's WMP HTTP+SSE binding - the configured send/sse URLs
     *   (siros-wallet-core engine-server; the reply rides the SSE stream).
     * - [WmpEngineProvider.Local]: the app's own transport factory
     *   (WmpUniFFITransport over its ports - the AAR's engine core
     *   in-process).
     *
     * Every kind carries the SAME WmpPeer/WmpSession/profile stack - only
     * the Transport under it changes, which is the point of the seam: the
     * flows, the asks and the profile dispatch are transport-independent.
     */
    private fun wmpConnectProviders(engineBaseUrl: String): List<WmpEngineProvider> {
        if (config.engineProviders.isNotEmpty()) {
            return config.engineProviders
        }
        return when (config.wmpEngineMode) {
            org.siros.sdk.wallet.WmpEngineMode.LEGACY_WS -> emptyList()
            org.siros.sdk.wallet.WmpEngineMode.HTTP_SSE -> {
                // The send/SSE URLs derive from the engine base when left
                // empty (the ladder the caller walked): the endpoint paths
                // appended. An empty field means "derive", never a throw
                // at connect time (the tester's 2026-12-04 finding: the
                // settings cleared a field and the connect refused to run).
                listOf(
                    WmpEngineProvider.RemoteHttpSse(
                        sendUrl = config.wmpSendUrl ?: "$engineBaseUrl/wmp",
                        sseUrl = config.wmpSseUrl ?: "$engineBaseUrl/wmp/events",
                        tenantTokens = config.wmpTenantTokens,
                    )
                )
            }
            org.siros.sdk.wallet.WmpEngineMode.LOCAL -> listOf(
                WmpEngineProvider.Local { ctx ->
                    // The asks of the in-process engine ride the Host port (the
                    // UniFFI callbacks), not the wire: the factory gets the
                    // wallet's OWN ask handler, so the same handlers answer the
                    // local engine as answer the remote one's child flows.
                    val factory = config.wmpTransport
                        ?: throw WalletException("WMP_ENGINE_MODE=LOCAL needs wmpTransport (the app's WmpUniFFITransport factory - the AAR's engine core)")
                    factory(ctx.asks)
                }
            )
        }
    }

    /**
     * The provider loop: each provider in priority order,
     * [WalletConfig.engineConnectRetries] attempts each, every attempt
     * building a fresh transport (the local factory may carry per-attempt
     * state; the remote one is stateless anyway). The first provider that
     * connects carries the session - pinned to it for its life. Every
     * provider failing refuses naming each one tried.
     */
    private suspend fun connectFirstEngineProvider(
        providers: List<WmpEngineProvider>,
        appToken: String,
        peerEpoch: Int,
        thisConnectionScope: CoroutineScope,
    ) {
        var lastError: Throwable? = null
        for (provider in providers) {
            val attempts = maxOf(1, config.engineConnectRetries)
            for (attempt in 1..attempts) {
                try {
                    val transport = when (provider) {
                        is WmpEngineProvider.RemoteHttpSse -> org.siros.sdk.transport.wmp.WmpHttpSseTransport(
                            sendUrl = provider.sendUrl,
                            sseUrl = provider.sseUrl,
                            // The mTLS binding (wmp-core §4.4.6's `ebcore` row):
                            // the certificate presents at TLS on every request
                            // and the session create sends `auth.type = "mtls"`
                            // — no bearer, no token provider. The load balancer
                            // verifies the certificate and the transport
                            // authorizes the principal binding (wmp-transport
                            // §4.3.1).
                            client = provider.mtlsBinding?.let {
                                org.siros.sdk.transport.wmp.WmpHttpSseTransport.mtlsClient(it)
                            } ?: org.siros.sdk.transport.wmp.WmpHttpSseTransport.defaultClient(),
                            // The bearer the engine's TAC gate validates, FRESH PER
                            // REQUEST: the binding is stateless - every POST is its
                            // own request - and the AS's tokens live ~2 minutes, so
                            // a token baked in at connect dies with its expiry (found
                            // driving an issuance 40 minutes after login). The kind
                            // follows the DEPLOYMENT's engine (engine-parity.md §8):
                            // a tenant-mode engine (provider.tenantTokens) takes the
                            // AS's pseudonymous kind - the wallet's traffic attributes
                            // to the tenant, never to a person.
                            // The mTLS binding skips the bearer entirely.
                            tokenProvider = if (provider.mtlsBinding != null) {
                                null
                            } else {
                                {
                                    // A TENANT-mode engine always takes the AS's
                                    // pseudonymous engine kind - NEVER the legacy
                                    // app token, whatever the login handed back.
                                    // The legacy token is HMAC-signed, and the
                                    // engine's asymmetric TAC gate (ES256/ES384/
                                    // EdDSA) refuses it as an unsupported
                                    // algorithm before it even fetches the JWKS -
                                    // the session create then dies "Not authorized"
                                    // with no key lookup to debug (found on-device
                                    // against the GDC released engine: the passkey
                                    // login lands a legacy appToken, it won the
                                    // ?: here, and both connect attempts reused
                                    // it while the tenant mint never ran).
                                    if (provider.tenantTokens) {
                                        authTokens.ensureTenantToken().raw
                                    } else {
                                        legacyAppToken ?: authTokens.ensureBackendToken().raw
                                    }
                                }
                            },
                        )
                        is WmpEngineProvider.Local -> provider.transportFactory(
                            WmpEngineAskContext(
                                asks = WalletEngineAskHandler(peerEpoch),
                                // A fresh wallet-backend bearer for the app's trust
                                // stack (the backend proxy's TAC-gated /v1/evaluate
                                // accepts exactly this).
                                bearerProvider = {
                                    legacyAppToken ?: authTokens.ensureBackendToken().raw
                                },
                            )
                        )
                    }
                    val peer = createWmpPeerFromTransport(
                        transport,
                        // The binding decision rides the session config: the
                        // provider's mTLS binding (wmp-core 4.4.6's `ebcore`
                        // row) flips the session create's `auth.type` to
                        // `mtls`; the default keeps the bearer.
                        org.siros.sdk.transport.wmp.WmpSessionConfig(
                            mtlsBinding = (provider as? WmpEngineProvider.RemoteHttpSse)?.mtlsBinding,
                        ),
                    )
                    // The endpoint surface (issue #77): the provider's own
                    // URLs, captured for connectedWmpEndpoints' report.
                    wmpMainUrls = when (provider) {
                        is WmpEngineProvider.RemoteHttpSse -> provider.sendUrl to provider.sseUrl
                        is WmpEngineProvider.Local -> "local" to null
                    }
                    connectWmpPeer(peer, appToken, peerEpoch, thisConnectionScope, legacy = false)
                    Timber.i("Connected via WMP protocol (engine provider ${provider.label}, attempt $attempt)")
                    return
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    // Throwable, not Exception: a LOCAL provider's factory can
                    // throw an Error (found on the device: an
                    // UnsatisfiedLinkError - the engine core's .so missing
                    // from the APK - surfaced here and CRASHED the app
                    // because Exception missed it). A broken provider is
                    // exactly what failover is for: record it, fail over.
                    lastError = e
                    Timber.w(e, "Engine provider ${provider.label} connect attempt $attempt/$attempts failed")
                    if (attempt < attempts) kotlinx.coroutines.delay(250L * attempt)
                }
            }
            Timber.w("Engine provider ${provider.label} failed all $attempts attempts - failing over")
        }
        throw WalletException(
            "No engine provider connected (tried ${providers.joinToString { it.label }}): ${lastError?.message ?: "unknown"}",
        )
    }

    /**
     * The common connect tail for one built peer: the profile, the
     * capability negotiation, the connect, and the session bookkeeping.
     * [legacy] selects the Go engine's capability shape (go-wmp knows no
     * `flows`/`credential_notification`); the Rust engine's transports
     * (remote and local) always offer both.
     */
    private suspend fun connectWmpPeer(
        peer: org.siros.sdk.transport.wmp.WmpPeer,
        appToken: String,
        peerEpoch: Int,
        thisConnectionScope: CoroutineScope,
        legacy: Boolean,
    ) {
        val profile = wmpProfile(peer, peerEpoch, thisConnectionScope)
        peer.use(profile)
        // Offered per session: a later change of transactionDataEnabled
        // reaches the orchestrator only with the next session.
        val declare = isTransactionDataEffectivelyEnabled
        // siros-wallet-core gates every OpenID4x flow start on the `flows`
        // capability being NEGOTIATED (core §10.3) and the credential
        // notification flow on `credential_notification` - offered on the
        // Rust engine's transports only: go-wmp (legacy) needs neither and
        // its session create is not told about capabilities it does not know.
        val capabilities = if (legacy) {
            TransactionDataSupport.capabilitiesOffered(declare)
        } else {
            kotlinx.serialization.json.buildJsonObject {
                put("flows", kotlinx.serialization.json.buildJsonObject {
                    put("max_concurrent", kotlinx.serialization.json.JsonPrimitive(16))
                })
                put("credential_notification", kotlinx.serialization.json.buildJsonObject {
                    put(
                        "events",
                        kotlinx.serialization.json.buildJsonArray {
                            add(kotlinx.serialization.json.JsonPrimitive("credential_accepted"))
                            add(kotlinx.serialization.json.JsonPrimitive("credential_failure"))
                        },
                    )
                    put("context_ttl_seconds", kotlinx.serialization.json.JsonPrimitive(300))
                })
                TransactionDataSupport.capabilitiesOffered(declare)?.let { tx ->
                    TransactionDataSupport.CAPABILITY?.let { cap -> put(cap, tx[cap]!!) }
                }
            }
        }
        peer.connect(
            appToken,
            capabilitiesOffered = capabilities,
        )
        // Only once the session exists: a failed connect must not leave "declared" set.
        wmpSessionDeclaredTransactionData = declare
        wmpPeer = peer
        wmpConnectionGeneration = peerEpoch
        // WMP peer handles credential notifications via the profile
        credentialNotifier = null // Notifications go through WmpPeer.sendCredentialNotification()
    }

    /** Transport-agnostic description of one generated OID4VCI proof. */
    private data class GeneratedProofData(
        val proofType: String,
        val jwt: String? = null,
        val attestation: String? = null,
        /**
         * Key IDs backing `attestation`'s `attested_keys`, in submission
         * order - null when unavailable. See [SirosWallet.activeAttestedKeyIds]'s
         * doc comment for why this ordering matters for per-credential key
         * selection at signing time.
         */
        val attestedKeyIds: List<String>? = null,
    )

    /**
     * Recover the signing key's `kid` from a `jwt`-proof-type proof-of-possession
     * JWT's embedded `jwk` header claim, since [KeystoreManager.generateProof]
     * doesn't return it directly. Without this, [activeAttestedKeyIds] stayed
     * null for every credential issued via the (preferred, common) `jwt` proof
     * path - a real bug found via live proximity-presentation testing: with
     * `credential.kid` null, [WscdKeystoreAdapter.selectSigningKey] falls back
     * to "first available key" among ALL WSCD keys, which is only correct by
     * chance whenever more than one key exists - `deviceSignature` verification
     * then fails unpredictably depending on `signer.listKeys()`'s ordering.
     */
    private fun extractProofKeyId(jwt: String): String? {
        return try {
            val headerPart = jwt.substringBefore(".")
            val padded = headerPart + "=".repeat((4 - headerPart.length % 4) % 4)
            val headerJson = String(java.util.Base64.getUrlDecoder().decode(padded), Charsets.UTF_8)
            val header = Json.parseToJsonElement(headerJson).jsonObject
            // A DIIP proof names the key with a `kid` header and carries no
            // `jwk` at all; a HAIP one embeds the key, with its id inside.
            // Reading only the latter silently loses the binding for every
            // DIIP-issued credential.
            header["kid"]?.jsonPrimitive?.contentOrNull
                ?: header["jwk"]?.jsonObject?.get("kid")?.jsonPrimitive?.contentOrNull
        } catch (e: Exception) {
            Timber.w(e, "Failed to extract kid from proof JWT header")
            null
        }
    }

    /**
     * Decide which OID4VCI proof type to produce and generate it - shared by
     * both the legacy WebSocket engine and the WMP transport, since both
     * ultimately talk to the same wallet-backend engine (internal/engine/oid4vci.go's
     * requestProofs), which advertises the issuer's proof_types_supported the
     * same way regardless of which transport carried the request.
     *
     * Prefers `jwt` (simple, one proof-of-possession JWT per credential,
     * per [org.siros.sdk.transport.wmp.openid4x.ProofType.JWT]) when the
     * issuer supports it - unchanged from prior behavior. Falls back to
     * `attestation` (OID4VCI Appendix F.3: a single Key Attestation JWT
     * covering the whole batch via `attested_keys`) only when `jwt` isn't
     * listed - e.g. a real-world mdoc issuer that requires the wallet to
     * assert the key storage/user-authentication security properties of the
     * credential-binding keys instead of a plain signed proof.
     *
     * [proofTypesSupported] (from the issuer's metadata, relayed by the
     * backend) takes precedence when present; [proofTypeHint] is a fallback
     * for a transport that only forwards a single pre-decided type.
     *
     * Both branches resolve [resolveEffectiveKeystoreForIssuance] before
     * signing - a real bug found via live testing: the `jwt` branch used to
     * sign directly on [keystore] (the wallet's single unconditional
     * default), never consulting [WscdSelectionPolicy] at all. Since `jwt`
     * is the PREFERRED branch whenever an issuer supports it, this meant
     * every WSCD override (per-issuer, global, TOFU, host-app default
     * mapping) was silently unreachable for any such issuer - only an
     * issuer that specifically required `attestation` ever exercised
     * plugin selection. `jwt`'s simplicity (no backend session, no
     * attestation semantics) doesn't change which physical key/plugin
     * should sign it, so it must resolve the same way `attestation` does.
     */
    private suspend fun generateProofsForRequest(
        audience: String,
        nonce: String,
        count: Int,
        proofTypesSupported: Set<String>?,
        proofTypeHint: String?,
        credentialType: String? = null,
        credentialIssuer: String? = null,
        auxiliaryDataToIssuer: List<kotlinx.serialization.json.JsonObject>? = null,
        /** Receives the commitments put in the proofs (Auxiliary Data v0.1), to be checked against the issued credentials. */
        onHolderCommitments: ((List<org.siros.sdk.credentials.HolderCommitment>) -> Unit)? = null,
    ): List<GeneratedProofData> {
        val chosen = when {
            !proofTypesSupported.isNullOrEmpty() ->
                if ("jwt" in proofTypesSupported) "jwt"
                else proofTypesSupported.firstOrNull { it == "attestation" } ?: proofTypesSupported.first()
            !proofTypeHint.isNullOrBlank() -> proofTypeHint
            else -> "jwt"
        }
        val auxiliarySlots = if (auxiliaryDataToIssuer.isNullOrEmpty()) emptyList() else {
            org.siros.sdk.credentials.AuxiliaryDataV01.slotsToAnswer(auxiliaryDataToIssuer)
        }
        if (chosen == "attestation" && auxiliarySlots.isNotEmpty()) {
            // An attestation proof has no payload to carry the claim; answering
            // without it would be refused by the issuer after the user has waited.
            throw WalletException(
                "The issuer asked for a holder commitment but the proof type is attestation, which cannot carry one",
                errorCode = "holder_commitment_unavailable",
            )
        }
        return if (chosen == "attestation") {
            val backendResult = requestBackendKeyAttestation(audience, nonce, count)
            listOf(GeneratedProofData(
                proofType = "attestation",
                attestation = backendResult.jwt,
                attestedKeyIds = backendResult.keyIds,
            ))
        } else {
            val effectiveKeystore = resolveEffectiveKeystoreForIssuance()
            try {
                // Derived before any key is used, inside the try so that a refusal
                // also runs onWscdOperationEnd (resolveEffectiveKeystoreForIssuance
                // may have started a hardware operation). Never logged.
                val witness = effectiveKeystore as? org.siros.sdk.keystore.HolderWitnessSource
                val derive = witness?.let { w -> { type: String, issuer: String -> w.privateSeedCommitment(type, issuer) } }
                // Credential Auxiliary Data v0.1: ONE value, computed once, goes into every proof of the request.
                val auxiliaryClaims = if (auxiliarySlots.isEmpty()) emptyMap() else {
                    // The request's credential type and issuer string when it carries them; the offer's otherwise.
                    val type = credentialType?.takeIf { it.isNotEmpty() }
                        ?: (activeVctm?.vct ?: activeMddlSchema?.doctype ?: activeOffer?.vct ?: activeOffer?.doctype ?: activeOffer?.credentialConfigurationId)
                    val issuer = credentialIssuer?.takeIf { it.isNotEmpty() } ?: activeOffer?.credentialIssuerIdentifier
                    if (type.isNullOrEmpty() || issuer.isNullOrEmpty() || derive == null) {
                        throw WalletException(
                            "The issuer asked for a holder commitment this wallet cannot derive here",
                            errorCode = "holder_commitment_unavailable",
                        )
                    }
                    val value = derive(type, issuer)
                    try {
                        onHolderCommitments?.invoke(
                            auxiliarySlots.map { org.siros.sdk.credentials.HolderCommitment(it.path, it.alg, it.required, value.copyOf(), it.encoding) },
                        )
                        org.siros.sdk.credentials.AuxiliaryDataV01.placeInProof(
                            auxiliarySlots.map { org.siros.sdk.credentials.HolderCommitment(it.path, it.alg, it.required, value) },
                        )
                    } finally {
                        value.fill(0)
                    }
                }
                (1..count).map {
                    if (auxiliaryClaims.isNotEmpty()) {
                        val proofJwt = effectiveKeystore.generateProofWithJsonClaims(
                            audience = audience,
                            nonce = nonce,
                            freshKey = count > 1,
                            holderBinding = holderBindingFor(audience),
                            extraJsonClaims = auxiliaryClaims,
                        )
                        val keyId = extractProofKeyId(proofJwt)
                        return@map GeneratedProofData(proofType = "jwt", jwt = proofJwt, attestedKeyIds = keyId?.let { listOf(it) })
                    }
                    val proofJwt = effectiveKeystore.generateProof(
                        audience = audience,
                        nonce = nonce,
                        freshKey = count > 1,
                        // `audience` is the credential issuer, which is what
                        // decides whether this proof names the holder key by
                        // did:jwk (DIIP) or carries it (HAIP).
                        holderBinding = holderBindingFor(audience),
                    )
                    val keyId = extractProofKeyId(proofJwt)
                    GeneratedProofData(proofType = "jwt", jwt = proofJwt, attestedKeyIds = keyId?.let { listOf(it) })
                }
            } finally {
                config.onWscdOperationEnd?.invoke()
            }
        }
    }

    /**
     * Ask go-wallet-backend's real, x5c-chained Key Attestation endpoint
     * (`POST /wallet-provider/key-attestation/generate`) to attest freshly
     * generated keys, instead of [KeystoreManager.generateKeyAttestation]'s
     * self-signed fallback (a bare `jwk` header - cryptographically valid
     * but no trust anchor a real issuer can validate against).
     *
     * Private keys never leave the device: only the public JWKs (from
     * [KeystoreManager.generateKeypairs]) and security properties are sent:
     * the backend signs an attestation *over* them with its own,
     * operator-provisioned x5c-chained key.
     *
     * Falls back to [KeystoreManager.generateKeyAttestation] (self-signed) on
     * [effectiveKeystore] - NEVER on [keystore], the wallet's unconditional
     * default - when there's no backend session, the keystore can't produce
     * raw keypairs (e.g. a non-WSCD backend that only overrides
     * [KeystoreManager.generateKeyAttestation] directly), or the backend
     * doesn't support/expose the endpoint (older backend version, or
     * `wallet_provider` not configured there): [effectiveKeystore] is
     * [resolveEffectiveKeystoreForIssuance]'s result, which may be a
     * different, higher-tier plugin than [keystore] - falling back to
     * [keystore] instead would silently downgrade to a lower-tier self-signed
     * attestation despite [WscdSelectionPolicy] having already resolved a
     * sufficient plugin for this call, defeating the entire point of that
     * resolution. Matches the same "degrade gracefully" behavior as the rest
     * of this SDK's backend-optional flows, just anchored to the right
     * keystore instance.
     *
     * [resolveEffectiveKeystoreForIssuance] is called unconditionally, before
     * checking for a backend session, so [NoEligibleWscdPluginException] /
     * [AmbiguousWscdPluginException] always propagate to the caller instead
     * of being caught below - those signal "issuance must not proceed at
     * all", not "the backend attestation call specifically failed".
     */
    private suspend fun requestBackendKeyAttestation(audience: String, nonce: String, count: Int): BackendAttestationResult {
        val effectiveKeystore = resolveEffectiveKeystoreForIssuance()
        try {
            val client = apiClient
                ?: return BackendAttestationResult(
                    jwt = effectiveKeystore.generateKeyAttestation(nonce = nonce, count = count),
                    keyIds = null,
                )
            return try {
                val keypairs = effectiveKeystore.generateKeypairs(count)
                registerFido2AttestationsForBatch(keypairs, client, effectiveKeystore)
                val securityProps = keypairs.firstOrNull()?.let { effectiveKeystore.securityProperties(it.keyId) }
                val jwt = client.requestKeyAttestation(
                    jwks = keypairs.map { it.publicKeyJWK },
                    nonce = nonce,
                    securityProperties = securityProps,
                    credentialIssuer = audience,
                    walletInstanceId = currentWalletInstanceId(),
                    // Only the claim of the keystore that actually generated these keys: located by identity in the registry, so a
                    // keystore with no entry (or not registered) sends nothing and never borrows another keystore's claim.
                    plugin = config.availableKeystores?.entries?.firstOrNull { it.value === effectiveKeystore }?.key
                        ?.let { config.wscdPluginClaims[it] },
                )
                // keypairs[i]'s key is exactly attested_keys[i] in the JWT just
                // built (jwks preserves list order) - the issuer is expected to
                // mint credential i in the eventual batch response bound to
                // attested_keys[i], so this ordering IS the instanceId -> kid
                // mapping the credential-storage handler needs later.
                BackendAttestationResult(jwt = jwt, keyIds = keypairs.map { it.keyId })
            } catch (e: UnsupportedOperationException) {
                Timber.d("Keystore doesn't support raw keypair generation, using self-signed key attestation")
                BackendAttestationResult(jwt = effectiveKeystore.generateKeyAttestation(nonce = nonce, count = count), keyIds = null)
            } catch (e: Exception) {
                Timber.w(e, "Backend key attestation request failed, falling back to self-signed attestation")
                BackendAttestationResult(jwt = effectiveKeystore.generateKeyAttestation(nonce = nonce, count = count), keyIds = null)
            }
        } finally {
            config.onWscdOperationEnd?.invoke()
        }
    }

    private data class BackendAttestationResult(val jwt: String, val keyIds: List<String>?)

    /**
     * Picks which [KeystoreManager] should back this issuance batch's key
     * generation - one of `config.availableKeystores`'s entries, chosen by
     * [wscdSelectionPolicy], or [keystore] (today's unconditional default)
     * when `config.availableKeystores` is unset/empty, the credential
     * type in scope declared no `Vctm.requiredKeyStorage` /
     * `MddlSchema.requiredKeyStorage` requirement, or [wscdSelectionPolicy]
     * otherwise resolves to "no change needed".
     *
     * The credential type in scope is read from [activeOffer] (issuer +
     * credential configuration ID) and [activeVctm] (SD-JWT VC requirement).
     * For mdoc credentials, [activeVctm] is always null (the VCTM endpoint's
     * response can't parse as a [Vctm] - it's missing the required `vct`
     * field), so the mdoc doctype's requirement is fetched here via
     * [mddlSchemaFetcher] using the same issuer/scope [activeOffer] already
     * carries - the wallet doesn't otherwise keep an "active MDDL schema"
     * field the way it keeps [activeVctm], since nothing needed one before
     * this feature.
     *
     * The `credentialType` identifier passed into [wscdSelectionPolicy] -
     * and therefore used for [WalletConfig.defaultWscdMapping]/TOFU/
     * user-override lookup keys - is the actual `Vctm.vct` / `MddlSchema.doctype`
     * the credential type carries, NOT `offer.credentialConfigurationId`
     * (an OID4VCI-internal configuration ID, which the public docs/config
     * examples never use as the key): `activeVctm?.vct ?: mddlSchema?.doctype
     * ?: offer.credentialConfigurationId` - falling back to the
     * configuration ID only covers the edge case where the offer carries
     * neither (empty/unavailable type metadata). Mirrors
     * `siros-sdk-swift`'s equivalent function's identical fallback chain, so
     * both SDKs key WSCD resolution the same way for a host app integrating
     * either one.
     *
     * Throws [NoEligibleWscdPluginException] when the credential type
     * declared a requirement but zero registered plugins meet it - this is
     * NOT caught here, so it propagates to [requestBackendKeyAttestation]'s
     * caller as a clear, distinct failure rather than silently falling back
     * to an insufficient plugin.
     */
    /**
     * Propagates unlock to every distinct [KeystoreManager] in
     * [WalletConfig.availableKeystores], not just [keystore].
     *
     * Found via live hardware testing: [resolveEffectiveKeystoreForIssuance]
     * can hand back an `availableKeystores` entry (e.g. "fido2") that is a
     * SEPARATE [KeystoreManager] instance from [keystore] - only [keystore]
     * itself was ever unlocked (at each of this class's `keystore.unlock(...)`
     * call sites), so the first real signing attempt through a resolved
     * non-default plugin threw `IllegalStateException("Keystore is locked")`
     * before ever reaching a PIN prompt. A plugin whose unlock fails here is
     * logged and skipped rather than failing the whole login/registration -
     * it simply won't be eligible for [WscdSelectionPolicy] resolution until
     * it can be unlocked (e.g. on a later retry).
     */
    private suspend fun unlockAvailableKeystores(
        prfOutput: ByteArray,
        encryptedContainer: ByteArray,
        hkdfSalt: ByteArray,
        hkdfInfo: ByteArray,
        prfSalt: ByteArray = ByteArray(32),
    ) {
        val seen = mutableSetOf<KeystoreManager>(keystore)
        config.availableKeystores?.values?.forEach { manager ->
            if (seen.add(manager)) {
                try {
                    manager.unlock(prfOutput, encryptedContainer, hkdfSalt, hkdfInfo, prfSalt)
                } catch (e: Exception) {
                    Timber.w(e, "unlockAvailableKeystores: failed to unlock an availableKeystores entry")
                }
            }
        }
    }

    /** Whether [manager]'s WSCD is onboarded; "cannot tell" is not onboarded (fail closed). */
    private suspend fun isOnboarded(manager: KeystoreManager, pluginId: String): Boolean = try {
        manager.isWscdOnboarded()
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (e: Exception) {
        Timber.w(e, "could not determine whether the '$pluginId' WSCD is onboarded")
        false
    }

    /**
     * Returns the wallet's own default keystore only if its WSCD is onboarded, so a PIN is never
     * asked for when no token has been onboarded.
     */
    private suspend fun requireDefaultKeystoreOnboarded(
        pluginId: String,
        issuer: String?,
        credentialType: String?,
        requiredTier: String?,
    ): KeystoreManager {
        if (!isOnboarded(keystore, pluginId)) {
            throw NoOnboardedWscdException(issuer, credentialType, requiredTier, listOf(pluginId))
        }
        return keystore
    }

    /**
     * Gives the resumed flow back the offer context of the flow it resumes ([activeOffer], [activeVctm]) when it was cleared in the
     * meantime, from the `credential_offer` saved at the authorization step: its issuer and configuration id are all the key-storage
     * tier decision ([resolveEffectiveKeystoreForIssuance]) needs, so an unresolvable display lookup still leaves a minimal offer.
     * Nothing is replaced when an offer is already active.
     */
    /** The issuer and first configuration id a saved `credential_offer` names, or null. */
    private fun offerIdentityOf(offerJson: String): Pair<String, String>? = try {
        val o = json.parseToJsonElement(offerJson).jsonObject
        val issuer = o["credential_issuer"]?.jsonPrimitive?.contentOrNull
        val configId = (o["credential_configuration_ids"] as? kotlinx.serialization.json.JsonArray)?.firstOrNull()?.jsonPrimitive?.contentOrNull
        if (issuer != null && configId != null) issuer to configId else null
    } catch (e: Exception) {
        null
    }

    private suspend fun restoreOfferContextForResume(offerJson: String?, epoch: Int, session: Int): Boolean {
        // The resume is ONE attempt: a cancel, a new issuance or a session change since it began ends it, wherever it is.
        fun stillCurrent() = issuanceStartEpoch.get() == epoch && sessionGeneration == session
        if (offerJson == null) return stillCurrent()
        activeOffer?.let { active ->
            // An offer context that is already there is reused only if it belongs to THIS authorization.
            return stillCurrent() && offerIdentityOf(offerJson)?.let { (issuer, configId) ->
                active.credentialIssuerIdentifier == issuer && active.credentialConfigurationId == configId
            } == true
        }
        // Lookups stay LOCAL: nothing is published until the attempt is confirmed to still be the current one.
        val hook = offerResolveHook
        val resolved = try {
            if (hook != null) hook(offerJson)?.let { ResolvedOfferForDisplay(it.first, it.second) } else resolveOfferForDisplay(offerJson)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        }
        val offer = resolved?.offer ?: if (resolved != null) {
            // A resolution without an offer is a MALFORMED auxiliary-data advertisement, not a failed display lookup: no fallback.
            null
        } else try {
            val o = json.parseToJsonElement(offerJson).jsonObject
            val issuer = o["credential_issuer"]?.jsonPrimitive?.contentOrNull
            val configId = (o["credential_configuration_ids"] as? kotlinx.serialization.json.JsonArray)
                ?.firstOrNull()?.jsonPrimitive?.contentOrNull
            if (issuer != null && configId != null) {
                org.siros.sdk.credentials.CredentialOffer(
                    credentialConfigurationId = configId,
                    credentialIssuerIdentifier = issuer,
                    credentialName = configId,
                    issuerName = issuer,
                )
            } else {
                null
            }
        } catch (e: Exception) {
            null
        }
        val vctmDocument = offer?.let {
            try {
                vctmFetcher.fetchDocument(
                    issuerUrl = it.credentialIssuerIdentifier,
                    scope = it.credentialConfigurationId,
                    // The offer's type: with it the lookup also resolves by type (registry, well-known, cache), as a fresh issuance does.
                    vct = it.vct,
                    registryUrl = registryUrl,
                )
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                null
            }
        }
        if (!stillCurrent()) return false
        // Recorded (and a malformed advertisement refused) BEFORE any context is published or the resume is sent.
        if (resolved != null && !resolved.record()) {
            throw WalletException(
                AUX_DATA_ADVERTISEMENT_MALFORMED_MESSAGE,
                errorCode = AUX_DATA_ADVERTISEMENT_MALFORMED_CODE,
            )
        }
        if (offer == null) {
            Timber.w("Resumed flow: the saved credential offer names no issuer and configuration; the key-storage tier cannot be decided from it")
            return true
        }
        activeOffer = offer
        // BOTH the raw document and its parsed VCTM, as a fresh issuance publishes them: the integrity check of the delivered credential
        // needs the document, and a parsed VCTM with no document would let an unresolvable pin pass as "no metadata applies".
        activeVctmDocument = vctmDocument
        activeVctm = vctmDocument?.vctm
        return true
    }

    /**
     * The key-storage tier required for [credentialType]: the credential catalog's, raised (never lowered) by [issuerTier]; just
     * [issuerTier] when no [WalletConfig.credentialTierCatalog] is configured. Throws [KeyStorageTierUndeterminedException] when a
     * catalog is configured and the tier cannot be determined.
     */
    private suspend fun catalogBaselineTier(issuer: String, credentialType: String, issuerTier: String?): String? {
        val catalog = config.credentialTierCatalog ?: return issuerTier
        val baseline = when (val answer = try {
            catalog.tierFor(credentialType)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            org.siros.sdk.credentials.CatalogTier.Unavailable
        }) {
            is org.siros.sdk.credentials.CatalogTier.Known -> answer.tier
            org.siros.sdk.credentials.CatalogTier.NotListed ->
                throw KeyStorageTierUndeterminedException(issuer, credentialType, "the catalog does not list the credential type")
            org.siros.sdk.credentials.CatalogTier.Unavailable ->
                throw KeyStorageTierUndeterminedException(issuer, credentialType, "the catalog could not be consulted")
        }
        // meets(x, x) is true iff x is a known tier in config.wscdAssuranceScheme's
        // own vocabulary (an unrecognized tier string never satisfies even itself -
        // see WscdAssuranceScheme.meets's fail-closed doc comment) - using the
        // SAME injected scheme every other WSCD eligibility check in this class
        // uses, rather than WscdPluginCapabilities' own fixed default, which a
        // Copilot review correctly caught this method was still using directly.
        val scheme = config.wscdAssuranceScheme
        if (!scheme.meets(baseline, baseline)) {
            throw KeyStorageTierUndeterminedException(issuer, credentialType, "the catalog states a tier that is not a known ISO 18045 tier")
        }
        if (issuerTier == null) return baseline
        if (!scheme.meets(issuerTier, issuerTier)) {
            throw KeyStorageTierUndeterminedException(issuer, credentialType, "the issuer states a tier that is not a known ISO 18045 tier")
        }
        // The issuer's tier wins only if it is itself at least as strong as the
        // catalog's baseline - otherwise the (stronger) baseline wins, matching
        // "raised, never lowered" above.
        return if (scheme.meets(issuerTier, baseline)) issuerTier else baseline
    }

    private suspend fun resolveEffectiveKeystoreForIssuance(): KeystoreManager {
        val available = config.availableKeystores
        if (available.isNullOrEmpty()) {
            Timber.i("resolveEffectiveKeystoreForIssuance: no availableKeystores configured, using default keystore")
            return requireDefaultKeystoreOnboarded("default", null, null, null)
        }
        val offer = activeOffer ?: run {
            // With a catalog the tier of an unknown credential cannot be decided: refuse rather than use the default keystore.
            if (config.credentialTierCatalog != null) {
                throw KeyStorageTierUndeterminedException(null, null, "no credential offer is active")
            }
            Timber.i("resolveEffectiveKeystoreForIssuance: no activeOffer, using default keystore")
            return requireDefaultKeystoreOnboarded(available.entries.firstOrNull { it.value === keystore }?.key ?: "default", null, null, null)
        }
        val issuer = offer.credentialIssuerIdentifier

        val mddlSchema: MddlSchema? = if (activeVctm == null) {
            try {
                mddlSchemaFetcher.fetch(
                    issuerUrl = issuer,
                    scope = offer.credentialConfigurationId,
                    registryUrl = registryUrl,
                )
            } catch (e: Exception) {
                Timber.w(
                    e,
                    "Failed to fetch MDDL schema while resolving required key-storage tier for " +
                        "$issuer/${offer.credentialConfigurationId}",
                )
                null
            }
        } else {
            null
        }
        val issuerTier = activeVctm?.requiredKeyStorage ?: mddlSchema?.requiredKeyStorage
        // With a catalog the type is the one the OFFER advertised; type metadata that names another type is refused BEFORE the catalog is
        // asked (an issuer could advertise a high-tier type and return the metadata of a basic one).
        val catalogged = config.credentialTierCatalog != null
        if (catalogged) {
            val metadataVct = activeVctm?.vct
            val metadataDoctype = mddlSchema?.doctype
            if ((offer.vct != null && metadataVct != null && metadataVct != offer.vct) ||
                (offer.doctype != null && metadataDoctype != null && metadataDoctype != offer.doctype)
            ) {
                throw KeyStorageTierUndeterminedException(issuer, offer.vct ?: offer.doctype, "the type metadata names another type than the offer advertised")
            }
        }
        val credentialType = if (catalogged) {
            offer.vct ?: offer.doctype ?: activeVctm?.vct ?: mddlSchema?.doctype ?: offer.credentialConfigurationId
        } else {
            activeVctm?.vct ?: mddlSchema?.doctype ?: offer.credentialConfigurationId
        }
        // The catalog's tier is the BASELINE; the issuer's own metadata may raise it, never lower it. With a catalog configured an
        // undeterminable tier refuses (no fallback to a weaker keystore).
        val requiredTier = catalogBaselineTier(issuer, credentialType, issuerTier)

        // Identify which registered plugin (if any) is already the active
        // default, so WscdSelectionPolicy can prefer it over switching
        // unnecessarily when it's already sufficient.
        val currentDefaultPluginId = available.entries.firstOrNull { it.value === keystore }?.key

        Timber.i(
            "resolveEffectiveKeystoreForIssuance: issuer=$issuer credentialType=$credentialType " +
                "requiredTier=$requiredTier available=${available.keys} currentDefault=$currentDefaultPluginId " +
                "globalOverride=${wscdSelectionPolicy.currentGlobalUserOverride()} " +
                "userOverrides=${wscdSelectionPolicy.currentUserOverrides()}",
        )
        // Only an ONBOARDED plugin can serve a tier requirement: a PIN for a token nobody enrolled is
        // meaningless. Statically eligible plugins that are not onboarded are withheld from the policy
        // (so it falls over to another onboarded one); if none is onboarded, refuse before any prompt.
        var selectable: Set<String> = available.keys
        if (requiredTier != null) {
            val eligible = available.keys.filter {
                config.wscdAssuranceScheme.nominalLabelFor(it)?.let { tier -> config.wscdAssuranceScheme.meets(tier, requiredTier) } == true
            }
            val onboarded = eligible.filter { id -> available[id]?.let { isOnboarded(it, id) } == true }
            if (eligible.isNotEmpty() && onboarded.isEmpty()) {
                throw NoOnboardedWscdException(issuer, credentialType, requiredTier, eligible)
            }
            selectable = available.keys - (eligible - onboarded.toSet())
        }
        val pluginId = wscdSelectionPolicy.resolve(
            issuer = issuer,
            credentialType = credentialType,
            requiredTier = requiredTier,
            availablePluginIds = selectable,
            currentDefaultPluginId = currentDefaultPluginId,
        )
        Timber.i("resolveEffectiveKeystoreForIssuance: resolve() returned pluginId=$pluginId")
        if (pluginId == null) {
            return requireDefaultKeystoreOnboarded(currentDefaultPluginId ?: "default", issuer, credentialType, requiredTier)
        }

        val resolved = available[pluginId] ?: keystore
        // Whatever the policy chose (override, TOFU, default mapping, auto-pick), regardless of
        // requiredTier: an override or mapping can name a plugin that was never onboarded (the tier
        // filter above only runs when a tier is required), and it must not reach a PIN prompt.
        if (!isOnboarded(resolved, pluginId)) {
            throw NoOnboardedWscdException(issuer, credentialType, requiredTier, listOf(pluginId))
        }
        config.onWscdOperationStart?.invoke(pluginId)
        return resolved
    }

    /**
     * Register each freshly-generated credential key's FIDO2/CTAP2 hardware
     * attestation with the backend, keyed by that specific key - NOT the
     * wallet's own identity key (see go-wallet-backend's `KeyAttestationStore`
     * doc for why this must be per-credential-key: the identity key and
     * credential-issuance keys are separate keys, not guaranteed to share a
     * WSCD plugin, so registering only the identity key's attestation would
     * incorrectly leave the actual credential keys - the ones a KA request's
     * `attested_keys`/`security_properties` claim is really about -
     * unattested).
     *
     * A no-op per key when the effective keystore's active plugin isn't
     * hardware-backed ([WscdKeystoreAdapter.attestationChain] returns null
     * for those - most commonly the whole batch, since
     * `KeystoreManager.generateKeypairs` uses whichever single plugin is
     * currently active for every key in one call). Best-effort per key: a
     * registration failure for one key must never block the others, or the
     * overall KA request that follows - it's simply retried the next time a
     * fresh batch happens to reuse the same plugin (there's no "already
     * registered" dedup here, unlike the old identity-key path: these keys
     * are one-shot, used once for this batch, so there's nothing to dedupe
     * against).
     *
     * Requires a cached WIA to supply `wallet_instance_id` for the
     * registration record's auditing/scoping - peeks [cachedWia] directly
     * (any `attestation_source`, not gated to native platform attestation
     * like [currentWalletInstanceId] - that gate is specifically about the
     * KA security_properties clamp-lift, unrelated to this). No cached WIA
     * means nothing to register against, so this is a no-op entirely.
     *
     * @param effectiveKeystore the [KeystoreManager] the keys in [keypairs]
     *   were actually generated with - [resolveEffectiveKeystoreForIssuance]'s
     *   result, NOT unconditionally [keystore] (a chosen non-default WSCD
     *   plugin's attestation chain must be queried on that plugin's own
     *   keystore instance, not the wallet's default one).
     */
    private suspend fun registerFido2AttestationsForBatch(
        keypairs: List<KeypairInfo>,
        client: BackendApiClient,
        effectiveKeystore: KeystoreManager = keystore,
    ) {
        val now = System.currentTimeMillis() / 1000
        val wia = cachedWia?.takeIf { cachedWiaExpiresAt - now > 60 } ?: return
        val walletInstanceId = CredentialUtils.parseJwtPayload(wia)
            ?.get("cnf")?.jsonObject?.get("jkt")?.jsonPrimitive?.contentOrNull
            ?: return
        for (kp in keypairs) {
            try {
                val chain = effectiveKeystore.attestationChain(kp.keyId) ?: continue
                val attestationObject = chain.certificates.firstOrNull() ?: continue
                client.registerFido2Attestation(
                    walletInstanceId = walletInstanceId,
                    attestationObject = attestationObject,
                    clientDataHash = chain.clientDataHash,
                )
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                Timber.w(e, "FIDO2 attestation registration failed for key ${kp.keyId}, continuing")
            }
        }
    }

    /**
     * The `aud` of an encrypted (`direct_post.jwt`) response: the `client_id` the ENGINE validated, from `verified_request`,
     * never the sign request's `audience`. Without it nothing is built (fail closed): the engine owns that validation.
     */
    private fun jarmAudience(verified: org.siros.sdk.transport.VerifiedRequest?): String {
        // An encrypted response belongs to direct_post.jwt only; the engine refuses one for any other mode.
        if (verified?.responseMode != null && verified.responseMode != "direct_post.jwt") {
            throw WalletException("The engine asked for an encrypted response in a mode that is not direct_post.jwt")
        }
        return verified?.clientId?.takeIf { it.isNotEmpty() }
            ?: throw WalletException("The engine sent no verified client_id for an encrypted presentation response")
    }

    /**
     * The WMP `sign_presentation` answer: `response_jwe` (the engine then never sees the `vp_token`) when the
     * engine sent `response_encryption` for a `direct_post.jwt` request, else the token as before.
     */
    private fun wmpPresentationResult(
        params: org.siros.sdk.transport.wmp.openid4x.SignSubFlowParams,
        presented: List<Pair<String?, String>>,
    ): org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult {
        val responseEncryption = params.responseEncryption
            // The engine dialect (encryptForVerifier == false): the ENGINE
            // wraps the answer in the JARM itself (response::submit_response's
            // direct_post.jwt arm, the same verifier key) - the wallet answers
            // the vp_token. Every other path (the go-wmp sub-flow dialect)
            // builds the JWE itself: the #471 contract, the engine relays it
            // verbatim, it does not encrypt.
            ?.takeIf { params.encryptForVerifier != false }
            ?: return org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult(vpToken = presented.joinToString("\n") { it.second })
        return org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult(
            responseJwe = BlindPresentation.responseJwe(responseEncryption, jarmAudience(params.verifiedRequest), params.state, presented),
        )
    }

    /**
     * A WMP flow completed. This transport stores nothing from the result, but a malformed or refused delivered
     * credential_metadata still ends the flow as a refusal, not a success. Whatever the outcome, the flow's response key and
     * anything opened with it are released AFTER the completion has been processed (a plain response never reads them).
     */
    /**
     * An OID4VCI completion on the WMP path (siros-wallet-core): the Rust engine
     * holds the response-encryption key itself and delivers the credential in
     * the clear over the wallet↔engine channel, so there is no
     * decrypt-your-own-response ask and no blind-issuance state - what remains
     * is the legacy collector's storage sequence, leaner for the parts this
     * engine does server-side:
     *
     * - trust: the engine fails untrusted issuers server-side (fail closed at
     *   its PDP port) - a completion IS the trust verdict, unlike the legacy
     *   shape where the report rode the completion message.
     * - ZK/auxiliary data: the Rust engine has no ZK issuance family; nothing
     *   to check or accept.
     *
     * The renewal capture, the superseded batch, the per-format validation and
     * storage, the §10 notification (the FLOW form on this engine), the guard
     * resets and the state return are the legacy path's, reused one-for-one.
     */
    /**
     * One entry's context in a batch completion (#28, wallet-core#46): the
     * engine's completion carries one `credentials[]` entry per selected
     * configuration, with the flow-level legacy members beside the array.
     * [completion] is the whole completion object (the renewal relay and
     * the flow-level notification members live there), [index] the entry's
     * position (the `instanceId` of its [StoredCredential]), and the id
     * lists the per-entry members the metadata gate filled.
     */
    private data class WmpIssuanceBatchContext(
        val completion: kotlinx.serialization.json.JsonObject,
        val index: Int,
        val entryConfigurationIds: List<String?>,
        val entryNotificationIds: List<String?>,
        /** Called by [handleWmpIssuanceComplete] when the delivered-metadata attach failed and its own rollback ran (issue #428): the batch caller sweeps the rest. */
        val deliveredStoreFailed: () -> Unit = {},
    )

    private suspend fun handleWmpIssuanceComplete(
        flowId: String,
        result: kotlinx.serialization.json.JsonObject,
        batchContext: WmpIssuanceBatchContext? = null,
        /** The delivered `credential_metadata` entries ([WmpDeliveredMetadataCheck.delivered], issue #428): attached after the save. */
        delivered: kotlinx.serialization.json.JsonArray? = null,
    ) {
        fun member(name: String): String? =
            (result[name] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
        val credential = member("credential") ?: ""
        // The renewal relay (refresh_token, dpop_jwk) and the per-entry
        // notification id are FLOW-LEVEL members on the engine's batch
        // completions (#28/#46): per-entry calls read them from the
        // completion object, not from the entry.
        val flowLevel = batchContext?.completion ?: result
        fun flowMember(name: String): String? =
            (flowLevel[name] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
        val refreshToken = flowMember("refresh_token")
        val dpopJwk = flowMember("dpop_jwk")
        val notificationId = member("notification_id")
            ?: batchContext?.let { ctx -> ctx.entryNotificationIds.getOrNull(ctx.index) }
        // The configuration THIS entry issued under (#28): the engine's
        // per-entry credential_configuration_id, else the offer's (the
        // single-configuration legacy view).
        val entryConfigurationId = member("credential_configuration_id")
            ?: batchContext?.let { ctx -> ctx.entryConfigurationIds.getOrNull(ctx.index) }
            ?: activeOffer?.credentialConfigurationId
        if (credential.isEmpty()) {
            // deferred=true with no credential is the engine's error path (a
            // deferred credential the issuer never delivered) - reported, not
            // stored as success.
            Timber.e("WMP issuance flow $flowId completed with no credential")
            resetIssuanceGuards()
            eventListener?.onFlowError(flowId, "The issuance delivered no credential")
            returnToReadyState()
            return
        }

        // Snapshot the issuance state this completion belongs to before anything
        // suspends (the legacy collector's identical rule).
        val flowOffer = activeOffer
        val flowVctm = activeVctm
        val batchId = System.currentTimeMillis()
        val oldRenewedClaims = pendingRenewalSourceBatchId?.let { oldBatchId ->
            credentialStore.getAll()
                .find { it.batchId == oldBatchId && it.instanceId == 0 }
                ?.let { CredentialUtils.extractClaims(it) }
        }
        val supersededBatchId = pendingRenewalSourceBatchId
        val wasRenewal = pendingRenewalSourceBatchId != null
        pendingRenewalSourceBatchId = null

        // The credential's format: the offer's configuration is authoritative;
        // the credential's own shape decides when no offer survived (a replay
        // after a later start replaced the shared state).
        val format = try {
            flowOffer?.let { offer ->
                // The ENTRY's configuration (#28): a batch entry issues
                // under its own configuration id, not the offer's single one.
                getIssuerMetadata(offer.credentialIssuerIdentifier)
                    .credentialConfigurationsSupported[entryConfigurationId]?.format
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "Could not resolve the issued credential's format from the issuer metadata")
            null
        } ?: if ('.' !in credential && '~' !in credential) "mso_mdoc" else "vc+sd-jwt"

        var storeFailureReason: String? = null
        var parsedMdoc: org.siros.sdk.credentials.mdoc.DocumentMdoc? = null
        if (format == "mso_mdoc") {
            try {
                val bytes = java.util.Base64.getUrlDecoder().decode(credential)
                parsedMdoc = org.siros.sdk.credentials.mdoc.MdocCbor.parseStoredCredential(bytes)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                Timber.w(e, "The issued mdoc credential could not be read")
                storeFailureReason = "Received credential could not be read"
            }
        }
        val stored: StoredCredential? = if (format == "mso_mdoc") {
            if (parsedMdoc == null) {
                null
            } else {
                StoredCredential(
                    id = randomUint32Id(),
                    format = format,
                    raw = credential,
                    metadata = flowOffer?.let { offer ->
                        CredentialUtils.buildMdocMetadata(
                            offer = offer,
                            mddlSchema = try {
                                mddlSchemaFetcher.fetch(
                                    issuerUrl = offer.credentialIssuerIdentifier,
                                    scope = offer.credentialConfigurationId,
                                    // The mdoc doctype is already known (parsed
                                    // above), so the registry-first strategy can run.
                                    vct = parsedMdoc.docType,
                                    registryUrl = registryUrl,
                                )
                            } catch (e: Exception) {
                                Timber.w(e, "Failed to fetch MDDL schema for ${offer.credentialConfigurationId}")
                                null
                            },
                        )
                    },
                    notificationId = notificationId,
                    credentialIssuerIdentifier = flowOffer?.credentialIssuerIdentifier,
                    credentialConfigurationId = entryConfigurationId,
                    batchId = batchId,
                    instanceId = batchContext?.index ?: 0,
                )
            }
        } else {
            val payload = CredentialUtils.parseJwtPayload(credential)
            if (payload == null) {
                storeFailureReason = "Received credential could not be read"
                null
            } else {
                val exp = payload["exp"]?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.longOrNull }
                val now = System.currentTimeMillis() / 1000
                when {
                    exp != null && exp < now -> {
                        storeFailureReason = "Issued credential was already expired"
                        null
                    }
                    verifyIssuedType(format, credential) != null -> {
                        storeFailureReason = verifyIssuedType(format, credential)
                        null
                    }
                    else -> {
                        val integrity = verifyVctIntegrity(format, payload, flowOffer, activeVctmDocument)
                        if (integrity.reason != null) {
                            storeFailureReason = integrity.reason
                            null
                        } else {
                            StoredCredential(
                                id = randomUint32Id(),
                                format = format,
                                raw = credential,
                                metadata = flowOffer?.let { offer ->
                                    CredentialUtils.buildMetadata(
                                        offer = offer,
                                        vctm = integrity.refreshed?.vctm ?: flowVctm,
                                        rawCredential = credential,
                                    )
                                },
                                issuedAt = payload["iat"]?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.longOrNull },
                                expiresAt = exp,
                                notificationId = notificationId,
                                credentialIssuerIdentifier = flowOffer?.credentialIssuerIdentifier,
                                credentialConfigurationId = entryConfigurationId,
                                batchId = batchId,
                                instanceId = batchContext?.index ?: 0,
                            )
                        }
                    }
                }
            }
        }

        if (stored != null) {
            credentialStore.save(stored)
            // The issuer's delivered credential data (issue #428): the
            // verdict's Accept entries attached AFTER the save with the
            // legacy collector's semantics — a credential whose delivered
            // secret could not be kept is not kept either (the attach's own
            // rollback deleted it), and the issuance fails as a NO_STORAGE
            // refusal: the issuer is told, the user sees the flow error.
            if (!attachDeliveredMetadata(stored.id, delivered)) {
                // The attach's own rollback deleted the just-stored credential
                // (a credential whose delivered secret could not be kept is not
                // kept either). The BATCH caller sweeps its siblings and reports
                // the NO_STORAGE refusal once for the whole flow (issue #428);
                // the single path has no siblings to sweep, so IT reports.
                batchContext?.deliveredStoreFailed?.invoke()
                    ?: run {
                        persistAndSyncKeystore()
                        rejectDeliveredMetadata(
                            flowId,
                            listOfNotNull(notificationId),
                            DeliveredMetadataRefusal.NO_STORAGE,
                            sendFailure = { fid, nid ->
                                wmpSendCredentialNotification(
                                    fid,
                                    nid,
                                    CredentialNotificationEvent.FAILURE,
                                    "credential_metadata_rejected",
                                )
                            },
                        )
                    }
                return
            }
            eventListener?.onCredentialReceived(stored)
            Timber.d("Stored issued credential format=$format batch=$batchId")
        }

        // The renewal it replaces goes only once a replacement was stored (the
        // legacy collector's rule: a rejected replacement must not leave the
        // wallet with neither batch).
        if (supersededBatchId != null && stored != null) {
            credentialStore.getAll()
                .filter { it.batchId == supersededBatchId }
                .forEach {
                    credentialStore.delete(it.id)
                    bbsHolderStateVault?.remove(it.id.toString())
                }
            removeCredentialRefreshToken(supersededBatchId)
            Timber.d("Replaced renewed credential batch $supersededBatchId with $batchId")
        }

        // The renewal relay: durably captured for the next renewCredential call.
        if (refreshToken != null && stored != null) {
            flowOffer?.let { offer ->
                setCredentialRefreshToken(
                    batchId,
                    CredentialRefreshTokenEntry(
                        refreshToken = refreshToken,
                        dpopJwk = dpopJwk,
                        dpopKeyId = null,
                        credentialIssuerIdentifier = offer.credentialIssuerIdentifier,
                        credentialConfigurationId = offer.credentialConfigurationId,
                    ),
                )
                Timber.d("Captured refresh_token for batch=$batchId issuer=${offer.credentialIssuerIdentifier}")
            }
        }

        // The attribute-diff report of a silent renewal (ISSU_59).
        if (wasRenewal && oldRenewedClaims != null && stored != null) {
            val diff = CredentialUtils.computeAttributeDiff(oldRenewedClaims, CredentialUtils.extractClaims(stored))
            if (diff.hasChanges) {
                Timber.i("Renewal of batch=$batchId changed ${diff.changed.size + diff.added.size + diff.removed.size} claim(s)")
                eventListener?.onCredentialRenewedWithAttributeDiff(stored, diff)
            }
        }

        resetIssuanceGuards()
        persistAndSyncKeystore()

        // OID4VCI §10: tell the issuer the credential was accepted - the FLOW
        // form on this engine (see [wmpSendCredentialNotification]). The
        // notification is BEST-EFFORT by design ("a failure is logged, the
        // flow it belongs to is already over") and is sent OFF the completion
        // path: the credential is stored, the guards are reset, the store is
        // synced - the user's flow is DONE. The send then runs in the
        // background scope, so a slow or failing notification forward (found
        // on-device 2026-11-15: the DPoP sign_client_auth ask to the wallet
        // times out after ~20s, the forward fails forward_failed, and the
        // whole completion handler waited it out - every issuance looked
        // like it took 20s+ when the actual flow took under 1s) never blocks
        // or delays the UI's completion. The wallet may have been torn down
        // meanwhile (a logout raced the send): a dead wallet sends nothing,
        // the issuer times the notification out per its own retry contract.
        val sendNotification: (suspend () -> Unit)? =
            if (stored != null && notificationId != null) {
                {
                    wmpSendCredentialNotification(
                        flowId = flowId,
                        notificationId = notificationId,
                        event = CredentialNotificationEvent.ACCEPTED,
                    )
                }
            } else {
                null
            }

        if (stored == null) {
            // "Succeeded" with nothing to show for it is a failure to the user:
            // the error path, so the UI's retry fires (the legacy rule).
            val reason = storeFailureReason ?: "Credential could not be processed"
            Timber.e("WMP issuance flow $flowId completed but nothing was stored: $reason")
            eventListener?.onFlowError(flowId, reason)
        } else {
            Timber.i("WMP flow $flowId complete")
            eventListener?.onFlowComplete(flowId, redirectUriOf(result))
        }
        returnToReadyState()

        // LAST, and off the completion's critical path: the §10 notification.
        if (sendNotification != null) {
            scope.launch {
                try {
                    sendNotification()
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // Best-effort, logged, never surfaced: the flow is over
                    // and the issuer's own retry contract owns the rest.
                    Timber.w(e, "The §10 credential-accepted notification failed (best-effort, flow already complete)")
                }
            }
        }
    }

    /** Back to Ready from a flow's end - the credentials re-read from the store, the user/display names kept. */
    private suspend fun returnToReadyState() {
        val current = _state.value
        val userId = (current as? WalletState.FlowActive)?.userId
            ?: (current as? WalletState.Ready)?.userId ?: ""
        val displayName = (current as? WalletState.FlowActive)?.displayName
            ?: (current as? WalletState.Ready)?.displayName
        _state.value = WalletState.Ready(
            userId = userId,
            displayName = displayName,
            credentials = credentialStore.getAll(),
        )
    }

    /** Test seam for [onWmpFlowComplete] - the completion handler without the peer plumbing. */
    internal suspend fun onWmpFlowCompleteForTest(
        flowId: String,
        result: kotlinx.serialization.json.JsonObject?,
        lifetime: Int = 0,
    ) = onWmpFlowComplete(null, flowId, result, lifetime)

    /** The completion payload's redirect_uri (the back-to-verifier link), when it carried one. */
    private fun redirectUriOf(result: kotlinx.serialization.json.JsonObject?): String? =
        (result?.get("redirect_uri") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
            ?.takeIf { it.isNotBlank() }

    /** The completion payload's §14.2 Response Code (wallet-core #138), when the
     *  verifier gated the flow — the engine decoded it off the answer's
     *  `redirect_uri` query; the SDK only relays, never generates or caches. */
    private fun responseCodeOf(result: kotlinx.serialization.json.JsonObject?): String? =
        (result?.get("response_code") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
            ?.takeIf { it.isNotBlank() }

    private suspend fun onWmpFlowComplete(
        peer: org.siros.sdk.transport.wmp.WmpPeer?,
        flowId: String,
        result: kotlinx.serialization.json.JsonObject?,
        lifetime: Int,
    ) {
        // The on-device hang hunt: name the completion's arrival and its
        // shape before any branch runs — nothing else logged between the
        // dispatch and the spinner's hang.
        Timber.i("WMP flow $flowId completing (result keys: ${result?.keys?.joinToString(",") ?: "absent"})")
        try {
            // siros-wallet-core's oid4vci completion is a single `credential`
            // member beside the renewal relay and the notification members -
            // the issuance shape, stored here. A `credentials` ARRAY is the
            // BATCH shape (issue #398): every entry is stored, one
            // StoredCredential each - never "success with nothing stored"
            // (the pre-fix handler metadata-checked the entries and discarded
            // them, the UI reporting success over lost credentials).
            // Everything else is the presentation completion set
            // ({presented}, {declined}, …), which stores nothing.
            //
            // A `credentials` ARRAY is the BATCH shape (issue #398, #28):
            // the engine's completions carry one entry per selected
            // configuration BESIDE the flow-level legacy `credential`
            // (the first entry's value) - so the ARRAY is checked FIRST
            // (the single member is the legacy view and would short-circuit
            // the batch, storing the first entry and dropping the rest -
            // found as the >1-credential-in-an-offer gap; the Swift twin
            // carries the same fix). The gate runs first - a plaintext
            // delivery after an offer is the downgrade refusal, an
            // encrypted one is filled from the wallet's own decrypted
            // response - and a CLEAN batch is then stored, entry by
            // entry, never "success with nothing stored" (the pre-#398
            // handler validated the entries and discarded them).
            if (result?.containsKey("credentials") == true) {
                val check = wmpDeliveredMetadataCheck(flowId, result)
                if (check.refusal != null) {
                    rejectDeliveredMetadata(
                        flowId,
                        check.refusal.second,
                        check.refusal.first,
                        sendFailure = { fid, nid ->
                            peer?.sendCredentialNotification(
                                flowId = fid,
                                notificationId = nid,
                                event = CredentialNotificationEvent.FAILURE,
                                eventDescription = "credential_metadata_rejected",
                            )
                        },
                    )
                    return
                }
                val entries = check.entries
                val delivered = check.delivered
                if (entries.isEmpty()) {
                    Timber.e("WMP issuance flow $flowId completed with an empty credentials batch")
                    resetIssuanceGuards()
                    eventListener?.onFlowError(flowId, "The issuance delivered no credential")
                    returnToReadyState()
                    return
                }
                // The per-entry members the gate filled (the wallet's own
                // decrypted values for an encrypted batch): the ids of the
                // configurations and the notifications, in entry order.
                val entryConfigurationIds = entries.map { entry ->
                    (entry["credential_configuration_id"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                }
                val entryNotificationIds = entries.map { entry ->
                    (entry["notification_id"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                }
                val completion = result ?: kotlinx.serialization.json.buildJsonObject { }
                // Issue #428: the attach's own rollback deletes the FAILING
                // entry; the WHOLE batch goes with it (the legacy collector's
                // deliveredStoreFailed semantics) - a credential whose
                // delivered secret could not be kept is not kept, and a batch
                // is never stored in part.
                var batchDeliveredStoreFailed = false
                entries.forEachIndexed { index, entry ->
                    handleWmpIssuanceComplete(
                        flowId,
                        entry,
                        WmpIssuanceBatchContext(
                            completion = completion,
                            index = index,
                            entryConfigurationIds = entryConfigurationIds,
                            entryNotificationIds = entryNotificationIds,
                            deliveredStoreFailed = { batchDeliveredStoreFailed = true },
                        ),
                        delivered,
                    )
                }
                if (batchDeliveredStoreFailed) {
                    rejectDeliveredMetadata(
                        flowId,
                        entryNotificationIds.mapNotNull { it },
                        DeliveredMetadataRefusal.NO_STORAGE,
                        sendFailure = { fid, nid ->
                            peer?.sendCredentialNotification(
                                flowId = fid,
                                notificationId = nid,
                                event = CredentialNotificationEvent.FAILURE,
                                eventDescription = "credential_metadata_rejected",
                            )
                        },
                    )
                }
                // The engine's per-configuration failures (#28/#46): a
                // partial batch reports WHICH configurations did not issue.
                // The completion still succeeds - the stored entries stand -
                // so these are logged for the operator, not surfaced as a
                // flow error over the success.
                (completion["failures"] as? kotlinx.serialization.json.JsonArray)?.forEach { failure ->
                    val members = failure as? kotlinx.serialization.json.JsonObject ?: return@forEach
                    val fid = (members["credential_configuration_id"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                    val reason = (members["error"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                    Timber.w("WMP issuance flow $flowId: configuration $fid failed: $reason")
                }
                return
            }
            // The single-`credential` completion (the legacy view, an
            // engine without the batch): gated the same as the batch
            // (issue #428 - this path stored WITHOUT the gate before, so a
            // plaintext delivery after a key offer or a malformed metadata
            // delivery stored ungated), then stored whole with its
            // delivered entries.
            if (result?.containsKey("credential") == true) {
                val check = wmpDeliveredMetadataCheck(flowId, result)
                if (check.refusal != null) {
                    rejectDeliveredMetadata(
                        flowId,
                        check.refusal.second,
                        check.refusal.first,
                        sendFailure = { fid, nid ->
                            peer?.sendCredentialNotification(
                                flowId = fid,
                                notificationId = nid,
                                event = CredentialNotificationEvent.FAILURE,
                                eventDescription = "credential_metadata_rejected",
                            )
                        },
                    )
                    return
                }
                handleWmpIssuanceComplete(flowId, result, null, check.delivered)
                return
            }
            val refusal = wmpDeliveredMetadataRefusal(flowId, result)
            if (refusal != null) {
                rejectDeliveredMetadata(
                    flowId,
                    refusal.second,
                    refusal.first,
                    sendFailure = { fid, nid ->
                        peer?.sendCredentialNotification(
                            flowId = fid,
                            notificationId = nid,
                            event = CredentialNotificationEvent.FAILURE,
                            eventDescription = "credential_metadata_rejected",
                        )
                    },
                )
            } else {
                Timber.i("WMP flow $flowId complete")
                // The no-match refusal marker (the engine's completion payload
                // carries refused=true when the request matched nothing): a
                // presentation completing WITHOUT it was sent, and a UI must
                // not confuse the two (found on-device: a successful
                // cross-device presentation showed "no match").
                val matchedNothing =
                    (result?.get("refused") as? kotlinx.serialization.json.JsonPrimitive)?.booleanOrNull == true
                eventListener?.onFlowComplete(flowId, redirectUriOf(result), matchedNothing)
                // The §14.2 relay beside the completion (verifier-core #136's
                // gate contract): the payload carried the code when the
                // verifier gated the flow — the out-of-band material the
                // starting browser needs. Additive beside onFlowComplete
                // (the onNoMatchingCredential precedent: both fire).
                responseCodeOf(result)?.let { code ->
                    eventListener?.onPresentationResponseCode(flowId, code, redirectUriOf(result))
                }
            }
        } finally {
            blindIssuance.drop(flowId)
            // Unlike the legacy transport's flowComplete collector, which already does this: drops what this flow's match
            // step left (including any recorded consent - see ConsentGuard's doc comment) now that it is done. Checked
            // ATOMICALLY with the clear itself, HERE and not when this callback started: the awaits above
            // (rejectDeliveredMetadata among them) can let this peer be replaced meanwhile, and a replacement peer may
            // already have reused flowId (issue #345's finding #3); a bare liveness check followed by a separate clear
            // call would still leave a window for a racing bump+clear or a racing write to land in between (finding #5).
            clearFlowMatchStateIfLive(flowId, lifetime)
        }
    }

    /** The engine connection generation each flow was first seen on (its session, which is all the engine keeps the flow for). */
    private val flowConnectionGeneration = java.util.concurrent.ConcurrentHashMap<String, Int>()

    /** Flows ended locally because their engine session is gone (see [endFlowLost]). */
    private val lostFlowIds: MutableSet<String> = java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap())

    /** The coroutine of each flow that is waiting on the app for a credential selection, so a lost flow can stop it. */
    private val selectionJobsByFlow = java.util.concurrent.ConcurrentHashMap<String, kotlinx.coroutines.Job>()

    /**
     * Whether [flowId] can no longer complete WITHIN [engine]'s own session: it was ended as lost, or it lives on an engine
     * connection that has been replaced (the engine answers an action for it with nothing: "action for unknown flow").
     *
     * Deliberately narrow: this answers "is this flow dead inside the session [engine] belongs to", nothing broader. Whether
     * [engine]'s WHOLE session has since been replaced wholesale (logout, a cut-off re-login, a fresh `connectEngine`) is a
     * different question, answered by [ConsentTicket] - conflating the two here caused a real regression (go-wallet-backend
     * #502 follow-up, issue #345): calling [endFlowLost] for a flow id that a REPLACEMENT session may have already reused
     * would tear down that NEW session's state, not just abandon the stale caller's own. See [ConsentTicket]'s doc comment.
     */
    private fun isFlowLost(engine: WalletEngineSession, flowId: String): Boolean {
        if (flowId in lostFlowIds || flowId in terminatedFlowIds) return true
        val born = flowConnectionGeneration[flowId] ?: return false
        return born != engine.connectionGeneration
    }

    /**
     * Ends flows whose engine connection is gone: a flow only exists on the engine for the life of the session that started it, so
     * once the socket is replaced or lost it can never complete and nothing the user does for it reaches anything. The listener is
     * told once ([WalletEventListener.onFlowError]), a consent or selection still waiting on the app is cancelled, the per-flow state
     * is dropped and the wallet goes back to Ready (no spinner). Nothing is sent to the engine.
     */
    private fun endFlowLost(flowId: String) {
        if (flowId in terminatedFlowIds || flowId in abandonedFlowIds) return
        // A browser authorization in progress is resumable on a new flow and socket (completeAuthorization): not lost, and the context
        // it will resume with must stay.
        if (pendingAuthorizations.containsKey(flowId)) return
        // The flow whose authorization is being resumed right now: its OWN resumption replaces the socket (completeAuthorization takes
        // the saved context out of [pendingAuthorizations] and then reconnects), so the replacement must not report it as failed - the
        // resumed flow continues under a new id and answers for the user.
        if (resumingFlowIds?.contains(flowId) == true || flowContinuations?.containsValue(flowId) == true) return
        if (!lostFlowIds.add(flowId)) return
        presentationLinks?.releaseFlow(flowId)
        Timber.w("Flow $flowId lost with its engine connection; ending it locally")
        terminatedFlowIds.add(flowId)
        // Shared issuance state is reset only when this flow owns it: a presentation lost while a new issuance has just claimed the
        // guards must not erase the new one's holder contribution, renewal lineage or in-flight marker.
        val activeFlow = _state.value as? WalletState.FlowActive
        val ownsIssuance = blindIssuance.wasOffered(flowId) ||
            (activeFlow?.flowId == flowId && activeFlow.flowType == WalletState.FlowActive.FLOW_TYPE_ISSUANCE)
        selectionJobsByFlow.remove(flowId)?.cancel()
        stopZkSigning(flowId, refuse = false)
        clearFlowMatchState(flowId)
        pscIssuerByFlow.remove(flowId)
        // The key goes now; what was already opened stays for the grace period so a buffered completion is not lost.
        blindIssuance.retire(flowId)
        scope.launch {
            kotlinx.coroutines.delay(BLIND_STALE_GRACE_MS)
            blindIssuance.purgeStale(BLIND_STALE_GRACE_MS)
            blindIssuance.drop(flowId) // the flow has ended: its marker must not consume capacity for good
        }
        discardZkIssuancePreparation(flowId)
        flowConnectionGeneration.remove(flowId)
        if (ownsIssuance) resetIssuanceGuards()
        eventListener?.onFlowError(flowId, FLOW_LOST_MESSAGE)
        val current = _state.value
        if (current is WalletState.FlowActive && current.flowId == flowId) {
            _state.value = readyState(current.userId, current.displayName, current.credentials)
        }
    }

    /** The active flow (and any other known one) lost its connection: the state of the engine session says so. */
    /**
     * An issuance whose `flow_start` was sent but whose first progress has not arrived is still pending: no flow id yet, so neither
     * sweep can find it. When its connection is gone it can never be answered: retired like a cancelled start (a newer attempt, which
     * bumps the epoch and clears [issuanceStartSent], is untouched), the app is told once, no spinner, no stranded in-flight guard.
     */
    private fun endSentPendingStartLost(newGeneration: Int?) {
        if (!issuanceStartSent) return
        val sentOn = issuanceStartGeneration
        if (newGeneration != null && sentOn >= newGeneration) return
        val pending = (_state.value as? WalletState.FlowActive)?.takeIf { it.isPending } ?: return
        Timber.w("Issuance start sent on connection $sentOn lost before its first progress; ending it locally")
        issuanceStartEpoch.incrementAndGet()
        issuanceStartSession?.let { abandonedStarts.add(AbandonedStart(System.currentTimeMillis(), it, sentOn)) }
        issuanceStartSent = false
        resetIssuanceGuards()
        eventListener?.onFlowError(pending.flowId, FLOW_LOST_MESSAGE)
        _state.value = readyState(pending.userId, pending.displayName, pending.credentials)
    }

    private fun endFlowsOnConnectionLoss() {
        engineSession?.let { presentationLinks?.releaseUpTo(it.connectionGeneration) }
        endSentPendingStartLost(null)
        val active = (_state.value as? WalletState.FlowActive)?.takeIf { !it.isPending }?.flowId
        val ids = LinkedHashSet<String>()
        active?.let { ids.add(it) }
        ids.addAll(selectionJobsByFlow.keys)
        ids.forEach { endFlowLost(it) }
        engineSession?.let { endResumedStartLost(it.connectionGeneration) }
    }

    /** Flows first seen on a connection older than [generation] are gone with it. */
    private fun endFlowsOfOlderConnections(generation: Int) {
        flowConnectionGeneration.entries.filter { it.value < generation }.forEach { endFlowLost(it.key) }
    }

    /**
     * The engine session got a new socket (connection [generation]): the response keys of the flows that lived on an older one
     * are dropped now, and what they had opened is kept for [BLIND_STALE_GRACE_MS] only, so a completion that was already
     * buffered can still be processed against it.
     */
    private fun onEngineSocketReplaced(generation: Int) {
        // What was started on the connections that are gone can never be answered.
        presentationLinks?.releaseOlderThan(generation)
        // The engine keeps a flow only as long as its session: the flows of an older socket can never complete.
        endFlowsOfOlderConnections(generation)
        // After the sweep (which spares a flow whose resumption is under way), so the lost resumption is reported exactly once.
        endResumedStartLost(generation - 1)
        endSentPendingStartLost(generation)
        blindIssuance.markStaleBefore(generation)
        scope.launch {
            kotlinx.coroutines.delay(BLIND_STALE_GRACE_MS)
            blindIssuance.purgeStale(BLIND_STALE_GRACE_MS)
        }
    }

    /**
     * Closes [peer] (captured BEFORE the field is nulled, which the old asynchronous `wmpPeer?.close()` read AFTER and so never
     * closed it) on a scope of its own: a `destroy()` cancels the wallet's scope and must not cancel the close.
     */
    private fun closeWmpPeer(peer: org.siros.sdk.transport.wmp.WmpPeer?) {
        // Both callers (endSessionLocally, destroy) already invalidate every live ConsentTicket before this runs - via
        // clearPerFlowAuthorizationState's consentEpoch bump, or isDestroyed, respectively.
        if (peer == null) return
        kotlinx.coroutines.CoroutineScope(Dispatchers.IO).launch {
            kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
                try {
                    peer.close()
                } catch (e: Exception) {
                    Timber.w(e, "Closing the WMP peer failed (non-fatal)")
                }
            }
        }
    }

    /**
     * The OpenID4x profile this wallet runs over [peer]: every callback is the wallet's own. A callback that reaches the wallet
     * after the session it was built for has ended (a logout or destroy; the peer has a scope of its own and may still deliver
     * a request) is refused BEFORE it allocates anything.
     */
    private fun wmpProfile(
        peer: org.siros.sdk.transport.wmp.WmpPeer?,
        // THIS peer's own epoch, from connectViaWmp's clearPerFlowAuthorizationState return value - never a separate
        // consentEpoch read (see clearPerFlowAuthorizationState's doc comment on why).
        lifetime: Int,
        // THIS peer's own connectionScope, from connectViaWmp - see connectionScope's doc comment. Every suspending
        // callback below runs under THIS scope's own Job (via withContext(peerJob), not a fresh async/launch of its own -
        // that would dispatch onto peerScope's own dispatcher, needing it to be independently pumped, which a caller
        // driving this via a plain runBlocking rather than its own event loop may never do; withContext(peerJob) instead
        // keeps running on whatever dispatcher the peer itself invokes these on, only ADDING peerJob as the job a
        // cancellation is checked against) so a replacement/teardown cancels it outright - it can never resume PAST a
        // suspension (credentialStore.getAll() among them) to act on stale state. Structural, not just the
        // requireLive()/ConsentTicket checks below (go-wallet-backend#502 follow-up, issue #345, round 4).
        peerScope: CoroutineScope,
    ): org.siros.sdk.transport.wmp.openid4x.OpenID4xProfile {
        // Bound to the lifetime of THIS peer (ended by logout, destroy, the re-login teardown and the replacement of the peer),
        // not to [sessionGeneration]: a registration or login bumps that right AFTER connecting, which would end every
        // callback of the connection it has just made. consentEpoch is the SAME counter ConsentTicket uses for the legacy
        // transport - one mechanism for both.
        val peerJob = checkNotNull(peerScope.coroutineContext[kotlinx.coroutines.Job]) { "peerScope must carry a Job" }
        fun isLive() = !isDestroyed && consentEpoch == lifetime
        fun requireLive() {
            if (!isLive()) throw WalletException("This wallet session has ended")
        }
        return org.siros.sdk.transport.wmp.openid4x.OpenID4xProfile(
            org.siros.sdk.transport.wmp.openid4x.OpenID4xConfig(
                onSignRequest = { flowId, params ->
                    // The epoch is read BEFORE the liveness check and travels into the key claim, which re-checks it: a teardown
                    // between the check and the claim is then noticed (the two are separate operations).
                    val epoch = blindIssuance.epoch
                    requireLive()
                    signDispatchHook?.invoke()
                    withContext(peerJob) { handleWmpSignRequestAt(flowId, params, epoch) }
                },
                onMatchRequest = { flowId, payload ->
                    // Same liveness gate as onSignRequest, and for the same reason: handleWmpMatchRequest now records
                    // consent (see ConsentGuard's doc comment) - an old peer's buffered/in-flight callback must not be able
                    // to recreate a consent record for a flow id after teardown has already cleared it.
                    requireLive()
                    wmpMatchTicketIssueHook?.invoke()
                    // Built from `lifetime` (THIS peer's own captured epoch), never a fresh issueConsentTicket read: a
                    // replacement can land between requireLive() passing and that read, which would hand an old peer's
                    // callback a ticket for the NEW epoch and let its later write through (issue #345 finding #1). Run
                    // under peerJob (issue #345 finding #3's WMP shape): requireLive() above only proves liveness at
                    // this instant, not at the write that follows whatever this suspends on (finding #2) - peerJob being
                    // cancelled on replacement means this cannot resume past that suspension at all, regardless.
                    withContext(peerJob) { handleWmpMatchRequest(flowId, payload, ConsentTicket(lifetime, flowId)) }
                },
                onTrustEvaluation = { flowId, payload -> withContext(peerJob) { handleWmpTrustEvaluation(flowId, payload) } },
                // onComplete/onError are fire-and-forget notifications (nothing reads a response from them), unlike
                // onSignRequest/onMatchRequest/onTrustEvaluation: those three's OWN OpenID4xProfile wrapper already
                // catches any exception their handler throws and turns it into a declared refusal the engine is
                // waiting for - a sensible outcome for a request shape. handleComplete/handleError have no such
                // wrapper, so entering withContext(peerJob) with an ALREADY-cancelled peerJob (a replacement/teardown
                // that raced ahead of this callback) throws CancellationException straight out to the peer - there is
                // no refusal to send for a terminal notification, so this is caught and swallowed here instead: the
                // outcome (nothing happens) is identical to what onWmpFlowComplete/onWmpFlowError's own lifetime check
                // below would have done anyway, just reached via cancellation rather than by suspending past it
                // (go-wallet-backend#502 follow-up, issue #345, round 4).
                onComplete = { flowId, result ->
                    try {
                        withContext(peerJob) { onWmpFlowComplete(peer, flowId, result, lifetime) }
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        if (!currentCoroutineContext().isActive) throw e
                        // A completion silently dropped (the spinner never
                        // clears; found on-device: the nym_auth presentation
                        // succeeded verifier-side and the wallet hung on
                        // "contacting verifier"): this is the ONLY place that
                        // can happen silently, so it names itself.
                        Timber.e(e, "WMP completion for $flowId dropped: the peer job no longer runs it")
                    } catch (e: Exception) {
                        Timber.e(e, "WMP completion for $flowId failed")
                        // The flow ENDED server-side; the local state must
                        // still clear or the spinner hangs forever.
                        runCatching { resetIssuanceGuards() }
                        runCatching { returnToReadyState() }
                        runCatching { eventListener?.onFlowError(flowId, "The flow completed but the wallet could not process it: ${e.message}") }
                    }
                },
                onError = { flowId, code, message ->
                    try {
                        withContext(peerJob) { onWmpFlowError(flowId, code, message, lifetime) }
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        if (!currentCoroutineContext().isActive) throw e
                    } catch (e: Exception) {
                        Timber.e(e, "WMP error handling for $flowId failed")
                        // The flow ENDED server-side - the engine's error was
                        // its terminal message - so the local state must still
                        // clear or the spinner hangs forever on "initializing"
                        // and issuanceInFlight blocks every later start with
                        // "Another issuance is already in progress" (the
                        // same ladder onComplete already carries; found
                        // driving an SDK-wallet test round: an error response
                        // during issuance left the wallet stuck, never
                        // reaching onWmpFlowError's own resets).
                        runCatching { resetIssuanceGuards() }
                        runCatching { returnToReadyState() }
                        runCatching { eventListener?.onFlowError(flowId, "The flow failed and the wallet could not process its error: ${e.message}") }
                    }
                },
                onCancel = { flowId -> onWmpFlowCancel(flowId, lifetime) },
                // ── siros-wallet-core's typed asks and progress. The same
                // liveness/peerJob discipline as the callbacks above: a
                // callback of a REPLACED peer can neither resume past its
                // replacement nor act on stale state. onProgress follows the
                // onComplete/onError fire-and-forget pattern (a terminal
                // notification has no refusal to send); the ask callbacks
                // follow onSignRequest's (the profile turns a thrown
                // exception into the ask's own refusal shape).
                onProgress = { flowId, step, payload ->
                    try {
                        withContext(peerJob) { handleWmpProgress(flowId, step, payload) }
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        if (!currentCoroutineContext().isActive) throw e
                    }
                },
                onProofSign = { parent, params ->
                    requireLive()
                    withContext(peerJob) { handleWmpProofSign(parent, params) }
                },
                onSigningKey = { parent, keyId ->
                    requireLive()
                    withContext(peerJob) { handleWmpSigningKey(parent, keyId) }
                },
                onConsent = { parent, params ->
                    requireLive()
                    withContext(peerJob) { handleWmpConsent(parent, params) }
                },
                onTxCode = { parent ->
                    requireLive()
                    withContext(peerJob) { handleWmpTxCode(parent) }
                },
                onAuthorization = { parent, url ->
                    requireLive()
                    try {
                        withContext(peerJob) { handleWmpAuthorizationAsk(parent, url) }
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        if (!currentCoroutineContext().isActive) throw e
                    }
                },
                onVpRequest = { parent, params ->
                    requireLive()
                    withContext(peerJob) { handleWmpVpRequest(parent, params, blindIssuance.epoch) }
                },
                onDpopProof = { parent, params ->
                    requireLive()
                    withContext(peerJob) { handleWmpDpopProof(parent, params) }
                },
                onAttestation = { parent, params ->
                    requireLive()
                    withContext(peerJob) { handleWmpAttestation(parent, params) }
                },
                // Issue #59 (wallet-core): the client-held response keys —
                // the WALLET generates the pair and opens the relayed JWE.
                onResponseEncryptionKey = { parent, params ->
                    requireLive()
                    withContext(peerJob) { handleWmpResponseEncryptionKey(parent, params) }
                },
                onDecryptCredentialResponse = { parent, params ->
                    requireLive()
                    withContext(peerJob) { handleWmpDecryptCredentialResponse(parent, params) }
                },
            )
        )
    }

    /** The orchestrator cancelled a WMP flow: its response key, opened response and match/consent state are released. */
    private fun onWmpFlowCancel(flowId: String, lifetime: Int) {
        blindIssuance.drop(flowId)
        // Only this flow's OWN peer may clear its state: a peer already replaced must not touch a flow id a REPLACEMENT
        // peer may have already reused (issue #345's finding #3) - checked ATOMICALLY with the clear itself, under the
        // same lock clearPerFlowAuthorizationState/recordIfCurrent use (issue #345's finding #5: a bare isLive() check
        // here, then a separate clearFlowMatchState call, leaves a window for a racing bump+clear or a racing write).
        clearFlowMatchStateIfLive(flowId, lifetime)
        // Issue #62: the CANCEL path is the engine's flow-abort for an issuance
        // refusal (the 400s of the Spherity chain arrive as flow cancels, not
        // flow errors) - and this handler had NO UI reset. The spinner stayed
        // "Initializing..." forever, the flow dead on both sides, nothing to
        // cancel (onWmpFlowError's reset never runs - no error event exists).
        // The cancel of the wallet's OWN issuance flow ends it here exactly as
        // the error path does (#9847's comment): the guards reset, the state
        // returns ready. A non-issuance flow's cancel touches nothing. The
        // ready-state return is suspend (the evented path) - launched on the
        // wallet scope, the class's own eventing pattern.
        resetIssuanceGuards()
        scope.launch { returnToReadyState() }
    }

    /** A WMP flow failed: the listener is told, and the flow's response key, opened response and match/consent state are released. */
    private suspend fun onWmpFlowError(flowId: String, code: String?, message: String?, lifetime: Int) {
        Timber.e("WMP flow $flowId error: $code — $message")
        blindIssuance.drop(flowId)
        // Only this flow's OWN peer may clear its state - see onWmpFlowCancel's identical comment (issue #345's findings
        // #3 and #5). Checked HERE, not when this callback started: the awaits above (rejectDeliveredMetadata-equivalent
        // work elsewhere) can let this peer be replaced meanwhile.
        clearFlowMatchStateIfLive(flowId, lifetime)
        // The failed flow's spinner ends here: the engine's error already ended the
        // flow server-side, and without this reset the wallet stayed "Initializing"
        // forever with the flow gone (found driving the GDC issuance - the error
        // dialog's Cancel had nothing left to cancel, the state was already dead).
        resetIssuanceGuards()
        returnToReadyState()
        if (!reportPseudonymCommitmentConflict(flowId, code, message)) {
            eventListener?.onFlowError(flowId, "$code: $message")
        }
    }

    // ── siros-wallet-core's typed asks and progress (the HTTP_SSE / LOCAL engines) ──
    //
    // The same handlers the legacy collectors feed, reached through the typed-ask
    // dialect instead: every ask is answered by the profile's own machinery (the
    // refusal shapes live there), so these return the wallet's answers or throw -
    // a throw becomes the ask's refusal, never a stranded timeout.

    /**
     * A flow progress on the WMP path. Carries the interactive steps the legacy
     * collector handles one-for-one: `authorization_required` - the OAuth hand-over
     * (both dialects: go-wmp relays the Go engine's step, siros-wallet-core emits
     * its own with the same members) and, in go-wmp's dialect, the tx_code variant
     * (the Rust engine asks tx_code as a child flow instead - see [handleWmpTxCode]).
     */
    private suspend fun handleWmpProgress(flowId: String?, step: String?, payload: kotlinx.serialization.json.JsonObject?) {
        if (flowId == null) return
        // The first event of a WMP flow tells the presentation-link ledger which
        // connection it belongs to (noteFlowId's WMP counterpart - no resume
        // bookkeeping: a WMP authorization resumes on its ORIGINAL flow id).
        presentationLinks?.associate(flowId, wmpConnectionGeneration)
        // A pending issuance start (PENDING_FLOW_ID until the engine's first
        // event) learns its flow id here - the wallet chose the id at the start,
        // but the state only adopts it once the flow is real server-side.
        val current = _state.value
        if (current is WalletState.FlowActive && current.isPending && current.flowType == WalletState.FlowActive.FLOW_TYPE_ISSUANCE) {
            _state.value = WalletState.FlowActive(
                userId = current.userId, displayName = current.displayName,
                flowId = flowId, flowType = current.flowType, status = current.status,
                credentials = current.credentials,
            )
        }

        if (step != "authorization_required") return
        val payloadType = payload?.get("type")?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull }
        if (payloadType == "tx_code") {
            // go-wmp's dialect: the step asks, the action answers. siros-wallet-core
            // never sends this shape (its tx_code is a child flow), so this branch
            // is the Go engine's alone.
            val txCode = eventListener?.onTxCodeRequired(
                flowId = flowId,
                description = payload?.get("message")?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull },
            )
            if (txCode != null) {
                Timber.i("Providing tx_code for flow $flowId")
                try {
                    wmpPeer?.sendFlowAction(
                        flowId,
                        org.siros.sdk.transport.wmp.openid4x.OID4Action.PROVIDE_TX_CODE,
                        kotlinx.serialization.json.buildJsonObject {
                            put("tx_code", kotlinx.serialization.json.JsonPrimitive(txCode))
                        },
                    )
                } catch (e: Exception) {
                    Timber.w(e, "Sending provide_tx_code for flow $flowId failed")
                }
            } else {
                Timber.w("No tx_code provided for flow $flowId")
            }
            return
        }
        handleWmpAuthorizationRequired(flowId, payload)
    }

    /**
     * The `authorization_required` progress (the OAuth browser hand-over): saves the
     * resume context BEFORE handing the user to the browser, then tells the listener -
     * the legacy collector's identical sequence. siros-wallet-core stashes the PKCE
     * verifier server-side and resumes on the ORIGINAL flow id via `authorize`, so the
     * WMP path needs no reconnect-and-restart (completeAuthorization sends the action).
     */
    private fun handleWmpAuthorizationRequired(flowId: String, payload: kotlinx.serialization.json.JsonObject?) {
        fun member(name: String): String? =
            payload?.get(name)?.let { (it as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull }
        val authUrl = member("authorization_url") ?: return
        val redirectUri = member("expected_redirect_uri")
        val state = member("state")
        val offerJson = payload?.get("credential_offer")?.let { json.encodeToString(kotlinx.serialization.json.JsonElement.serializer(), it) }
        val rewrittenUrl = config.urlRewriter?.invoke(authUrl) ?: authUrl
        val effectiveState = state ?: uriQueryParameter(rewrittenUrl, "state") ?: ""
        Timber.d("Authorization required: url=$rewrittenUrl state=$effectiveState")
        if (redirectUri != null) {
            pendingAuthorizations[flowId] = PendingAuthorization(
                offerJson = offerJson,
                redirectUri = redirectUri,
                codeVerifier = member("code_verifier"),
                state = effectiveState,
                authorizationContext = member("authorization_context"),
                issuanceEpoch = issuanceStartEpoch.get(),
            )
        }
        eventListener?.onAuthorizationRequired(
            flowId = flowId,
            authorizationUrl = rewrittenUrl,
            redirectUri = redirectUri ?: "",
            state = effectiveState,
        )
    }

    /**
     * The `authorization` ask itself (siros-wallet-core's dialect): the context was
     * already saved and the listener already told by the `authorization_required`
     * progress that always precedes the ask, so this only completes the ask. The
     * fallback (a progress that never arrived) still hands the URL over rather than
     * leaving the user at a dead flow.
     */
    /** One query parameter of a URL, URL-decoded; null when the URL or the parameter is malformed/absent (java.net.URI, not android.net.Uri: this must read in plain unit tests too). */
    private fun uriQueryParameter(url: String, name: String): String? = try {
        val query = java.net.URI(url).query ?: return null
        query.split('&').mapNotNull { pair ->
            val i = pair.indexOf('=')
            if (i > 0) {
                java.net.URLDecoder.decode(pair.substring(0, i), "UTF-8") to java.net.URLDecoder.decode(pair.substring(i + 1), "UTF-8")
            } else {
                null
            }
        }.firstOrNull { it.first == name }?.second
    } catch (e: Exception) {
        null
    }

    private fun handleWmpAuthorizationAsk(parentFlowId: String, url: String) {
        if (pendingAuthorizations.containsKey(parentFlowId)) return
        Timber.w("An authorization ask for flow $parentFlowId arrived with no saved context; handing the URL over anyway")
        val rewrittenUrl = config.urlRewriter?.invoke(url) ?: url
        // Best-effort: the progress that precedes the ask normally carries the
        // state; a URL that cannot be parsed still hands the user over.
        val state = uriQueryParameter(rewrittenUrl, "state") ?: ""
        eventListener?.onAuthorizationRequired(
            flowId = parentFlowId,
            authorizationUrl = rewrittenUrl,
            redirectUri = "",
            state = state,
        )
    }

    /**
     * The bare `sign` ask: one raw signature over the engine-built proof input, with
     * the named key - or the wallet's default proof key when unnamed, which MUST be
     * the same key whose JWK [handleWmpSigningKey] published (the engine puts that
     * JWK in the proof header).
     */
    private suspend fun handleWmpProofSign(
        parentFlowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.EngineSignParams,
    ): ByteArray {
        // The engine's client-auth key is a VIRTUAL name (wallet-core's
        // token.rs `CLIENT_AUTH_KEY_ID` = "client-auth", the fallback when
        // the flow carries no explicit `client_key_kid`): the wallet maps it
        // to its OAuth Client Attestation instance key — the very key
        // `sign_client_auth` signs with internally (Spherity's token step
        // asked sign::5 with it, the keystore has no key of that literal
        // name, and the ask refused — found in the 2026-11-19 20:13 scan,
        // wallet-core #72).
        val requestedKey = params.keyId
        val keyId = when (requestedKey) {
            "client-auth" -> ensureInstanceKeyId()
            else -> requestedKey ?: keystore.publicKeyJwk(null)?.keyId
                ?: throw WalletException("This keystore cannot name its default proof key for an unnamed sign ask")
        }
        val signature = keystore.signJwsSignature(keyId, params.toSignBytes, params.algorithm ?: "ES256")
            ?: throw WalletException("This keystore cannot sign an engine proof's signing input")
        Timber.i("Proof signed for flow $parentFlowId (key=$keyId)")
        return signature
    }

    /** The `signing_key` ask: the named key's public JWK, or the default proof key's. */
    private suspend fun handleWmpSigningKey(
        parentFlowId: String,
        keyId: String?,
    ): org.siros.sdk.transport.wmp.openid4x.EngineSigningKeyResult {
        val key = keystore.publicKeyJwk(keyId)
        if (key == null) {
            Timber.w("No public JWK for the signing_key ask (key=${keyId ?: "default"}) - the proof header stays bare")
            return org.siros.sdk.transport.wmp.openid4x.EngineSigningKeyResult(jwk = null)
        }
        return org.siros.sdk.transport.wmp.openid4x.EngineSigningKeyResult(jwk = key.publicKeyJWK)
    }

    /**
     * Issue #59 (wallet-core): the `response_encryption_key` ask — the WALLET
     * generates the pair for the engine's encryption offer and answers with
     * the public JWK; the private half stays here (the issuer's JWE opens
     * through [handleWmpDecryptCredentialResponse], nowhere else). The
     * engine's ask carries the negotiated §7.3 pair, so the wallet generates
     * FOR IT — [BlindIssuance.offer] holds the per-flow key, the same
     * machinery the legacy sign-sub-flow path uses.
     */
    private suspend fun handleWmpResponseEncryptionKey(
        parentFlowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.EngineResponseEncryptionKeyParams,
    ): org.siros.sdk.transport.wmp.openid4x.EngineResponseEncryptionKeyResult {
        val request = org.siros.sdk.transport.CredentialResponseEncryptionRequest(
            alg = params.alg,
            enc = params.enc,
            required = true,
        )
        // The parent flow's key state (the ask rides the issuance flow's
        // child): the public JWK goes to the engine for the request's offer;
        // blindIssuance holds the pair for the decrypt ask.
        val publicJwk = blindIssuance.offer(parentFlowId, request, epoch = blindIssuance.epoch)
            ?: throw IllegalStateException("The wallet cannot decrypt the negotiated pair (${params.alg}/${params.enc})")
        return org.siros.sdk.transport.wmp.openid4x.EngineResponseEncryptionKeyResult(
            publicJwk = publicJwk,
        )
    }

    /**
     * Issue #59 (wallet-core): the `decrypt_credential_response` ask — the
     * engine relays the issuer's JWE whole, and the WALLET opens it with its
     * held private half ([BlindIssuance.open], the same machinery the
     * legacy decrypt path uses). The plaintext response JSON goes back to
     * the engine; the key and the plaintext never travel together.
     */
    private suspend fun handleWmpDecryptCredentialResponse(
        parentFlowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.EngineDecryptCredentialResponseParams,
    ): org.siros.sdk.transport.wmp.openid4x.EngineDecryptCredentialResponseResult {
        try {
            // Issue #59: the SAME validated decrypt as the legacy path —
            // openBody returns the response body it opened AND the
            // control; the engine gets the body (it parses the response),
            // the wallet keeps the key and the retained state.
            val (body, _) = blindIssuance.openBody(parentFlowId, params.jwe, params.deferred)
            return org.siros.sdk.transport.wmp.openid4x.EngineDecryptCredentialResponseResult(
                response = body,
            )
        } catch (e: org.siros.sdk.wallet.BlindIssuanceException) {
            // A response the wallet read but rejected is still reported to
            // the issuer, before the flow ends — the legacy path's rule.
            e.notificationId?.let {
                wmpPeer?.sendCredentialNotification(
                    flowId = parentFlowId,
                    notificationId = it,
                    event = CredentialNotificationEvent.FAILURE,
                    eventDescription = "credential_response_rejected",
                )
            }
            throw e
        }
    }

    /**
     * The `consent` ask: the user's own YES/NO on the matched presentation. The
     * listener's default declines (fail closed); a null listener is the same refusal.
     */
    private suspend fun handleWmpConsent(
        parentFlowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.EngineConsentParams,
    ): Boolean {
        // The verifier's own display name (the trust evaluation's entityName -
        // the same source the other consent surfaces render), so the consent
        // sentence has a subject ("<verifier> is asking you to share…"): the
        // engine's ask carries the purpose alone (found on-device: the dialog
        // read "is asking you to share…" with no subject at all).
        val trust = lastTrustResults[parentFlowId]
        val verifierName = trust?.entityName
        val verifierId = trust?.identifier
        // The per-credential selections this ask covers (the match step's
        // record): the consent UI can group the claims under their
        // credentials instead of rendering the engine's flat
        // across-selections list (found on-device: two matched credentials
        // both carrying 'nl' read as "the value 'nl'" twice with no grouping).
        val allCreds = credentialStore.getAll()
        val selections = synchronized(consentLock) { pendingMatchResultsByFlow[parentFlowId] }
            ?.flatMap { r -> r.candidates.map { c -> c.id.toString() to r } }
            ?.mapNotNull { (cid, r) ->
                val id = cid.toLongOrNull() ?: return@mapNotNull null
                // THIS credential's own claims (the entry groups them under
                // its name, so the same claim across two credentials reads
                // as two rows rather than a duplicated bare list).
                val claims = r.requestedClaims.mapNotNull { it.lastOrNull() }.distinct()
                    .ifEmpty { null }
                org.siros.sdk.wallet.WalletEventListener.ConsentSelection(
                    credentialId = id,
                    // The verifier's own query id ("diploma", "mDL") is the
                    // semantic type name - the title's type label.
                    credentialName = allCreds.find { it.id == id }?.let { cred ->
                        CredentialUtils.credentialTitle(cred, r.queryId)
                    },
                    claims = claims,
                )
            }
            .orEmpty()
        val consented = eventListener?.onConsentRequested(
            flowId = parentFlowId,
            purpose = params.purpose,
            verifierName = verifierName,
            verifierId = verifierId,
            requestedClaims = params.requestedClaims,
            selections = selections,
        ) ?: false
        if (!consented) Timber.i("The user declined the consent ask for flow $parentFlowId")
        return consented
    }

    /**
     * The `tx_code` ask: the transaction code from the user. The listener's null
     * (its default) cancels: a refused ask rather than an invented code.
     */
    private suspend fun handleWmpTxCode(parentFlowId: String): String {
        val code = eventListener?.onTxCodeRequired(flowId = parentFlowId, description = null)
            ?: throw WalletException("No tx_code provided for flow $parentFlowId")
        return code
    }

    /**
     * The `presentation` ask: the wallet's own selections come back, and the wallet
     * builds and signs the VP token for them - the SAME sign_presentation path the
     * go-wmp dialect drives (audience validation, the TS12 transaction-data
     * pipeline, the consent record), reached through a synthesized
     * [org.siros.sdk.transport.wmp.openid4x.SignSubFlowParams] so the two dialects
     * share one implementation. The result rides `vp_token`; a
     * [org.siros.sdk.transport.wmp.openid4x.SignRefusedException] or a
     * [org.siros.sdk.credentials.TransactionDataError] propagates for the profile to
     * turn into the structured refusal the verifier learns (never a flow error).
     */
    private suspend fun handleWmpVpRequest(
        parentFlowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.EngineVpParams,
        epoch: Long,
    ): org.siros.sdk.transport.wmp.openid4x.EngineVpResult {
        val synthesized = org.siros.sdk.transport.wmp.openid4x.SignSubFlowParams(
            action = "sign_presentation",
            nonce = params.nonce.orEmpty(),
            audience = params.audience.orEmpty(),
            parentFlowId = parentFlowId,
            credentialsToInclude = params.selections.map {
                // The disclosure chain's first link, verbatim: what the
                // engine's DCQL match asked to disclose for this selection
                // (found auditing an over-disclosure report - the verifier
                // received more than the query asked for; each link now logs).
                Timber.d(
                    "vp ask: query=%s credential=%s disclosedClaims=%s",
                    it.credentialQueryId, it.credentialId, it.disclosedClaims,
                )
                org.siros.sdk.transport.engine.CredentialRef(
                    credentialQueryId = it.credentialQueryId,
                    credentialId = it.credentialId,
                    disclosedClaims = it.disclosedClaims,
                )
            },
            responseUri = params.responseUri,
            verifierJwkThumbprint = params.verifierJwkThumbprint,
            verifierSessionId = params.verifierSessionId,
            transactionData = params.transactionData.takeIf { it.isNotEmpty() }?.map {
                // The raw base64url entry is the only trustworthy member - the
                // TS12 pipeline decodes it itself.
                org.siros.sdk.transport.wmp.openid4x.TransactionData(type = "", raw = it)
            },
            // The wallet's ZK policy gate reads these (signed +
            // signature_verification == "verified", and the encrypted-response
            // leg); the JARM audience is the verified_request's
            // certificate-authenticated client_id. Found on-device twice: the
            // members ride the ask since engine v0.2.4/#33 but this synthesis
            // dropped them - EngineVpParams lacked them, so the gate refused
            // every zkp_req sign ask at step=unsigned-request.
            verifiedRequest = params.verifiedRequest,
            responseEncryption = params.responseEncryption,
            // The engine wraps the answer in the JARM itself - this dialect
            // answers the vp_token, the wallet never builds the JWE.
            encryptForVerifier = false,
        )
        val signed = handleWmpSignRequestAt(parentFlowId, synthesized, epoch)
        // The engine relays direct_post.jwt encryption itself, so the
        // synthesis marks encryptForVerifier=false and EVERY sign arm (the
        // ZK pipeline and the plain SCA path both) answers the vp_token —
        // a responseJwe here is a routing fault, never a legitimate answer.
        val vpToken = signed.vpToken
            ?: throw WalletException("The presentation ask produced no vp_token (an encrypted response has no WMP carriage in this dialect)")
        return org.siros.sdk.transport.wmp.openid4x.EngineVpResult(vpToken = vpToken)
    }

    /**
     * The `dpop_proof` ask: a proof with the CLIENT-held key the flow named
     * ([org.siros.sdk.transport.wmp.openid4x.EngineDpopProofParams.keyId] - the
     * renewal's dpop_key_id; a fresh issuance's engine-held key never asks). The
     * ask's `access_token` is the raw token - RFC 9449's `ath` is its SHA-256, and
     * the wallet computes it (the engine never sees the hash input's pre-image
     * requirement wrong: it simply does not hash for the client-held key).
     */
    private suspend fun handleWmpDpopProof(
        parentFlowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.EngineDpopProofParams,
    ): org.siros.sdk.transport.wmp.openid4x.EngineDpopProofResult {
        val keyId = params.keyId
            ?: return org.siros.sdk.transport.wmp.openid4x.EngineDpopProofResult(proof = null)
        val htm = params.htm ?: throw WalletException("A dpop_proof ask without htm")
        val htu = params.htu ?: throw WalletException("A dpop_proof ask without htu")
        val ath = params.accessToken?.takeIf { it.isNotBlank() }?.let { token ->
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(token.toByteArray(Charsets.UTF_8))
            java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
        }
        val proof = try {
            keystore.generateDPoPProof(
                keyId = keyId,
                htm = htm,
                htu = htu,
                nonce = params.nonce?.takeIf { it.isNotBlank() },
                accessTokenHash = ath,
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // Unavailable is a legal answer (the engine falls back to its own key),
            // but it is still worth the log - the renewal wanted THIS key.
            Timber.w(e, "The client-held DPoP proof for flow $parentFlowId failed; answering unavailable")
            return org.siros.sdk.transport.wmp.openid4x.EngineDpopProofResult(proof = null)
        }
        return org.siros.sdk.transport.wmp.openid4x.EngineDpopProofResult(proof = proof)
    }

    /**
     * The `attestation` ask: the OAuth client attestation (WIA + PoP) for the
     * issuer's authorization server - the same [buildClientAuth] the legacy
     * `request_attestation` drives.
     */
    private suspend fun handleWmpAttestation(
        parentFlowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.EngineAttestationParams,
    ): org.siros.sdk.transport.wmp.openid4x.EngineAttestationResult {
        val material = buildClientAuth(
            parentFlowId,
            ClientAuthRequest(
                audience = params.audience,
                issuer = params.clientId,
            ),
        )
        return org.siros.sdk.transport.wmp.openid4x.EngineAttestationResult(
            wia = material.wia,
            pop = material.pop,
        )
    }

    // ── the client-initiated WMP flow starts (siros-wallet-core) ──

    /** A fresh client-chosen flow id - the WMP protocol's flow ids are the wallet's own (the engine registers them). */
    private fun wmpNewFlowId(): String = "flow-${java.util.UUID.randomUUID()}"

    /**
     * The engine's OID4VP start params for a deep link: the link's own
     * query members, verbatim and percent-decoded (the by-reference
     * `request_uri` - an https URL the engine fetches - the `client_id`,
     * the inline `request` of a by-value link). The engine's params
     * contract is "the link string, or the query members" - never the
     * whole link AS a request_uri: the engine treats that member as a
     * URL to fetch, and handing it the `openid4vp://` URI made it try to
     * fetch its own deep link (found on-device: the HTTP port's scheme
     * refusal crashed the flow; the engine's fetch guard now refuses it
     * with a reason instead).
     *
     * A link with no query is the bare-reference form (a request-object
     * URL, a URN): the request_uri itself.
     */
    private fun openid4vpStartParams(link: String): kotlinx.serialization.json.JsonObject {
        val query = link.substringAfter('?', "")
        if (query.isEmpty()) {
            return kotlinx.serialization.json.buildJsonObject {
                put("request_uri", kotlinx.serialization.json.JsonPrimitive(link))
            }
        }
        return kotlinx.serialization.json.buildJsonObject {
            for (member in query.split('&')) {
                val idx = member.indexOf('=')
                if (idx <= 0) continue
                put(
                    java.net.URLDecoder.decode(member.substring(0, idx), "UTF-8"),
                    kotlinx.serialization.json.JsonPrimitive(
                        java.net.URLDecoder.decode(member.substring(idx + 1), "UTF-8"),
                    ),
                )
            }
        }
    }

    /** [markIssuanceStartSent]'s WMP counterpart: the "session" a WMP start rides is the peer's connection generation. */
    private fun markIssuanceStartSentWmp() {
        issuanceStartSession = null
        issuanceStartGeneration = wmpConnectionGeneration
        issuanceStartSent = true
        wmpIssuanceStartFlowId = null
    }

    /**
     * The wallet-chosen flow id of THIS WMP issuance start, from the moment the
     * start is sent until its first progress event names it: the pending-cancel
     * path (cancelCurrentFlow's isPending branch) cancels THIS id server-side -
     * the engine registered it at the start, long before any progress event
     * arrived (found driving: a Cancel during the "Initializing" spinner left
     * the server-side flow running and the wallet stuck on it).
     */
    @Volatile
    private var wmpIssuanceStartFlowId: String? = null

    /**
     * The OID4VCI flow start on the WMP peer. The params are the lenient BY-VALUE
     * form siros-wallet-core reads: the offer OBJECT (or its `credential_offer_uri`
     * reference) with the wallet's own members beside it - `redirect_uri` for a
     * redirect-based grant, `authorization_details` where the offer asks for them -
     * which the strict URI-string form cannot carry.
     */
    private suspend fun wmpStartIssuance(
        peer: org.siros.sdk.transport.wmp.WmpPeer,
        offerObject: kotlinx.serialization.json.JsonObject?,
        credentialOfferUri: String? = null,
        redirectUri: String?,
        authorizationDetails: List<org.siros.sdk.credentials.interop.AuthorizationDetail>?,
        // The issuer's REGISTERED OAuth client id (the backend registry's
        // registered_issuer): the engine's own `client_id` params member -
        // its fallback (the redirect_uri) is refused by a registered
        // issuer's AS. Null = the unregistered-client convention stands.
        registeredClientId: String? = null,
    ): String {
        // The wallet's instance key id as `dpop_key_id`: the DPoP key the
        // engine's dpop_proof asks then name, so the DPoP proof and the WIA
        // attest ONE key (EC TS03's one-key rule - the Go engine's
        // client-held mode, clientauth.go #317). Without it the engine DPoPs
        // with its own ephemeral key while the WIA attests the wallet's -
        // an AS that binds the DPoP key to the attestation answers
        // invalid_dpop_proof (found driving the GDC issuance).
        val dpopKeyId = try {
            ensureInstanceKeyId()
        } catch (e: Exception) {
            Timber.w(e, "Naming the instance key as the DPoP key failed; the start goes without dpop_key_id")
            null
        }
        val flowId = wmpNewFlowId()
        // On record BEFORE the start (#417's follow-on: a start that fails
        // after the engine's progress events adopted this id must be
        // recognisable as THIS attempt's state - see failIssuanceStart).
        wmpIssuanceStartFlowId = flowId
        val params = kotlinx.serialization.json.buildJsonObject {
            offerObject?.forEach { (key, value) -> put(key, value) }
            credentialOfferUri?.let {
                put("credential_offer_uri", kotlinx.serialization.json.JsonPrimitive(it))
            }
            redirectUri?.let { put("redirect_uri", kotlinx.serialization.json.JsonPrimitive(it)) }
            registeredClientId?.let { put("client_id", kotlinx.serialization.json.JsonPrimitive(it)) }
            dpopKeyId?.let { put("dpop_key_id", kotlinx.serialization.json.JsonPrimitive(it)) }
            authorizationDetails?.takeIf { it.isNotEmpty() }?.let {
                put(
                    "authorization_details",
                    json.encodeToJsonElement(
                        kotlinx.serialization.builtins.ListSerializer(org.siros.sdk.credentials.interop.AuthorizationDetail.serializer()),
                        it,
                    ),
                )
            }
        }
        peer.startFlow(
            flowType = org.siros.sdk.transport.wmp.openid4x.OID4FlowTypes.OID4VCI,
            flowId = flowId,
            params = params,
        )
        return flowId
    }

    /** The OID4VCI renewal start on the WMP peer: the refresh_token grant form (`refresh_token`, `credential_issuer`, the configuration, the DPoP means). */
    private suspend fun wmpStartRenewal(
        peer: org.siros.sdk.transport.wmp.WmpPeer,
        candidate: CredentialRefreshTokenEntry,
    ) {
        peer.startFlow(
            flowType = org.siros.sdk.transport.wmp.openid4x.OID4FlowTypes.OID4VCI,
            flowId = wmpNewFlowId(),
            params = kotlinx.serialization.json.buildJsonObject {
                put("refresh_token", kotlinx.serialization.json.JsonPrimitive(candidate.refreshToken))
                put("credential_issuer", kotlinx.serialization.json.JsonPrimitive(candidate.credentialIssuerIdentifier))
                put("selected_credential_configuration_id", kotlinx.serialization.json.JsonPrimitive(candidate.credentialConfigurationId))
                candidate.dpopJwk?.let { put("dpop_jwk", kotlinx.serialization.json.JsonPrimitive(it)) }
                candidate.dpopKeyId?.let { put("dpop_key_id", kotlinx.serialization.json.JsonPrimitive(it)) }
            },
        )
    }

    // ── Issue #77: the wallet-to-wallet invitation API ─────────────────
    //
    // The bootstrap of a session between two wallets: create answers the
    // `wmp://invite?data=` QR the counterparty scans (or shares by any
    // out-of-band channel); consume takes the scanned URI into the
    // session bootstrap (the engine validates the nonce single-use —
    // expiry, signature — and answers the session it names).

    /**
     * One issued invitation (issue #77): the engine's answer to the create.
     *
     * @property uri The `wmp://invite?data=` form — the QR text the
     *   counterparty scans.
     * @property nonce The single-use nonce (the consume's key).
     * @property provider The provider whose session this bootstraps.
     * @property sender The sender (this wallet's principal).
     * @property expiresAt The RFC 3339 expiry, when the engine named one.
     */
    data class WalletInvitation(
        val uri: String,
        val nonce: String,
        val provider: String,
        val sender: String,
        val purpose: String,
        val sessionId: String?,
        val expiresAt: String?,
    )

    /**
     * Creates one invitation (issue #77): the QR / deep-link the
     * counterparty scans to bootstrap a session with this wallet.
     *
     * The engine endpoint: `POST /wmp/invitation` — the same origin the WMP
     * transport POSTs `/wmp` to (the send URL's base), with this wallet's
     * bearer token (the same one the session create carried). The [ttl]
     * caps at the engine's configured default.
     *
     * @param purpose The invitation's purpose: `join` names the group session
     *   ([sessionId]) its consume joins — the acceptance test's shape (a
     *   wallet invites the MCP endpoint into its group); the default (`null`)
     *   is the engine's `session` (the 1:1 bootstrap).
     * @param sessionId The group session a `join` invitation names (required
     *   when [purpose] is `join`; ignored otherwise).
     */
    suspend fun createInvitation(
        ttl: Int? = null,
        purpose: String? = null,
        sessionId: String? = null,
    ): WalletInvitation {
        val token = wmpAppToken
            ?: throw WalletException(NOT_CONNECTED_TO_AN_ENGINE)
        val base = wmpInvitationEndpointBase()
            ?: throw WalletException("The wallet's engine endpoint is not configured")
        if (purpose == "join" && sessionId.isNullOrEmpty()) {
            throw WalletException("A join invitation names the session it joins")
        }
        val url = base.trimEnd('/') + "/wmp/invitation"
        val body = kotlinx.serialization.json.buildJsonObject {
            ttl?.let { put("ttl_secs", kotlinx.serialization.json.JsonPrimitive(it)) }
            purpose?.let { put("purpose", kotlinx.serialization.json.JsonPrimitive(it)) }
            if (purpose == "join") {
                put("session_id", kotlinx.serialization.json.JsonPrimitive(sessionId))
            }
        }
        val request = okhttp3.Request.Builder()
            .url(url)
            .header("authorization", "Bearer $token")
            .header("content-type", "application/json")
            .post(
                okhttp3.RequestBody.create(
                    "application/json".toMediaType(),
                    body.toString(),
                ),
            )
            .build()
        val client = config.httpClient ?: inviteHttpClient
        // The create is cancellation-responsive (issue #77): `enqueue` +
        // `call.cancel()` on cancellation — `execute()` inside `withContext`
        // IGNORES coroutine cancellation (the blocking socket call ran on
        // after the invite page was left, and a create hung mid-reconnect
        // held the wallet's connection resources the issuance flows needed).
        // With this, leaving the page (the screen scope's cancel) kills the
        // call outright — and [withTimeout] bounds the whole create
        // regardless ([INVITE_CREATE_TIMEOUT_MILLIS]), so a slow-dripping
        // response (OkHttp's per-read timeout never fires on a live
        // trickle) cannot hang the flow either.
        return try {
            kotlinx.coroutines.withTimeout(INVITE_CREATE_TIMEOUT_MILLIS) {
                kotlinx.coroutines.suspendCancellableCoroutine { cont ->
                    val call = client.newCall(request)
                    cont.invokeOnCancellation { runCatching { call.cancel() } }
                    call.enqueue(object : okhttp3.Callback {
                        override fun onFailure(call: okhttp3.Call, e: java.io.IOException) {
                            if (cont.isActive) {
                                cont.resumeWithException(
                                    WalletException("The invitation create failed: ${e.message}"),
                                )
                            }
                        }

                        override fun onResponse(call: okhttp3.Call, response: okhttp3.Response) {
                            val text = response.body?.string().orEmpty()
                            if (!response.isSuccessful) {
                                // The body rides the error (issue #77's diagnostics: the
                                // engine's refusal text names the reason — the same
                                // convention as the credential path's refusal-body log).
                                if (cont.isActive) {
                                    cont.resumeWithException(
                                        WalletException(
                                            "The invitation create failed: HTTP ${response.code}: ${text.take(200)}",
                                        ),
                                    )
                                }
                                return
                            }
                            cont.resume(invitationFromAnswer(text), null)
                        }
                    })
                }
            }
        } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
            throw WalletException(
                "The invitation create timed out after ${INVITE_CREATE_TIMEOUT_MILLIS / 1000}s",
                e,
            )
        }
    }

    /**
     * Parses the invitation create's answer (issue #77): the `invitation`
     * object's members plus the top-level `uri` (the `wmp://invite?data=`
     * QR payload). Exposed as its own function so the timeout/cancellation
     * wrapping stays readable.
     */
    private fun invitationFromAnswer(text: String): WalletInvitation {
        val answer = kotlinx.serialization.json.Json.parseToJsonElement(text)
            as? kotlinx.serialization.json.JsonObject
            ?: throw WalletException("The invitation answer is not JSON")
        val invitation = answer["invitation"] as? kotlinx.serialization.json.JsonObject
            ?: throw WalletException("The invitation answer carries no invitation")
        fun member(name: String): String =
            (invitation[name] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
        val uri = (answer["uri"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            ?: throw WalletException("The invitation answer carries no URI")
        return WalletInvitation(
            uri = uri,
            nonce = member("nonce"),
            provider = member("provider"),
            sender = member("sender"),
            purpose = member("purpose").ifEmpty { "session" },
            sessionId = member("session_id").takeIf { it.isNotEmpty() },
            expiresAt = member("expires_at").takeIf { it.isNotEmpty() },
        )
    }

    /**
     * Consumes a scanned invitation (issue #77): the engine's session
     * bootstrap validates the nonce single-use (expiry, signature — every
     * failure `-31002`) and answers the session the invitation names.
     *
     * The URI forms: `wmp://invite?data=<base64url>` (the QR) or the
     * `https://<provider>/wmp/invite#<base64url>` fallback — the same forms
     * [classifyDeepLink] recognizes as [DeepLinkType.Invitation].
     */
    suspend fun consumeInvitation(uri: String) {
        val data = parseInvitationData(uri)
            ?: throw WalletException("The invitation URI carries no data")
        val invitation = kotlinx.serialization.json.Json.parseToJsonElement(
            String(
                android.util.Base64.decode(
                    data,
                    android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP,
                ),
                Charsets.UTF_8,
            ),
        ) as? kotlinx.serialization.json.JsonObject
            ?: throw WalletException("The invitation data does not parse")
        val nonce = (invitation["nonce"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            ?: throw WalletException("The invitation carries no nonce")
        // Issue #77, the invite's OWN backend: the nonce exists only on the
        // backend that minted it (the invitation's `provider`, the `relay`
        // URL its fallback). The wallet's own configured engine knows nothing
        // of a foreign invite — consuming against it refused `-31002` no
        // matter how fresh the login (found live from the phone: a
        // hard-closed, re-logged-in wallet still refused the scan).
        val provider = invitationProvider(invitation)
        if (provider == null) {
            // The legacy shape: no backend named — the configured engine.
            val peer = wmpPeer ?: throw WalletException(NOT_CONNECTED_TO_AN_ENGINE)
            peer.recreateSession(invitationNonce = nonce)
            return
        }
        // The warm path: a peer for this backend already exists (a re-scan)
        // — no discovery, no transport build, the cached token rides.
        joinPeers[provider]?.let { peer ->
            if (peer.state.value == org.siros.sdk.transport.wmp.WmpSessionState.CLOSED) {
                peer.connectWithInvitation(
                    authToken = authTokens.ensureBackendToken().raw,
                    invitationNonce = nonce,
                )
            } else {
                peer.recreateSession(invitationNonce = nonce)
            }
            invitationGroup(invitation)?.let { joinGroups[provider] = it }
            joinGroupNames[provider] = invitationLabel(invitation) ?: mintGroupDisplayName()
            return
        }
        // The cold join: the endpoints discovery and the token mint run
        // CONCURRENTLY (independent chains — one chain, not two serialized;
        // found slow on-device: each chain is its own TLS round trip).
        kotlinx.coroutines.coroutineScope {
            val joinT0 = android.os.SystemClock.elapsedRealtime()
            val endpoints = async { discoverWmpEndpoints(provider) }
            val token = async {
                val t0 = android.os.SystemClock.elapsedRealtime()
                val raw = authTokens.ensureBackendToken().raw
                android.util.Log.i("SirosWallet", "issue77 join: token mint ${android.os.SystemClock.elapsedRealtime() - t0}ms")
                raw
            }
            val urls = endpoints.await()
                ?: throw WalletException(
                    "The invitation's backend does not answer discovery " +
                        "(the well-known WMP configuration of $provider) — cannot join its group",
                )
            android.util.Log.i(
                "SirosWallet",
                "issue77 join: discovery done at ${android.os.SystemClock.elapsedRealtime() - joinT0}ms " +
                    "(send=${urls.first.take(48)}… sse=${urls.second.take(48)}…)",
            )
            val transport = org.siros.sdk.transport.wmp.WmpHttpSseTransport(
                sendUrl = urls.first,
                sseUrl = urls.second,
                tokenProvider = {
                    // Rung 3 (the strict flip): a token from the INVITED
                    // backend's OWN AS — discovered (RFC 8414), a client
                    // dynamically registered there (RFC 7591), minted per
                    // request (cached until near expiry). NOT the wallet's
                    // own AS token: a strict engine pins `iss` and refuses
                    // a foreign issuer (found live: the GDC token refused
                    // -31002 against the strict relay). A backend without
                    // an AS (the no-AS mode) falls back to the wallet's own
                    // token — the subject is advisory there.
                    joinBearerFor(provider)
                },
            )
            val peer = createWmpPeerFromTransport(transport, org.siros.sdk.transport.wmp.WmpSessionConfig())
            // Cancellation-safe: a cancel mid-join (the back arrow, any
            // navigation away) must not leave a poisoned cache — the nonce is
            // single-use, spent by the create below; a cached half-joined
            // peer would make the NEXT scan consume the spent nonce and
            // refuse (-31002). Close and drop it; the next scan rebuilds.
            try {
                val createT0 = android.os.SystemClock.elapsedRealtime()
                // The create's auth.token carries the INVITED backend's own
                // AS token (the DCR chain's), NOT the wallet-backend's: a
                // strict engine validates the JSON-RPC auth field, and a
                // foreign-issuer token refused -31002 (found live against
                // the relay: the backend's token failed even when the
                // HTTP Authorization header carried the correct one).
                peer.connectWithInvitation(
                    authToken = joinBearerFor(provider),
                    invitationNonce = nonce,
                )
                android.util.Log.i(
                    "SirosWallet",
                    "issue77 join: create+SSE ${android.os.SystemClock.elapsedRealtime() - createT0}ms " +
                        "(total ${android.os.SystemClock.elapsedRealtime() - joinT0}ms)",
                )
            } catch (e: kotlinx.coroutines.CancellationException) {
                try {
                    peer.close()
                } catch (_: Exception) {
                }
                throw e
            }
            joinPeers[provider] = peer
            joinPeerUrls[provider] = urls
            invitationGroup(invitation)?.let { joinGroups[provider] = it }
            joinGroupNames[provider] = invitationLabel(invitation) ?: mintGroupDisplayName()
        }
    }

    /**
     * The backend an invitation names (issue #77): `provider` (the
     * deployment's public URL), the `relay` URL's own base its fallback.
     * `null` when the invitation names none (the legacy shape — the caller
     * falls back to the wallet's configured engine).
     */
    private fun invitationProvider(
        invitation: kotlinx.serialization.json.JsonObject,
    ): String? =
        (
            (invitation["provider"] as? kotlinx.serialization.json.JsonPrimitive)?.content
                ?: (invitation["relay"] as? kotlinx.serialization.json.JsonPrimitive)?.content
            )?.trimEnd('/')?.takeIf { it.isNotBlank() }

    /**
     * The GROUP a backend's invitation names (issue #77, the reply path):
     * the inviter's session id (`session_id` on the invitation's payload —
     * a `join` invite always carries one; `session` invites name none, the
     * joining session IS the group, and this answers `null`).
     */
    /**
     * A Signal-style group display name (the fallback when the invitation
     * carries no `label`): two random NON-DELIBERATELY-OFFENSIVE words,
     * adjective + noun, hyphenated — the same idiom Signal's safety-number
     * groups use. Local only (client-side readability); the backend's own
     * name (the invitation's signed `label`) always wins when present.
     */
    private fun mintGroupDisplayName(): String {
        val adjectives = listOf(
            "amber", "arctic", "ashen", "atlas", "aurora", "autumn", "basalt", "beacon",
            "birch", "boreal", "calm", "cedar", "clear", "cobalt", "coral", "crimson",
            "crystal", "dawn", "delta", "dune", "ember", "fern", "flint", "gentle",
            "golden", "harbor", "ivory", "jade", "juniper", "lagoon", "linen", "lunar",
            "maple", "marble", "meadow", "midnight", "mint", "opal", "pearl", "pebble",
            "pine", "quartz", "quiet", "river", "rose", "sage", "sand", "silver",
            "slate", "snow", "solar", "spruce", "stone", "summer", "sunset", "tundra",
            "vanilla", "velvet", "walnut", "willow", "winter", "zenith",
        )
        val nouns = listOf(
            "anchor", "apple", "arch", "atlas", "aurora", "badger", "bamboo", "banjo",
            "beacon", "bison", "canyon", "cedar", "channel", "cliff", "cloud", "comet",
            "compass", "coral", "crane", "dolphin", "eagle", "echo", "fable", "falcon",
            "fern", "fjord", "fox", "gecko", "glacier", "harbor", "heron", "ibis",
            "iris", "island", "kelp", "koala", "lagoon", "lantern", "lemur", "lynx",
            "mantis", "meadow", "mirage", "moon", "narwhal", "oasis", "otter", "panda",
            "pelican", "penguin", "quasar", "raven", "reef", "robin", "sable",
            "salmon", "sequoia", "sparrow", "summit", "thrush", "tulip", "valley",
            "walrus", "willow", "zebra",
        )
        return "${adjectives.random()}-${nouns.random()}"
    }

    private fun invitationGroup(
        invitation: kotlinx.serialization.json.JsonObject,
    ): String? =
        (invitation["session_id"] as? kotlinx.serialization.json.JsonPrimitive)
            ?.content?.takeIf { it.isNotBlank() }

    /**
     * The group's display name an invitation carries (issue #77): the
     * signed payload's `label` (wmp-mcp's `group_name`, embedded+signed by
     * the minting engine). Null when the invitation carries none — the UI
     * falls back to the group id.
     */
    private fun invitationLabel(
        invitation: kotlinx.serialization.json.JsonObject,
    ): String? =
        (invitation["label"] as? kotlinx.serialization.json.JsonPrimitive)
            ?.content?.trim()?.takeIf { it.isNotBlank() }

    /**
     * Reply to the GROUP an invited backend's invitation named (issue #77):
     * the message rides that backend's join peer, `to` the inviter's
     * session. The [backend] names the invited backend's provider URL.
     */
    suspend fun replyToGroup(backend: String, text: String) {
        val group = joinGroups[backend]
            ?: throw WalletException("No joined group on the invited backend $backend to reply to")
        sendMessage(backend = backend, to = group, text = text)
    }

    /**
     * The group ids this wallet joined on invited backends (issue #77): the
     * provider URL → the inviter's session id. The apps' reply UIs read it.
     */
    fun joinedGroups(): Map<String, String> = LinkedHashMap(joinGroups)

    /**
     * The WMP endpoints a backend's well-known configuration names (WMP
     * Core 7.5.1). A backend under a path is a tenant of its host: its
     * configuration is at `https://<host>/.well-known/wmp-configuration<path>`
     * and names the backend in `discovery_base`. `null` when the backend has
     * no discovery base, does not answer, answers for another base, or
     * carries no `endpoints.wmp`/`endpoints.events`.
     */
    /**
     * The discovery client (issue #77): ONE shared OkHttpClient, built once —
     * its connection pool and TLS sessions survive across scans, so the
     * well-known fetch rides a warm connection (the per-call builder paid a
     * fresh TLS handshake every scan; found slow on-device).
     */
    private val wmpDiscoveryClient by lazy {
        okhttp3.OkHttpClient.Builder()
            // 20s: the invited AS's well-known answered in 8.2s on its cold
            // path (found live) - a 5s timeout made the rung-3 chain fall to
            // the wrong-token fallback and the join refuse. The join's own
            // UX budget absorbs a slow window; a silent fallback cannot.
            .connectTimeout(20, java.util.concurrent.TimeUnit.SECONDS)
            .readTimeout(20, java.util.concurrent.TimeUnit.SECONDS)
            .build()
    }

    private suspend fun discoverWmpEndpoints(backendBase: String): Pair<String, String>? {
        val base = org.siros.sdk.transport.wmp.WmpDiscoveryBase.of(backendBase) ?: return null
        val url = base.wellKnownUrl
        return try {
            val client = wmpDiscoveryClient
            val request = okhttp3.Request.Builder().url(url).build()
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                client.newCall(request).execute()
            }.use { resp ->
                if (!resp.isSuccessful) return@use null
                val parsed = kotlinx.serialization.json.Json
                    .parseToJsonElement(resp.body?.string() ?: return@use null)
                    as? kotlinx.serialization.json.JsonObject
                    ?: return@use null
                // `discovery_base` is a string or absent; any other type
                // (a JSON null too) refuses.
                val declared = parsed["discovery_base"]
                val discoveryBase = when {
                    declared == null -> null
                    declared is kotlinx.serialization.json.JsonPrimitive && declared.isString ->
                        declared.content
                    else -> return@use null
                }
                if (!base.isDescribedBy(discoveryBase)) return@use null
                val endpoints =
                    parsed["endpoints"] as? kotlinx.serialization.json.JsonObject
                        ?: return@use null
                val send = (
                    endpoints["wmp"] as? kotlinx.serialization.json.JsonPrimitive
                        )?.content
                val events = (
                    endpoints["events"] as? kotlinx.serialization.json.JsonPrimitive
                        )?.content
                if (send.isNullOrBlank() || events.isNullOrBlank()) null else send to events
            }
        } catch (_: Exception) {
            null
        }
    }

    // ── Rung 3: the invited backend's OWN AS (discover → DCR → mint) ─────

    /** The dynamically registered clients, per invited backend (provider → id/secret). */
    private val joinAsClients =
        java.util.concurrent.ConcurrentHashMap<String, Pair<String, String>>()

    /** The cached join tokens, per invited backend (provider → token/expiry-ms). */
    private val joinAsTokens =
        java.util.concurrent.ConcurrentHashMap<String, Pair<String, Long>>()

    /** The AS metadata a backend publishes (RFC 8414): token + registration endpoints. */
    private data class AsMetadata(val tokenEndpoint: String, val registrationEndpoint: String?)

    /** Read the backend's RFC 8414 metadata (`null` when it runs without an AS). */
    private suspend fun discoverAsMetadata(backendBase: String): AsMetadata? {
        val url = backendBase.trimEnd('/') + "/.well-known/oauth-authorization-server"
        return try {
            val client = wmpDiscoveryClient
            val request = okhttp3.Request.Builder().url(url).build()
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                client.newCall(request).execute()
            }.use { resp ->
                if (!resp.isSuccessful) return@use null
                val parsed = kotlinx.serialization.json.Json
                    .parseToJsonElement(resp.body?.string() ?: return@use null)
                    as? kotlinx.serialization.json.JsonObject
                    ?: return@use null
                val token = (
                    parsed["token_endpoint"] as? kotlinx.serialization.json.JsonPrimitive
                    )?.content
                if (token.isNullOrBlank()) return@use null
                val registration = (
                    parsed["registration_endpoint"] as? kotlinx.serialization.json.JsonPrimitive
                    )?.content
                AsMetadata(token, registration?.takeIf { it.isNotBlank() })
            }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Dynamically register a client at the backend's AS (RFC 7591, open
     * registration): the arbitrary-invite constraint — a wallet from another
     * deployment has no client there until it registers one. `null` when
     * the AS has no registration endpoint (a pre-shared-credential AS:
     * the fall back answers).
     */
    private suspend fun dcrRegister(registrationEndpoint: String, clientName: String): Pair<String, String>? {
        return try {
            val client = wmpDiscoveryClient
            val body = okhttp3.RequestBody.create(
                "application/json".toMediaTypeOrNull(),
                kotlinx.serialization.json.Json.encodeToString(
                    kotlinx.serialization.json.JsonObject.serializer(),
                    kotlinx.serialization.json.buildJsonObject {
                        put("client_name", kotlinx.serialization.json.JsonPrimitive(clientName))
                        put(
                            "grant_types",
                            kotlinx.serialization.json.JsonArray(
                                listOf(kotlinx.serialization.json.JsonPrimitive("client_credentials")),
                            ),
                        )
                        put(
                            "token_endpoint_auth_method",
                            kotlinx.serialization.json.JsonPrimitive("client_secret_basic"),
                        )
                    },
                ),
            )
            val request = okhttp3.Request.Builder().url(registrationEndpoint).post(body).build()
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                client.newCall(request).execute()
            }.use { resp ->
                if (!resp.isSuccessful) return@use null
                val parsed = kotlinx.serialization.json.Json
                    .parseToJsonElement(resp.body?.string() ?: return@use null)
                    as? kotlinx.serialization.json.JsonObject
                    ?: return@use null
                val id = (parsed["client_id"] as? kotlinx.serialization.json.JsonPrimitive)?.content
                val secret = (parsed["client_secret"] as? kotlinx.serialization.json.JsonPrimitive)?.content
                if (id.isNullOrBlank() || secret.isNullOrBlank()) null else id to secret
            }
        } catch (_: Exception) {
            null
        }
    }

    /** Mint a token at the backend's own AS (client_credentials, HTTP Basic). */
    private suspend fun tokenViaClientCredentials(
        tokenEndpoint: String,
        client: Pair<String, String>,
    ): Pair<String, Long>? {
        return try {
            val client0 = wmpDiscoveryClient
            val basic = android.util.Base64.encodeToString(
                "${client.first}:${client.second}".toByteArray(),
                android.util.Base64.NO_WRAP,
            )
            val body = "grant_type=client_credentials"
                .toByteArray()
                .toRequestBody(null)
            val request = okhttp3.Request.Builder()
                .url(tokenEndpoint)
                .header("Authorization", "Basic $basic")
                .post(body)
                .build()
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                client0.newCall(request).execute()
            }.use { resp ->
                if (!resp.isSuccessful) return@use null
                val parsed = kotlinx.serialization.json.Json
                    .parseToJsonElement(resp.body?.string() ?: return@use null)
                    as? kotlinx.serialization.json.JsonObject
                    ?: return@use null
                val token = (parsed["access_token"] as? kotlinx.serialization.json.JsonPrimitive)?.content
                if (token.isNullOrBlank()) return@use null
                val expiresIn = (
                    parsed["expires_in"] as? kotlinx.serialization.json.JsonPrimitive
                    )?.content?.toLongOrNull() ?: 3600L
                token to (System.currentTimeMillis() + (expiresIn - 60) * 1000)
            }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * A bearer for the invited backend (rung 3): a token from THAT backend's
     * own AS — discovered (RFC 8414), a client registered (RFC 7591), minted
     * and cached until near expiry. Falls back to the wallet's own AS token
     * when the backend publishes no AS (the no-AS mode: any bearer rides,
     * the subject is advisory) or the DCR/mint path fails.
     */
    private suspend fun joinBearerFor(provider: String): String {
        joinAsTokens[provider]?.let { (token, expAt) ->
            if (expAt > System.currentTimeMillis()) return token
        }
        // The fallback is the wallet's OWN backend token — a strict invited
        // engine (foreign issuer) REFUSES it. Found live: the invited AS's
        // 8414 route answered in 8.2s (an intermittent cold path), the 5s
        // discovery timeout fell to the fallback, and the join refused
        // -31002 with no hint of the real cause. Every step logs now, and
        // the discovery timeouts ride the join budget (20s), not the 5s
        // default: a slow AS window degrades to a slow join, never to a
        // wrong-token refusal.
        val t0 = android.os.SystemClock.elapsedRealtime()
        val meta = discoverAsMetadata(provider)
        if (meta == null) {
            android.util.Log.w(
                "SirosWallet",
                "issue77 join: the invited backend's AS metadata failed " +
                    "(${android.os.SystemClock.elapsedRealtime() - t0}ms) - falling back to the wallet's own token",
            )
            return fallbackJoinBearer()
        }
        val client = joinAsClients[provider]
            ?: dcrRegister(meta.registrationEndpoint ?: return fallbackJoinBearer(), "siros-wallet-android")
        if (client == null) {
            android.util.Log.w("SirosWallet", "issue77 join: the invited backend's DCR failed - falling back to the wallet's own token")
            return fallbackJoinBearer()
        }
        val minted = tokenViaClientCredentials(meta.tokenEndpoint, client)
        if (minted == null) {
            android.util.Log.w("SirosWallet", "issue77 join: the invited backend's token mint failed - falling back to the wallet's own token")
            return fallbackJoinBearer()
        }
        android.util.Log.i(
            "SirosWallet",
            "issue77 join: rung-3 chain done in ${android.os.SystemClock.elapsedRealtime() - t0}ms",
        )
        joinAsClients[provider] = client
        joinAsTokens[provider] = minted
        return minted.first
    }

    /** The fall back: the wallet's own AS token (the no-AS backends' path). */
    private suspend fun fallbackJoinBearer(): String = authTokens.ensureBackendToken().raw

    /**
     * Sends one message to a peer session (issue #77): the
     * `wmp.message.deliver` notification — the engine writes it into the
     * recipient's mailbox (its poll answers) and onto its outbox (the SSE
     * stream delivers it live).
     *
     * @param to The recipient's session id (the session the invitation
     *   bootstrapped on their side).
     * @param text The message text (the plain-body form; the envelope's
     *   `content_type: text/plain`).
     */
    suspend fun sendMessage(to: String, text: String) {
        sendMessage(backend = null, to = to, text = text)
    }

    /**
     * Send one message (issue #77), naming the backend: `null` (or the
     * engine's own origin) routes via the main engine — the historic path;
     * an invited backend's provider URL routes via ITS join peer (the
     * group's own backend, where [to] names the inviter's session).
     */
    suspend fun sendMessage(backend: String?, to: String, text: String) {
        val peer = when (backend) {
            null, WmpEndpointInfo.ORIGIN_ENGINE -> wmpPeer
                ?: throw WalletException(NOT_CONNECTED_TO_AN_ENGINE)
            else -> joinPeers[backend]
                ?: throw WalletException("The wallet is not connected to the invited backend $backend")
        }
        peer.send(
            org.siros.sdk.transport.wmp.WmpMethods.MESSAGE_DELIVER,
            kotlinx.serialization.json.buildJsonObject {
                put("wmp", kotlinx.serialization.json.buildJsonObject {
                    put("version", kotlinx.serialization.json.JsonPrimitive("0.1"))
                })
                put("to", kotlinx.serialization.json.buildJsonArray {
                    add(kotlinx.serialization.json.JsonPrimitive(to))
                })
                put("content_type", kotlinx.serialization.json.JsonPrimitive("text/plain"))
                put("body", kotlinx.serialization.json.buildJsonObject {
                    put("text", kotlinx.serialization.json.JsonPrimitive(text))
                })
            },
        )
        // The outbound half of the trace ([WmpMessageStore] is the inbox AND
        // the outbox — issue #77): the send lands in the store beside the
        // arrivals, tagged [WmpGroupMessage.outbound], so the group's trace
        // reads both sides of the conversation. The session named is the
        // sender's own on that backend (the box the replies land in); the
        // message id is minted locally (the engine assigns none to a send)
        // — a null id would dedup by TEXT and collapse repeated sends.
        peer.currentSessionId?.let { sessionId ->
            wmpMessageStore.append(
                WmpGroupMessage(
                    backend = backend ?: WmpEndpointInfo.ORIGIN_ENGINE,
                    sessionId = sessionId,
                    from = sessionId,
                    text = text,
                    messageId = "out-" + java.time.Instant.now().toEpochMilli(),
                    outbound = true,
                ),
            )
        }
    }

        /** The invitation `data` parameter: the query form's, else the fragment's. */
    private fun parseInvitationData(uri: String): String? = try {
        val parsed = java.net.URI(uri)
        val queryData = parsed.rawQuery?.split('&')?.firstNotNullOfOrNull { member ->
            val idx = member.indexOf('=')
            if (idx > 0 && java.net.URLDecoder.decode(member.substring(0, idx), "UTF-8") == "data") {
                java.net.URLDecoder.decode(member.substring(idx + 1), "UTF-8")
            } else {
                null
            }
        }
        queryData ?: parsed.fragment?.takeIf { it.isNotEmpty() }
    } catch (_: Exception) {
        null
    }

    /**
     * The engine endpoint base: the send URL's origin (the invitation
     * endpoint rides the same engine the transport POSTs `/wmp` to).
     * Null when no HTTP provider is configured (the LOCAL engine has no
     * endpoint; the invitation is a remote-engine service).
     *
     * The derivation strips the send URL's trailing `/wmp` segment ONLY —
     * `.substringBefore("/wmp")` splits at the FIRST occurrence, which on
     * the deployed shape (`…/wmp-engine/wmp`) is the start of
     * `/wmp-engine` itself, leaving the bare backend URL: the invitation
     * POST then hit the wallet-proxy's nginx (404), never the engine
     * (found live 2026-11-20, three blind rounds).
     */
    private fun wmpInvitationEndpointBase(): String? {
        val provider = config.engineProviders
            .filterIsInstance<WmpEngineProvider.RemoteHttpSse>()
            .firstOrNull()
        val sendUrl = provider?.sendUrl ?: config.wmpSendUrl ?: config.engineUrl
        return sendUrl
            ?.trimEnd('/')
            ?.removeSuffix("/wmp")
            ?.ifEmpty { null }
    }

        /**
     * A credential lifecycle notification as a FLOW - siros-wallet-core's
     * `credential_notification` (OpenID4x 3.4; the legacy
     * `wmp.credential.notification` METHOD is go-wmp's and does not exist on
     * the Rust engine). Best-effort like its legacy counterpart: a failure is
     * logged, the flow it belongs to is already over.
     */
    private suspend fun wmpSendCredentialNotification(
        flowId: String,
        notificationId: String,
        event: String,
        eventDescription: String? = null,
    ) {
        val peer = wmpPeer ?: return
        try {
            peer.startFlow(
                flowType = "credential_notification",
                flowId = wmpNewFlowId(),
                params = kotlinx.serialization.json.buildJsonObject {
                    put("issuance_flow_id", kotlinx.serialization.json.JsonPrimitive(flowId))
                    put("notification_id", kotlinx.serialization.json.JsonPrimitive(notificationId))
                    put("event", kotlinx.serialization.json.JsonPrimitive(event))
                    eventDescription?.let { put("event_description", kotlinx.serialization.json.JsonPrimitive(it)) }
                },
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "Sending the credential notification for flow $flowId failed")
        }
    }

    /**
     * A sign request that fails after it allocated per-flow state (a response key, an opened response) releases that state:
     * the profile only turns the failure into a flow error and never reaches the wallet's own failure path.
     */
    private suspend fun handleWmpSignRequest(
        flowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.SignSubFlowParams,
    ): org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult = handleWmpSignRequestAt(flowId, params, blindIssuance.epoch)

    private suspend fun handleWmpSignRequestAt(
        flowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.SignSubFlowParams,
        epoch: Long,
    ): org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult {
        try {
            return handleWmpSignRequestUnguarded(flowId, params, epoch)
        } catch (e: Exception) {
            if (params.action == "generate_proof" || params.action == org.siros.sdk.transport.BlindEncryptionWire.ACTION_DECRYPT_CREDENTIAL_RESPONSE) {
                blindIssuance.drop(flowId)
            }
            throw e
        }
    }

    private suspend fun handleWmpSignRequestUnguarded(
        flowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.SignSubFlowParams,
        epoch: Long,
    ): org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult {
        return when (params.action) {
            "generate_proof" -> {
                val count = params.count ?: 1
                // Before any proof is made (which can prompt the user): see the legacy handler's identical step.
                val responseKeyJwk = blindIssuance.offer(flowId, params.credentialResponseEncryption, epoch = epoch)
                // A key-only request (encryption wanted, a configuration with no proof types): the key and NO proofs.
                if (params.credentialResponseEncryption != null && params.proofTypesSupported.isNullOrEmpty()) {
                    return org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult(
                        credentialRequestExtras = zkIssuanceExtras(flowId),
                        credentialResponseEncryptionJwk = responseKeyJwk,
                    )
                }
                val generated = generateProofsForRequest(
                    audience = params.audience,
                    nonce = params.nonce,
                    count = count,
                    proofTypesSupported = params.proofTypesSupported?.keys,
                    proofTypeHint = params.proofType,
                    credentialType = params.credentialType,
                    credentialIssuer = params.credentialIssuer,
                    auxiliaryDataToIssuer = params.auxiliaryDataToIssuer,
                    onHolderCommitments = { holderCommitmentsByFlow[flowId] = it },
                )
                // The "attestation" proof type returns a single GeneratedProofData
                // whose attestedKeyIds already covers the whole batch in order; the
                // "jwt" proof type returns one GeneratedProofData PER credential,
                // each carrying its own single-element attestedKeyIds - flatMap
                // concatenates either shape into one batch-order list. Taking only
                // the first entry's list (as this used to) silently dropped every
                // index past 0 for a "jwt" batch of more than one credential.
                activeAttestedKeyIds = generated.flatMap { it.attestedKeyIds.orEmpty() }.ifEmpty { null }
                val proofs = generated.map {
                    org.siros.sdk.transport.wmp.openid4x.ProofObject(
                        proofType = it.proofType, jwt = it.jwt, attestation = it.attestation,
                    )
                }
                org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult(
                    proofs = proofs,
                    credentialRequestExtras = zkIssuanceExtras(flowId),
                    credentialResponseEncryptionJwk = responseKeyJwk,
                )
            }
            org.siros.sdk.transport.BlindEncryptionWire.ACTION_DECRYPT_CREDENTIAL_RESPONSE -> {
                try {
                    val control = blindIssuance.open(flowId, params.jwe.orEmpty(), params.deferred == true)
                    org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult(
                        credentialCount = control.credentialCount,
                        transactionId = control.transactionId,
                        interval = control.interval,
                    )
                } catch (e: BlindIssuanceException) {
                    // A response the wallet read but rejected is still reported to the issuer, before the flow ends.
                    e.notificationId?.let {
                        wmpPeer?.sendCredentialNotification(
                            flowId = flowId,
                            notificationId = it,
                            event = CredentialNotificationEvent.FAILURE,
                            eventDescription = "credential_response_rejected",
                        )
                    }
                    // The profile turns this into a flow error for the engine; the issuance also ends here.
                    reportSignFailure(flowId, e.message ?: SIGNING_FAILED_MESSAGE)
                    throw e
                }
            }
            "sign_presentation" -> {
                // A zkp_req query's presentation goes through the shared ZK
                // pipeline - the same one the legacy engine transport's
                // handleCircuitZkEngineSignPresentation and the DC API path
                // both run (answerCircuitZkQueries) - NOT the plain
                // DeviceResponse this arm otherwise builds. The plain path
                // both words the consent wrong (a zkp_req match result
                // carries no requestedClaims, so the ask renders nothing) and
                // signs wrong (consentedClaims=null reads as "disclose
                // everything", which the ZK wrapper refuses -
                // DisclosureRefusedException; found on-device in the GDC
                // round: the match offered the nym_auth credential, the
                // consent asked, and the sign died on the null disclosure).
                val zkResults = pendingMatchResultsByFlow[flowId]
                if (zkResults.orEmpty().any { CredentialUtils.isCircuitZkFormat(it.format) }) {
                    return answerWmpCircuitZkPresentation(flowId, params)
                }
                // Same defense-in-depth audience check as the legacy engine
                // transport's handleSignRequest - this transport previously
                // skipped it entirely, so a WMP-relayed sign_presentation was
                // never checked against the trust result computed for this flow.
                val verifierName = lastTrustResults[flowId]?.entityName
                validateAudience(flowId, params.audience)
                // transaction_data is never ignored: the TS12 pipeline runs and
                // the SD-JWT presentations it covers are built here, or the
                // request is refused, before anything is signed.
                val wire = params.transactionData?.takeIf { it.isNotEmpty() }
                if (wire != null) {
                    return try {
                        wmpPresentationResult(
                            params,
                            signScaPresentation(
                                flowId, params.credentialsToInclude.orEmpty(), params.nonce, params.audience, params.responseMode,
                                wire, verifierName, wmpSessionDeclaredTransactionData,
                            ),
                        )
                    } catch (e: TransactionDataError) {
                        eventListener?.onTransactionDataRefused(flowId, e.reason)
                        throw e
                    }
                }
                // Defence in depth: see ConsentGuard's doc comment. The per-ref
                // claims below read only what the consent authorized.
                val refs = params.credentialsToInclude.orEmpty()
                val consentVerified = ConsentGuard.verify(consentRecordsByFlow[flowId], refs)
                if (refs.isEmpty()) {
                    // The empty-selection legacy shape: a bare VP JWT (the
                    // historic no-credential presentation).
                    val vpToken = keystore.signPresentation(
                        nonce = params.nonce,
                        audience = params.audience,
                        credentialIds = emptyList(),
                    )
                    return wmpPresentationResult(params, listOf(null to vpToken))
                }
                // A MULTI-SELECTION IS A BATCH (found on-device: a verifier's
                // diploma query matched two credentials of one vct, and this
                // path answered with ONE bare JWT attributed via
                // singleOrNull - the engine's token-count check refused the
                // mismatch, "1 tokens but 2 credentials selected"). Every
                // selected credential is presented, one token per
                // credential, exactly as the legacy transport's
                // handleSignRequest does; a credential that cannot be
                // presented refuses the WHOLE presentation loudly - never a
                // truncated batch.
                val allCreds = credentialStore.getAll()
                val presented = refs.map { ref ->
                    val cred = allCreds.find { it.id == ref.credentialId.toLongOrNull() }
                        ?: throw WalletException(
                            "The presentation selected credential ${ref.credentialId} which is not in the store - refusing rather than presenting a partial batch",
                        )
                    // null = whole credential consented, no claim-level
                    // restriction (ConsentedSelection's rule: never defaulted
                    // to an empty list - see the identical legacy comment).
                    val consentedClaims = consentVerified[ref.credentialQueryId to ref.credentialId]?.toList()
                    // The disclosure chain's third link: the exact set handed
                    // to the signer (null = DISCLOSE EVERYTHING - the audit
                    // question was whether this matched the DCQL's ask).
                    Timber.d(
                        "vp sign: query=%s credential=%s consentedClaims=%s",
                        ref.credentialQueryId, ref.credentialId, consentedClaims,
                    )
                    val token = if (cred.format == "mso_mdoc") {
                        val credBytes = android.util.Base64.decode(
                            cred.raw,
                            android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP,
                        )
                        val deviceResponse = keystore.signMdocPresentation(
                            credentialBytes = credBytes,
                            disclosedClaims = consentedClaims,
                            nonce = params.nonce,
                            audience = params.audience,
                            responseUri = params.responseUri.orEmpty(),
                            verifierJwkThumbprint = params.verifierJwkThumbprint.orEmpty(),
                            kid = cred.kid,
                        )
                        android.util.Base64.encodeToString(
                            deviceResponse,
                            android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP,
                        )
                    } else {
                        // SD-JWT VP token with KB-JWT (the legacy branch's
                        // identical call). NOTE: a zkp_req query's ZK-wrapped
                        // mdoc presentation is NOT built on this transport
                        // yet - the WMP match context (zkSystemTypes,
                        // ppidContext) is not plumbed to this sign step; a
                        // zkp_req query refuses here rather than presenting
                        // an unwrapped DeviceResponse.
                        keystore.signVpToken(
                            credential = cred.raw,
                            disclosedClaims = consentedClaims,
                            nonce = params.nonce,
                            audience = params.audience,
                            kid = cred.kid,
                        )
                    }
                    ref.credentialQueryId to token
                }
                wmpPresentationResult(params, presented)
            }
            // Client authentication, same semantics as the legacy transport's
            // handleRequestAttestation / handleSignClientAuth: the WMP sign
            // sub-flow carries the same params and the result goes back under
            // the same member names.
            "request_attestation" -> {
                val m = buildClientAuth(flowId, ClientAuthRequest(audience = params.audience, issuer = params.issuer))
                org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult(
                    clientAttestation = m.wia,
                    clientAttestationPoP = m.pop,
                )
            }
            "sign_client_auth" -> {
                val m = buildClientAuth(
                    flowId,
                    ClientAuthRequest(
                        keyIdHint = params.keyId,
                        audience = params.audience,
                        issuer = params.issuer,
                        htm = params.htm,
                        htu = params.htu,
                        dpopNonce = params.dpopNonce,
                        ath = params.ath,
                    ),
                )
                org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult(
                    clientAttestation = m.wia,
                    clientAttestationPoP = m.pop,
                    dpopKeyId = m.keyId,
                    dpopProof = m.dpopProof,
                )
            }
            else -> throw IllegalArgumentException("Unknown sign action: ${params.action}")
        }
    }

    /**
     * The `sign_presentation` of a request carrying `transaction_data`, on the
     * legacy engine and WMP transports: runs the TS12 pipeline, then builds one
     * SD-JWT presentation per selected credential (newline-joined; the
     * backend assembles the `vp_token`), binding the transaction into those the
     * entries name. The credentials signed are the ones validated and shown.
     *
     * This path builds SD-JWT presentations only; an mdoc or ZK credential in
     * the same (combined) request is refused before the user is asked.
     */
    private suspend fun signScaPresentation(
        flowId: String,
        refs: List<org.siros.sdk.transport.engine.CredentialRef>,
        nonce: String,
        audience: String,
        responseMode: String?,
        wire: List<org.siros.sdk.transport.wmp.openid4x.TransactionData>,
        verifierName: String?,
        declared: Boolean,
    ): List<Pair<String?, String>> {
        // Defence in depth: see ConsentGuard's doc comment. Checked for the whole batch before anything is signed; only the
        // consented claims are ever used below, never a ref's own disclosedClaims.
        val consentVerified = ConsentGuard.verify(consentRecordsByFlow[flowId], refs)
        val all = credentialStore.getAll()
        val selected = refs.map { ref -> ref to all.find { it.id == ref.credentialId.toLongOrNull() } }
        val verifier = verifierName ?: audience
        if (selected.any { (_, c) -> c != null && c.format != "dc+sd-jwt" && c.format != "vc+sd-jwt" }) {
            transactionCoordinator().refuse(
                org.siros.sdk.wallet.transaction.TransactionDataRequest(
                    entries = runCatching { wire.map { org.siros.sdk.wallet.transaction.TransactionDataEntry.fromWire(it) } }.getOrDefault(emptyList()),
                    responseMode = responseMode, credentials = emptyMap(), verifier = verifier,
                ),
                TransactionDataError(
                    org.siros.sdk.credentials.TransactionDataReason.UNSUPPORTED_FORMAT,
                    "A presentation that carries transaction_data may only contain SD-JWT VC credentials on this transport",
                ),
            )
        }
        val plan = processTransactionData(
            org.siros.sdk.wallet.transaction.TransactionDataRequest(
                entries = wireEntries(wire, verifier),
                responseMode = responseMode,
                credentials = selected.mapNotNull { (ref, c) ->
                    val q = ref.credentialQueryId
                    if (c != null && q != null) q to c else null
                }.groupBy({ it.first }, { it.second }),
                verifier = verifier,
                requestSigned = null,
                disclosures = selected.mapNotNull { (ref, c) ->
                    c?.let { org.siros.sdk.wallet.transaction.DisclosureInput(ref.credentialQueryId, it.metadata?.name, consentVerified[ref.credentialQueryId to ref.credentialId]?.toList()) }
                },
            ),
            declared = declared,
        )
        val tokens = mutableListOf<Pair<String?, String>>()
        for ((ref, cred) in selected) {
            val c = cred ?: throw TransactionDataError(
                org.siros.sdk.credentials.TransactionDataReason.INVALID_ENTRY,
                "A selected credential is not in the wallet",
            )
            val binding = plan.bindingFor(ref.credentialQueryId)
            val consentedClaims = consentVerified[ref.credentialQueryId to ref.credentialId]?.toList()
            tokens += ref.credentialQueryId to if (binding != null) {
                signScaVp(c, consentedClaims, nonce, audience, binding, plan)
            } else {
                keystore.signVpToken(c.raw, consentedClaims, nonce, audience, c.kid)
            }
        }
        return tokens
    }

    /**
     * Answers a legacy `sign_presentation` over `direct_post.jwt` with the encrypted response. The response is built only from
     * EXACTLY [expected] tokens, one per selected credential (a partial presentation is never encrypted: the engine cannot see
     * inside it to notice). Whatever stops it (a missing token, no verified client_id, an unsupported pair, an oversized
     * response) is answered with a sanitized error-only `sign_response` for the original `message_id`, BEFORE the caller's local
     * cleanup, so the engine's request does not wait out its timeout; there is never a plaintext fallback. Coroutine
     * cancellation passes through untouched.
     */
    private fun sendEncryptedPresentation(
        engine: WalletEngineSession,
        msg: SignRequestMessage,
        request: org.siros.sdk.transport.ResponseEncryptionRequest,
        presented: List<Pair<String?, String>>,
        expected: Int,
    ) {
        val jwe = try {
            if (presented.size != expected) throw WalletException("A selected credential could not be presented")
            BlindPresentation.responseJwe(request, jarmAudience(msg.params.verifiedRequest), msg.params.state, presented)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            engine.sendSignResponse(flowId = msg.flowId, messageId = msg.messageId, error = "The encrypted presentation response could not be built")
            throw e
        }
        engine.sendSignResponse(msg.flowId, responseJwe = jwe, messageId = msg.messageId)
    }

    /** A `zkp_req` request the wallet declines on the engine transport: the coarse category is shown to the USER only. */
    private class CircuitZkEngineRefusal(val step: String, val reason: org.siros.sdk.wallet.dcapi.DCAPIRefusalReason) : Exception(step)

    /**
     * The `zkp_req` presentation of a redirect (QR / same-device link, `direct_post.jwt`) request relayed by the engine: the engine has
     * fetched and verified the request object and evaluated trust; this answers its `sign_presentation` request with the
     * `vp_token` object `{queryId: [base64url(CBOR ZkpPresentation)]}`. When the request carries `response_encryption` (`direct_post.jwt`) the wallet encrypts it for the verifier itself (JARM, [BlindPresentation.responseJwe]) and answers `{response_jwe}` with NO `vp_token`; otherwise (a plain response mode) it answers the `vp_token`.
     * Everything else is [answerCircuitZkQueries], shared with the DC API path. The session transcript is the OpenID4VPHandover over
     * `[client id, nonce, JWK thumbprint, response_uri]`: the thumbprint of the verifier's response-encryption key is REQUIRED (the
     * response is always encrypted over redirects), so a request without one is refused, never answered with a null.
     * A refusal or a decline answers the sign_request with SIGN_REFUSED, which the engine answers to the verifier with
     * `access_denied` and no description.
     */
    private suspend fun handleCircuitZkEngineSignPresentation(engine: WalletEngineSession, msg: SignRequestMessage) {
        val flowId = msg.flowId
        // The session this request belongs to: a result that comes back after it ended (a logout, a new login) acts on nothing.
        val generation = sessionGeneration
        val connection = msg.connectionGeneration
        fun ended() = flowId in terminatedFlowIds || flowId in abandonedFlowIds || sessionGeneration != generation || engine.connectionGeneration != connection ||
            engine.state.value != WalletEngineSession.State.CONNECTED
        try {
            // One zkp_req presentation at a time: eligibility (a consumed copy) is checked and its use recorded under this lock, so two
            // overlapping requests can never present the same credential instance. A request waiting here that ended is dropped.
            zkSigningMutex.withLock {
            if (ended()) return
            fun refuse(step: String, reason: org.siros.sdk.wallet.dcapi.DCAPIRefusalReason): Nothing = throw CircuitZkEngineRefusal(step, reason)
            val params = msg.params
            // The wallet's own zkp_req policy (the engine does not apply it), the same as the web wallet's: a signed request object whose
            // signature the engine verified AND an encrypted response. Read from the engine's verified_request, never assumed.
            ZkpReqPolicy.refusalStep(params.verifiedRequest, params.responseEncryption != null)?.let { step ->
                refuse(step, org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NOT_TRUSTED)
            }
            val audience = params.audience.orEmpty()
            val nonce = params.nonce.orEmpty()
            val responseUri = params.responseUri.orEmpty()
            val thumbprint = try {
                transcriptThumbprint(params).orEmpty()
            } catch (e: Exception) {
                refuse("handover-thumbprint", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            }
            if (audience.isEmpty() || nonce.isEmpty() || responseUri.isEmpty() || thumbprint.isEmpty()) {
                refuse("handover-inputs", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            }
            // Fail closed: no transaction_data pipeline here either.
            if (!params.transactionData.isNullOrEmpty()) refuse("transaction-data", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            val support = circuitZkSupport ?: refuse("disabled", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            val prover = circuitZkProver ?: defaultCircuitZkProverHolder.value
            val registry = verifierIdRegistry ?: refuse("no-sources", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            val consentHandler = presentationConsentHandler ?: refuse("no-consent-handler", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.CONSENT_UNAVAILABLE)
            // The trust the engine had evaluated (read before validateAudience consumes it); the audience must be the trusted verifier.
            val trust = lastTrustResults[flowId] ?: refuse("no-trust", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.TRUST_UNAVAILABLE)
            if (!trust.trusted) refuse("trust", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NOT_TRUSTED)
            // A trusted identity is not proof that the request was SIGNED: only the schemes whose request object is signed with the
            // identified certificate (and which the engine verifies) are answered; redirect_uri, pre-registered and the like are not.
            when (ClientIdScheme.parse(audience)) {
                is ClientIdScheme.X509SanDns, is ClientIdScheme.X509SanUri, is ClientIdScheme.X509Hash -> Unit
                else -> refuse("unsigned-scheme", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NOT_TRUSTED)
            }
            try {
                validateAudience(flowId, audience)
            } catch (e: WalletException) {
                refuse("audience", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NOT_TRUSTED)
            }
            val results = pendingMatchResultsByFlow.remove(flowId).orEmpty()
            if (results.isEmpty() || results.any { !CredentialUtils.isCircuitZkFormat(it.format) || it.circuitZkPlan == null }) {
                refuse("query-shape", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            }
            val clientMetadata = circuitZkClientMetadataByFlow.remove(flowId)
            // The wallet's pick for this flow, in the engine's order; an id that is not a number is refused, never skipped.
            // Each reference names its query, and the choice is kept per query (a credential may answer several): a reference to an
            // unknown query, one without a number, or two different choices for one query is refused; a query without a reference is
            // refused by the shared core.
            val refs = params.credentialsToInclude.orEmpty()
            if (refs.any { ref -> results.none { it.queryId == ref.credentialQueryId } }) refuse("selection-query", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
            val selectionByQuery = HashMap<String, Long>()
            for (ref in refs) {
                val id = ref.credentialId.toLongOrNull() ?: refuse("selection", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
                val queryId = ref.credentialQueryId ?: refuse("selection-query", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
                if (selectionByQuery.put(queryId, id).let { it != null && it != id }) refuse("selection-ambiguous", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
            }
            // NOT guarded by ConsentGuard here, deliberately: a zkp_req query's credential assignment can legitimately differ
            // from what consent-time recorded (confirmed by circuitZkRedirect_aCredentialReusedAcrossQueries_keepsEveryQueriesOwnChoice
            // et al. - the engine may validly reassign which eligible credential answers which query between consent and sign).
            // This path's own checks (every ref names a query that was actually matched, above) plus its FRESH
            // presentationConsentHandler ask inside answerCircuitZkQueries - built from the credential about to be used, not a
            // stale record - are its defence in depth instead. See ConsentGuard's doc comment for the three sites it does guard.
            val picked = selectionByQuery.values.distinct()
            val origin = try {
                java.net.URI(responseUri).let { u -> "${u.scheme}://${u.authority}" }
            } catch (e: Exception) {
                refuse("response-uri", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            }
            // What the engine authenticated, in the shape the verifier-id sources and the consent read (never the engine's raw message).
            val request = org.siros.sdk.wallet.dcapi.DCAPIRequest(
                clientId = audience,
                responseMode = "direct_post.jwt",
                nonce = nonce,
                dcqlQuery = null,
                clientMetadata = clientMetadata,
                protocol = "openid4vp-redirect",
                state = null,
            )
            val allCreds = credentialStore.getAll()
            // The match step cached its candidates; what is proved is what the store holds NOW: a credential deleted (or replaced) since
            // is dropped / re-read, and a query left without a candidate is refused by the shared core.
            val currentResults = results.map { r -> r.copy(candidates = r.candidates.mapNotNull { c -> allCreds.firstOrNull { it.id == c.id } }) }
            val answer = answerCircuitZkQueries(
                results = currentResults,
                allCreds = allCreds,
                selectedCredentialIds = picked,
                buildTranscript = {
                    try {
                        MdocDeviceResponseBuilder.buildCircuitZkRedirectSessionTranscript(audience, nonce, responseUri, thumbprint)
                    } catch (e: IllegalArgumentException) {
                        refuse("handover-thumbprint", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
                    }
                },
                trust = trust,
                verifierContext = VerifierIdContext(request, trust, origin),
                verifiedClientIdDisplayName = ClientIdScheme.parse(audience).displayName,
                attestedOrigin = origin,
                // Established by the policy gate above (verified_request.signed with a verified signature), not assumed.
                requestSigned = true,
                support = support,
                prover = prover,
                registry = registry,
                consentHandler = consentHandler,
                refuse = ::refuse,
                selectionByQuery = selectionByQuery,
                stillValid = { !ended() },
            )
            // The flow may have ended while the user was asked: nothing is recorded or sent for it then.
            if (ended()) return
            val vpTokenObject = JsonObject(answer.tokensByQueryId.mapValues { (_, tokens) -> kotlinx.serialization.json.JsonArray(tokens) })
            // direct_post.jwt: the JARM response is built and encrypted HERE and the engine only relays the ciphertext. The `aud` is the
            // client_id the engine validated, never the sign request's `audience`; a request that asks for encryption without it is refused.
            val responseJwe = params.responseEncryption?.let { enc ->
                val jarmAudience = params.verifiedRequest?.clientId?.takeIf { it.isNotEmpty() } ?: refuse("jarm-audience", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
                try {
                    BlindPresentation.responseJwe(enc, jarmAudience, params.state, vpTokenObject)
                } catch (e: IllegalArgumentException) {
                    refuse("response-encryption", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
                }
            }
            recordPresentation(PresentationRecord(
                id = randomUint32Id(),
                flowId = flowId,
                verifierName = trust.entityName,
                credentialIds = answer.usedIds,
                credentialNames = answer.usedIds.mapNotNull { id -> allCreds.find { it.id == id }?.metadata?.name },
                requestedClaims = emptyList(),
                zkProof = true,
                timestamp = System.currentTimeMillis(),
            ))
            // Recording the history can suspend (keystore sync): check again, as late as possible, that this connection and flow are
            // still the ones being answered.
            if (!currentCoroutineContext().isActive || ended()) return
            // Exactly one of the two: response_jwe (the engine then never holds the vp_token) or, on a plain mode, the vp_token.
            if (responseJwe != null) {
                engine.sendSignResponse(flowId, responseJwe = responseJwe, messageId = msg.messageId)
            } else {
                engine.sendSignResponse(flowId, vpToken = vpTokenObject.toString(), messageId = msg.messageId)
            }
            }
        } catch (e: CircuitZkEngineRefusal) {
            if (ended()) return
            // Only the step and the coarse reason are logged: never a request content, an id or a value.
            Timber.w("zkp_req request refused on the engine transport (step=${e.step}, reason=${e.reason}) for flow $flowId")
            // The sign-stage refusal ends the engine's signing wait and answers the verifier access_denied (no description); the text is
            // only the coarse step, never a request content. Sent FIRST, before the local cleanup, so the engine's request does not wait
            // out its timeout behind it, and best effort: a socket that rejects the frame (IllegalStateException) must not escape this
            // launch, which has no exception handler.
            sendEngineBestEffort("sign refusal", flowId) { engine.sendSignRefusal(flowId, msg.messageId, e.step) }
            circuitZkClientMetadataByFlow.remove(flowId)
            reportSignFailure(flowId, "Request not completed", notifyError = e.reason != org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.USER_DECLINED)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            if (ended()) return
            Timber.e("zkp_req presentation failed on the engine transport (${e.javaClass.simpleName}) for flow $flowId")
            sendEngineBestEffort("sign refusal", flowId) { engine.sendSignRefusal(flowId, msg.messageId, "error") }
            circuitZkClientMetadataByFlow.remove(flowId)
            reportSignFailure(flowId, "Request not completed")
        }
    }

    /** The origin (scheme://authority) of a URI, for the verifier-id context and the transcript. */
    private fun originOf(uri: String): String = try {
        java.net.URI(uri).let { u -> "${u.scheme}://${u.authority}" }
    } catch (e: Exception) { "" }

    /**
     * A `zkp_req` query's `sign_presentation` on the WMP transport: the shared ZK pipeline
     * ([answerCircuitZkQueries]) with the WMP result shapes - the port of the legacy engine
     * transport's [handleCircuitZkEngineSignPresentation], whose policy gates, verifier-id
     * resolution, ONE consent ask (built from the PLAN, so the circuit's proof description
     * words what the verifier learns - the plain arm's consent showed nothing, a zkp_req
     * match result carries no requestedClaims) and ZK-wrapped presentation this replaces.
     */
    private suspend fun answerWmpCircuitZkPresentation(
        flowId: String,
        params: org.siros.sdk.transport.wmp.openid4x.SignSubFlowParams,
    ): org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult {
        fun refuse(step: String, reason: org.siros.sdk.wallet.dcapi.DCAPIRefusalReason): Nothing {
            Timber.w("zkp_req request refused on the WMP transport (step=$step, reason=$reason) for flow $flowId")
            throw WmpCircuitZkRefusal(step, reason)
        }
        val audience = params.audience
        val nonce = params.nonce
        val responseUri = params.responseUri.orEmpty()
        val verifierSessionId = params.verifierSessionId
        // The wallet's own zkp_req policy, the same as the legacy transport's and the web
        // wallet's: a signed request object the engine verified AND an encrypted response.
        ZkpReqPolicy.refusalStep(params.verifiedRequest, params.responseEncryption != null)?.let { step ->
            refuse(step, org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NOT_TRUSTED)
        }
        val thumbprint = try {
            wmpTranscriptThumbprint(params)
        } catch (e: WalletException) {
            refuse("handover-thumbprint", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        }
        if (audience.isEmpty() || nonce.isEmpty() || responseUri.isEmpty() || thumbprint.isNullOrEmpty()) {
            refuse("handover-inputs", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        }
        if (!params.transactionData.isNullOrEmpty()) {
            refuse("transaction-data", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        }
        val support = circuitZkSupport ?: refuse("disabled", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        val prover = circuitZkProver ?: defaultCircuitZkProverHolder.value
        val registry = verifierIdRegistry ?: refuse("no-sources", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.VERIFIER_ID_UNAVAILABLE)
        val consentHandler = presentationConsentHandler ?: refuse("no-consent-handler", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.CONSENT_UNAVAILABLE)
        val trust = lastTrustResults[flowId] ?: refuse("no-trust", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.TRUST_UNAVAILABLE)
        if (!trust.trusted) refuse("trust", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NOT_TRUSTED)
        when (ClientIdScheme.parse(audience)) {
            is ClientIdScheme.X509SanDns, is ClientIdScheme.X509SanUri, is ClientIdScheme.X509Hash -> Unit
            else -> refuse("unsigned-scheme", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.NOT_TRUSTED)
        }
        validateAudience(flowId, audience)
        val results = pendingMatchResultsByFlow.remove(flowId).orEmpty()
        if (results.isEmpty() || results.any { !CredentialUtils.isCircuitZkFormat(it.format) || it.circuitZkPlan == null }) {
            refuse("query-shape", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
        }
        val clientMetadata = circuitZkClientMetadataByFlow.remove(flowId)
        val allCreds = credentialStore.getAll()
        // The wallet's pick for each query, in the engine's order (the same validation the
        // legacy transport performs: every ref names a matched query, one pick per query).
        val selectionByQuery = HashMap<String, Long>()
        for (ref in params.credentialsToInclude.orEmpty()) {
            val queryId = ref.credentialQueryId ?: refuse("selection-query", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
            val id = ref.credentialId.toLongOrNull() ?: refuse("selection", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
            if (results.none { it.queryId == queryId }) refuse("selection-query", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
            selectionByQuery.put(queryId, id).let { if (it != null && it != id) refuse("selection-ambiguous", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE) }
        }
        if (selectionByQuery.isEmpty()) refuse("no-pick", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.SELECTED_CREDENTIAL_UNAVAILABLE)
        val picked = selectionByQuery.values.distinct()
        val currentResults = results.map { r -> r.copy(candidates = r.candidates.mapNotNull { c -> allCreds.firstOrNull { it.id == c.id } }) }
        val request = org.siros.sdk.wallet.dcapi.DCAPIRequest(
            clientId = audience,
            responseMode = "direct_post.jwt",
            nonce = nonce,
            dcqlQuery = null,
            clientMetadata = clientMetadata,
            protocol = "openid4vp-redirect",
            state = null,
        )
        val answer = answerCircuitZkQueries(
            results = currentResults,
            allCreds = allCreds,
            selectedCredentialIds = picked,
            buildTranscript = {
                try {
                    MdocDeviceResponseBuilder.buildCircuitZkRedirectSessionTranscript(audience, nonce, responseUri, thumbprint ?: "")
                } catch (e: IllegalArgumentException) {
                    refuse("handover-thumbprint", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
                }
            },
            trust = trust,
            verifierContext = VerifierIdContext(request, trust, originOf(responseUri)),
            verifiedClientIdDisplayName = ClientIdScheme.parse(audience).displayName,
            attestedOrigin = originOf(responseUri),
            requestSigned = true,
            support = support,
            prover = prover,
            registry = registry,
            consentHandler = consentHandler,
            refuse = ::refuse,
            selectionByQuery = selectionByQuery,
            stillValid = { true },
        )
        // The circuit_zk response shape on this transport: vp_token is the stringified
        // per-query presentation map (the same shape the legacy transport sends).
        val vpTokenObject = JsonObject(answer.tokensByQueryId.mapValues { (_, tokens) -> kotlinx.serialization.json.JsonArray(tokens) })
        val responseEncryption = params.responseEncryption
            // The engine dialect (encryptForVerifier == false): the ENGINE
            // wraps the ZK vp_token in the JARM itself (the same verifier
            // key, the same certificate-authenticated client_id as the
            // audience) - the wallet answers the vp_token and the engine
            // encrypts. The go-wmp sub-flow dialect has no JWE carriage
            // through the engine: the wallet builds the JWE (#471's
            // contract) and the engine relays it verbatim.
            ?.takeIf { params.encryptForVerifier != false }
        if (responseEncryption != null) {
            val jarmAudience = params.verifiedRequest?.clientId?.takeIf { it.isNotEmpty() }
                ?: refuse("jarm-audience", org.siros.sdk.wallet.dcapi.DCAPIRefusalReason.UNSUPPORTED_REQUEST)
            return org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult(
                responseJwe = BlindPresentation.responseJwe(responseEncryption, jarmAudience, params.state, vpTokenObject),
            )
        }
        recordPresentation(PresentationRecord(
            id = randomUint32Id(),
            flowId = flowId,
            verifierName = trust.entityName,
            credentialIds = answer.usedIds,
            credentialNames = answer.usedIds.mapNotNull { id -> allCreds.find { it.id == id }?.metadata?.name },
            requestedClaims = emptyList(),
            zkProof = true,
            timestamp = System.currentTimeMillis(),
        ))
        return org.siros.sdk.transport.wmp.openid4x.SignSubFlowResult(vpToken = vpTokenObject.toString())
    }

    /** The thumbprint for a WMP sign params's session transcript (the [transcriptThumbprint] WMP twin). */
    private fun wmpTranscriptThumbprint(params: org.siros.sdk.transport.wmp.openid4x.SignSubFlowParams): String? {
        val encryption = params.responseEncryption ?: return params.verifierJwkThumbprint
        val own = AuthorizationResponseEncryption.jwkThumbprint(encryption.jwk)
        val engines = params.verifierJwkThumbprint
        if (!engines.isNullOrEmpty() && engines != own) {
            throw WalletException("The verifier key thumbprint the engine sent is not the one of the key the response is encrypted to")
        }
        return own
    }

    /** A zkp_req refusal on the WMP transport: the step is the sub-flow's error text, never a request content. */
    private class WmpCircuitZkRefusal(val step: String, val reason: org.siros.sdk.wallet.dcapi.DCAPIRefusalReason) : Exception()

    /** The legacy-transport `sign_presentation` for a request carrying `transaction_data` (see [signScaPresentation]). */
    private suspend fun handleScaEngineSignPresentation(engine: WalletEngineSession, msg: SignRequestMessage) {
        try {
            val params = msg.params
            val audience = params.audience ?: ""
            // validateAudience consumes the flow's trust result, so read the verifier's name first.
            val verifierName = lastTrustResults[msg.flowId]?.entityName
            validateAudience(msg.flowId, audience)
            val presented = signScaPresentation(
                flowId = msg.flowId,
                refs = params.credentialsToInclude.orEmpty(),
                nonce = params.nonce ?: "",
                audience = audience,
                responseMode = params.responseMode,
                wire = params.transactionData.orEmpty(),
                verifierName = verifierName,
                declared = engineFlowDeclaredTransactionData,
            )
            val responseEncryption = params.responseEncryption
            if (responseEncryption != null) {
                sendEncryptedPresentation(engine, msg, responseEncryption, presented, expected = params.credentialsToInclude.orEmpty().size)
            } else {
                engine.sendSignResponse(msg.flowId, vpToken = presented.joinToString("\n") { it.second }, messageId = msg.messageId)
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            // Same reasoning as handleCircuitZkEngineSignPresentation's own CancellationException catch: a
            // replacement/teardown cancelling THIS connection's connectionScope mid-signing is not a sign failure,
            // and must not run reportSignFailure's unconditional cleanup against a possibly-replaced session
            // (go-wallet-backend#502 follow-up, issue #345, round 4).
            throw e
        } catch (e: TransactionDataError) {
            // Only the reason code is logged or shown: the message may hold URLs, credential ids or payload text.
            Timber.w("Refused transaction_data (${e.reason.code}) for flow ${msg.flowId}")
            eventListener?.onTransactionDataRefused(msg.flowId, e.reason)
            // A user's own decline is not an error and gets no error message; the flow still ends.
            reportSignFailure(
                msg.flowId,
                "Payment confirmation refused: ${e.reason.code}",
                notifyError = e.reason != org.siros.sdk.credentials.TransactionDataReason.DECLINED,
            )
        } catch (e: Exception) {
            Timber.e(e, "Error handling a transaction_data sign request")
            reportSignFailure(msg.flowId, e.message ?: SIGNING_FAILED_MESSAGE)
        }
    }

    /**
     * Answer the engine's credential-matching request on the WMP transport.
     *
     * This used to ignore `dcql_query` entirely and report every stored
     * credential as a match, so a wallet holding an mDL and no PID claimed a
     * full match set for a PID request - and any decision the engine keyed on
     * that answer would have been wrong for every wallet holding at least one
     * credential of any type. It now runs the same [CredentialMatcher] the
     * legacy transport and the DC API path use.
     *
     * An empty result carries [org.siros.sdk.transport.wmp.openid4x.MatchResult.noMatchReason],
     * which the profile relays as `credentials_matched` so the engine can end
     * the flow at once (go-wallet-backend#336) rather than let it sit at
     * credential selection until the five-minute user-interaction timeout.
     */
    private suspend fun handleWmpMatchRequest(
        flowId: String,
        payload: kotlinx.serialization.json.JsonObject?,
        // Defaulted (not passed by production's onMatchRequest, which issues its own BEFORE calling this - see
        // ConsentTicket's doc comment) only so direct-invocation tests of this function alone need not know about it.
        ticket: ConsentTicket = issueConsentTicket(flowId),
    ): org.siros.sdk.transport.wmp.openid4x.MatchResult {
        // The candidates: the store's credentials EXCLUDING the expired ones.
        // An expired credential can never satisfy the sign step that follows
        // the consent (the validity test refuses it — found on-device while
        // validating the SDK: the match offered an expired credential, the
        // consent showed it, and the presentation predictably failed). The
        // record carries `expiresAt` (the mdoc MSO's validUntil / the
        // SD-JWT's exp, derived at hydration); a credential whose expiry is
        // unknown (never hydrated) is still offered — never hidden for a
        // hydration gap. The same filter `getCredentials` applies.
        val allCreds = getCredentials()
        // The verifier the request named, as the engine resolved it (the
        // match ask's `verifier` object - name, client_id, trusted,
        // framework): recorded as THIS flow's trust result, so the consent
        // ask's subject ("<verifier> is asking you to share…") is the
        // verifier's own name. The local engine's trust stays engine-side
        // (its Pdp port), so this ask is the only wallet-side record of it
        // - found on-device: the consent dialog read subject-less
        // ("is asking you to share…") because nothing populated it.
        payload?.get("verifier")?.let { v ->
            (v as? JsonObject)?.let { verifier ->
                val name = (verifier["name"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                val clientId = (verifier["client_id"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                val domain = (verifier["domain"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                // The consent-facing LABEL: the metadata's client_name when
                // the request carried one (name != client_id), else the DOMAIN
                // the engine extracted from the client_id - never the raw
                // scheme-prefixed identifier (x509_hash:… / did:…), which
                // reads as machine noise in the title sentence and belongs in
                // the details view instead (the verifierId the dialog's
                // verifierDetail expands).
                val label = when {
                    !name.isNullOrBlank() && name != clientId -> name
                    !domain.isNullOrBlank() -> domain
                    else -> clientId
                }
                if (!label.isNullOrBlank()) {
                    synchronized(consentLock) {
                        lastTrustResults[flowId] = TrustResult(
                            trusted = (verifier["trusted"] as? kotlinx.serialization.json.JsonPrimitive)?.booleanOrNull ?: false,
                            framework = (verifier["framework"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull,
                            entityName = label,
                            identifier = clientId,
                            domain = domain,
                            // The PDP's response context, verbatim (engine v0.2.7's
                            // VerifierInfo.trust_context): the verifier-id sources
                            // read `context.verifier_ids` to scope a nym_auth
                            // pseudonym — without it every zkp_req sign ask refused
                            // at step=verifier-id (found on-device: the engine's own
                            // trust evaluation was the only place the context
                            // existed). Absent when the PDP answered with none.
                            context = verifier["trust_context"] as? JsonObject,
                        )
                    }
                }
            }
        }
        // `as? JsonObject`, not `.jsonObject`: a non-DCQL request shape has
        // this key relayed as JSON `null` rather than omitted, and
        // `.jsonObject` throws on that - the same crash #150 fixed in the
        // legacy transport's credential_selection handler.
        val dcqlQuery = payload?.get("dcql_query") as? JsonObject
        if (dcqlQuery == null) {
            // No query to match against: every credential is still a
            // candidate, which is what this handler always answered. The bug
            // was answering that for a real query too.
            Timber.w("WMP match request for flow $flowId carries no dcql_query; offering every stored credential")
            // This IS WMP's consent for this flow: the profile has no separate interactive selection step (see
            // ConsentGuard's doc comment on why this matters) - whatever is offered here is what a LATER sign_presentation
            // may validly ask to disclose. No query at all: every credential, unrestricted (null, not an empty set).
            // recordIfCurrent re-validates the ticket HERE, not when this function was entered: credentialStore.getAll()
            // above can suspend long enough for this peer to be replaced meanwhile (issue #345's finding #2).
            ticket.recordIfCurrent(ConsentRecord(allCreds.map { cred -> ConsentedSelection(null, cred.id.toString(), null) }))
            return org.siros.sdk.transport.wmp.openid4x.MatchResult(
                matches = allCreds.map { cred ->
                    org.siros.sdk.transport.wmp.openid4x.CredentialMatch(
                        // WMP wire protocol keeps credential_id as a string -
                        // see the other CredentialMatch construction site's
                        // comment.
                        credentialId = cred.id.toString(),
                        credentialQueryId = null,
                        disclosedClaims = null,
                    )
                },
            )
        }

        // The match WITH the circuit_zk support - the same parameter the
        // legacy collector, the DC API handler and the UI-event paths all
        // pass, and without which a `zkp_req` query falls through to
        // matchSingleQuery, whose format filter ("mso_mdoc") rejects the
        // credential before the doctype check runs (found on-device in the
        // GDC round: a nym_auth presentation matched nothing despite the
        // wallet holding the credential, format=zkp_req doctype=nym_auth.1
        // -> 0 matches, because this call passed only the zkSystemIds).
        val wmpClientMetadata = payload?.get("client_metadata") as? JsonObject
        val dcqlOutput = CredentialMatcher.matchDcql(
            dcqlQuery, allCreds, zkSystemIds, circuitZkSupport, wmpClientMetadata,
        )
        val matchResults = dcqlOutput.queryResults
        // Stash for the consent ask that follows on this transport: its
        // selections (the per-credential record) read this map - without the
        // stash the ask rendered an empty list (found on-device: the consent
        // dialog showed no requested claims). The UI-event paths (the
        // legacy collector and the DC API handler) each do their own.
        synchronized(consentLock) { pendingMatchResultsByFlow[flowId] = matchResults }
        // The client metadata the planner used, for the sign step's verifier-id
        // resolution (the same stash planCircuitZkMatches makes for the DC
        // API path): without it a zkp_req sign step that needs a verifier id
        // reads none and refuses with no-verifier-id.
        wmpClientMetadata?.let { circuitZkClientMetadataByFlow[flowId] = it }
        // The query each candidate is answered under - first match wins, the
        // same rule the other two transports apply.
        var matchResultByCredentialId = buildMap {
            for (r in matchResults) for (c in r.candidates) putIfAbsent(c.id, r)
        }
        // Each requestedClaims entry is a full DCQL claim path; only its last segment is the disclosable element id (see
        // the legacy consent payload's identical mapNotNull). Empty/absent means the whole credential: null, not an empty
        // set (see ConsentedSelection's doc comment - mdoc specifically needs that distinction).
        val claimsByCredentialId = matchResultByCredentialId.mapValues { (_, result) ->
            result.requestedClaims.mapNotNull { it.lastOrNull() }.distinct().toSet().ifEmpty { null }
        }
        var matches = matchResultByCredentialId.map { (credentialId, result) ->
            org.siros.sdk.transport.wmp.openid4x.CredentialMatch(
                credentialId = credentialId.toString(),
                credentialQueryId = result.queryId,
                disclosedClaims = claimsByCredentialId[credentialId]?.toList(),
            )
        }
        // MORE THAN ONE match for one query is a genuine ambiguity (issue
        // #399's selection follow-up): the wallet may proceed with its own
        // first pick (the default - the pre-#399 behaviour), or hand the
        // choice to the user, whose picks become the answer's entirety -
        // the engine then consents and signs exactly what the user chose.
        // Found on-device: two diplomas against one query auto-presented
        // BOTH with no way for the user to say which.
        if (matches.size > 1) {
            val ambiguityMatches = matchResultByCredentialId.map { (credentialId, result) ->
                allCreds.find { it.id == credentialId }?.let { cred ->
                    org.siros.sdk.wallet.WalletEventListener.ConsentSelection(
                        credentialId = credentialId,
                        // The verifier's own query id ("diploma", "mDL") is the
                        // semantic type name - the title's type label.
                        credentialName = CredentialUtils.credentialTitle(cred, result.queryId),
                        claims = claimsByCredentialId[credentialId]?.toList(),
                    )
                }
            }.mapNotNull { it }
            when (val answer = eventListener?.onCredentialAmbiguity(flowId, ambiguityMatches)) {
                org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity.Declined -> {
                    // Cancel REFUSES the presentation (issue #399's wording
                    // correction): no silent fallback to the wallet's match.
                    Timber.i("WMP match for flow $flowId is ambiguous and the user cancelled: refusing the presentation")
                    return org.siros.sdk.transport.wmp.openid4x.MatchResult(
                        matches = emptyList(),
                        noMatchReason = "the user declined the ambiguous credential match",
                    )
                }
                null, is org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity.walletChoice -> {
                    Timber.i("WMP match for flow $flowId is ambiguous (${matches.size} candidates); the wallet keeps its first match")
                }
                is org.siros.sdk.wallet.WalletEventListener.CredentialAmbiguity.UserChoice -> {
                    if (answer.selections.isEmpty()) {
                        Timber.i("WMP match for flow $flowId is ambiguous and the user chose nothing: refusing")
                        return org.siros.sdk.transport.wmp.openid4x.MatchResult(
                            matches = emptyList(),
                            noMatchReason = "the user selected none of the ${matches.size} matching credentials",
                        )
                    }
                    Timber.i("WMP match for flow $flowId is ambiguous; the user chose ${answer.selections.size} of ${matches.size}")
                    val chosen = answer.selections.map { it.credentialId.toString() }.toSet()
                    matchResultByCredentialId = matchResultByCredentialId.filterKeys { it.toString() in chosen }
                    // The consent ask's per-credential record narrows with the
                    // pick (found on-device: the user chose ONE of two PIDs
                    // and the consent screen still showed the requested
                    // attributes for BOTH - the stash below still held every
                    // match candidate). Only the picked credentials' claims
                    // are the consent's subject now; the unpicked ones are
                    // out of focus, off the screen.
                    synchronized(consentLock) {
                        pendingMatchResultsByFlow[flowId] = matchResults.map { r ->
                            r.copy(candidates = r.candidates.filter { it.id.toString() in chosen })
                        }.filter { it.candidates.isNotEmpty() }
                    }
                    matches = matchResultByCredentialId.map { (credentialId, result) ->
                        org.siros.sdk.transport.wmp.openid4x.CredentialMatch(
                            credentialId = credentialId.toString(),
                            credentialQueryId = result.queryId,
                            disclosedClaims = claimsByCredentialId[credentialId]?.toList(),
                        )
                    }
                }
            }
        }
        if (matches.isNotEmpty()) {
            // This IS WMP's consent for this flow - see the no-dcql_query branch's identical comment above (including why
            // recordIfCurrent re-validates HERE rather than trusting requireLive's earlier, pre-suspension check).
            ticket.recordIfCurrent(ConsentRecord(matchResultByCredentialId.map { (credentialId, result) ->
                ConsentedSelection(result.queryId, credentialId.toString(), claimsByCredentialId[credentialId])
            }))
            return org.siros.sdk.transport.wmp.openid4x.MatchResult(matches = matches)
        }
        val reason = noMatchReason(dcqlQuery, allCreds.size)
        Timber.i("WMP match request for flow $flowId matched nothing: $reason")
        return org.siros.sdk.transport.wmp.openid4x.MatchResult(
            matches = emptyList(),
            noMatchReason = org.siros.sdk.transport.engine.NoMatchCodes.NO_MATCHING_CREDENTIAL,
        )
    }

    /**
     * This wallet's own account of why local DCQL matching came up empty,
     * sent alongside an empty match set and surfaced to the app in the
     * engine's `NO_MATCHING_CREDENTIAL` error details.
     *
     * The engine's message already names the credential types the verifier
     * asked for; this says what the wallet had to compare them against, which
     * is the part only the wallet knows.
     *
     * @param exhaustedOnly true when credentials of the requested type are
     *   held but every copy has already been presented - a different problem
     *   from holding none at all, and a different thing to tell the user.
     */
    private fun noMatchReason(
        dcqlQuery: JsonObject?,
        storedCredentialCount: Int,
        exhaustedOnly: Boolean = false,
    ): String {
        val requested = dcqlQuery?.let { CredentialMatcher.requestedCredentialTypes(it) }.orEmpty()
        val asked = if (requested.isEmpty()) "" else " (requested: ${requested.joinToString(", ")})"
        return if (exhaustedOnly) {
            "Every stored credential matching this request$asked has already been presented - " +
                "it must be renewed before it can be presented again"
        } else {
            "This wallet holds no credential matching the request$asked; " +
                "$storedCredentialCount credential(s) stored"
        }
    }

    private suspend fun handleWmpTrustEvaluation(
        flowId: String,
        payload: kotlinx.serialization.json.JsonObject?,
    ): org.siros.sdk.transport.wmp.openid4x.TrustResult {
        // Delegate to the existing trust evaluation logic via BackendApiClient
        val subjectId = payload?.get("request")?.jsonObject
            ?.get("subject_id")?.jsonPrimitive?.contentOrNull

        if (subjectId.isNullOrBlank()) {
            return org.siros.sdk.transport.wmp.openid4x.TrustResult(
                trusted = false, reason = "Missing subject_id"
            )
        }

        return try {
            val request = payload?.get("request")?.jsonObject
            val keyMaterial = request?.get("key_material")?.jsonObject
            // WMP carries both issuance (generate_proof) and presentation
            // (sign_presentation) sign requests over the same profile - the
            // action name must follow subject_type like the legacy engine
            // path does, not be hardcoded to "credential-issuer" for every
            // subject (a real bug: a verifier evaluated over WMP was being
            // checked against the issuer trust policy instead of the
            // verifier one).
            val subjectType = request?.get("subject_type")?.jsonPrimitive?.contentOrNull
            val actionName = if (subjectType == "credential_verifier") "credential-verifier" else "credential-issuer"

            // requires_resolution/request_jwt/resolution_subject_id
            // (go-wallet-backend#396/#401, this SDK's #219) - the same
            // did:-scheme frontend-fallback support the legacy engine
            // path's handleTrustEvaluation has, shared via
            // resolveDidKeyMaterial/resolveIssuerDidKeyMaterial. Without
            // this, a did:-scheme subject's trust evaluation routed over
            // WMP (WalletConfig.useWmpProtocol) silently ignored these
            // fields and evaluated with no key material at all (review
            // finding).
            val requiresResolution = request?.get("requires_resolution")?.jsonPrimitive?.booleanOrNull == true
            val resolvedJwk: kotlinx.serialization.json.JsonElement? = if (requiresResolution) {
                val resolutionSubjectId = request?.get("resolution_subject_id")?.jsonPrimitive?.contentOrNull
                if (resolutionSubjectId.isNullOrBlank()) {
                    return org.siros.sdk.transport.wmp.openid4x.TrustResult(
                        trusted = false, reason = "Trust evaluation requires resolution but no resolution_subject_id was supplied"
                    )
                }
                if (subjectType == "credential_verifier") {
                    val requestJwt = request?.get("request_jwt")?.jsonPrimitive?.contentOrNull
                    if (requestJwt.isNullOrBlank()) {
                        return org.siros.sdk.transport.wmp.openid4x.TrustResult(
                            trusted = false, reason = "Trust evaluation requires resolution but no request_jwt was supplied"
                        )
                    }
                    resolveDidKeyMaterial(resolutionSubjectId, requestJwt)
                } else {
                    resolveIssuerDidKeyMaterial(resolutionSubjectId)
                }
            } else {
                null
            }

            val evaluationRequest = kotlinx.serialization.json.buildJsonObject {
                putJsonObject("subject") {
                    put("type", kotlinx.serialization.json.JsonPrimitive("key"))
                    put("id", kotlinx.serialization.json.JsonPrimitive(subjectId))
                }
                putJsonObject("resource") {
                    val kmType = if (resolvedJwk != null) "jwk" else (keyMaterial?.get("type")?.jsonPrimitive?.contentOrNull ?: "x5c")
                    put("type", kotlinx.serialization.json.JsonPrimitive(kmType))
                    put("id", kotlinx.serialization.json.JsonPrimitive(subjectId))
                    val x5c = if (resolvedJwk != null) null else keyMaterial?.get("x5c")
                    val jwk = resolvedJwk ?: keyMaterial?.get("jwk")
                    if (x5c != null) {
                        put("key", x5c)
                    } else if (jwk is JsonArray) {
                        put("key", jwk)
                    } else if (jwk != null) {
                        put("key", kotlinx.serialization.json.buildJsonArray { add(jwk) })
                    }
                }
                putJsonObject("action") {
                    put("name", kotlinx.serialization.json.JsonPrimitive(actionName))
                }
                request?.get("context")?.let { put("context", it) }
            }
            val response = evaluateTrustCached(apiClient!!, evaluationRequest)
            val decision = response["decision"]?.jsonPrimitive?.boolean ?: false
            val context = response["context"]?.jsonObject

            // Store for the later sign_presentation step's validateAudience
            // check, mirroring the legacy engine path's trust-evaluation
            // handler - without this, WMP presentations had no
            // audience-binding defense-in-depth at all.
            lastTrustResults[flowId] = TrustResult(
                trusted = decision,
                framework = context?.get("framework")?.jsonPrimitive?.contentOrNull,
                reason = context?.get("reason")?.jsonPrimitive?.contentOrNull
                    ?: context?.get("message")?.jsonPrimitive?.contentOrNull,
                entityName = context?.get("entity_name")?.jsonPrimitive?.contentOrNull,
                entityLogo = context?.get("logo_uri")?.jsonPrimitive?.contentOrNull,
                identifier = subjectId,
            )

            org.siros.sdk.transport.wmp.openid4x.TrustResult(trusted = decision)
        } catch (e: Exception) {
            Timber.e(e, "WMP trust evaluation failed")
            org.siros.sdk.transport.wmp.openid4x.TrustResult(
                trusted = false, reason = e.message
            )
        }
    }

    // ── Legacy Engine Path ────────────────────────────────────────────

    private suspend fun connectEngine(appToken: String) {
        // connectEngineWithToken can run more than once on the same wallet
        // instance (initial login, session restore on startup, re-auth) -
        // without tearing down a prior live session first, its WebSocket
        // was leaked (never disconnected) while a brand new one took over
        // engineSession, leaving the backend with multiple concurrent
        // connections for the same user that kept evicting each other.
        engineStateJob?.cancel()
        engineSession?.disconnect()
        // Cancels EVERY collector/coroutine of the REPLACED connection - including one currently suspended mid-operation
        // (recordPresentation, credentialStore.getAll()) - before anything else runs: see connectionScope's doc comment.
        connectionScope?.cancel()
        // Flows of the replaced connection are abandoned: so are their response keys.
        blindIssuance.clear()
        // A flow id of the replaced connection reused by the new one must not inherit its consent - see the doc comment.
        // THIS connection's own epoch, taken from clearPerFlowAuthorizationState's OWN return value (never a separate
        // read afterward - see its doc comment on why) - every ConsentTicket issued by a collector installed below for
        // THIS engine is built from this captured value.
        val engineEpoch = clearPerFlowAuthorizationState()
        // THIS connection's own scope - a fresh child of the wallet's scope, cancelled above (for the PRIOR connection)
        // and again whenever THIS one is itself replaced or torn down. Every collector/coroutine installed below for
        // THIS engine launches into this scope, never the wallet-wide scope directly - see connectionScope's doc comment.
        val thisConnectionScope = CoroutineScope(scope.coroutineContext + SupervisorJob())
        connectionScope = thisConnectionScope

        // Resolve engine URL: explicit config > discovery > same as backend
        val engineBaseUrl = config.engineUrl
            ?: WalletConfig.discoverEngineUrl(config.backendUrl)
            ?: config.backendUrl
        val engine = createEngineSession(engineBaseUrl, config.tenantId)
        engineSession = engine
        credentialNotifier = engine
        engineStateJob?.cancel()
        engineStateJob = thisConnectionScope.launch {
            // A new socket on the SAME session (an automatic or forced reconnect) abandons the flows of the old one. It is
            // observed on its own flow, not on [state]: an automatic reconnect publishes RECONNECTING BEFORE its backoff and
            // increments the generation only when the new socket opens, with no state change of its own.
            launch {
                var seenGeneration = engine.connectionGeneration
                engine.connectionGenerations.collect { g ->
                    if (g != seenGeneration) {
                        seenGeneration = g
                        onEngineSocketReplaced(g)
                    }
                }
            }
            engine.state.collect { s ->
                if (s == WalletEngineSession.State.REAUTH_REQUIRED) {
                    handleReauthenticationRequired()
                }
                // A zkp_req signing waits on the user for a flow of THIS connection: when the connection is gone, the signing (and the
                // presentation lock it holds) goes with it, so an unrelated presentation is not held up by a stale dialog.
                // CONNECTING too: forceReconnect() drops the old socket and goes straight to CONNECTING (never RECONNECTING), and a
                // signing of the dropped connection must not keep the presentation lock until its dialog is answered.
                if (s == WalletEngineSession.State.CONNECTING || s == WalletEngineSession.State.RECONNECTING || s == WalletEngineSession.State.FAILED ||
                    s == WalletEngineSession.State.DISCONNECTED || s == WalletEngineSession.State.REAUTH_REQUIRED
                ) {
                    stopAllZkSigning()
                }
                // A connection lost mid-flow: the flow's engine session is gone (the engine drops its flows with the session), so
                // it can never complete. Ended here, not left to a spinner until the user cancels.
                if (s == WalletEngineSession.State.RECONNECTING || s == WalletEngineSession.State.FAILED ||
                    s == WalletEngineSession.State.REAUTH_REQUIRED
                ) {
                    endFlowsOnConnectionLoss()
                }
            }
        }
        engine.connect(
            appToken,
            tokenProvider = { legacyAppToken ?: authTokens.ensureBackendToken().raw },
            // The engine WS always authenticates with the backend token (see
            // the tokenProvider above) - an explicit 401/403 here is a real
            // auth rejection just like a REST 401, so feed it into the same
            // AuthTokens rejection counter rather than only flipping this
            // session's own State.REAUTH_REQUIRED.
            onAuthRejected = { authTokens.registerTokenRejection(AuthTokens.TOKEN_BACKEND) },
        )
        engine.awaitConnected()

        // Observe sign requests → auto-sign with keystore
        thisConnectionScope.launch {
            engine.signRequests().collect { msg ->
                // Read BEFORE the liveness guard below and handed to the key claim, which re-checks it (see BlindIssuance.epoch).
                val blindEpoch = blindIssuance.epoch
                // A request that reaches this collector after its session ended (logout, destroy) or was replaced by another
                // session object is neither processed nor answered: nothing may be allocated for a session nobody owns.
                if (isDestroyed || engineSession !== engine) {
                    Timber.w("Ignoring a sign request of an ended engine session (flow ${msg.flowId})")
                    return@collect
                }
                // One stamped with an older socket of this session is dead on the engine (and would be answered on the wrong
                // connection): no key is allocated for it.
                if ((msg.action == "generate_proof" || msg.action == org.siros.sdk.transport.BlindEncryptionWire.ACTION_DECRYPT_CREDENTIAL_RESPONSE) &&
                    msg.connectionGeneration < engine.connectionGeneration
                ) {
                    Timber.w("Ignoring a ${msg.action} request of a replaced socket (flow ${msg.flowId})")
                    return@collect
                }
                // A presentation signing request for a flow that was lost, or that arrived on a replaced connection, never reaches
                // ordinary credential signing (its dedicated handler's state was dropped with the flow).
                if (msg.action == "sign_presentation" &&
                    (msg.flowId in lostFlowIds || msg.connectionGeneration < engine.connectionGeneration)
                ) {
                    Timber.w("Ignoring a sign_presentation request of a lost flow or replaced socket (flow ${msg.flowId})")
                    return@collect
                }
                signDispatchHook?.invoke()
                if (isAbandonedFlowEvent(engine, msg.flowId, msg.connectionGeneration)) return@collect
                noteFlowId(msg.flowId)
                // An SCA request waits on the user (up to the consent limit); doing that inside this
                // sequential collector would stall every other sign request (issuance proofs, client
                // auth, attestation), so it is handled in its own coroutine.
                // A zkp_req presentation (QR / same-device redirect) is answered by its own handler: the stored match results say so.
                if (msg.action == "sign_presentation" && pendingMatchResultsByFlow[msg.flowId]?.any { CredentialUtils.isCircuitZkFormat(it.format) } == true) {
                    // A signing still waiting on the user from an EARLIER connection (the socket was replaced) is stale: its flow is
                    // gone with that connection, and it must neither act on this one nor hold up the new request.
                    zkSignJobsByFlow.entries.filter { it.value.connection != msg.connectionGeneration }.forEach { (flow, old) ->
                        if (zkSignJobsByFlow.remove(flow, old)) old.job.cancel()
                    }
                    val job = thisConnectionScope.launch { handleCircuitZkEngineSignPresentation(engine, msg) }
                    val entry = ZkSignJob(job, msg.messageId, msg.connectionGeneration)
                    zkSignJobsByFlow[msg.flowId] = entry
                    job.invokeOnCompletion { zkSignJobsByFlow.remove(msg.flowId, entry) }
                    return@collect
                }
                if (msg.action == "sign_presentation" && !msg.params?.transactionData.isNullOrEmpty()) {
                    thisConnectionScope.launch { handleScaEngineSignPresentation(engine, msg) }
                    return@collect
                }
                try {
                    Timber.d("Sign request: ${msg.action} for flow ${msg.flowId}")
                    when (msg.action) {
                        "generate_proof" -> {
                            val params = msg.params
                            val count = params?.count ?: 1
                            // Before any proof is made (which can prompt the user): an issuer that requires an
                            // encrypted response this wallet cannot open fails the issuance here.
                            val responseKeyJwk = try {
                                blindIssuance.offer(msg.flowId, params?.credentialResponseEncryption, msg.connectionGeneration, blindEpoch)
                            } catch (e: BlindIssuanceException) {
                                // Answer the request (its message_id echoed) so the engine does not wait out its signing
                                // timeout; the failure is also reported locally below.
                                // (A session that ended meanwhile gets no answer at all.)
                                if (!isDestroyed && engineSession === engine) {
                                    engine.sendSignResponse(flowId = msg.flowId, messageId = msg.messageId, error = e.message)
                                }
                                throw e
                            }
                            // A key-only request (encryption wanted, a configuration with no proof types): the key and NO proofs.
                            if (params?.credentialResponseEncryption != null && params.proofTypesSupported.isNullOrEmpty()) {
                                engine.sendSignResponse(
                                    msg.flowId,
                                    messageId = msg.messageId,
                                    credentialRequestExtras = zkIssuanceExtras(msg.flowId),
                                    credentialResponseEncryptionJwk = responseKeyJwk,
                                )
                                return@collect
                            }
                            val generated = generateProofsForRequest(
                                audience = params?.audience ?: "",
                                nonce = params?.nonce ?: "",
                                count = count,
                                proofTypesSupported = params?.proofTypesSupported?.keys,
                                proofTypeHint = params?.proofType,
                                credentialType = params?.credentialType,
                                credentialIssuer = params?.credentialIssuer,
                                auxiliaryDataToIssuer = params?.auxiliaryDataToIssuer,
                                onHolderCommitments = { holderCommitmentsByFlow[msg.flowId] = it },
                            )
                            // The "attestation" proof type returns a single GeneratedProofData
                // whose attestedKeyIds already covers the whole batch in order; the
                // "jwt" proof type returns one GeneratedProofData PER credential,
                // each carrying its own single-element attestedKeyIds - flatMap
                // concatenates either shape into one batch-order list. Taking only
                // the first entry's list (as this used to) silently dropped every
                // index past 0 for a "jwt" batch of more than one credential.
                activeAttestedKeyIds = generated.flatMap { it.attestedKeyIds.orEmpty() }.ifEmpty { null }
                            if (!params?.auxiliaryDataToIssuer.isNullOrEmpty()) {
                                (params?.credentialIssuer?.takeIf { it.isNotEmpty() } ?: activeOffer?.credentialIssuerIdentifier)?.let { pscIssuerByFlow[msg.flowId] = it }
                            }
                            val proofs = generated.map {
                                ProofObject(proofType = it.proofType, jwt = it.jwt, attestation = it.attestation)
                            }
                            Timber.d("Sending sign response with ${proofs.size} proofs for flow ${msg.flowId}, messageId=${msg.messageId}")
                            engine.sendSignResponse(
                                msg.flowId,
                                proofs = proofs,
                                messageId = msg.messageId,
                                credentialRequestExtras = zkIssuanceExtras(msg.flowId),
                                credentialResponseEncryptionJwk = responseKeyJwk,
                            )
                            Timber.d("Sign response sent successfully for flow ${msg.flowId}")
                        }
                        "sign_presentation" -> {
                            val params = msg.params
                            val nonce = params?.nonce ?: ""
                            val audience = params?.audience ?: ""
                            val credsToInclude = params?.credentialsToInclude
                            // One source for the mdoc transcript's thumbprint over direct_post.jwt (the key the response goes to); a
                            // mismatch with the engine's own value is answered as an error before anything is signed.
                            val transcriptThumbprintOfRequest = try {
                                params?.let { transcriptThumbprint(it) }
                            } catch (e: Exception) {
                                engine.sendSignResponse(flowId = msg.flowId, messageId = msg.messageId, error = "The verifier key thumbprint could not be established")
                                throw e
                            }

                            // (A request carrying transaction_data never reaches here: it was routed to
                            // handleScaEngineSignPresentation above.)

                            // Validate audience matches trusted verifier identity
                            validateAudience(msg.flowId, audience)

                            val presented: List<Pair<String?, String>> = if (!credsToInclude.isNullOrEmpty()) {
                                val allCreds = credentialStore.getAll()
                                val storedMatchResults = pendingMatchResultsByFlow.remove(msg.flowId)
                                Timber.d(
                                    "sign_presentation: flow=${msg.flowId} storedMatchResults=" +
                                        "${storedMatchResults?.map { "${it.queryId}:${it.format}" }}"
                                )
                                // Defence in depth: credentials_to_include round-trips from the consent this wallet itself sent
                                // (handleCredentialSelection) - the engine must not be trusted to echo it back unchanged. Checked
                                // for the WHOLE batch before anything is signed; only the consented claims are ever used below,
                                // never ref.disclosedClaims itself (a null/empty value there is not a safe "nothing more").
                                val consentVerified = ConsentGuard.verify(consentRecordsByFlow[msg.flowId], credsToInclude)
                                val vpParts = credsToInclude.mapNotNull { ref ->
                                  val presentedToken: String? = run {
                                    // ref.credentialId arrives as a string over the WMP wire
                                    // protocol - see the CredentialMatch construction sites'
                                    // comments on that separate contract from privatedata-spec.
                                    val cred = allCreds.find { it.id == ref.credentialId.toLongOrNull() }
                                    if (cred == null) {
                                        Timber.w("Credential ...${ref.credentialId.takeLast(4)} not found in store for VP signing")
                                        return@mapNotNull null
                                    }
                                    val matchResult = storedMatchResults?.firstOrNull { r ->
                                        r.queryId == ref.credentialQueryId || r.candidates.any { it.id == cred.id }
                                    }
                                    // null = whole credential consented, no claim-level restriction - must stay null
                                    // downstream (never defaulted to an empty list: mdoc's signer reads an empty,
                                    // non-null disclosed-claims list as "disclose nothing", the opposite of null's
                                    // "disclose everything" - see ConsentedSelection's doc comment).
                                    val consentedClaims = consentVerified[ref.credentialQueryId to ref.credentialId]?.toList()
                                    Timber.d(
                                        "sign_presentation: credentialQueryId=${ref.credentialQueryId} " +
                                            "credId=${cred.id} matchResult.format=${matchResult?.format} " +
                                            "zkSystemTypes=${matchResult?.zkSystemTypes} disclosedClaims.size=${consentedClaims?.size}"
                                    )

                                    if (matchResult?.format?.equals("mso_mdoc_zk", ignoreCase = true) == true) {
                                        // ZK-wrapped mDoc presentation (see handleDCAPIRequest's
                                        // identical branch, which this mirrors for the WS-engine/
                                        // redirect-flow transport instead of DC API).
                                        val credBytes = android.util.Base64.decode(cred.raw, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP)
                                        // cred.kid is commonly null for a softkey-issued credential
                                        // with no explicit per-credential key binding - see the
                                        // identical fallback + comment in handleDCAPIRequest.
                                        // Resolved lazily (checked only inside the signer lambda) -
                                        // see handleDCAPIRequest's identical comment for why.
                                        val kid = cred.kid ?: keystore.listKeys().firstOrNull()?.keyId
                                        // Only bind a pseudonym when actually disclosed for this
                                        // query - see handleDCAPIRequest's identical comment.
                                        val wantsPseudonym = consentedClaims?.contains(LongfellowZkProofSystem.PSEUDONYM_CLAIM) == true
                                        val verifierIdentity = if (wantsPseudonym) {
                                            // audience has already been checked against the
                                            // trust-evaluated verifier identifier by
                                            // validateAudience above, so it's the confirmed
                                            // client id for this flow. sessionId (when
                                            // present) is the real verifier_context binding
                                            // input - see VerifierIdentity.sessionId's doc
                                            // comment.
                                            VerifierIdentity(
                                                clientId = audience,
                                                ppidContext = matchResult.ppidContext,
                                                sessionId = params?.verifierSessionId,
                                            )
                                        } else {
                                            null
                                        }
                                        val sessionTranscript = MdocDeviceResponseBuilder.buildOpenID4VPSessionTranscript(
                                            clientId = audience,
                                            nonce = nonce,
                                            responseUri = params?.responseUri ?: "",
                                            verifierJwkThumbprint = transcriptThumbprintOfRequest,
                                        )
                                        Timber.d("sign_presentation: generating ZK proof, wantsPseudonym=$wantsPseudonym verifierIdentity=$verifierIdentity")
                                        // ZK proof generation is a multi-second native compute
                                        // with no intermediate progress signal from the engine (the
                                        // last real server step was "credential_selection", and the
                                        // next one - "submitting_response" - only arrives after this
                                        // call returns) - without this, the UI shows a stale
                                        // "Selecting credential" label the whole time. "computing_proof"
                                        // is a CLIENT-ONLY status token, never sent by the server and
                                        // deliberately absent from FlowStepCatalog (which mirrors
                                        // go-wallet-backend's real FlowStep vocabulary 1:1) - it's
                                        // overwritten by the next genuine engine.flowProgress() update
                                        // as soon as one arrives.
                                        (_state.value as? WalletState.FlowActive)
                                            ?.takeIf { it.flowId == msg.flowId }
                                            ?.let { _state.value = it.copy(status = "computing_proof") }
                                        val presented = try {
                                            zkPresentation.present(
                                                ZkMdocPresentation.Request(
                                                    credentialBytes = credBytes,
                                                    requestedSystems = matchResult.zkSystemTypes.orEmpty(),
                                                    sessionTranscript = sessionTranscript,
                                                    requestedClaims = consentedClaims.orEmpty(),
                                                    verifierIdentity = verifierIdentity,
                                                ),
                                                signer = { algorithm, data ->
                                                    require(algorithm == COSE_ALG_ES256) {
                                                        "This keystore signs ES256 only, proof system asked for COSE alg $algorithm"
                                                    }
                                                    keystore.sign(
                                                        requireNotNull(kid) { "No signing key available for credential ${cred.id} - cannot generate a ZK proof for it" },
                                                        data,
                                                    )
                                                },
                                            )
                                        } catch (e: ZkMdocPresentation.NoMatchingProofSystem) {
                                            throw WalletException(e.message ?: "No registered ZK proof system satisfies the request")
                                        }
                                        Timber.d("sign_presentation: ZK proof generated, system=${presented.system.systemId} pseudonymOutcome=${presented.proof.pseudonymOutcome} proofBytes.size=${presented.proof.proofBytes.size}")
                                        android.util.Base64.encodeToString(
                                            presented.deviceResponse, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                                        )
                                    } else if (cred.format == "mso_mdoc") {
                                        // mDoc DeviceResponse (ISO 18013-5)
                                        val credBytes = android.util.Base64.decode(cred.raw, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP)
                                        val deviceResponse = keystore.signMdocPresentation(
                                            credentialBytes = credBytes,
                                            disclosedClaims = consentedClaims,
                                            nonce = nonce,
                                            audience = audience,
                                            responseUri = params?.responseUri ?: "",
                                            verifierJwkThumbprint = transcriptThumbprintOfRequest,
                                            kid = cred.kid,
                                        )
                                        android.util.Base64.encodeToString(deviceResponse, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP)
                                    } else {
                                        // SD-JWT VP token with KB-JWT
                                        keystore.signVpToken(
                                            credential = cred.raw,
                                            disclosedClaims = consentedClaims,
                                            nonce = nonce,
                                            audience = audience,
                                            kid = cred.kid,
                                        )
                                    }
                                  }
                                  presentedToken?.let { ref.credentialQueryId to it }
                                }
                                // For single credential presentations (most common), return the token directly.
                                // For multiple credentials, join with newline for WMP transport.
                                // Note: The backend assembles the OID4VP-compliant vp_token JSON
                                // object (keyed by credential query ID, §8.1) before submission
                                // to the verifier.
                                vpParts
                            } else {
                                // Fallback: legacy plain VP JWT (no credential data)
                                listOf(
                                    null to keystore.signPresentation(
                                        nonce = nonce,
                                        audience = audience,
                                        credentialIds = emptyList(),
                                    ),
                                )
                            }
                            Timber.d("Sending VP sign response for flow ${msg.flowId}, messageId=${msg.messageId}")
                            val responseEncryption = params?.responseEncryption
                            if (responseEncryption != null) {
                                // direct_post.jwt: the engine gets ciphertext only, never the vp_token.
                                sendEncryptedPresentation(engine, msg, responseEncryption, presented, expected = credsToInclude.orEmpty().size.coerceAtLeast(1))
                            } else {
                                engine.sendSignResponse(msg.flowId, vpToken = presented.joinToString("\n") { it.second }, messageId = msg.messageId)
                            }
                            Timber.d("VP sign response sent successfully for flow ${msg.flowId}")
                        }
                        "request_attestation" -> handleRequestAttestation(engine, msg)
                        "sign_client_auth" -> handleSignClientAuth(engine, msg)
                        org.siros.sdk.transport.BlindEncryptionWire.ACTION_DECRYPT_CREDENTIAL_RESPONSE -> {
                            // The engine hands over the issuer's JWE; only the control fields go back.
                            val control = try {
                                blindIssuance.open(msg.flowId, msg.params.jwe.orEmpty(), msg.params.deferred == true)
                            } catch (e: BlindIssuanceException) {
                                // A response the wallet read but rejected is still reported to the issuer, before the flow ends.
                                e.notificationId?.let {
                                    engine.sendCredentialNotification(msg.flowId, it, CredentialNotificationEvent.FAILURE, "credential_response_rejected")
                                }
                                engine.sendSignResponse(flowId = msg.flowId, messageId = msg.messageId, error = e.message)
                                throw e
                            }
                            engine.sendSignResponse(
                                flowId = msg.flowId,
                                messageId = msg.messageId,
                                credentialCount = control.credentialCount,
                                transactionId = control.transactionId,
                                interval = control.interval,
                            )
                        }
                        else -> {
                            // go-wallet-backend's RequestSign only unblocks on a
                            // sign_response carrying this message_id (there is no
                            // sign-error message); staying silent would stall the
                            // flow for its full 3 minute ErrSignTimeout. An empty
                            // response lets the backend decide what a missing
                            // result means for the action it asked for.
                            Timber.w("Unknown sign action: ${msg.action}; sending empty sign_response")
                            engine.sendSignResponse(flowId = msg.flowId, messageId = msg.messageId)
                        }
                    }
                } catch (e: kotlinx.coroutines.CancellationException) {
                    // A replacement/teardown cancelling THIS connection's own connectionScope mid-signing is not a
                    // sign failure - CancellationException is an Exception subclass, so it would otherwise be caught
                    // by the generic catch below and run reportSignFailure's unconditional cleanup (clearFlowMatchState,
                    // resetIssuanceGuards, a wallet-wide WalletState.Ready reset), potentially stomping a REPLACEMENT
                    // session that has since claimed this same flow id (go-wallet-backend#502 follow-up, issue #345,
                    // round 4). Caught first and rethrown so normal coroutine cancellation semantics apply instead.
                    throw e
                } catch (e: TransactionDataError) {
                    // The legacy protocol has no sign-refusal message: the
                    // engine learns of this when its sign request times out.
                    Timber.w(e, "Refused transaction_data (${e.reason.code}) for flow ${msg.flowId}")
                    reportSignFailure(msg.flowId, "${e.verifierError} (${e.reason.code}): ${e.message}")
                } catch (e: KeystoreException) {
                    Timber.e(e, "Error handling sign request: keystore error")
                    reportSignFailure(msg.flowId, e.message ?: SIGNING_FAILED_MESSAGE)
                } catch (e: Exception) {
                    Timber.e(e, "Error handling sign request")
                    reportSignFailure(msg.flowId, e.message ?: SIGNING_FAILED_MESSAGE)
                }
            }
        }

        // Observe match requests → DCQL-filtered credential matching
        thisConnectionScope.launch {
            engine.matchRequests().collect { msg ->
                // Stamped on receipt: a request that came in on a replaced connection, or for a flow already lost, is never asked
                // about and never answered (the engine session that wanted the answer is gone).
                if (msg.flowId in lostFlowIds || msg.connectionGeneration < engine.connectionGeneration) {
                    Timber.i("Ignoring match request for flow ${msg.flowId}: its connection is gone")
                    return@collect
                }
                noteFlowId(msg.flowId)
                flowConnectionGeneration.putIfAbsent(msg.flowId, msg.connectionGeneration)
                // Built from engineEpoch (THIS engine's own installation-time epoch captured in connectEngine), not a
                // fresh issueConsentTicket read - a fresh read taken here, after a replacement has already bumped
                // consentEpoch, would wrongly adopt the NEW epoch as if it belonged to this (old) engine's message
                // (issue #345, round 4's analog of finding #1). Issued HERE, before this block's first suspension point
                // (credentialStore.getAll() next) - see ConsentTicket's doc comment on why a single check right after
                // that first await is not enough.
                engineMatchTicketIssueHook?.invoke()
                val consentTicket = ConsentTicket(engineEpoch, msg.flowId)
                try {
                    Timber.d("Match request for flow ${msg.flowId}")
                    // The candidates exclude the expired (getCredentials'
                    // filter): an expired credential can never satisfy the
                    // sign step that follows the consent.
                    val allCreds = getCredentials()
                    val listener = eventListener

                    // Filter credentials using DCQL query from the verifier
                    val dcqlQuery = msg.dcqlQuery?.jsonObject
                    val clientMetadata = msg.clientMetadata as? JsonObject
                    val dcqlOutput = if (dcqlQuery != null) {
                        // zkp_req queries are planned with the verifier's client_metadata (system_id_values / proof_system_values):
                        // the same matcher, support and rules as the DC API path.
                        CredentialMatcher.matchDcql(dcqlQuery, allCreds, zkSystemIds, circuitZkSupport, clientMetadata)
                    } else {
                        // No DCQL query — fall back to all credentials
                        CredentialMatcher.DcqlMatchOutput(
                            queryResults = listOf(CredentialMatcher.MatchResult(
                                queryId = "_default",
                                format = null,
                                candidates = allCreds,
                                requestedClaims = emptyList(),
                            )),
                            credentialSets = null,
                            satisfiableOptions = emptyList(),
                        )
                    }

                    // "mso_mdoc_zk" queries match here on purpose: the
                    // sign_presentation handler above has a full ZK branch
                    // for this transport, keyed off the originating query's
                    // format and zkSystemTypes, which is why the results are
                    // cached in pendingMatchResultsByFlow below. Dropping
                    // those candidates at match time - as an earlier version
                    // did, when this transport could not prove - would
                    // silently turn every engine-relayed ZK request into "no
                    // matching credential".
                    val zkPlan = planCircuitZkMatches(msg.flowId, dcqlOutput, clientMetadata, lastTrustResults[msg.flowId]?.identifier)
                    if (zkPlan?.refusal != null) {
                        Timber.i("Match request for flow ${msg.flowId}: a zkp_req request that cannot be answered; not answered (code=${zkPlan.code})")
                        engine.sendMatchResponse(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.REQUEST_NOT_ANSWERABLE)
                        engine.sendCredentialsMatched(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.REQUEST_NOT_ANSWERABLE)
                        return@collect
                    }
                    val matchResults = zkPlan?.matchResults ?: dcqlOutput.queryResults
                    val candidates = matchResults.flatMap { it.candidates }.distinctBy { it.id }
                    // The query each candidate is answered under - first match
                    // wins, the same rule the sign handler applies. Built once
                    // and reused below (ZK flag, queryId per match) so the two
                    // cannot drift apart. Mirrors handleDCAPIRequest.
                    val matchResultByCredentialId = buildMap {
                        for (r in matchResults) for (c in r.candidates) putIfAbsent(c.id, r)
                    }
                    // Which candidates will be presented as a ZK proof rather
                    // than disclosed, so consumption accounting
                    // (CONSUME_NON_ZKP) and the history flag agree with what
                    // is actually sent.
                    val zkRequestedIds = matchResultByCredentialId
                        .filterValues { it.format?.equals("mso_mdoc_zk", ignoreCase = true) == true || CredentialUtils.isCircuitZkFormat(it.format) }
                        .keys
                    val isZk: (StoredCredential) -> Boolean = { it.id in zkRequestedIds }

                    if (candidates.isEmpty()) {
                        // Nothing to ask the user about. Answering with an
                        // empty match_response alone leaves the engine waiting
                        // on consent/decline that will never come, so say so
                        // in the action it acts on too (#336).
                        val reason = noMatchReason(dcqlQuery, allCreds.size)
                        // The description stays in the local log; only a code goes to the engine.
                        Timber.i("Match request for flow ${msg.flowId} matched nothing: $reason")
                        engine.sendMatchResponse(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.NO_MATCHING_CREDENTIAL)
                        engine.sendCredentialsMatched(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.NO_MATCHING_CREDENTIAL)
                        return@collect
                    }

                    // Let the app filter further via user selection
                    val selectedIds = if (listener != null) {
                        // trustResult was already computed and cached by
                        // handleWmpTrustEvaluation for this same flow, but
                        // this construction site never read it back - the
                        // consent screen got neither a verifier name NOR the
                        // verified identity (client_id/DID/cert subject) a
                        // missing name could otherwise fall back to. See #218.
                        val trustResultForFlow = lastTrustResults[msg.flowId]
                        // The wait is registered like the progress route's, so a lost connection stops THIS wait (and only it: the
                        // shared match collector keeps serving new flows) and the answer is not sent to a session that does not know it.
                        // Launched into THIS connection's own connectionScope (not the wallet-wide scope): a `scope.async` here
                        // would not be a structural child of the collector coroutine that cancelling connectionScope cancels, so
                        // cancelling the COLLECTOR (via connectionScope's teardown) would make its own `.await()` below throw but
                        // leave this listener invocation itself still running, untracked (the finally block below removes its
                        // registry entry without ever cancelling it) - an orphaned, never-dismissed consent prompt
                        // (go-wallet-backend#502 follow-up, issue #345, round 4).
                        val selection = thisConnectionScope.async {
                            listener.onCredentialSelectionRequired(
                                PresentationRequest(
                                    verifierName = trustResultForFlow?.entityName,
                                    trustResult = trustResultForFlow,
                                    matchResults = matchResults,
                                    candidates = candidates,
                                    credentialSets = dcqlOutput.credentialSets,
                                    satisfiableOptions = dcqlOutput.satisfiableOptions,
                                )
                            )
                        }
                        selectionJobsByFlow[msg.flowId] = selection
                        try {
                            selection.await()
                        } catch (e: kotlinx.coroutines.CancellationException) {
                            // Only the selection was cancelled (the flow was lost): the collector itself carries on.
                            if (!currentCoroutineContext().isActive) throw e
                            return@collect
                        } finally {
                            selectionJobsByFlow.remove(msg.flowId, selection)
                        }
                    } else {
                        eligibleInstances(candidates, isZk).map { it.id }
                    }

                    // Order matters: a stale ticket means THIS WHOLE SESSION has moved on, so nothing below - including
                    // isFlowLost/endFlowLost, which assume msg.flowId still belongs to a live, current session - is safe to
                    // act on (a REPLACEMENT session may already have reused msg.flowId; issue #345's finding #4 was exactly
                    // this: endFlowLost tearing down a NEW flow's state because it only ever checked the flow id). A stale
                    // ticket bails out touching nothing; only once it is confirmed current does the narrower, per-flow
                    // isFlowLost question even make sense to ask.
                    if (!consentTicket.isCurrent()) return@collect
                    if (isFlowLost(engine, msg.flowId)) {
                        endFlowLost(msg.flowId)
                        return@collect
                    }

                    // The app is trusted to only return IDs it was offered,
                    // but shouldn't be the only thing enforcing consumption -
                    // re-validate here too (defense in depth).
                    val eligibleIds = eligibleInstances(candidates, isZk).map { it.id }.toSet()
                    if (selectedIds.any { it !in eligibleIds }) {
                        throw WalletException("Selected credential has no eligible copies remaining - renew it to get more")
                    }

                    // Which query the selection actually answers, validated and resolved BEFORE anything is recorded as
                    // presented or cached for signing - not after, as this used to (a Copilot review on #353's follow-up
                    // caught both consequences): a selection a credential_sets alternative refuses (an unsatisfiable
                    // combination, a credential shared by two alternatives) must never first be written to presentation
                    // history (CONSUME_ALL/CONSUME_NON_ZKP would then wrongly count an unused copy as spent, with no
                    // presentation actually sent), and what gets cached into pendingMatchResultsByFlow for the LATER
                    // circuit_zk sign step must be the resolved, ACTIVE query subset - not every entry of the full,
                    // unfiltered matchResults - or that sign step's own "every query needs a pick" check refuses a
                    // perfectly valid choice over an alternative's deliberately-unanswered sibling query.
                    //
                    // zkp_req: one entry per query (a credential may answer several), never the first-match-only view.
                    val zkSelection = if (zkPlan != null) {
                        circuitZkSelectionByQuery(matchResults, selectedIds, dcqlOutput.credentialSets, dcqlOutput.satisfiableOptions) ?: run {
                            engine.sendMatchResponse(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.NO_SELECTION)
                            engine.sendCredentialsMatched(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.NO_SELECTION)
                            return@collect
                        }
                    } else null
                    // Which query each SELECTED credential actually answers (non-ZK path only - zkSelection above already
                    // carries this for the ZK one) - never matchResultByCredentialId's first-match-in-list-order view,
                    // which can attribute a different alternative's claims than the one the consent screen
                    // (PresentationConsentScreen.kt) actually showed for it; see resolveActiveQueryPerCredential's doc
                    // comment. Validated as a whole first: the answered queries must be exactly one option per
                    // credential_sets entry, defence in depth against a selection that, however it was built, is not a
                    // valid single choice (also catches a credential that happens to satisfy two different alternatives
                    // at once, which resolveActiveQueryPerCredential alone cannot tell apart).
                    val activeQueries = matchResults.filter { r -> r.candidates.any { it.id in selectedIds.toSet() } }
                    val allQueryIds = matchResults.filter { it.candidates.isNotEmpty() }.map { it.queryId }.toSet()
                    val resolvedMatchResultById = if (zkSelection == null) {
                        if (!credentialSetChoiceIsValid(dcqlOutput.credentialSets, dcqlOutput.satisfiableOptions, allQueryIds, activeQueries.map { it.queryId }.toSet())) {
                            engine.sendMatchResponse(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.NO_SELECTION)
                            engine.sendCredentialsMatched(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.NO_SELECTION)
                            return@collect
                        }
                        resolveActiveQueryPerCredential(activeQueries, selectedIds) ?: run {
                            engine.sendMatchResponse(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.NO_SELECTION)
                            engine.sendCredentialsMatched(msg.flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.NO_SELECTION)
                            return@collect
                        }
                    } else {
                        emptyMap()
                    }
                    // The resolved, ACTIVE query set, whichever branch answered: exactly what will be cached below and -
                    // for the non-ZK branch - what recordPresentation's own requestedClaims is built from.
                    val answeredQueries = zkSelection?.map { it.first }?.distinct() ?: activeQueries

                    // Track this presentation. A zkp_req presentation is recorded once, when it is answered, from what was really
                    // used: recording the pick here would also count it as consumed before anything was proved.
                    if (zkPlan == null) recordPresentation(PresentationRecord(
                        id = randomUint32Id(),
                        flowId = msg.flowId,
                        credentialIds = selectedIds,
                        credentialNames = selectedIds.mapNotNull { id ->
                            allCreds.find { it.id == id }?.metadata?.name
                        },
                        requestedClaims = answeredQueries.flatMap { result ->
                            result.requestedClaims.mapNotNull { path -> path.lastOrNull() }
                        }.distinct(),
                        zkProof = selectedIds.any { it in zkRequestedIds },
                        timestamp = System.currentTimeMillis(),
                    ))
                    // Re-checked AGAIN after recordPresentation's own suspension - issue #345's finding #1 was exactly a
                    // check taken before this await, not after it, with the write that follows trusting a now-stale result.
                    if (!consentTicket.isCurrent()) return@collect
                    // isFlowLost is ALSO re-checked here, not just the ticket: a mere socket reconnect on the SAME engine
                    // (connectionGeneration bumped, no clearPerFlowAuthorizationState call, so consentEpoch is unchanged)
                    // can end and clear THIS flow's state while recordPresentation was suspended - the selection job was
                    // already removed from selectionJobsByFlow above (its normal cancellation route), so this collector
                    // is the only thing left that would notice (issue #345 finding #4).
                    if (isFlowLost(engine, msg.flowId)) {
                        endFlowLost(msg.flowId)
                        return@collect
                    }

                    // The resolved, ACTIVE subset only - not the full matchResults - so the circuit_zk sign step's own
                    // "every query needs a pick" check (answerCircuitZkQueries) never requires a pick for a
                    // deliberately-unchosen alternative sibling of the one actually answered.
                    pendingMatchResultsByFlow[msg.flowId] = answeredQueries
                    prewarmZkMatches(answeredQueries)

                    if (zkSelection != null) {
                        // Recorded in parallel, same as handleCredentialSelection: this IS the real interactive consent for
                        // this (legacy match_request/match_response) transport - the engine's LATER sign_presentation must be
                        // checked against this, not trusted as-is. See ConsentGuard's doc comment.
                        consentTicket.recordIfCurrent(ConsentRecord(zkSelection.mapNotNull { (r, id) ->
                            allCreds.find { it.id == id }?.let { ConsentedSelection(r.queryId, id.toString(), emptySet()) }
                        }))
                        engine.sendMatchResponse(msg.flowId, zkSelection.mapNotNull { (r, id) ->
                            allCreds.find { it.id == id }?.let { cred ->
                                CredentialMatch(credentialQueryId = r.queryId, credentialId = cred.id.toString(), format = cred.format, vct = CredentialUtils.vctOf(cred), availableClaims = null)
                            }
                        })
                        return@collect
                    }
                    // Recorded in parallel, same as handleCredentialSelection: this IS the real interactive consent for this
                    // (legacy match_request/match_response) transport - see ConsentGuard's doc comment. Empty/absent
                    // requestedClaims means the whole credential was consented (no DCQL claims array) - recorded as null, not
                    // an empty set (see ConsentedSelection's doc comment for why mdoc specifically needs that distinction).
                    consentTicket.recordIfCurrent(ConsentRecord(selectedIds.mapNotNull { id ->
                        allCreds.find { it.id == id }?.let { cred ->
                            ConsentedSelection(
                                resolvedMatchResultById[id]?.queryId,
                                cred.id.toString(),
                                resolvedMatchResultById[id]?.requestedClaims?.mapNotNull { it.lastOrNull() }?.distinct()?.toSet()?.ifEmpty { null },
                            )
                        }
                    }))
                    val matches = selectedIds.mapNotNull { id ->
                        allCreds.find { it.id == id }?.let { cred ->
                            val queryId = resolvedMatchResultById[id]?.queryId
                            CredentialMatch(
                                credentialQueryId = queryId,
                                // The WMP engine's own wire protocol keeps
                                // credential_id as a string (a separate
                                // contract from privatedata-spec's numeric
                                // credentialId) - stringify at this boundary.
                                credentialId = cred.id.toString(),
                                format = cred.format,
                                vct = CredentialUtils.vctOf(cred),
                                // A zkp_req query discloses no claims (the engine's consent check would refuse any): offer none.
                                availableClaims = if (resolvedMatchResultById[id]?.format?.let { CredentialUtils.isCircuitZkFormat(it) } == true) null else extractAvailableClaims(cred),
                            )
                        }
                    }
                    engine.sendMatchResponse(msg.flowId, matches)
                } catch (e: SirosException) {
                    Timber.e(e, "Error handling match request")
                } catch (e: Exception) {
                    Timber.e(e, "Error handling match request")
                }
            }
        }

        // Observe flow progress
        thisConnectionScope.launch {
            engine.flowProgress().collect { msg ->
                if (isAbandonedFlowEvent(engine, msg.flowId, msg.connectionGeneration)) return@collect
                // Progress buffered before a loss reaches this collector after the sweeps ran: a lost flow, or one first seen on an
                // older connection, must not be registered or open a consent wait that nothing would ever end.
                val progressFlow = msg.flowId
                if (progressFlow in lostFlowIds ||
                    (msg.connectionGeneration < engine.connectionGeneration && !pendingAuthorizations.containsKey(progressFlow))
                ) {
                    if (progressFlow !in lostFlowIds && progressFlow !in terminatedFlowIds) {
                        if (flowConnectionGeneration.containsKey(progressFlow)) {
                            endFlowLost(progressFlow) // a flow the wallet knew: ended and reported once, like any lost flow
                        } else {
                            // First seen on an obsolete connection: the app never heard of it, so nothing is reported; it is only
                            // remembered as dead so that its later frames are ignored too.
                            lostFlowIds.add(progressFlow)
                        }
                        terminatedFlowIds.add(progressFlow)
                    }
                    return@collect
                }
                noteFlowId(msg.flowId)
                msg.flowId?.let { flowConnectionGeneration.putIfAbsent(it, msg.connectionGeneration) }
                Timber.d("Flow ${msg.flowId} progress: ${msg.step}")

                // Handle trust evaluation — matching wallet-frontend reference implementation
                if ((msg.step == "evaluating_trust" || msg.step == "evaluating_verifier_trust") &&
                    msg.payload?.jsonObject?.get("trust_evaluation_required")?.jsonPrimitive?.boolean == true
                ) {
                    handleTrustEvaluation(engine, msg.flowId, msg.payload!!.jsonObject, thisConnectionScope)
                }

                // A trust decision the ENGINE made itself (a verifier PDP is configured, or a cached verdict): there is no handshake, so
                // it is ingested here for the sign step. A decision the SDK evaluated for this flow (the handshake) is never replaced.
                if (msg.payload?.jsonObject?.get("verifier_trust_evaluated")?.jsonPrimitive?.booleanOrNull == true) {
                    ingestServerTrustDecision(msg.flowId, msg.payload!!.jsonObject)
                }

                // The server-side issuer trust report is NOT handled here: this
                // collector and the completion collector are separate channels,
                // so the engine session attaches the report to the flow's
                // completion (FlowCompleteMessage.issuerTrust) in message order.

                // Handle credential selection — verifier wants credentials, user must consent
                if (msg.step == "credential_selection") {
                    handleCredentialSelection(engine, msg.flowId, msg.payload?.jsonObject, engineEpoch, thisConnectionScope)
                }

                // Handle authorization required — user must approve in browser
                if (msg.step == "authorization_required") {
                    val payload = msg.payload?.jsonObject
                    // Names only: the payload carries the PKCE code_verifier, which must never reach a log.
                    Timber.d("Authorization required for flow ${msg.flowId}: payload members ${payload?.keys}")

                    // Handle tx_code (PIN input) for pre-authorized code flow
                    val payloadType = payload?.get("type")?.jsonPrimitive?.contentOrNull
                    if (payloadType == "tx_code") {
                        val txCode = eventListener?.onTxCodeRequired(
                            flowId = msg.flowId,
                            description = payload?.get("message")?.jsonPrimitive?.contentOrNull,
                        )
                        if (txCode != null) {
                            Timber.i("Providing tx_code for flow ${msg.flowId}")
                            sendEngineBestEffort("tx_code", msg.flowId) {
                                engine.sendFlowAction(msg.flowId, "provide_pin",
                                    kotlinx.serialization.json.buildJsonObject {
                                        put("tx_code", kotlinx.serialization.json.JsonPrimitive(txCode))
                                    })
                            }
                        } else {
                            Timber.w("No tx_code provided for flow ${msg.flowId}")
                        }
                    } else {
                        val authUrl = payload?.get("authorization_url")?.jsonPrimitive?.contentOrNull
                        val redirectUri = payload?.get("expected_redirect_uri")?.jsonPrimitive?.contentOrNull
                        val state = payload?.get("state")?.jsonPrimitive?.contentOrNull
                        val codeVerifier = payload?.get("code_verifier")?.jsonPrimitive?.contentOrNull
                        val authorizationContext = payload?.get("authorization_context")?.jsonPrimitive?.contentOrNull
                        val offerJson = payload?.get("credential_offer")?.let { json.encodeToString(JsonElement.serializer(), it) }
                        if (authUrl != null) {
                            // Apply URL rewriter if configured
                            val rewrittenUrl = config.urlRewriter?.invoke(authUrl) ?: authUrl
                            // Extract state from URL query params if not in payload
                            val effectiveState = state ?: uriQueryParameter(rewrittenUrl, "state") ?: ""
                            Timber.d("Authorization required: url=$rewrittenUrl state=$effectiveState")
                            // Save resume context BEFORE handing off to the browser - see
                            // completeAuthorization() for why the flow can't just be resumed
                            // on its original flow_id/session.
                            if (redirectUri != null) {
                                pendingAuthorizations[msg.flowId] = PendingAuthorization(
                                    offerJson = offerJson,
                                    redirectUri = redirectUri,
                                    codeVerifier = codeVerifier,
                                    state = effectiveState,
                                    authorizationContext = authorizationContext,
                                    issuanceEpoch = issuanceStartEpoch.get(),
                                )
                            }
                            eventListener?.onAuthorizationRequired(
                                flowId = msg.flowId,
                                authorizationUrl = rewrittenUrl,
                                redirectUri = redirectUri ?: "",
                                state = effectiveState,
                            )
                        }
                    }
                }

                val current = _state.value
                if (msg.flowId !in terminatedFlowIds &&
                    (current is WalletState.Ready || current is WalletState.FlowActive)
                ) {
                    val userId = (current as? WalletState.Ready)?.userId
                        ?: (current as? WalletState.FlowActive)?.userId ?: ""
                    val displayName = (current as? WalletState.Ready)?.displayName
                        ?: (current as? WalletState.FlowActive)?.displayName
                    // An issuance that began with the wallet's own pre-engine
                    // steps keeps its flow type, so the host does not see the
                    // flow turn into something else when the engine speaks.
                    val inheritedType = (current as? WalletState.FlowActive)
                        ?.takeIf {
                            it.flowType == WalletState.FlowActive.FLOW_TYPE_ISSUANCE &&
                                (it.isPending || it.flowId == msg.flowId)
                        }
                        ?.flowType
                    _state.value = WalletState.FlowActive(
                        userId = userId,
                        displayName = displayName,
                        flowId = msg.flowId,
                        flowType = inheritedType ?: msg.step ?: "unknown",
                        status = msg.step ?: "in_progress",
                        credentials = credentialStore.getAll(),
                    )
                }
            }
        }

        // Observe flow completion → sync new credentials
        thisConnectionScope.launch {
            engine.flowComplete().collect { completion ->
                if (isAbandonedFlowEvent(engine, completion.flowId, completion.connectionGeneration)) return@collect
                // A flow that already ended (completed, refused, failed) completes once: the transport does not de-duplicate, and a
                // repeat would find the flow's "key offered" marker gone and be taken for an ordinary plain completion.
                // A flow ended locally as LOST whose response the wallet had already decrypted is the exception: its buffered
                // completion is still processed (once; the response is consumed), so credentials the issuer delivered are not dropped.
                val lostButOpened = completion.flowId in lostFlowIds && blindIssuance.hasOpened(completion.flowId)
                if (completion.flowId in terminatedFlowIds && !lostButOpened) {
                    Timber.w("Ignoring a repeated completion of the already ended flow ${completion.flowId}")
                    return@collect
                }
                // An issuance whose response only this wallet could open completes with empty credentials: fill them
                // from the response the wallet decrypted, or refuse. Taken before anything else can reset the state.
                val filled = fillEncryptedCompletion(completion)
                if (filled is EncryptedCompletion.Unavailable) {
                    terminatedFlowIds.add(completion.flowId)
                    rejectDeliveredMetadata(completion.flowId, filled.notificationIds, filled.refusal)
                    return@collect
                }
                val msg = (filled as EncryptedCompletion.Filled).message
                // An encrypted response is read only from what the wallet decrypted; a plain one may relay display-only members.
                val openedResponse: DeliveredResponseMetadata = filled.opened ?: PlainDeliveredResponse(msg.credentialMetadata)
                noteFlowId(msg.flowId)
                presentationLinks?.completeFlow(msg.flowId)
                Timber.i("Flow ${msg.flowId} complete" + (flowContinuations?.get(msg.flowId)?.let { " (the resumption of flow $it)" } ?: ""))
                terminatedFlowIds.add(msg.flowId)
                stopZkSigning(msg.flowId, refuse = false)
                // Conditional on THIS engine still being current (engineEpoch), not unconditional: this collector is
                // bound to connectionScope and so is normally cancelled outright on replacement, but a message already
                // dequeued (and not yet at a suspension point) when that cancellation lands could still reach here -
                // this is the belt-and-suspenders backstop for that narrow window (go-wallet-backend#502 follow-up,
                // issue #345, round 4 finding #2: the OLD engine's surviving collector must not delete a REPLACEMENT
                // session's consent for a reused flow id).
                legacyCollectorClearHook?.invoke()
                clearFlowMatchStateIfLive(msg.flowId, engineEpoch)

                // The issuer's response-level credential_metadata (a secret_seed, say) is checked once for the
                // whole response, and against EVERY credential's ssc, before anything is stored or replaced: one
                // refusal fails the whole issuance, so a batch is never stored in part and a renewal never
                // supersedes the old batch with nothing. The same entries are stored with every credential.
                val canStoreDelivered = keystoreCanHoldCredentialMetadata()
                var deliveredEntries: kotlinx.serialization.json.JsonArray? = null
                val sentCommitments = takeHolderCommitments(msg.flowId)
                val deliveredVerdict = DeliveredCredentialMetadata.check(
                    response = openedResponse,
                    credentials = msg.credentials.orEmpty().map { DeliveredCredential(it.format, it.credential, it.notificationId) },
                    canStoreSecret = canStoreDelivered,
                    advertised = isSecretSeedAdvertised(msg.credentialIssuer, msg.selectedCredentialConfigurationId),
                    shape = auxiliarySelection(msg.credentialIssuer, msg.selectedCredentialConfigurationId)?.shape
                        ?: org.siros.sdk.credentials.AuxiliaryDataV01,
                    advertisement = auxiliarySelection(msg.credentialIssuer, msg.selectedCredentialConfigurationId)?.advertisement,
                    holderCommitments = sentCommitments,
                )
                sentCommitments.forEach { it.commitment.fill(0) }
                when (deliveredVerdict) {
                    DeliveredMetadataVerdict.None -> Unit
                    is DeliveredMetadataVerdict.Accept -> if (canStoreDelivered) deliveredEntries = deliveredVerdict.entries
                    is DeliveredMetadataVerdict.Refuse -> {
                        rejectDeliveredMetadata(msg.flowId, msg.credentials.orEmpty().mapNotNull { it.notificationId }, deliveredVerdict.reason, detail = deliveredVerdict.detail)
                        return@collect
                    }
                }

                // Tracks whether any credential in this batch actually made it
                // into the store, so a flow that "completes" per the engine
                // but whose only credential(s) failed to parse doesn't get
                // silently reported as success - see storeFailureReason below.
                var storedCount = 0
                var storeFailureReason: String? = null
                var deliveredStoreFailed = false

                // Issuance trust gate (fail closed): decided before ANYTHING is
                // stored, superseded, captured or synced. See issuanceTrustRefusal.
                val engineIssuerTrust = msg.issuerTrust?.let {
                    TrustResult(
                        trusted = it.trusted,
                        framework = it.framework,
                        reason = it.reason,
                        identifier = it.issuer,
                    )
                }
                val epochAtStart = issuanceEpoch
                val sessionAtStart = sessionGeneration
                val issuanceCredentials = msg.credentials.orEmpty()
                val trustRefusal = if (issuanceCredentials.isEmpty()) {
                    null
                } else {
                    issuanceTrustRefusal(issuanceCredentials, engineIssuerTrust) { (mdocIssuanceTrustHook ?: ::mdocIssuanceTrust)(it) }
                }
                if (issuanceEpoch != epochAtStart || sessionGeneration != sessionAtStart) {
                    // The trust check suspended on the network and the flow was
                    // cancelled meanwhile (cancelCurrentFlow/logout reset the
                    // issuance state, and a new issuance may already own it).
                    // This completion no longer owns that state: touch nothing.
                    Timber.w("Flow ${msg.flowId} was cancelled or its session ended while its issuer trust was being evaluated - dropping its completion")
                    return@collect
                }
                if (trustRefusal != null) {
                    refuseUntrustedIssuance(msg.flowId, issuanceCredentials, engineIssuerTrust, trustRefusal)
                    return@collect
                }

                // Shared across every copy in this response so the UI can group
                // them into one card (see StoredCredential.batchId) - ALWAYS
                // assigned, even for a single-credential issuance, matching
                // wallet-frontend's useOID4VCIFlow.ts (batchId = Date.now())
                // exactly: every issuance response is its own batch of at
                // least one, there is no "no batch" sentinel on either client.
                val batchId = System.currentTimeMillis()

                // Credential re-issuance/renewal plan (Phase 2): this
                // flow_complete is a renewal's, so the batch it's about to
                // store supersedes the one renewCredential() was called for
                // - delete that old batch's credential entries AND its
                // privatedata refresh_token entry (per privatedata-spec
                // §6.2 - a stale entry pointing at a no-longer-existing
                // batch must not linger) instead of leaving a duplicate
                // alongside the new one.
                // Snapshot the old batch's claims (before deleting it) so
                // they can be diffed against the new batch's once stored -
                // AttributeDiffService-equivalent, see
                // onCredentialRenewedWithAttributeDiff's doc comment.
                val oldRenewedClaims = pendingRenewalSourceBatchId?.let { oldBatchId ->
                    credentialStore.getAll()
                        .find { it.batchId == oldBatchId && it.instanceId == 0 }
                        ?.let { CredentialUtils.extractClaims(it) }
                }
                // The old batch is superseded only once at least one replacement credential has been stored (below): a replacement
                // that is rejected or unreadable must not leave the wallet with neither.
                val supersededBatchId = pendingRenewalSourceBatchId
                val wasRenewal = pendingRenewalSourceBatchId != null
                pendingRenewalSourceBatchId = null

                // Store any new credentials from the flow result
                // Snapshot the issuance state this completion belongs to,
                // before anything below suspends. resetIssuanceGuards() - which
                // a cancelled flow or a logout calls - clears these fields, and
                // a new issuance repopulates them; reading them again after a
                // suspension point would let this completion store its
                // credentials described by, and attributed to, a different
                // flow's offer.
                val flowOffer = activeOffer
                val flowVctm = activeVctm
                // The issuer string the commitment was derived for wins over the offer's: it is
                // the one presentation will derive from. (Absent when no commitment was asked for.)
                val flowPscIssuer = pscIssuerByFlow.remove(msg.flowId)
                if (flowPscIssuer != null && flowOffer != null && !sameAdvertisedIssuer(flowOffer.credentialIssuerIdentifier, flowPscIssuer)) {
                    Timber.w("The commitment issuer of flow ${msg.flowId} differs from the offer's issuer identifier")
                }
                // The issuer the credentials are bound to (their `private_seed` derives from it): the one the commitment was
                // derived for, else the offer's, else the one the engine states in the completion itself. A replayed or resumed
                // completion can reach a wallet with no active offer and no preceding sign request, and the credential must
                // still keep the exact issuer.
                val flowIssuerId = flowPscIssuer ?: flowOffer?.credentialIssuerIdentifier ?: msg.credentialIssuer
                val flowVctmDocument = activeVctmDocument
                msg.credentials?.forEachIndexed { index, cred ->
                    if (cred.format == "mso_mdoc") {
                        // mso_mdoc credentials are base64url-encoded CBOR (a
                        // DeviceResponse-shaped envelope, per
                        // wallet-frontend#191), never JWT-shaped - the
                        // parseJwtPayload-based validation/expiry/metadata
                        // path below doesn't apply and would always fail
                        // (base64url text has no "." characters, so
                        // parseJwtPayload always returns null for it),
                        // silently dropping every issued mdoc credential.
                        val parsed = try {
                            val bytes = java.util.Base64.getUrlDecoder().decode(cred.credential)
                            org.siros.sdk.credentials.mdoc.MdocCbor.parseStoredCredential(bytes)
                        } catch (e: Exception) {
                            Timber.w(e, "Skipping unparseable mdoc credential in flow ${msg.flowId}")
                            storeFailureReason = "Received credential could not be read (${e.message ?: e::class.simpleName})"
                            return@forEachIndexed
                        }
                        // Issuer trust was already established by the gate above.
                        val metadata = flowOffer?.let { offer ->
                            val mddlSchema = try {
                                mddlSchemaFetcher.fetch(
                                    issuerUrl = offer.credentialIssuerIdentifier,
                                    scope = offer.credentialConfigurationId,
                                    // The mdoc doctype is already known here (just
                                    // parsed from the issued credential above), so
                                    // the registry-first strategy can actually run.
                                    vct = parsed.docType,
                                    registryUrl = registryUrl,
                                )
                            } catch (e: Exception) {
                                Timber.w(e, "Failed to fetch MDDL schema for ${offer.credentialConfigurationId}")
                                null
                            }
                            CredentialUtils.buildMdocMetadata(offer = offer, mddlSchema = mddlSchema)
                        }
                        val stored = StoredCredential(
                            id = randomUint32Id(),
                            format = cred.format,
                            raw = cred.credential,
                            metadata = metadata,
                            notificationId = cred.notificationId,
                            credentialIssuerIdentifier = flowIssuerId,
                            credentialConfigurationId = flowOffer?.credentialConfigurationId,
                            batchId = batchId,
                            instanceId = index,
                            kid = activeAttestedKeyIds?.getOrNull(index),
                        )
                        credentialStore.save(stored)
                        if (!attachDeliveredMetadata(stored.id, deliveredEntries)) {
                            deliveredStoreFailed = true
                            return@forEachIndexed
                        }
                        storedCount++
                        eventListener?.onCredentialReceived(stored)
                        Timber.d("Stored mdoc credential docType=${parsed.docType}")

                        cred.notificationId?.let { notificationId ->
                            credentialNotifier?.sendCredentialNotification(
                                flowId = msg.flowId,
                                notificationId = notificationId,
                                event = CredentialNotificationEvent.ACCEPTED,
                            )
                        }
                        return@forEachIndexed
                    }

                    // A flow that carried a holder commitment gets its result
                    // checked against that commitment before anything is
                    // stored. This branch is taken on the presence of a
                    // preparation rather than on a format string: the wallet
                    // asked for a credential only it could have made
                    // possible, so a result that is not the expected shape is
                    // the mis-issuance being checked for, not a different
                    // format to fall through to. (A JWP would fall through
                    // badly in any case - its payloads are `~`-joined and
                    // hold no claim values, so parseJwtPayload reads nothing
                    // from one and it would be dropped as unparseable.)
                    if (zkPreparationsByFlow.containsKey(msg.flowId)) {
                        // Same check as the ordinary path below. The ZK
                        // acceptance that follows proves the credential matches
                        // what this wallet committed to, which says nothing
                        // about whether it is the type that was offered.
                        verifyIssuedType(cred.format, cred.credential)?.let { reason ->
                            storeFailureReason = reason
                            return@forEachIndexed
                        }
                        val credentialId = acceptZkIssuedCredential(msg.flowId, cred.credential, index)
                        if (credentialId == null) {
                            storeFailureReason =
                                "Issued credential did not match what this wallet committed to"
                            return@forEachIndexed
                        }
                        val stored = StoredCredential(
                            id = credentialId,
                            format = cred.format,
                            raw = cred.credential,
                            metadata = flowOffer?.let { offer ->
                                CredentialUtils.buildMetadata(
                                    offer = offer,
                                    vctm = flowVctm,
                                    rawCredential = cred.credential,
                                )
                            },
                            notificationId = cred.notificationId,
                            credentialIssuerIdentifier = flowIssuerId,
                            credentialConfigurationId = flowOffer?.credentialConfigurationId,
                            batchId = batchId,
                            instanceId = index,
                            // Deliberately not activeAttestedKeyIds: a BBS
                            // credential's binding is to the key committed at
                            // issuance, which is recorded in the holder state
                            // and is not one of the P-256 proof keys this
                            // field names.
                            kid = null,
                        )
                        try {
                            credentialStore.save(stored)
                        } catch (e: kotlinx.coroutines.CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            // The holder state went into the container before
                            // the credential reached the store - it has to,
                            // since the state is what names the credential's
                            // id. A store that refuses the credential would
                            // otherwise leave that entry behind: a long-lived
                            // secret filed under an id nothing will ever look
                            // up, and one nothing else deletes, because
                            // §6.1.2's rule is "deleting the entity deletes
                            // the entry" and the entity never existed.
                            Timber.e(e, "Storing BBS credential $credentialId failed - rolling back its holder state")
                            bbsHolderStateVault?.remove(credentialId.toString())
                            storeFailureReason = "Credential could not be stored"
                            return@forEachIndexed
                        }
                        if (!attachDeliveredMetadata(stored.id, deliveredEntries)) {
                            bbsHolderStateVault?.remove(credentialId.toString())
                            deliveredStoreFailed = true
                            return@forEachIndexed
                        }
                        storedCount++
                        eventListener?.onCredentialReceived(stored)
                        cred.notificationId?.let { notificationId ->
                            credentialNotifier?.sendCredentialNotification(
                                flowId = msg.flowId,
                                notificationId = notificationId,
                                event = CredentialNotificationEvent.ACCEPTED,
                            )
                        }
                        return@forEachIndexed
                    }

                    // Basic validation: ensure credential is parseable
                    val payload = CredentialUtils.parseJwtPayload(cred.credential)
                    if (payload == null) {
                        Timber.w("Skipping unparseable credential in flow ${msg.flowId}")
                        storeFailureReason = "Received credential could not be read"
                        return@forEachIndexed
                    }
                    // Check expiry — don't store already-expired credentials
                    val exp = payload["exp"]?.jsonPrimitive?.longOrNull
                    val now = System.currentTimeMillis() / 1000
                    if (exp != null && exp < now) {
                        Timber.w("Skipping expired credential (exp=$exp, now=$now)")
                        storeFailureReason = "Issued credential was already expired"
                        return@forEachIndexed
                    }
                    verifyIssuedType(cred.format, cred.credential)?.let { reason ->
                        storeFailureReason = reason
                        return@forEachIndexed
                    }
                    val integrity = verifyVctIntegrity(cred.format, payload, flowOffer, flowVctmDocument)
                    integrity.reason?.let { reason ->
                        storeFailureReason = reason
                        return@forEachIndexed
                    }
                    val metadata = flowOffer?.let { offer ->
                        CredentialUtils.buildMetadata(
                            offer = offer,
                            // The re-resolved document when the check found one,
                            // scoped to this credential rather than read back
                            // from shared issuance state that a cancelled or
                            // superseded flow may have replaced meanwhile.
                            vctm = integrity.refreshed?.vctm ?: flowVctm,
                            rawCredential = cred.credential,
                        )
                    }
                    val stored = StoredCredential(
                        id = randomUint32Id(),
                        format = cred.format,
                        raw = cred.credential,
                        metadata = metadata,
                        issuedAt = payload["iat"]?.jsonPrimitive?.longOrNull,
                        expiresAt = exp,
                        notificationId = cred.notificationId,
                        credentialIssuerIdentifier = flowIssuerId,
                        credentialConfigurationId = flowOffer?.credentialConfigurationId,
                        batchId = batchId,
                        instanceId = index,
                        kid = activeAttestedKeyIds?.getOrNull(index),
                    )
                    credentialStore.save(stored)
                    if (!attachDeliveredMetadata(stored.id, deliveredEntries)) {
                        deliveredStoreFailed = true
                        return@forEachIndexed
                    }
                    storedCount++
                    eventListener?.onCredentialReceived(stored)

                    // OID4VCI §10: once the credential is stored, tell the backend
                    // to forward a credential_accepted notification to the issuer.
                    cred.notificationId?.let { notificationId ->
                        credentialNotifier?.sendCredentialNotification(
                            flowId = msg.flowId,
                            notificationId = notificationId,
                            event = CredentialNotificationEvent.ACCEPTED,
                        )
                    }
                }

                // The keystore refused to hold delivered metadata for a credential that was just
                // stored (locked, say): the issuance fails as a whole, and nothing of this batch stays.
                if (deliveredStoreFailed) {
                    credentialStore.getAll().filter { it.batchId == batchId }.forEach {
                        credentialStore.delete(it.id)
                        bbsHolderStateVault?.remove(it.id.toString())
                    }
                    persistAndSyncKeystore()
                    rejectDeliveredMetadata(msg.flowId, msg.credentials.orEmpty().mapNotNull { it.notificationId }, DeliveredMetadataRefusal.NO_STORAGE)
                    return@collect
                }

                // Credential re-issuance/renewal plan: the replacement is in the store, so the batch it replaces goes now - its
                // credentials AND its refresh_token entry (privatedata-spec §6.2), and with each its holder state.
                if (supersededBatchId != null && storedCount > 0) {
                    credentialStore.getAll()
                        .filter { it.batchId == supersededBatchId }
                        .forEach {
                            credentialStore.delete(it.id)
                            // Same §6.1.2 rule as deleteCredential's - a
                            // superseded batch's holder state must go with it.
                            bbsHolderStateVault?.remove(it.id.toString())
                        }
                    removeCredentialRefreshToken(supersededBatchId)
                    Timber.d("Replaced renewed credential batch $supersededBatchId with $batchId")
                }

                // Credential re-issuance/renewal plan (Phase 2): durably
                // capture this batch's refresh_token + DPoP key in
                // privatedata (S.credentialRefreshTokens - see
                // setCredentialRefreshToken's doc comment) so renewCredential()
                // can use it later, including after an app restart or on a
                // different device sharing this account.
                // A replayed (redacted) completion withholds the renewal material: nothing is captured, nothing is
                // invented or taken from an earlier flow, and the batch is simply not renewable (re-issue instead).
                if (msg.renewalMaterialRedacted) Timber.i("Replayed completion: renewal material is not recoverable for batch=$batchId")
                msg.refreshToken?.takeUnless { msg.renewalMaterialRedacted }?.let { token ->
                    flowOffer?.let { offer ->
                        setCredentialRefreshToken(
                            batchId,
                            CredentialRefreshTokenEntry(
                                refreshToken = token,
                                dpopJwk = msg.dpopJwk,
                                dpopKeyId = msg.dpopKeyId,
                                credentialIssuerIdentifier = offer.credentialIssuerIdentifier,
                                credentialConfigurationId = offer.credentialConfigurationId,
                            ),
                        )
                        Timber.d("Captured refresh_token for batch=$batchId issuer=${offer.credentialIssuerIdentifier}")
                    }
                }

                // AttributeDiffService-equivalent (ISSU_59): if this was a
                // renewal, compare the new batch's claims against the old
                // one's - a silent renewal only stays silent when nothing
                // actually changed. See onCredentialRenewedWithAttributeDiff's
                // doc comment for why this fires in addition to (not
                // instead of) onCredentialReceived.
                if (wasRenewal && oldRenewedClaims != null) {
                    credentialStore.getAll().find { it.batchId == batchId && it.instanceId == 0 }?.let { newRepresentative ->
                        val diff = CredentialUtils.computeAttributeDiff(oldRenewedClaims, CredentialUtils.extractClaims(newRepresentative))
                        if (diff.hasChanges) {
                            Timber.i("Renewal of batch=$batchId changed ${diff.changed.size + diff.added.size + diff.removed.size} claim(s)")
                            eventListener?.onCredentialRenewedWithAttributeDiff(newRepresentative, diff)
                        }
                    }
                }

                resetIssuanceGuards()

                // Persist locally + sync to backend immediately
                persistAndSyncKeystore()

                // The engine considers this flow successfully finished, but
                // if it delivered credentials and none of them survived
                // parsing/validation, reporting onFlowComplete here would
                // silently strand the user - the flow "succeeds" with
                // nothing to show for it and no indication anything went
                // wrong. Surface it as a flow error instead so the UI's
                // error dialog (with Retry) fires, matching how any other
                // flow failure is handled.
                val expectedCredentials = msg.credentials?.size ?: 0
                if (expectedCredentials > 0 && storedCount == 0) {
                    val reason = storeFailureReason ?: "Credential could not be processed"
                    Timber.e("Flow ${msg.flowId} completed but no credentials were stored: $reason")
                    eventListener?.onFlowError(msg.flowId, reason)
                } else {
                    eventListener?.onFlowComplete(msg.flowId, msg.redirectUri)
                }
                // The only place the preparation is consumed. It has to
                // outlive the credential loop above, whether or not a
                // credential was accepted: the loop enters the acceptance
                // path at all only while this flow has a preparation, so
                // dropping it on the first accepted credential sends every
                // later entry in the same batch down the ordinary
                // JWT-validation branch and stores it - the exact case
                // acceptZkIssuedCredential's `index > 0` refusal exists to
                // catch. Keeping it also lets a refusal say what the flow
                // had committed to. The flow is over now, so it goes.
                discardZkIssuancePreparation(msg.flowId)

                val current = _state.value
                val userId = (current as? WalletState.FlowActive)?.userId
                    ?: (current as? WalletState.Ready)?.userId ?: ""
                val displayName = (current as? WalletState.FlowActive)?.displayName
                    ?: (current as? WalletState.Ready)?.displayName
                _state.value = WalletState.Ready(
                    userId = userId,
                    displayName = displayName,
                    credentials = credentialStore.getAll(),
                )
            }
        }

        // Observe flow errors
        thisConnectionScope.launch {
            engine.flowErrors().collect { msg ->
                if (isAbandonedFlowEvent(engine, msg.flowId, msg.connectionGeneration)) return@collect
                Timber.e("Flow ${msg.flowId} error: ${msg.error.code} — ${msg.error.message}")
                val fid = msg.flowId ?: "unknown"
                // An error for a flow already ended locally as lost (one buffered before the loss): the app was told once, and a second
                // report would also reset state that may now belong to a newer flow.
                if (fid in lostFlowIds) return@collect
                if (msg.error.code == ERROR_UNKNOWN_FLOW) {
                    // The engine does not know this flow (its session was replaced or the flow ended there): an action sent for it
                    // came back as this. For a flow this wallet believes live it can never complete: ended exactly like a lost
                    // connection. For one already ended, or one the wallet never had (a late reply of a dead flow), it is ignored:
                    // it must neither tell the app twice nor reset the state of a newer flow.
                    val believedLive = fid !in terminatedFlowIds && fid !in lostFlowIds && (
                        (_state.value as? WalletState.FlowActive)?.takeIf { !it.isPending }?.flowId == fid ||
                            selectionJobsByFlow.containsKey(fid) || flowConnectionGeneration.containsKey(fid)
                        )
                    if (believedLive) endFlowLost(fid) else Timber.i("UNKNOWN_FLOW for flow $fid ignored (not a live flow of this wallet)")
                    return@collect
                }
                terminatedFlowIds.add(fid)
                // Only an error that is acted on (not a late or ignored one) ends the presentation of THAT flow: its link is released.
                if (msg.flowId != null) {
                    engineSession?.let { presentationLinks?.associate(fid, it.connectionGeneration) }
                    presentationLinks?.releaseFlow(fid)
                }
                selectionJobsByFlow.remove(fid)?.cancel()
                flowConnectionGeneration.remove(fid)
                stopZkSigning(fid, refuse = false)
                // Conditional on THIS engine still being current - see the flowComplete collector's identical comment
                // (issue #345, round 4 finding #2).
                legacyCollectorClearHook?.invoke()
                clearFlowMatchStateIfLive(fid, engineEpoch)
                pscIssuerByFlow.remove(fid)
                dropHolderCommitments(fid)
                blindIssuance.drop(fid)
                val redirectUri = msg.error.details?.get("redirect_uri")?.jsonPrimitive?.contentOrNull
                if (!reportPseudonymCommitmentConflict(fid, msg.error.code, msg.error.message)) {
                    eventListener?.onFlowError(fid, msg.error.message, redirectUri)
                }
                if (msg.error.code == ERROR_NO_MATCHING_CREDENTIAL) {
                    reportNoMatchingCredential(fid, msg.error)
                }
                // See the flow_complete handler's matching reset: without
                // this, an issuance that fails via an engine-reported error
                // (rather than completing or failing client-side through
                // reportSignFailure) would leave issuanceInFlight stuck,
                // permanently blocking every future issuance attempt.
                resetIssuanceGuards()
                // No credential will ever arrive for this flow, so its
                // holder-side commitment material is dead weight.
                discardZkIssuancePreparation(msg.flowId)

                val current = _state.value
                val userId = (current as? WalletState.FlowActive)?.userId
                    ?: (current as? WalletState.Ready)?.userId ?: ""
                val displayName = (current as? WalletState.FlowActive)?.displayName
                    ?: (current as? WalletState.Ready)?.displayName
                _state.value = WalletState.Ready(
                    userId = userId,
                    displayName = displayName,
                    credentials = credentialStore.getAll(),
                )
            }
        }
    }

    /**
     * Validates that the audience for VP signing matches the trusted verifier identity.
     *
     * This is a defense-in-depth check: if a MITM between the backend engine
     * and the signing step tries to redirect the presentation to a different
     * verifier, this throws rather than merely logging - confirmed via code
     * review that a log-only mismatch meant handleSignRequest's caller
     * proceeded to sign and send the VP token regardless, defeating the
     * audience-binding protection this function's name implies it provides.
     * Only reachable once trust evaluation has actually run and produced an
     * identifier for this flow (the early returns above), so this can't
     * spuriously break a flow where trust evaluation hasn't happened yet.
     */
    private fun validateAudience(flowId: String, audience: String) {
        // Consume (remove) the entry here, at actual point of use, instead
        // of at credential-selection time - see handleCredentialSelection's
        // comment for why removing it earlier defeated this check entirely.
        val trustResult = lastTrustResults.remove(flowId) ?: return
        val expectedId = trustResult.identifier ?: return

        // The audience should contain or match the trusted identifier
        if (audience.isNotBlank() && expectedId.isNotBlank() && audience != expectedId) {
            throw WalletException(
                "Audience mismatch for flow $flowId: " +
                    "sign_request audience='$audience' != trusted identifier='$expectedId'"
            )
        }
    }

    /**
     * Extracts a human-readable string from an AuthZEN evaluation response's
     * context.reason (or similar) field, which per go-trust's
     * EvaluationResponseContext.Reason (map[string]interface{}, e.g.
     * {"user": "...", "admin": "..."}) may be a structured JSON object, not a
     * plain string. Calling .jsonPrimitive directly on a JsonObject throws
     * (it's not a safe cast) - that previously crashed EVERY trust
     * evaluation whose response included a reason, which the outer catch
     * turned into "trusted = false" regardless of what the PDP actually
     * decided (decision was already true in the same response).
     */
    private fun reasonText(element: kotlinx.serialization.json.JsonElement?): String? = when (element) {
        null -> null
        is kotlinx.serialization.json.JsonObject ->
            element["user"]?.jsonPrimitive?.contentOrNull
                ?: element["admin"]?.jsonPrimitive?.contentOrNull
                ?: element.toString()
        else -> element.jsonPrimitive.contentOrNull
    }

    /**
     * Handles trust evaluation step from the engine.
     *
     * 1. Extract subject_id and key material from the progress payload
     * 2. Build an AuthZEN evaluation request
     * 3. Call POST /v1/evaluate on the backend
     * 4. Send back a trust_result flow action
     */
    private fun handleTrustEvaluation(
        engine: WalletEngineSession,
        flowId: String,
        payload: kotlinx.serialization.json.JsonObject,
        // Bound to THIS engine's own connectionScope, not the wallet-wide scope: see connectionScope's doc comment.
        connectionScope: CoroutineScope,
    ) {
        connectionScope.launch {
            val request = payload["request"]?.jsonObject
            val subjectId = request?.get("subject_id")?.jsonPrimitive?.contentOrNull
            val subjectType = request?.get("subject_type")?.jsonPrimitive?.contentOrNull
            
            try {

                if (subjectId.isNullOrBlank()) {
                    Timber.e("Trust evaluation request missing subject_id")
                    sendEngineBestEffort("trust result", flowId) { engine.sendTrustResult(flowId, false, "Missing subject_id") }
                    return@launch
                }

                Timber.d("Trust evaluation: subject=$subjectId type=$subjectType")

                // requires_resolution/request_jwt/resolution_subject_id
                // (go-wallet-backend#396/#401, this SDK's #219): set when the
                // engine could not resolve a did:-scheme verifier's key
                // material itself (no verifier PDP configured - an
                // intentional dev/permissive mode) and defers to the
                // frontend/SDK instead. key_material is absent in that case -
                // resolveDidKeyMaterial below is what supplies it, never
                // key_material from the request.
                //
                // resolution_subject_id is a DIFFERENT identifier from
                // subject_id: subject_id is the original wire-form client_id
                // (still carrying OpenID4VP 1.0's decentralized_identifier:
                // prefix, when the verifier used it) that evaluateTrustDirect
                // below must keep seeing unchanged, but /v1/resolve needs the
                // bare DID with that prefix already stripped. Required, not
                // defaulted to subjectId: #401's own
                // TrustEvaluationRequest.Validate() makes ResolutionSubjectID
                // mandatory whenever RequiresResolution is true, so an engine
                // that omits it is itself non-conformant - falling back to
                // the (possibly prefixed) subjectId would silently attempt
                // resolution with the wrong identifier instead of surfacing
                // that clearly.
                val requiresResolution = request?.get("requires_resolution")?.jsonPrimitive?.booleanOrNull == true
                val requestJwt = request?.get("request_jwt")?.jsonPrimitive?.contentOrNull
                val resolutionSubjectId = request?.get("resolution_subject_id")?.jsonPrimitive?.contentOrNull

                val keyMaterial = request?.get("key_material")?.jsonObject
                val resolvedJwk: kotlinx.serialization.json.JsonElement? = if (requiresResolution) {
                    if (resolutionSubjectId.isNullOrBlank()) {
                        throw TrustEvaluationFailedClosedException(
                            "Trust evaluation requires resolution but no resolution_subject_id was supplied"
                        )
                    }
                    if (subjectType == "credential_verifier") {
                        // A verifier's request_jwt is what resolution is FOR
                        // - there's a signed authorization request to verify
                        // against, so requiring one here is correct (unlike
                        // the issuer branch below).
                        if (requestJwt.isNullOrBlank()) {
                            throw TrustEvaluationFailedClosedException(
                                "Trust evaluation requires resolution but no request_jwt was supplied"
                            )
                        }
                        resolveDidKeyMaterial(resolutionSubjectId, requestJwt)
                    } else {
                        // credential_issuer: OID4VCI issuance has no signed
                        // request object to verify request_jwt against - the
                        // backend never sends one for a DID issuer, unlike a
                        // verifier (review finding, #219 follow-up).
                        resolveIssuerDidKeyMaterial(resolutionSubjectId)
                    }
                } else {
                    null
                }

                val trustResult = evaluateTrustDirect(
                    subjectId = subjectId,
                    subjectType = subjectType,
                    keyMaterialType = if (resolvedJwk != null) "jwk" else keyMaterial?.get("type")?.jsonPrimitive?.contentOrNull,
                    x5c = if (resolvedJwk != null) null else keyMaterial?.get("x5c"),
                    jwk = resolvedJwk ?: keyMaterial?.get("jwk"),
                    context = request?.get("context"),
                ).copy(
                    clientIdScheme = request?.get("context")?.jsonObject
                        ?.get("client_id_scheme")?.jsonPrimitive?.contentOrNull,
                )

                // Store for use in credential selection UI
                lastTrustResults[flowId] = trustResult

                Timber.i(
                    "Trust evaluation result: decision=${trustResult.trusted} " +
                        "framework=${trustResult.framework} for $subjectId"
                )

                engine.sendTrustResult(flowId, trustResult.trusted)
            } catch (e: TrustEvaluationFailedClosedException) {
                // Deliberately ahead of the cache: the degraded mode below
                // stands in for an unreachable backend, not for one that
                // refused us, and not when this wallet asked for remote-only.
                Timber.e(e, "Trust evaluation failed closed - not consulting the trust cache")
                sendEngineBestEffort("trust result", flowId) { engine.sendTrustResult(flowId, false, e.message ?: "Trust evaluation failed closed") }
            } catch (e: Exception) {
                Timber.e(e, "Trust evaluation failed")

                // No degraded mode: a failed evaluation is a refusal. A stale
                // answer never stands in for an unreachable backend (only a
                // still-fresh TrustDecisionCache entry answers, and that is
                // consulted before the call, not after its failure).
                sendEngineBestEffort("trust result", flowId) { engine.sendTrustResult(flowId, false, e.message ?: "Trust evaluation failed") }
            }
        }
    }

    /**
     * Runs an engine reply that has no better recovery than the engine's own flow timeout: a socket that refuses the frame
     * ([WalletEngineSession] throws [IllegalStateException]) is logged, never thrown, because these run in `scope.launch` blocks
     * with no handler of their own.
     */
    private inline fun sendEngineBestEffort(what: String, flowId: String, send: () -> Unit) {
        try {
            send()
        } catch (e: IllegalStateException) {
            Timber.w("Engine reply ($what) for flow $flowId not sent (${e.message})")
        }
    }

    /**
     * Resolves a `did:`-scheme verifier's key material via
     * `POST /v1/resolve` and verifies [requestJwt] against it, for the
     * `requires_resolution` path in [handleTrustEvaluation]
     * (go-wallet-backend#396/#401, this SDK's #219).
     *
     * The response's `context.trust_metadata` is treated as a W3C DID
     * Document. OpenID4VP requires the request's particular
     * `verificationMethod` to be identified by the JOSE `kid`: [requestJwt]
     * must carry a non-empty `kid` with a fragment, which is resolved to the
     * EXACTLY matching `verificationMethod` - never any other entry, even
     * one also present in the same document. A relative kid/id (just a
     * fragment, e.g. `"#key-1"`) is normalized against
     * [resolutionSubjectId] to a full id first, and FULL ids are compared,
     * never just fragments - comparing only the fragment would let
     * `did:other#key-1` and `did:subject#key-1` collide, matching a
     * verification method belonging to a completely different DID. Trying
     * every remaining method as a fallback would additionally let a JWT
     * whose kid selects method A be accepted when a DIFFERENT method B
     * actually signed it, as long as B was also present in the resolved
     * document (review finding).
     *
     * Fails closed (throws [TrustEvaluationFailedClosedException], never
     * silently falls through to unverified/no key material) when resolution
     * fails, the response carries no usable verification method, no method
     * matches the kid, or the JWT's signature does not verify against that
     * one method - a DID-scheme verifier this wallet cannot actually verify
     * must not be treated as trusted, or as absent (which callers might read
     * as legitimately keyless x509_hash/no-attestation cases and proceed
     * regardless).
     *
     * [resolutionSubjectId] is deliberately a distinct value from the
     * `subject_id` used elsewhere for `/v1/evaluate` (go-wallet-backend#401's
     * `ResolutionSubjectID`): `/v1/evaluate`'s subject must stay the
     * original, wire-form identifier (e.g. still carrying OpenID4VP 1.0's
     * `decentralized_identifier:` prefix), but `/v1/resolve` needs the bare
     * DID with that prefix already stripped - one field can't serve both.
     */
    /**
     * Shared by [resolveDidKeyMaterial] and [resolveIssuerDidKeyMaterial]:
     * calls `POST /v1/resolve`, requires an explicit `decision: true` (never
     * trusting `context` from a denied response - see [resolveDidKeyMaterial]'s
     * doc comment), and extracts the resolved DID document's
     * `verificationMethod` array. Fails closed at every step.
     */
    private suspend fun resolveVerificationMethods(resolutionSubjectId: String): JsonArray {
        val client = apiClient ?: throw TrustEvaluationFailedClosedException(
            "Cannot resolve $resolutionSubjectId: not authenticated"
        )
        val response = try {
            client.resolveKey(resolutionSubjectId)
        } catch (e: Exception) {
            throw TrustEvaluationFailedClosedException("Failed to resolve $resolutionSubjectId via /v1/resolve: ${e.message}", e)
        }
        val decision = (response["decision"] as? kotlinx.serialization.json.JsonPrimitive)?.booleanOrNull
        if (decision != true) {
            throw TrustEvaluationFailedClosedException(
                "Resolution of $resolutionSubjectId via /v1/resolve was not decided true"
            )
        }
        // `as? JsonObject`/`as? JsonArray`, not `.jsonObject`/`.jsonArray`: a
        // malformed/unexpected-shape response entry must be skipped (or fail
        // this whole resolution closed), never throw an uncaught exception
        // that escapes to handleTrustEvaluation's generic catch - which may
        // accept a cached positive result, contradicting this path's
        // fail-closed guarantee. Same fix as #150's `.jsonObject` crash.
        return (response["context"] as? JsonObject)
            ?.get("trust_metadata")?.let { it as? JsonObject }
            ?.get("verificationMethod")?.let { it as? JsonArray }
            ?: throw TrustEvaluationFailedClosedException(
                "Resolved DID document for $resolutionSubjectId has no verificationMethod entries"
            )
    }

    /**
     * Normalizes a DID URL/verification-method id for exact comparison: a
     * RELATIVE id (just a fragment, e.g. `"#key-1"`) is resolved against
     * [subjectId] to the full `"<subjectId>#key-1"` form; an id that's
     * already fully-qualified (any other form) is returned unchanged.
     * Returns `null` for a blank/missing id, so callers can fail closed on
     * "no kid supplied" the same way as "kid didn't match anything".
     *
     * Comparing ONLY the fragment (as an earlier version of this fix did)
     * let `did:other#key-1` and `did:subject#key-1` collide - a resolved
     * document containing a verification method for a DIFFERENT DID with
     * the same fragment could be matched instead of (or as well as) the
     * correct one. Comparing full normalized ids closes that (review
     * finding).
     */
    private fun normalizeVerificationMethodId(id: String?, subjectId: String): String? {
        if (id.isNullOrBlank()) return null
        return if (id.startsWith("#")) "$subjectId$id" else id
    }

    private suspend fun resolveDidKeyMaterial(resolutionSubjectId: String, requestJwt: String): JsonElement {
        val signedJwt = try {
            SignedJWT.parse(requestJwt)
        } catch (e: Exception) {
            throw TrustEvaluationFailedClosedException("request_jwt is not a valid JWS: ${e.message}", e)
        }
        val kid = signedJwt.header.keyID
        // Comparing only the fragment (after `#`) is not enough: did:other#key-1
        // and did:subject#key-1 collide on fragment alone, so a document
        // containing both could match the WRONG DID's method. Normalize
        // relative IDs (bare "#key-1") against resolutionSubjectId, then
        // compare the FULL id - never just the suffix (review finding).
        val normalizedKid = normalizeVerificationMethodId(kid, resolutionSubjectId)
        if (normalizedKid == null || normalizedKid.substringAfter('#', missingDelimiterValue = "").isBlank()) {
            throw TrustEvaluationFailedClosedException("request_jwt header is missing a kid with a non-empty fragment")
        }

        val verificationMethods = resolveVerificationMethods(resolutionSubjectId)

        val matchingVm = verificationMethods.mapNotNull { it as? JsonObject }
            .firstOrNull { vm ->
                val vmId = (vm["id"] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                normalizeVerificationMethodId(vmId, resolutionSubjectId) == normalizedKid
            } ?: throw TrustEvaluationFailedClosedException(
                "No verification method for $resolutionSubjectId matches kid '$normalizedKid'"
            )
        val jwkJson = matchingVm["publicKeyJwk"] as? JsonObject
            ?: throw TrustEvaluationFailedClosedException(
                "Verification method '$normalizedKid' for $resolutionSubjectId has no publicKeyJwk"
            )

        val verified = try {
            val jwk = JWK.parse(jwkJson.toString())
            val verifier: JWSVerifier = when (jwk) {
                is ECKey -> ECDSAVerifier(jwk)
                is RSAKey -> RSASSAVerifier(jwk)
                // Ed25519 (EdDSA/OKP) verification methods are common in
                // did:key/did:web documents emitted by go-trust's
                // supported DID resolvers - without this branch every
                // such verifier would be unresolvable (#219 review
                // finding).
                is OctetKeyPair -> if (jwk.curve == Curve.Ed25519) Ed25519Verifier(jwk) else null
                else -> null
            } ?: throw TrustEvaluationFailedClosedException(
                "Unsupported verification method key type for $resolutionSubjectId"
            )
            signedJwt.verify(verifier)
        } catch (e: TrustEvaluationFailedClosedException) {
            throw e
        } catch (e: Exception) {
            Timber.w(e, "kid-matching verification method for $resolutionSubjectId failed to parse/verify")
            false
        }
        if (!verified) {
            throw TrustEvaluationFailedClosedException(
                "request_jwt signature did not verify against the kid-matching verification method '$normalizedKid' for $resolutionSubjectId"
            )
        }
        return jwkJson
    }

    /**
     * Resolves a `did:`-scheme ISSUER's key material via `POST /v1/resolve`,
     * for the `requires_resolution` path in [handleTrustEvaluation] when the
     * request is for a `credential_issuer` rather than a
     * `credential_verifier` (review finding, #219 follow-up).
     *
     * Unlike [resolveDidKeyMaterial], this takes no `requestJwt` and
     * verifies no signature: OID4VCI issuance has no signed authorization
     * request object to verify against (that's specific to OpenID4VP
     * presentation) - go-wallet-backend still sets `requires_resolution`/
     * `resolution_subject_id` for a DID-scheme issuer, but never
     * `request_jwt`, for exactly this reason. Returns every resolved
     * `verificationMethod`'s `publicKeyJwk` (the PDP evaluates the resolved
     * key material itself, not a possession proof of it here) - unlike the
     * single best-candidate [resolveDidKeyMaterial] returns, there's no
     * signature to narrow the field with, so all of them are forwarded.
     *
     * Still fails closed exactly like [resolveDidKeyMaterial]: throws when
     * the AuthZEN `decision` on the resolve response isn't explicitly
     * `true`, or no verification method is present.
     */
    private suspend fun resolveIssuerDidKeyMaterial(resolutionSubjectId: String): JsonArray {
        val verificationMethods = resolveVerificationMethods(resolutionSubjectId)
        val jwks = verificationMethods.mapNotNull { (it as? JsonObject)?.get("publicKeyJwk") as? JsonObject }
        if (jwks.isEmpty()) {
            throw TrustEvaluationFailedClosedException(
                "Resolved DID document for $resolutionSubjectId has no verification method with a publicKeyJwk"
            )
        }
        return kotlinx.serialization.json.JsonArray(jwks)
    }

    /**
     * Shared low-level trust evaluation: builds an AuthZEN request from raw
     * subject/key-material/context fields and calls `POST /v1/evaluate`.
     *
     * Used by both the engine-relayed `trust_evaluation` step above (payload
     * comes from go-wallet-backend) and [handleDCAPIRequest] (built directly
     * from a parsed OpenID4VP request) - there is no engine/backend relay
     * for DC API presentation (see task #74's revised finding: go-wallet-backend
     * needs no DC-API-specific support because the whole flow, including
     * this SAME generic trust call, runs client-side, mirroring
     * wallet-frontend's proven architecture).
     */
    private suspend fun evaluateTrustDirect(
        subjectId: String,
        subjectType: String?,
        keyMaterialType: String?,
        x5c: kotlinx.serialization.json.JsonElement?,
        jwk: kotlinx.serialization.json.JsonElement?,
        context: kotlinx.serialization.json.JsonElement?,
        // False for circuit_zk: the PDP's answer is the only one accepted, so an
        // outage or a LOCAL_ONLY setting is a refusal, never a local x5c check.
        allowLocalFallback: Boolean = true,
    ): TrustResult {
        // A verifier/RP or issuer presenting an x5c chain here is the same
        // real-world trust question already answered locally for proximity
        // mdoc readers (RICAL, evaluateReaderTrust) and mdoc issuers (VICAL,
        // evaluateIssuerTrust) - this function is the shared remote-only
        // counterpart for both subject types (engine-relayed trust_evaluation
        // covers issuers too, see the caller at handleTrustEvaluation), so
        // reuse whichever local root set/prefer-local switch matches
        // subjectType instead of leaving it with no offline/local-anchor
        // option. Falls through to remote-only behavior (unchanged) if x5c is
        // absent, jwk-only, or fails to decode as standard base64 DER (e.g. a
        // non-cert placeholder value).
        val isVerifier = subjectType == "credential_verifier"
        val x5chain = try {
            (x5c as? kotlinx.serialization.json.JsonArray)?.map {
                Base64.getDecoder().decode(it.jsonPrimitive.content)
            }
        } catch (_: Exception) {
            null
        }
        if (x5chain != null && allowLocalFallback) {
            val mode = if (isVerifier) {
                effectiveReaderTrustEvaluationMode
            } else {
                effectiveIssuerTrustEvaluationMode
            }
            if (mode == MdocTrustEvaluationMode.LOCAL_ONLY) {
                return if (isVerifier) evaluateReaderTrustLocally(x5chain) else evaluateIssuerTrustLocally(x5chain)
            }
        }

        val client = apiClient ?: throw WalletException(NOT_CONNECTED)

        val evaluationRequest = kotlinx.serialization.json.buildJsonObject {
            putJsonObject("subject") {
                put("type", kotlinx.serialization.json.JsonPrimitive("key"))
                put("id", kotlinx.serialization.json.JsonPrimitive(subjectId))
            }
            putJsonObject("resource") {
                put("type", kotlinx.serialization.json.JsonPrimitive(keyMaterialType ?: "x5c"))
                put("id", kotlinx.serialization.json.JsonPrimitive(subjectId))
                if (x5c != null) {
                    put("key", x5c)
                } else if (jwk is JsonArray) {
                    // resolveIssuerDidKeyMaterial already returns every
                    // resolved verification method's jwk as an array (no
                    // signature to narrow the field with, unlike the
                    // verifier path's single best-candidate) - used as-is,
                    // not re-wrapped in another array of one.
                    put("key", jwk)
                } else if (jwk != null) {
                    put("key", kotlinx.serialization.json.buildJsonArray { add(jwk) })
                }
            }
            putJsonObject("action") {
                put("name", kotlinx.serialization.json.JsonPrimitive(
                    if (subjectType == "credential_verifier") "credential-verifier"
                    else "credential-issuer"
                ))
            }
            context?.let { put("context", it) }
        }

        return try {
            // Not for circuit_zk (no local fallback): its log lines never carry the verifier id.
            if (allowLocalFallback) Timber.d("Calling /v1/evaluate for a $subjectType subject")
            val response = evaluateTrustCached(client, evaluationRequest)

            val decision = response["decision"]?.jsonPrimitive?.boolean ?: false
            val respContext = response["context"]?.jsonObject

            TrustResult(
                trusted = decision,
                framework = respContext?.get("framework")?.jsonPrimitive?.contentOrNull,
                reason = reasonText(respContext?.get("reason"))
                    ?: reasonText(respContext?.get("message")),
                entityName = respContext?.get("entity_name")?.jsonPrimitive?.contentOrNull,
                entityLogo = respContext?.get("logo_uri")?.jsonPrimitive?.contentOrNull,
                clientIdScheme = null,
                identifier = subjectId,
                domain = respContext?.get("domain")?.jsonPrimitive?.contentOrNull,
                context = respContext,
            )
        } catch (e: Exception) {
            if (x5chain == null || !allowLocalFallback) throw e
            val registryName = if (isVerifier) "RICAL" else "VICAL"
            // This path used to fall back on ANY exception, which meant a
            // backend that REFUSED the caller (a 403) silently downgraded to
            // the weaker local check here even though evaluateReaderTrust/
            // evaluateIssuerTrust had been fixed not to - and it ignored
            // REMOTE_ONLY entirely, so a wallet configured to fail closed
            // still accepted a locally-trusted certificate on the DC API path.
            if (!isRemoteTrustEvaluationUnreachable(e)) {
                Timber.e("Remote trust evaluation was rejected by the backend (${e.javaClass.simpleName}, not unreachable) - failing closed rather than falling back to local $registryName root validation")
                throw TrustEvaluationFailedClosedException(
                    "Remote trust evaluation was rejected by the backend: ${e.message}",
                    e,
                )
            }
            val mode = if (isVerifier) {
                effectiveReaderTrustEvaluationMode
            } else {
                effectiveIssuerTrustEvaluationMode
            }
            if (mode == MdocTrustEvaluationMode.REMOTE_ONLY) {
                Timber.e("Remote trust evaluation is unreachable (${e.javaClass.simpleName}) and this wallet is configured for remote-only evaluation - not attempting local $registryName root validation")
                throw TrustEvaluationFailedClosedException(
                    "Remote trust evaluation is unreachable and this wallet is configured for remote-only evaluation: ${e.message}",
                    e,
                )
            }
            Timber.w("Remote trust evaluation unreachable (${e.javaClass.simpleName}), falling back to local $registryName root validation")
            if (isVerifier) evaluateReaderTrustLocally(x5chain) else evaluateIssuerTrustLocally(x5chain)
        }
    }

    /**
     * Evaluates a proximity reader's authenticated identity for trust - the
     * `evaluateReaderTrust` dependency [org.siros.sdk.keystore.mdoc.MdocProximitySession]
     * expects, for wiring into [org.siros.sdk.keystore.mdoc.BlePeripheralServer]/
     * [org.siros.sdk.keystore.mdoc.BleCentralClient]. Only ever called with an
     * x5chain whose `readerAuth` COSE_Sign1 signature has ALREADY verified
     * locally (see [MdocCose.verify1]) - this method is purely the trust
     * decision, mirroring [evaluateTrustDirect]'s request shape with a new
     * `"mdoc-reader-auth"` action name against go-trust's `mdocrical`
     * registry.
     *
     * Which path runs is [WalletConfig.readerTrustEvaluationMode]. The
     * default, [MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK],
     * prefers the remote AuthZEN call: it is the only path that honors
     * RICAL's temporary/dynamic trust roots, since go-trust's own registry
     * cache/refresh handles freshness and the wallet just calls it fresh
     * each time. It drops to local X.509 path validation against
     * [WalletConfig.readerTrustRootCertificatesPem] only when go-trust could
     * not be REACHED - a backend that refuses the caller fails closed
     * instead. [MdocTrustEvaluationMode.REMOTE_ONLY] never drops, and
     * [MdocTrustEvaluationMode.LOCAL_ONLY] never asks.
     *
     * @param x5chain the reader's DER-encoded certificate chain, leaf first.
     */
    suspend fun evaluateReaderTrust(x5chain: List<ByteArray>): TrustResult {
        if (x5chain.isEmpty()) {
            return TrustResult(trusted = false, reason = "readerAuth has no certificate chain")
        }
        return evaluateMdocTrust(
            mode = effectiveReaderTrustEvaluationMode,
            framework = "mdocrical",
            entityLabel = "reader",
            registryName = "RICAL",
            remote = { evaluateReaderTrustRemote(x5chain) },
            local = { evaluateReaderTrustLocally(x5chain) },
        )
    }

    /** See [WalletConfig.effectiveReaderTrustEvaluationMode]. */
    private val effectiveReaderTrustEvaluationMode: MdocTrustEvaluationMode
        get() = config.effectiveReaderTrustEvaluationMode

    /** See [effectiveReaderTrustEvaluationMode]. */
    private val effectiveIssuerTrustEvaluationMode: MdocTrustEvaluationMode
        get() = config.effectiveIssuerTrustEvaluationMode

    /**
     * The shared mode/fallback decision behind [evaluateReaderTrust] and
     * [evaluateIssuerTrust], so the two cannot drift apart on a security
     * decision. [remote] and [local] are the registry-specific halves.
     */
    private suspend fun evaluateMdocTrust(
        mode: MdocTrustEvaluationMode,
        framework: String,
        entityLabel: String,
        registryName: String,
        remote: suspend () -> TrustResult,
        local: () -> TrustResult,
    ): TrustResult {
        if (mode == MdocTrustEvaluationMode.LOCAL_ONLY) {
            return local()
        }
        return try {
            remote()
        } catch (e: Exception) {
            if (!isRemoteTrustEvaluationUnreachable(e)) {
                Timber.e(e, "Remote $entityLabel trust evaluation was rejected by the backend (not unreachable) - failing closed rather than falling back to local $registryName root validation")
                return TrustResult(trusted = false, framework = framework, reason = "Remote $entityLabel trust evaluation failed: ${e.message}")
            }
            if (mode == MdocTrustEvaluationMode.REMOTE_ONLY) {
                Timber.e(e, "Remote $entityLabel trust evaluation is unreachable and this wallet is configured for remote-only evaluation - not attempting local $registryName root validation")
                return TrustResult(
                    trusted = false,
                    framework = framework,
                    reason = "Remote $entityLabel trust evaluation is unreachable and this wallet is configured " +
                        "for remote-only evaluation, so local $registryName root validation was not attempted: ${e.message}",
                )
            }
            Timber.w(e, "Remote $entityLabel trust evaluation unreachable, falling back to local $registryName root validation")
            local()
        }
    }

    private suspend fun evaluateReaderTrustRemote(x5chain: List<ByteArray>): TrustResult =
        evaluateMdocTrustRemote(x5chain, actionName = "mdoc-reader-auth", defaultFramework = "mdocrical", subjectPrefix = "reader")

    /**
     * Plain X.509 path validation against [WalletConfig.readerTrustRootCertificatesPem] -
     * no RICAL CBOR parsing, no `trustConstraints` enforcement, since this
     * path exists purely as an offline/unreachable-backend fallback for the
     * stable, known-in-advance official root(s), not a full reimplementation
     * of go-trust's `mdocrical` registry.
     */
    private fun evaluateReaderTrustLocally(x5chain: List<ByteArray>): TrustResult =
        evaluateMdocTrustLocally(
            x5chain,
            rootCertificates = readerTrustRootCertificates,
            rootCertificatesPemConfigSize = config.readerTrustRootCertificatesPem.size,
            frameworkLabel = "local-rical-root",
            entityLabel = "reader",
            registryName = "RICAL",
        )

    /**
     * Evaluates an mdoc credential's issuer authenticated identity for trust
     * (ISO/IEC 18013-5 Annex C, `issuerAuth`) - the wallet-side counterpart
     * to [evaluateReaderTrust], called defensively when a newly-issued
     * `mso_mdoc` credential is about to be stored, before it's trusted.
     * Mirrors [evaluateReaderTrust]'s exact remote-then-local-fallback
     * shape with a new `"mdoc-issuer-auth"` action name; go-trust answers it
     * from whichever issuer registry the deployment has - `mdociaca` (keyed
     * on the issuer URL the DS certificate names, see
     * [evaluateIssuerTrustRemote]) or `vical`. Only ever called with an x5chain whose `issuerAuth`
     * COSE_Sign1 signature has ALREADY verified locally (see
     * [MdocCose.verify1]) - this method is purely the trust decision.
     *
     * Which path runs is [WalletConfig.issuerTrustEvaluationMode], with the
     * same three choices and the same refused-versus-unreachable rule as
     * [evaluateReaderTrust]. The default,
     * [MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK], prefers the
     * remote AuthZEN call: it is the only path that honors VICAL's dynamic
     * updates.
     *
     * @param x5chain the issuer's DER-encoded certificate chain, leaf first.
     * @param docType the credential's mdoc doctype (e.g. `"org.iso.18013.5.1.mDL"`),
     *   used for VICAL's per-certificate docType enforcement - only enforced
     *   remotely (go-trust's `vical` registry skips, not denies, if omitted);
     *   the local fallback never enforces it, same as RICAL's fallback
     *   skipping `trustConstraints`.
     */
    suspend fun evaluateIssuerTrust(x5chain: List<ByteArray>, docType: String?): TrustResult {
        if (x5chain.isEmpty()) {
            return TrustResult(trusted = false, reason = "issuerAuth has no certificate chain")
        }
        return evaluateMdocTrust(
            mode = effectiveIssuerTrustEvaluationMode,
            framework = "vical",
            entityLabel = "issuer",
            registryName = "VICAL",
            remote = { evaluateIssuerTrustRemote(x5chain, docType) },
            local = { evaluateIssuerTrustLocally(x5chain) },
        )
    }

    /**
     * Whether [e] represents the remote AuthZEN backend being unreachable
     * (network failure, backend outage) - the only condition that should
     * fall back to LOCAL, weaker X.509-root validation for
     * [evaluateReaderTrust]/[evaluateIssuerTrust]. Fails closed:
     *
     * - [NetworkException] (timeout, DNS, connection failure): unreachable.
     * - An HTTP 4xx from [BackendApiException] means the backend was reachable
     *   and rejected the CALLER (an authorization failure) or the REQUEST:
     *   never unreachable. Falling back to a weaker local check there would
     *   let anything that makes the proxy/backend return e.g. 403 silently
     *   downgrade what should be a security-relevant deny (confirmed live at
     *   Geneva 2026).
     * - 502/503/504 are what a gateway answers when it cannot reach its
     *   upstream, but go-wallet-backend's authzen-proxy ALSO answers 502 when
     *   the PDP was reached and refused the request as invalid (go-trust 400).
     *   So these count as unreachable only when the response carries no
     *   upstream error body: an empty body, `{}`, or a non-JSON gateway page.
     *   A JSON object body is the PDP speaking, i.e. a refusal, not an outage.
     * - Any other status (including 500) and any other exception: not
     *   unreachable.
     */
    private fun isRemoteTrustEvaluationUnreachable(e: Exception): Boolean = when (e) {
        is NetworkException -> true
        is BackendApiException -> (e.code == 502 || e.code == 503 || e.code == 504) &&
            !carriesUpstreamErrorBody(e.body)
        else -> false
    }

    private fun carriesUpstreamErrorBody(body: String?): Boolean {
        if (body.isNullOrBlank()) return false
        val parsed = runCatching { Json.parseToJsonElement(body) }.getOrNull()
        return parsed is JsonObject && parsed.isNotEmpty()
    }

    /**
     * The subject is the issuer's URL as its DS certificate names it (see
     * [MdocIssuerIdentity]), not the certificate's hash: go-trust's
     * `mdociaca` registry - the one that validates an mdoc chain against the
     * issuer's published IACAs - keys its allowlist and its IACA fetch on
     * that URL, and it is the identity the verifier side derives for the
     * same certificate, so both ends ask about the same subject. A `vical`
     * registry ignores the subject and validates the chain, so it is
     * unaffected. Falls back to the hash only for a certificate that names
     * no URL at all, which no registry can resolve either way.
     */
    private suspend fun evaluateIssuerTrustRemote(x5chain: List<ByteArray>, docType: String?): TrustResult =
        evaluateMdocTrustRemote(
            x5chain,
            actionName = "mdoc-issuer-auth",
            defaultFramework = "vical",
            subjectPrefix = "issuer",
            subjectId = MdocIssuerIdentity.fromDer(x5chain[0]),
            extraContext = docType?.let { dt -> { put("doc_type", kotlinx.serialization.json.JsonPrimitive(dt)) } },
        )

    /**
     * Plain X.509 path validation against [WalletConfig.issuerTrustRootCertificatesPem] -
     * no VICAL CBOR parsing, no per-certificate `docType` enforcement, since
     * this path exists purely as an offline/unreachable-backend fallback for
     * the stable, known-in-advance official root(s), not a full
     * reimplementation of go-trust's `vical` registry.
     */
    private fun evaluateIssuerTrustLocally(x5chain: List<ByteArray>): TrustResult =
        evaluateMdocTrustLocally(
            x5chain,
            rootCertificates = issuerTrustRootCertificates,
            rootCertificatesPemConfigSize = config.issuerTrustRootCertificatesPem.size,
            frameworkLabel = "local-vical-root",
            entityLabel = "issuer",
            registryName = "VICAL",
        )

    /**
     * Shared remote-AuthZEN-call implementation for [evaluateReaderTrust]
     * (RICAL, action `mdoc-reader-auth`) and [evaluateIssuerTrust] (VICAL,
     * action `mdoc-issuer-auth`) - both mirror [evaluateTrustDirect]'s
     * request shape exactly, differing only in the action name, the
     * default `framework` label (used when go-trust's response omits its
     * own), an optional `context` block (VICAL's `doc_type` enforcement
     * hint - omitted entirely, not sent empty, when [extraContext] is
     * null), and the subject noun used in the debug log line.
     */
    /**
     * @param subjectId what the registry is asked about. Defaults to the
     *   leaf certificate's SHA-256, which identifies the certificate itself
     *   (RICAL/VICAL validate the chain and ignore it); a caller whose
     *   registry resolves an entity by name passes that name instead.
     *   `resource.id` is always the same value as `subject.id`: go-trust
     *   rejects a full (non-resolution-only) evaluation whose `resource.id`
     *   differs from `subject.id` with a 400 (which the backend's authzen
     *   proxy turns into a 502). The key material travels in `resource.key`
     *   (the x5c chain), so the certificate hash is not needed as an id.
     */
    private suspend fun evaluateMdocTrustRemote(
        x5chain: List<ByteArray>,
        actionName: String,
        defaultFramework: String,
        subjectPrefix: String,
        subjectId: String? = null,
        extraContext: (kotlinx.serialization.json.JsonObjectBuilder.() -> Unit)? = null,
    ): TrustResult {
        val client = apiClient ?: throw WalletException(NOT_CONNECTED)
        val subjectId = subjectId ?: sha256Hex(x5chain[0])
        val x5c = kotlinx.serialization.json.buildJsonArray {
            x5chain.forEach { add(kotlinx.serialization.json.JsonPrimitive(java.util.Base64.getEncoder().encodeToString(it))) }
        }

        val evaluationRequest = kotlinx.serialization.json.buildJsonObject {
            putJsonObject("subject") {
                put("type", kotlinx.serialization.json.JsonPrimitive("key"))
                put("id", kotlinx.serialization.json.JsonPrimitive(subjectId))
            }
            putJsonObject("resource") {
                put("type", kotlinx.serialization.json.JsonPrimitive("x5c"))
                put("id", kotlinx.serialization.json.JsonPrimitive(subjectId))
                put("key", x5c)
            }
            putJsonObject("action") {
                put("name", kotlinx.serialization.json.JsonPrimitive(actionName))
            }
            extraContext?.let { putJsonObject("context", it) }
        }

        Timber.d("Calling /v1/evaluate for $subjectPrefix $subjectId ($actionName)")
        val response = evaluateTrustCached(client, evaluationRequest)

        val decision = response["decision"]?.jsonPrimitive?.boolean ?: false
        val respContext = response["context"]?.jsonObject

        return TrustResult(
            trusted = decision,
            framework = respContext?.get("framework")?.jsonPrimitive?.contentOrNull ?: defaultFramework,
            reason = reasonText(respContext?.get("reason")) ?: reasonText(respContext?.get("message")),
            entityName = respContext?.get("entity_name")?.jsonPrimitive?.contentOrNull,
            identifier = subjectId,
        )
    }

    /**
     * Shared local X.509-path-validation fallback for [evaluateReaderTrust]
     * (RICAL) and [evaluateIssuerTrust] (VICAL) - neither does any RICAL/VICAL
     * CBOR parsing or `trustConstraints`/`docType` enforcement locally, since
     * this path exists purely as an offline/unreachable-backend fallback for
     * the stable, known-in-advance official root(s).
     *
     * Distinguishes "nothing configured" from "configured but every entry
     * failed to parse" (a real Copilot-review finding: a single message here
     * originally masked misconfiguration, since [readerTrustRootCertificates]/
     * [issuerTrustRootCertificates] silently drop unparsable PEMs - see their
     * own doc comments for why a warning is logged there, not here, at the
     * point each entry actually fails to parse).
     */
    private fun evaluateMdocTrustLocally(
        x5chain: List<ByteArray>,
        rootCertificates: List<java.security.cert.X509Certificate>,
        rootCertificatesPemConfigSize: Int,
        frameworkLabel: String,
        entityLabel: String,
        registryName: String,
    ): TrustResult {
        val subjectId = sha256Hex(x5chain[0])
        if (rootCertificates.isEmpty()) {
            val reason = if (rootCertificatesPemConfigSize == 0) {
                "Local $entityLabel trust evaluation is unavailable: no $registryName root certificate configured"
            } else {
                "Local $entityLabel trust evaluation is unavailable: $rootCertificatesPemConfigSize " +
                    "$registryName root certificate(s) configured but none could be parsed - check Timber logs for the parse error"
            }
            return TrustResult(
                trusted = false,
                framework = frameworkLabel,
                reason = reason,
                identifier = subjectId,
            )
        }
        return try {
            val certFactory = java.security.cert.CertificateFactory.getInstance("X.509")
            val certPath = certFactory.generateCertPath(x5chain.map { certFactory.generateCertificate(it.inputStream()) })
            val anchors = rootCertificates.map { java.security.cert.TrustAnchor(it, null) }.toSet()
            val params = java.security.cert.PKIXParameters(anchors).apply { isRevocationEnabled = false }
            java.security.cert.CertPathValidator.getInstance("PKIX").validate(certPath, params)
            val leaf = certPath.certificates.first() as java.security.cert.X509Certificate
            TrustResult(
                trusted = true,
                framework = frameworkLabel,
                reason = "Validated locally against a configured $registryName root certificate",
                entityName = leaf.subjectX500Principal?.name,
                identifier = subjectId,
            )
        } catch (e: Exception) {
            TrustResult(
                trusted = false,
                framework = frameworkLabel,
                reason = "Local $registryName root validation failed: ${e.message}",
                identifier = subjectId,
            )
        }
    }

    /**
     * Parses [WalletConfig.issuerTrustRootCertificatesPem] into certificates,
     * logging (not silently dropping) any entry that fails to parse - same
     * convention as [readerTrustRootCertificates].
     */
    private val issuerTrustRootCertificates: List<java.security.cert.X509Certificate> by lazy {
        val certFactory = java.security.cert.CertificateFactory.getInstance("X.509")
        config.issuerTrustRootCertificatesPem.mapNotNull { pem ->
            runCatching { certFactory.generateCertificate(pem.byteInputStream()) as java.security.cert.X509Certificate }
                .onFailure { Timber.w(it, "Failed to parse a configured VICAL root certificate PEM") }
                .getOrNull()
        }
    }

    /** Bumped by [resetIssuanceGuards]; lets a completion detect that its flow was cancelled while it awaited. */
    @Volatile
    private var issuanceEpoch = 0L

    /** Test seam: replaces [mdocIssuanceTrust] so a test can hold the trust check open. */
    internal var mdocIssuanceTrustHook: (suspend (CredentialResult) -> TrustResult?)? = null

    /** Decodes an issued `mso_mdoc` credential and evaluates its issuer; null if it cannot be verified. */
    private suspend fun mdocIssuanceTrust(credential: CredentialResult): TrustResult? {
        val parsed = try {
            val bytes = java.util.Base64.getUrlDecoder().decode(credential.credential)
            org.siros.sdk.credentials.mdoc.MdocCbor.parseStoredCredential(bytes)
        } catch (e: Exception) {
            Timber.w(e, "Issued mdoc credential could not be parsed for the issuer trust check")
            return null
        }
        return verifyAndEvaluateIssuerTrust(parsed.issuerSigned.issuerAuth, parsed.docType)
    }

    /**
     * Ends an issuance whose issuer trust was not established: nothing is
     * stored, no refresh token is captured, nothing is synced, a superseded
     * renewal source is left untouched, and the issuer is told the wallet did
     * not accept the credential (OID4VCI `credential_failure`, best effort,
     * no detail beyond a fixed code).
     */
    private suspend fun refuseUntrustedIssuance(
        flowId: String,
        credentials: List<CredentialResult>,
        engineTrust: TrustResult?,
        reason: String,
    ) {
        val issuer = activeOffer?.credentialIssuerIdentifier ?: engineTrust?.identifier
        Timber.e("Refusing issuance for flow $flowId from ${issuer ?: "unknown issuer"}: $reason")
        credentials.forEach { credential ->
            credential.notificationId?.let { notificationId ->
                try {
                    credentialNotifier?.sendCredentialNotification(
                        flowId = flowId,
                        notificationId = notificationId,
                        event = CredentialNotificationEvent.FAILURE,
                        eventDescription = "issuer_not_trusted",
                    )
                } catch (e: Exception) {
                    Timber.w(e, "credential_failure notification failed (best effort)")
                }
            }
        }
        // Read before releasing the guards, then re-check: the read can suspend,
        // and a logout/cancel (or a new issuance) finishing meanwhile owns the
        // state now.
        val epoch = issuanceEpoch
        val session = sessionGeneration
        val credentialsNow = credentialStore.getAll()
        if (issuanceEpoch != epoch || sessionGeneration != session) {
            Timber.w("Flow $flowId refusal dropped: its session or issuance state changed meanwhile")
            return
        }
        resetIssuanceGuards()
        blindIssuance.drop(flowId)
        discardZkIssuancePreparation(flowId)
        val current = _state.value
        val userId = (current as? WalletState.FlowActive)?.userId
            ?: (current as? WalletState.Ready)?.userId ?: ""
        val displayName = (current as? WalletState.FlowActive)?.displayName
            ?: (current as? WalletState.Ready)?.displayName
        _state.value = WalletState.Ready(
            userId = userId,
            displayName = displayName,
            credentials = credentialsNow,
        )
        eventListener?.onIssuerNotTrusted(flowId, issuer, reason)
        eventListener?.onFlowError(flowId, ISSUER_NOT_TRUSTED_MESSAGE)
    }

    /**
     * Verifies an mdoc credential's `issuerAuth` COSE_Sign1 (ISO 18013-5
     * Annex C) against its own embedded x5chain, then hands that chain to
     * [evaluateIssuerTrust] for the actual trust decision - the issuance-
     * time counterpart to [org.siros.sdk.keystore.mdoc.MdocProximitySession]'s
     * presentation-time readerAuth check. Returns null (skip, don't block
     * storage) if `issuerAuth` has no x5chain or its signature doesn't
     * verify, mirroring that same "no badge, not untrusted" convention for
     * a check that can't even be attempted.
     *
     * @param issuerAuth the credential's `issuerAuth` COSE_Sign1 4-element array.
     * @param docType the credential's mdoc doctype, for VICAL docType enforcement.
     */
    /** The docType inside the signed MSO, via the same decoder that parses stored mdocs. */
    private fun signedMsoDocType(issuerAuth: CBORObject): String? = runCatching {
        org.siros.sdk.credentials.mdoc.MdocCbor.decodeMso(issuerAuth)["docType"]?.AsString()
    }.getOrNull()

    private suspend fun verifyAndEvaluateIssuerTrust(issuerAuth: CBORObject, docType: String): TrustResult? {
        return try {
            val chain = MdocCose.extractX5Chain(issuerAuth)
            if (chain.isEmpty()) {
                Timber.w("issuerAuth present but has no x5chain")
                return null
            }
            val issuerCert = java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(chain[0].inputStream()) as java.security.cert.X509Certificate
            val msoBytes = issuerAuth[2].GetByteString()
            if (!MdocCose.verify1(issuerAuth, msoBytes, issuerCert.publicKey)) {
                Timber.w("issuerAuth signature verification failed")
                return null
            }
            // The envelope's docType is unsigned: trust is evaluated for the
            // SIGNED type, and a wrapper that disagrees is refused.
            val signedDocType = signedMsoDocType(issuerAuth)
            if (signedDocType == null || signedDocType != docType) {
                Timber.w("mdoc envelope docType does not match the signed MSO docType")
                return null
            }
            evaluateIssuerTrust(chain, signedDocType)
        } catch (e: Exception) {
            Timber.w(e, "issuerAuth verification threw")
            null
        }
    }

    /**
     * Parses [WalletConfig.readerTrustRootCertificatesPem] into certificates,
     * logging (not silently dropping) any entry that fails to parse - a real
     * Copilot-review finding: an operator who pastes a malformed PEM would
     * otherwise get no diagnostic signal beyond "untrusted", with no way to
     * tell a genuine trust decision apart from their own misconfiguration.
     */
    private val readerTrustRootCertificates: List<java.security.cert.X509Certificate> by lazy {
        val certFactory = java.security.cert.CertificateFactory.getInstance("X.509")
        config.readerTrustRootCertificatesPem.mapNotNull { pem ->
            runCatching { certFactory.generateCertificate(pem.byteInputStream()) as java.security.cert.X509Certificate }
                .onFailure { Timber.w(it, "Failed to parse a configured RICAL root certificate PEM") }
                .getOrNull()
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /**
     * The outcome of planning a request's `zkp_req` queries: the pre-checked results, or why the whole request is refused: a stable,
     * content-free [code] (logged; never a request content) and the [refusal] text the user may be shown.
     */
    private class CircuitZkMatchPlan(val matchResults: List<CredentialMatcher.MatchResult>?, val code: String?, val refusal: String?)

    private fun zkRefused(code: String): CircuitZkMatchPlan = CircuitZkMatchPlan(null, code, when (code) {
        "disabled" -> "Zero-knowledge presentations are not enabled in this wallet"
        "no-circuit" -> "This wallet has no proof circuit this verifier accepts"
        "no-credential" -> "This wallet holds no credential for this request"
        "predicate-unsatisfied" -> "No credential satisfies this request"
        "no-verifier-id" -> "The verifier did not identify itself in a form this wallet can use"
        else -> "This request cannot be answered by this wallet"
    })

    /**
     * Shared by both engine collectors that match a request (`credential_selection` progress and `match_request`): null for a request
     * with no `zkp_req` query. A `zkp_req` request is answered whole or refused whole, never partly by its ordinary queries: it must
     * be only `zkp_req` queries, every one readable and planned, with the circuit_zk support turned on, every one answerable by a
     * credential whose predicates definitely hold (the local pre-check), and, when the plan needs a verifier id, with one the wallet
     * can resolve from the flow's trust result. Each refusal has its own stable code (`disabled`, `unreadable-query`,
     * `mixed-request`, `invalid-request`, `request-rejected`, `source-format`, `no-circuit`, `no-credential`,
     * `predicate-unsatisfied`, `no-verifier-id`). The verifier's `client_metadata` is cached for the sign step only when the request
     * is accepted, and dropped with the flow's other match state ([clearFlowMatchState]).
     */
    private suspend fun planCircuitZkMatches(
        flowId: String,
        output: CredentialMatcher.DcqlMatchOutput,
        clientMetadata: JsonObject?,
        verifierClientId: String? = null,
    ): CircuitZkMatchPlan? {
        if (!output.hasCircuitZkQuery) return null
        if (circuitZkSupport == null) return zkRefused("disabled")
        if (output.unparsedQueryCount != 0 || output.queryResults.isEmpty()) return zkRefused("unreadable-query")
        if (output.queryResults.any { !CredentialUtils.isCircuitZkFormat(it.format) }) return zkRefused("mixed-request")
        output.queryResults.firstOrNull { it.circuitZkPlan == null }?.let { return zkRefused(it.circuitZkRefusal ?: "invalid-request") }
        output.queryResults.firstOrNull { it.candidates.isEmpty() }?.let { return zkRefused(it.circuitZkRefusal ?: "no-credential") }
        val results = output.queryResults.map { r ->
            val plan = r.circuitZkPlan
            if (plan == null) r else r.copy(candidates = r.candidates.filter { circuitZkPredicatesHold(plan, it) })
        }
        if (results.any { it.candidates.isEmpty() }) return zkRefused("predicate-unsatisfied")
        // A plan that needs a verifier id (asked of its function handlers, as at the sign step) must have one the wallet can resolve
        // from what the engine's trust step reported; unknown trust (none yet) is left to the sign step.
        val trust = lastTrustResults[flowId]
        val registry = verifierIdRegistry
        if (trust != null && registry != null && verifierClientId != null) {
            val needsId = results.any { r -> r.circuitZkPlan?.functions.orEmpty().any { f -> circuitZkHandlers[f.id]?.needsVerifierId(f) == true } }
            if (needsId) {
                val request = org.siros.sdk.wallet.dcapi.DCAPIRequest(
                    clientId = verifierClientId, responseMode = "direct_post.jwt", nonce = "", dcqlQuery = null,
                    clientMetadata = clientMetadata, protocol = "openid4vp-redirect", state = null,
                )
                val early = try { registry.earlyCheck(VerifierIdContext(request, trust, "")) } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Exception) { VerifierIdRegistry.EarlyCheck.Unresolvable }
                if (early == VerifierIdRegistry.EarlyCheck.Unresolvable) return zkRefused("no-verifier-id")
            }
        }
        clientMetadata?.let { circuitZkClientMetadataByFlow[flowId] = it }
        return CircuitZkMatchPlan(results, null, null)
    }

    /**
     * Records the engine's own verifier-trust decision (`verifier_trust_evaluated` progress) as the flow's trust result: the verdict,
     * the identity it is about (the client id the sign step's audience must equal) and the PDP's `context` when the engine relays it
     * (the verifier ids a pseudonym needs; without it the verifier id stays unresolved and a request needing one is refused). The
     * context is kept VERBATIM, like the DC API path's: one contract for every trust path, the PDP's value is the verifier id.
     */
    private fun ingestServerTrustDecision(flowId: String, payload: JsonObject) {
        if (lastTrustResults.containsKey(flowId)) return
        val trusted = payload["trusted"]?.jsonPrimitive?.booleanOrNull ?: return
        val verifier = payload["verifier"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() } ?: return
        lastTrustResults[flowId] = TrustResult(
            trusted = trusted,
            framework = payload["framework"]?.jsonPrimitive?.contentOrNull,
            reason = payload["reason"]?.jsonPrimitive?.contentOrNull,
            entityName = payload["entity_name"]?.jsonPrimitive?.contentOrNull,
            identifier = verifier,
            context = payload["context"] as? JsonObject,
        )
    }

    /** Drops what a flow's match step left for its sign step; called wherever a flow ends. */
    private fun clearFlowMatchState(flowId: String) {
        pendingMatchResultsByFlow.remove(flowId)
        circuitZkClientMetadataByFlow.remove(flowId)
        synchronized(consentLock) { consentRecordsByFlow.remove(flowId) }
    }

    /**
     * Atomically: if [lifetime] (an engine/peer's own epoch, captured once when it was installed - see [consentEpoch]'s
     * doc comment) is still the CURRENT [consentEpoch], clears [flowId]'s match/consent state; otherwise does nothing.
     *
     * Used by the WMP terminal callbacks instead of a bare `if (isLive()) clearFlowMatchState(flowId)`: that shape checks
     * liveness and then clears as two SEPARATE operations, leaving a window between them for a concurrent
     * [clearPerFlowAuthorizationState] (a replacement peer's own teardown) or a concurrent [ConsentTicket.recordIfCurrent]
     * (a replacement peer's own, legitimate write) to land in between - `@Volatile` makes each individual read/write of
     * [consentEpoch] visible across threads, but does not make a CHECK-THEN-ACT sequence atomic (go-wallet-backend#502
     * follow-up, issue #345's finding #5: WMP callbacks can run on a different dispatcher/thread than the collector that
     * installed them). Checking and clearing under the same [consentLock] every other consent mutation uses closes that
     * window.
     */
    private fun clearFlowMatchStateIfLive(flowId: String, lifetime: Int) {
        synchronized(consentLock) {
            if (isDestroyed || consentEpoch != lifetime) return
            pendingMatchResultsByFlow.remove(flowId)
            circuitZkClientMetadataByFlow.remove(flowId)
            consentRecordsByFlow.remove(flowId)
        }
    }

    /**
     * Drops EVERY flow's recorded consent, not just one - called wherever this wallet instance tears down or replaces its
     * engine session OR its WMP peer (logout, a cut-off-driven re-login, `connectEngine`/`connectViaWmp` reconnecting with a
     * new session) while staying alive for reuse. Without this, a flow id from the ended session that happens to be reused
     * by a later one (the backend's flow id namespace is not guaranteed session-scoped) would find a stale [ConsentRecord]
     * still sitting in [consentRecordsByFlow] and let [ConsentGuard] pass a credential/query pair the CURRENT session's user
     * never actually consented to. The per-flow connection-generation checks elsewhere guard against a stale MESSAGE
     * arriving late on a replaced socket; they do not guard against this, since a message legitimately tagged with the NEW
     * generation is not stale by that check even if it reuses an old flow id.
     *
     * Returns the NEW epoch: a caller that needs "my own installation epoch" (`connectEngine`'s `engineEpoch`,
     * `connectViaWmp`'s equivalent) MUST use this returned value directly, never a separate read of [consentEpoch]
     * afterward - two concurrent calls to `connectEngine`/`connectViaWmp` (e.g. a racing reconnect) would otherwise let a
     * later bump land in between THIS call's own bump and a separate read, handing the earlier call's connection an
     * epoch that belongs to the LATER one instead of its own (go-wallet-backend#502 follow-up, issue #345, round 4).
     */
    private fun clearPerFlowAuthorizationState(): Int {
        synchronized(consentLock) {
            consentEpoch++
            consentRecordsByFlow.clear()
            return consentEpoch
        }
    }

    /**
     * Guards [consentEpoch] and [consentRecordsByFlow] together: every check-then-mutate sequence against them (a
     * [ConsentTicket]'s final write, a WMP terminal callback's check-and-clear, [clearPerFlowAuthorizationState]'s own
     * bump+clear) runs under this lock, so one can never observe the other mid-way through (go-wallet-backend#502
     * follow-up, issue #345's finding #5). A plain `@Volatile` read/write of [consentEpoch] alone only guarantees each
     * individual access is visible across threads - it does not make a read-then-later-write atomic, which is exactly
     * what a check-then-act sequence needs.
     */
    private val consentLock = Any()

    /**
     * The scope every collector/coroutine belonging to the CURRENT engine session or WMP peer lives in - cancelled (not
     * merely state-cleared) by `connectEngine`/`connectViaWmp` whenever that connection is replaced or torn down, so a
     * coroutine suspended mid-operation (`recordPresentation`, `credentialStore.getAll()`, the user's own consent dialog)
     * can never resume PAST that cancellation to act on stale state.
     *
     * The structural fix for the "a collector/coroutine outlives its own connection" bug family (go-wallet-backend#502
     * follow-up, issue #345, round 4): earlier rounds answered this with one more epoch/`ConsentTicket` re-check at each
     * newly-discovered call site (the listener await, `recordPresentation`'s suspension, `credentialStore.getAll()`'s
     * suspension, the legacy `flowComplete`/`flowErrors` collectors' unconditional clears, `handleCredentialSelection`'s
     * own side effects before its ticket check) - always one more site away from being provably complete. Binding the
     * coroutines themselves to their OWNING connection's lifetime removes the whole category at once: a cancelled
     * coroutine cannot resume past a suspension point at all, regardless of what code runs after it or whether anyone
     * remembered to add a check there. `ConsentTicket`/`isFlowLost` remain as defence in depth for the one thing scope
     * cancellation does NOT cover - a flow individually lost within the SAME, still-live connection (a mere socket
     * reconnect bumps `WalletEngineSession.connectionGeneration` without tearing down this scope).
     */
    private var connectionScope: CoroutineScope? = null

    /**
     * Bumped by [clearPerFlowAuthorizationState] - the one moment this wallet's engine session OR WMP peer changes identity
     * (logout, a cut-off-driven re-login, `connectEngine`/`connectViaWmp` replacing a prior connection). Also the SAME
     * counter `wmpProfile`'s `requireLive` used to track separately as `wmpLifetime` (merged here: both answered the exact
     * same question, "has this wallet's live connection moved on since I started", for the two transports).
     *
     * Exists so [ConsentTicket] can tell "my session is still the one I started with" apart from "my flow is specifically
     * dead within it" ([isFlowLost]) - go-wallet-backend#502 follow-up, issue #345's finding #4 was exactly this conflation:
     * treating "the session moved on" as if it meant "this flow died", which made a stale coroutine call [endFlowLost] on a
     * flow id a REPLACEMENT session might have already reused, tearing down that session's own state instead of just
     * abandoning its own stale one.
     *
     * A [ConsentTicket] (or `wmpProfile`'s `lifetime`) must ALWAYS be built from the value captured once when the engine
     * session/WMP peer it belongs to was installed (`connectEngine`'s `engineEpoch`, `wmpProfile`'s `lifetime`) - never
     * from a fresh read of this field at message-processing time. A fresh read is exactly as stale as the event it is
     * meant to detect: `disconnect()` closes an engine/peer's channels without discarding what is already queued, and the
     * collectors (and any coroutines they launch) that read those queued messages keep running in this wallet's own scope
     * after the disconnect - a fresh read at that point sees the NEW (post-replacement) epoch and would wrongly treat the
     * OLD, now-replaced connection's buffered work as belonging to the current one (issue #345's findings #1 and #3).
     */
    @Volatile
    private var consentEpoch: Int = 0

    /**
     * A capture of "the live session/peer this wallet had when I started" plus the flow id I concern, taken BEFORE a
     * suspending consent-writing (or consent-owning-cleanup) operation's FIRST suspension point - from the OWNING
     * engine/peer's own captured epoch (`connectEngine`'s `engineEpoch`, `wmpProfile`'s `lifetime`), never a fresh
     * [issueConsentTicket] read once that engine/peer is already installed (see [consentEpoch]'s doc comment).
     * [issueConsentTicket] itself remains for the few paths with no separate engine/peer epoch to thread through (direct
     * test invocation of a handler in isolation; production call sites of the three collectors below always build a
     * ticket from their own engine/peer's captured epoch instead).
     *
     * Re-validated via [isCurrent] immediately before the write/cleanup it guards - not merely once, after the operation's
     * first `await` - because ANY suspension along the way (the user's own consent dialog, [recordPresentation],
     * `credentialStore.getAll()`) can let a teardown or session/peer replacement happen underneath it. A single check right
     * after the first suspension point is not enough: go-wallet-backend#502 follow-up, issue #345's findings #1 and #2 were
     * both exactly this - a check taken too early relative to a LATER suspension and the write that follows it.
     *
     * Equality is on BOTH [epoch] and [flowId]: a flow id alone is not enough, because a REPLACEMENT session can
     * legitimately reuse the same flow id once the one before it ends - keying on the epoch too means a resumed STALE
     * operation can never be mistaken for a fresh one over a reused id (issue #345's finding #4).
     */
    private data class ConsentTicket(val epoch: Int, val flowId: String)

    /** Issues a [ConsentTicket] for [flowId] against the wallet's CURRENT [consentEpoch] - only for a path with no owning
     * engine/peer epoch to build it from instead (see [ConsentTicket]'s doc comment). Call before the first suspension
     * point of the operation the ticket will guard, never after. */
    private fun issueConsentTicket(flowId: String): ConsentTicket = ConsentTicket(consentEpoch, flowId)

    /** Whether [this] ticket's session/peer is still the live one - see [ConsentTicket]'s doc comment. A cheap, lock-free
     * read: used for early-exit guards mid-operation, never as the final word before a write (see [recordIfCurrent]). */
    private fun ConsentTicket.isCurrent(): Boolean = !isDestroyed && epoch == consentEpoch

    /**
     * Writes [record] for [ConsentTicket.flowId] only if the ticket is still current (see [ConsentTicket]); a stale
     * ticket's record is silently discarded - the session or peer it was issued for has already moved on, and that
     * teardown already cleared (or will clear) whatever this would otherwise have written. The check and the write happen
     * under [consentLock], atomically with each other and with every other consent mutation (go-wallet-backend#502
     * follow-up, issue #345's finding #5): an early-exit [isCurrent] check earlier in the same operation is a cheap
     * optimization, not a substitute for this one.
     */
    private fun ConsentTicket.recordIfCurrent(record: ConsentRecord) {
        synchronized(consentLock) {
            if (!isDestroyed && epoch == consentEpoch) consentRecordsByFlow[flowId] = record
        }
    }

    /**
     * Handle credential_selection step from the engine.
     *
     * The backend sends DCQL query + verifier info in a flow_progress message.
     * We match credentials locally, show a consent UI via the event listener,
     * and respond with a consent or decline action.
     */
    private fun handleCredentialSelection(
        engine: WalletEngineSession,
        flowId: String,
        payload: kotlinx.serialization.json.JsonObject?,
        // THIS engine's own installation-time epoch, from connectEngine - see engineEpoch's doc comment there (issue #345
        // finding #3): a fresh issueConsentTicket read here would let a buffered call for an already-replaced engine pass
        // as if it belonged to the current one.
        engineEpoch: Int,
        // THIS engine's own connectionScope, from connectEngine - see connectionScope's doc comment. Launching into it
        // (not the wallet-wide scope) means a replacement/teardown cancels this coroutine outright, so it can never
        // resume PAST a suspension (credentialStore.getAll(), recordPresentation, the listener await) to act on stale
        // state - structural, not just the ticket re-check below (go-wallet-backend#502 follow-up, issue #345, round 4).
        connectionScope: CoroutineScope,
    ) {
        // Issued HERE, before this coroutine's first suspension point - see ConsentTicket's doc comment on why a single
        // check right after that first await is not enough (go-wallet-backend#502 follow-up, issue #345).
        val consentTicket = ConsentTicket(engineEpoch, flowId)
        val selectionJob = connectionScope.launch {
            try {
                // `.jsonObject` throws on JsonNull rather than treating it
                // like absent - a real NIST reference-verifier request over
                // mdoc-openid4vp:// (a non-DCQL request shape) has the
                // backend relay this key as JSON `null` rather than omitting
                // it, which crashed here and got misreported to the engine
                // as "User declined the request". `as? JsonObject` treats
                // any non-object value (absent, null, or otherwise) the same
                // way the `dcqlQuery != null` fallback below already expects.
                val dcqlQuery = payload?.get("dcql_query") as? JsonObject
                // Same `as?` as the line above, for the same reason: a JSON
                // null here would throw from `.jsonObject` just as dcql_query
                // did before #150.
                val verifierInfo = payload?.get("verifier") as? JsonObject
                // The backend defaults verifier.name to the raw client_id
                // (e.g. "x509_san_dns:verifier.multipaz.org") whenever the
                // verifier hasn't declared a real client_metadata.client_name -
                // never show that prefixed form to the user. Running every
                // raw name/client_id through ClientIdScheme.parse is safe for
                // a genuine friendly name too: it only matches known scheme
                // prefixes/URLs (falling into PreRegistered otherwise, which
                // passes the string through unchanged).
                val rawVerifierName = verifierInfo?.get("name")?.jsonPrimitive?.contentOrNull
                    ?: verifierInfo?.get("client_id")?.jsonPrimitive?.contentOrNull
                val verifierName = rawVerifierName?.let { ClientIdScheme.parse(it).displayName }

                // The candidates exclude the expired (getCredentials'
                // filter): an expired credential can never satisfy the sign
                // step that follows the consent.
                val allCreds = getCredentials()
                // "mso_mdoc_zk" queries match here on purpose - see the same
                // note in the matchRequests() collector: sign_presentation's
                // ZK branch serves this transport, and reads these results
                // back from pendingMatchResultsByFlow below.
                // The verifier's client_metadata (verbatim, when the engine relays it) plans zkp_req queries.
                val clientMetadata = payload?.get("client_metadata") as? JsonObject
                val zkPlan: CircuitZkMatchPlan?
                // Carried out of the `dcqlQuery != null` branch below rather
                // than read off a locally-scoped `output`: this is the
                // redirect-flow/haip-vp:// path the comment above already
                // calls out as the one actually exercised live for
                // "credential_selection" (matchRequests() never fires here) -
                // dropping these on the floor, as this did before, meant
                // PresentationRequest.satisfiableOptions/credentialSets were
                // always empty/null for every live presentation through this
                // path, so a consent UI keyed off them (see
                // PresentationRequest.exclusiveChoiceGroups) never had
                // anything to act on no matter what it did with them.
                var credentialSets: List<CredentialMatcher.CredentialSetQuery>? = null
                var satisfiableOptions: List<CredentialMatcher.SatisfiableOption> = emptyList()
                val matchResults = if (dcqlQuery != null) {
                    val output = CredentialMatcher.matchDcql(dcqlQuery, allCreds, zkSystemIds, circuitZkSupport, clientMetadata)
                    credentialSets = output.credentialSets
                    satisfiableOptions = output.satisfiableOptions
                    zkPlan = planCircuitZkMatches(flowId, output, clientMetadata, verifierInfo?.get("client_id")?.jsonPrimitive?.contentOrNull)
                    zkPlan?.matchResults ?: output.queryResults
                } else {
                    zkPlan = null
                    listOf(CredentialMatcher.MatchResult(
                        queryId = "_default",
                        format = null,
                        candidates = allCreds,
                        requestedClaims = emptyList(),
                    ))
                }
                val candidates = matchResults.flatMap { it.candidates }.distinctBy { it.id }
                // First match wins, as in the sign handler; built once so the
                // ZK flag below and the handler agree on which query answers
                // which credential. Mirrors handleDCAPIRequest.
                val matchResultByCredentialId = buildMap {
                    for (r in matchResults) for (c in r.candidates) putIfAbsent(c.id, r)
                }
                val zkRequestedIds = matchResultByCredentialId
                    .filterValues { it.format?.equals("mso_mdoc_zk", ignoreCase = true) == true || CredentialUtils.isCircuitZkFormat(it.format) }
                    .keys
                val isZk: (StoredCredential) -> Boolean = { it.id in zkRequestedIds }
                // This (not the matchRequests() collector) is the code path
                // actually exercised by the redirect-flow/haip-vp:// protocol
                // this backend uses for the "credential_selection" progress
                // step - confirmed live: matchRequests() never fires for this
                // flow type. sign_presentation's ZK branch needs this cached
                // so it knows the originating query's format/zkSystemTypes.
                pendingMatchResultsByFlow[flowId] = matchResults
                prewarmZkMatches(matchResults)

                val listener = eventListener
                // Hoisted: the decline branch below needs to tell "holds
                // nothing of this type" apart from "holds it, but every copy
                // is spent", and the defense-in-depth check further down
                // needs the same list.
                val eligible = eligibleInstances(candidates, isZk)
                // Only where nobody is asked anything: with a listener and
                // something to show, an empty answer really is the user
                // declining, and is reported as one below.
                if (zkPlan?.refusal != null) {
                    // A zkp_req request is answered whole or not at all; the verifier gets the engine's no-match answer.
                    Timber.i("Credential selection for flow $flowId: a zkp_req request that cannot be answered; not answered (code=${zkPlan.code})")
                    engine.sendCredentialsMatched(flowId, emptyList(), org.siros.sdk.transport.engine.NoMatchCodes.REQUEST_NOT_ANSWERABLE)
                    return@launch
                }
                                if (candidates.isEmpty() || (listener == null && eligible.isEmpty())) {
                    // The honest answer, and the one that ends the flow now:
                    // a decline would tell the verifier the user refused, but
                    // the user was never asked, and saying nothing leaves the
                    // flow parked until the engine's five-minute
                    // user-interaction timeout reports a generic FLOW_TIMEOUT.
                    // The engine replies with NO_MATCHING_CREDENTIAL, naming
                    // the types the verifier asked for (#336).
                    val reason = noMatchReason(
                        dcqlQuery,
                        allCreds.size,
                        exhaustedOnly = candidates.isNotEmpty(),
                    )
                    Timber.i("Credential selection for flow $flowId matched nothing: $reason")
                    engine.sendCredentialsMatched(
                        flowId,
                        emptyList(),
                        if (candidates.isNotEmpty()) org.siros.sdk.transport.engine.NoMatchCodes.CREDENTIALS_EXHAUSTED else org.siros.sdk.transport.engine.NoMatchCodes.NO_MATCHING_CREDENTIAL,
                    )
                    return@launch
                }
                val selectedIds = if (listener != null) {
                    listener.onCredentialSelectionRequired(
                        PresentationRequest(
                            verifierName = verifierName,
                            // Read only - do NOT remove. The later
                            // sign_presentation step (handleSignRequest ->
                            // validateAudience) still needs this entry;
                            // removing it here silently defeated
                            // validateAudience's defense-in-depth check for
                            // every presentation - it always saw a null
                            // trust result and no-op'd. validateAudience
                            // itself removes the entry once it's actually
                            // consumed.
                            trustResult = lastTrustResults[flowId],
                            matchResults = matchResults,
                            candidates = candidates,
                            credentialSets = credentialSets,
                            satisfiableOptions = satisfiableOptions,
                        )
                    )
                } else {
                    eligible.map { it.id }
                }

                // Order matters: a stale ticket means THIS WHOLE SESSION has moved on, so nothing below - including
                // isFlowLost/endFlowLost, which assume flowId still belongs to a live, current session - is safe to act on
                // (a REPLACEMENT session may already have reused flowId; issue #345's finding #4 was exactly this:
                // endFlowLost tearing down a NEW flow's state because it only ever checked the flow id). A stale ticket
                // bails out touching nothing; only once it is confirmed current does the narrower, per-flow isFlowLost
                // question even make sense to ask.
                if (!consentTicket.isCurrent()) return@launch
                // The flow's engine session may be gone by the time the user answers (the socket was replaced or lost while the
                // consent screen was up): an action for it would reach a session that does not know the flow, and nothing would
                // ever answer. The listener has been told the flow was lost (endFlowLost); nothing is sent.
                if (isFlowLost(engine, flowId)) {
                    endFlowLost(flowId)
                    return@launch
                }
                if (selectedIds.isEmpty()) {
                    // A genuine decline: the user was shown credentials that
                    // could have answered this request and chose none.
                    val declinePayload = kotlinx.serialization.json.buildJsonObject {
                        put("reason", kotlinx.serialization.json.JsonPrimitive("user_declined"))
                    }
                    engine.sendFlowAction(flowId, "decline", declinePayload)
                    return@launch
                }

                // The app is trusted to only return IDs it was offered, but
                // shouldn't be the only thing enforcing consumption -
                // re-validate here too (defense in depth).
                val eligibleIds = eligible.map { it.id }.toSet()
                if (selectedIds.any { it !in eligibleIds }) {
                    throw WalletException("Selected credential has no eligible copies remaining - renew it to get more")
                }

                // Which query the selection actually answers, validated and resolved BEFORE anything is recorded as
                // presented or cached for signing - not after, as this used to (a Copilot review on #353's follow-up
                // caught both consequences): a selection a credential_sets alternative refuses (an unsatisfiable
                // combination, a credential shared by two alternatives) must never first be written to presentation
                // history (CONSUME_ALL/CONSUME_NON_ZKP would then wrongly count an unused copy as spent, with no
                // presentation actually sent), and what pendingMatchResultsByFlow is overwritten with below for the LATER
                // circuit_zk sign step must be the resolved, ACTIVE query subset - not every entry of the full,
                // unfiltered matchResults it was prefilled with above - or that sign step's own "every query needs a
                // pick" check refuses a perfectly valid choice over an alternative's deliberately-unanswered sibling
                // query.
                //
                // zkp_req: the credential for EACH query, or the request is declined (a query without a pick cannot be answered).
                val zkSelection = if (zkPlan != null) {
                    circuitZkSelectionByQuery(matchResults, selectedIds, credentialSets, satisfiableOptions) ?: run {
                        engine.sendFlowAction(flowId, "decline", kotlinx.serialization.json.buildJsonObject {
                            put("reason", kotlinx.serialization.json.JsonPrimitive("user_declined"))
                        })
                        return@launch
                    }
                } else null

                // Which query each SELECTED credential actually answers (non-ZK path only - the
                // ZK path's own per-query zkSelection above already carries this) - never
                // matchResults.firstOrNull's first-match-in-list-order view, which can attribute a
                // different alternative's claims than the one the consent screen
                // (PresentationConsentScreen.kt) actually showed for it; see
                // resolveActiveQueryPerCredential's doc comment. Validated as a whole first via
                // credentialSetChoiceIsValid: defence in depth against a selection that is not a
                // valid single credential_sets choice, including a credential that happens to
                // satisfy two different alternatives at once.
                val activeQueries = matchResults.filter { r -> r.candidates.any { it.id in selectedIds.toSet() } }
                val allQueryIds = matchResults.filter { it.candidates.isNotEmpty() }.map { it.queryId }.toSet()
                val resolvedMatchResultById = if (zkSelection == null) {
                    if (!credentialSetChoiceIsValid(credentialSets, satisfiableOptions, allQueryIds, activeQueries.map { it.queryId }.toSet())) {
                        engine.sendFlowAction(flowId, "decline", kotlinx.serialization.json.buildJsonObject {
                            put("reason", kotlinx.serialization.json.JsonPrimitive("user_declined"))
                        })
                        return@launch
                    }
                    resolveActiveQueryPerCredential(activeQueries, selectedIds) ?: run {
                        engine.sendFlowAction(flowId, "decline", kotlinx.serialization.json.buildJsonObject {
                            put("reason", kotlinx.serialization.json.JsonPrimitive("user_declined"))
                        })
                        return@launch
                    }
                } else {
                    emptyMap()
                }
                // The resolved, ACTIVE query set, whichever branch answered: exactly what overwrites
                // pendingMatchResultsByFlow below, and what recordPresentation's own requestedClaims is built from.
                val answeredQueries = zkSelection?.map { it.first }?.distinct() ?: activeQueries

                // Record presentation history (a zkp_req presentation is recorded when it is answered, from what was really used)
                if (zkPlan == null) recordPresentation(PresentationRecord(
                    id = randomUint32Id(),
                    flowId = flowId,
                    verifierName = verifierName,
                    credentialIds = selectedIds,
                    credentialNames = selectedIds.mapNotNull { id ->
                        allCreds.find { it.id == id }?.metadata?.name
                    },
                    requestedClaims = answeredQueries.flatMap { result ->
                        result.requestedClaims.mapNotNull { path -> path.lastOrNull() }
                    }.distinct(),
                    zkProof = selectedIds.any { it in zkRequestedIds },
                    timestamp = System.currentTimeMillis(),
                ))
                // Re-checked AGAIN after recordPresentation's own suspension - issue #345's finding #1 was exactly a check
                // taken before this await, not after it, with the write that follows trusting a now-stale result.
                if (!consentTicket.isCurrent()) return@launch
                // isFlowLost is ALSO re-checked here, not just the ticket: a mere socket reconnect on the SAME engine
                // (connectionGeneration bumped, no clearPerFlowAuthorizationState call, so consentEpoch is unchanged) can
                // end and clear THIS flow's state while recordPresentation was suspended (issue #345 finding #4). This
                // coroutine's own selectionJobsByFlow registration (set once for its whole lifetime, below) means
                // endFlowLost's own cancellation is ALSO a backstop here - unlike the narrower-scoped registration the
                // matchRequests() collector below uses (removed right after ITS listener await, so its OWN equivalent
                // coroutine has nothing left to cancel by the time it reaches recordPresentation) - but this check stays
                // as defence in depth rather than relying on cancellation timing alone.
                if (isFlowLost(engine, flowId)) {
                    endFlowLost(flowId)
                    return@launch
                }

                // Overwrites the full-matchResults prefill set above (before the listener was even asked, so a
                // concurrently-arriving sign_presentation's circuit_zk routing check at engine.signRequests() has
                // SOMETHING to read while consent is still pending) with the resolved, ACTIVE subset - see this
                // function's opening comment on why the sign step needs the narrowed set, not the full one.
                pendingMatchResultsByFlow[flowId] = answeredQueries
                prewarmZkMatches(answeredQueries)

                // Build consent payload with selected credentials
                // Must match backend ConsentSelection: credential_query_id, credential_id, disclosed_claims
                // Recorded in parallel (ConsentedSelection, never mutated afterward): the engine's LATER sign_presentation
                // round-trips credentials_to_include from exactly this, and a buggy or compromised engine asking to disclose
                // more than this must be refused rather than trusted - see ConsentGuard's doc comment.
                val consentedSelections = mutableListOf<ConsentedSelection>()
                val consentPayload = kotlinx.serialization.json.buildJsonObject {
                    put("selected_credentials", kotlinx.serialization.json.buildJsonArray {
                        if (zkSelection != null) {
                            // zkp_req: one selection per query, a credential reusable across queries, no disclosed claims.
                            for ((r, id) in zkSelection) {
                                consentedSelections += ConsentedSelection(r.queryId, id.toString(), emptySet())
                                add(kotlinx.serialization.json.buildJsonObject {
                                    put("credential_query_id", kotlinx.serialization.json.JsonPrimitive(r.queryId))
                                    put("credential_id", kotlinx.serialization.json.JsonPrimitive(id.toString()))
                                    put("disclosed_claims", kotlinx.serialization.json.buildJsonArray {})
                                })
                            }
                            return@buildJsonArray
                        }
                        for (id in selectedIds) {
                            allCreds.find { it.id == id } ?: continue
                            val matchResult = resolvedMatchResultById[id]
                            add(kotlinx.serialization.json.buildJsonObject {
                                matchResult?.queryId?.let {
                                    put("credential_query_id", kotlinx.serialization.json.JsonPrimitive(it))
                                }
                                // Legacy engine JSON-RPC protocol keeps credential_id as a
                                // string wire contract - stringify at this boundary rather
                                // than changing an unverified backend field type.
                                put("credential_id", kotlinx.serialization.json.JsonPrimitive(id.toString()))
                                // Include disclosed_claims from DCQL match so backend can
                                // round-trip them into sign_request's credentials_to_include.
                                // Each entry in requestedClaims is a full DCQL claim PATH
                                // (e.g. ["eu.europa.ec.eudi.pid.1", "pairwise_pseudonym"] -
                                // [namespace, elementIdentifier]) - only the last segment is
                                // the actual disclosable element id. flatten() (the old,
                                // wrong code here) merged every path segment together,
                                // including the namespace, into one flat list - harmless for
                                // the plain (non-ZK) signing path (MdocDeviceResponseBuilder's
                                // namespace filter just silently ignores an extra string that
                                // never matches a real elementIdentifier), but the native
                                // Longfellow ZK prover validates every requested claim
                                // strictly and throws ("attribute was not found in mdoc:
                                // eu.europa.ec.eudi.pid.1") - confirmed live. Mirrors
                                // handleDCAPIRequest's identical, already-correct
                                // `mapNotNull { it.lastOrNull() }`.
                                // A zkp_req query discloses no claims: report none (the engine's consent check would refuse any).
                                val requestedClaims = if (zkPlan != null) emptyList() else matchResult?.requestedClaims
                                    ?.mapNotNull { it.lastOrNull() }
                                    ?.distinct()
                                    ?: emptyList()
                                // Empty requestedClaims means the whole credential was consented (no DCQL claims array, or a
                                // non-DCQL match) - recorded as null, not an empty set: see ConsentedSelection's doc comment
                                // for why the two are not interchangeable downstream (mdoc's signer in particular).
                                consentedSelections += ConsentedSelection(matchResult?.queryId, id.toString(), requestedClaims.toSet().ifEmpty { null })
                                put("disclosed_claims", kotlinx.serialization.json.buildJsonArray {
                                    for (claim in requestedClaims) {
                                        add(kotlinx.serialization.json.JsonPrimitive(claim))
                                    }
                                })
                            })
                        }
                    })
                }
                consentTicket.recordIfCurrent(ConsentRecord(consentedSelections))
                engine.sendFlowAction(flowId, "consent", consentPayload)
            } catch (e: Throwable) {
                // Not only Exception: a native matcher/prover linkage Error would otherwise kill this coroutine with no log and no
                // answer, leaving the flow (and the app's spinner) waiting for a reply that never comes.
                if (e is VirtualMachineError || e is kotlinx.coroutines.CancellationException) throw e
                Timber.e(e, "Error handling credential selection (code=credential_selection_failed, flow $flowId)")
                // A callback that ignored the cancellation and failed later must not decline into a session that does not know the flow,
                // nor touch a flow id a REPLACEMENT session may have already reused (see the ticket check further up).
                if (!consentTicket.isCurrent()) return@launch
                if (isFlowLost(engine, flowId)) {
                    endFlowLost(flowId)
                    return@launch
                }
                val declinePayload = kotlinx.serialization.json.buildJsonObject {
                    put("reason", kotlinx.serialization.json.JsonPrimitive("error: ${e.message}"))
                }
                // Best effort: when the failure was the socket refusing a frame, the decline fails the same way, and an exception
                // escaping this launch has no handler.
                try {
                    engine.sendFlowAction(flowId, "decline", declinePayload)
                } catch (sendFailure: Exception) {
                    Timber.w("Decline for flow $flowId not sent (${sendFailure.javaClass.simpleName}: ${sendFailure.message})")
                }
            }
        }
        // Registered so a flow whose engine connection is lost can stop its pending selection (see endFlowLost).
        selectionJobsByFlow[flowId] = selectionJob
        selectionJob.invokeOnCompletion { selectionJobsByFlow.remove(flowId, selectionJob) }
    }

    /**
     * Follow up an engine `NO_MATCHING_CREDENTIAL` error (#336).
     *
     * The presentation itself is already reported to the app by the caller,
     * with the engine's message naming the credential types the verifier
     * asked for. What is left is the issuance that asked for the
     * presentation in the first place: vc's `auth_provider: openid4vp` sends
     * the wallet through a verifier as part of issuing (an EU Company
     * Certificate that requires a PID, say), and that issuance flow is parked
     * on `authorization_required` waiting for the browser to come back with a
     * code that now never will.
     *
     * Only the app's half of that can be settled here. The engine's OID4VCI
     * handler waits on `authorization_complete` alone and silently drops any
     * other action for the flow (`Session.WaitForActionWithTimeout`), so
     * there is nothing the SDK can send that would end the parked flow early
     * - it dies on its own user-interaction timeout. Telling the app at least
     * takes the user off a "finish this in your browser" screen that has
     * nothing left to finish.
     *
     * Deliberately conservative: it acts only when exactly one authorization
     * is parked, since nothing in the protocol links a presentation flow to
     * the issuance that triggered it, and guessing wrong would report a
     * failure for an issuance the user may still be completing.
     */
    /**
     * Routes the engine's `AUXILIARY_DATA_CONFLICT` flow error and an issuer's `auxiliary_data: ` refusal to the typed
     * [WalletEventListener.onAuxiliaryDataConflict] / [WalletEventListener.onAuxiliaryDataRefused]. Returns whether
     * [code] was that error, so the caller does not also report a generic one.
     * Nothing was issued, so there is nothing to roll back.
     */
    internal fun reportPseudonymCommitmentConflict(flowId: String, code: String?, message: String?): Boolean {
        AuxiliaryDataRefusedException.fromIssuerMessage(message)?.let {
            eventListener?.onAuxiliaryDataRefused(flowId, it)
            return true
        }
        if (code == AuxiliaryDataConflictException.FLOW_ERROR_CODE) {
            eventListener?.onAuxiliaryDataConflict(flowId, AuxiliaryDataConflictException(message.orEmpty()))
            return true
        }
        return false
    }

    private fun reportNoMatchingCredential(presentationFlowId: String, error: FlowError) {
        // Every read type-checked rather than coerced: this runs inside the
        // flowErrors collector, where a throw would take the collector down
        // for the rest of the session.
        val requestedTypes = (error.details?.get("requested_types") as? kotlinx.serialization.json.JsonArray)
            ?.mapNotNull { (it as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull }.orEmpty()
        Timber.i(
            "Presentation %s cannot be satisfied: requested=%s walletReason=%s",
            presentationFlowId,
            requestedTypes,
            (error.details?.get("no_match_reason") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull,
        )

        val parked = pendingAuthorizations.keys.filter { it != presentationFlowId }
        if (parked.size != 1) {
            if (parked.size > 1) {
                Timber.w("%d authorizations parked; not guessing which one this presentation belonged to", parked.size)
            }
            eventListener?.onNoMatchingCredential(
                flowId = presentationFlowId,
                requestedTypes = requestedTypes,
                reason = (error.details?.get("no_match_reason") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull,
                redirectUri = (error.details?.get("redirect_uri") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull,
            )
            return
        }
        val parentFlowId = parked.single()
        pendingAuthorizations.remove(parentFlowId)
        terminatedFlowIds.add(parentFlowId)
        Timber.i("Issuance flow $parentFlowId required this presentation; reporting it as failed too")
        eventListener?.onNoMatchingCredential(
            flowId = presentationFlowId,
            requestedTypes = requestedTypes,
            reason = (error.details?.get("no_match_reason") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull,
            redirectUri = (error.details?.get("redirect_uri") as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull,
        )
        eventListener?.onFlowError(parentFlowId, error.message)
    }

    private fun saveSession(
        session: AuthSession,
        credentialId: ByteArray,
        prfSalt: ByteArray,
        hkdfSalt: ByteArray,
        hkdfInfo: ByteArray,
    ) {
        sessionStore.appToken = session.appToken
        sessionStore.refreshToken = session.refreshToken
        sessionStore.userId = session.uuid
        sessionStore.displayName = session.displayName
        sessionStore.tenantId = config.tenantId
        sessionStore.credentialId = b64UrlEncode(credentialId)
        sessionStore.prfSalt = b64Encode(prfSalt)
        sessionStore.hkdfSalt = b64Encode(hkdfSalt)
        sessionStore.hkdfInfo = b64Encode(hkdfInfo)
    }

    /**
     * Extract available claim names from a stored credential.
     *
     * For SD-JWT credentials, parses disclosures to get claim names.
     * Falls back to credential metadata claims if available.
     */
    private fun extractAvailableClaims(cred: StoredCredential): List<String> {
        val claims = mutableSetOf<String>()

        // Extract from SD-JWT disclosures: each is base64url(["salt","claim_name","value"])
        if (cred.raw.contains("~")) {
            val parts = cred.raw.split("~")
            for (disclosure in parts.drop(1).filter { it.isNotEmpty() }) {
                try {
                    val decoded = java.util.Base64.getUrlDecoder().decode(disclosure)
                    val arr = json.parseToJsonElement(String(decoded, Charsets.UTF_8))
                    val claimName = arr.jsonArray.getOrNull(1)?.jsonPrimitive?.contentOrNull
                    if (claimName != null) {
                        claims.add(claimName)
                    }
                } catch (_: Exception) {
                    // Skip unparseable disclosures
                }
            }
        }

        // Supplement from metadata claims if available
        cred.metadata?.claims?.forEach { claimMeta ->
            val name = claimMeta.path.lastOrNull()
            if (name != null) {
                claims.add(name)
            }
        }

        return claims.toList()
    }

    companion object {
        internal const val HKDF_INFO = "eDiplomas PRF"

        /** The SDK-side time limit for the user's answer to a `circuit_zk` presentation consent. */
        private const val PRESENTATION_CONSENT_TIMEOUT_MILLIS = 120L * 1000

        /**
         * The invitation create's whole-call time limit (issue #77): the
         * `scope.launch`ed create a hung engine answer would otherwise park
         * forever — OkHttp's per-read timeout never fires on a live-dripping
         * response, and the uncancellable `execute()` held the wallet's WMP
         * surface until a hard stop. 30s: generous over a mobile round trip,
         * short enough that the Retry on the invite page is a real option.
         */
        internal const val INVITE_CREATE_TIMEOUT_MILLIS = 30_000L

        /** Thrown wherever a call needs the backend and the wallet has no session yet. */
        private const val NOT_CONNECTED = "Not connected"
        private const val ABANDONED_START_TTL_MS = 30_000L

        /** How long a challenge fetched for a freshly generated instance key is spent as is; older, the key is replaced instead. */
        private const val INSTANCE_KEY_CHALLENGE_FRESH_MS = 120_000L

        /** The engine's `flow_error` code for a flow it does not know (session replaced, flow already ended). */
        internal const val ERROR_UNKNOWN_FLOW = "UNKNOWN_FLOW"

        /** Reported through [WalletEventListener.onFlowError] when a flow's engine connection is lost: restart it. */
        internal const val FLOW_LOST_MESSAGE = "The connection to the engine was lost, so this request can no longer be completed. Please start it again."

        /**
         * How long what an abandoned issuance opened stays readable after its socket was replaced: long enough for a completion
         * that was already buffered to be processed against it, short enough not to retain a credential or seed.
         */
        internal const val BLIND_STALE_GRACE_MS = 30_000L

        /** Shown when a sign request fails without a message. */
        private const val SIGNING_FAILED_MESSAGE = "Signing failed"

        /** Thrown (with [AUX_DATA_ADVERTISEMENT_MALFORMED_CODE]) wherever a malformed auxiliary-data advertisement refuses issuance. */
        private const val AUX_DATA_ADVERTISEMENT_MALFORMED_MESSAGE =
            "The issuer's auxiliary data advertisement for this credential is malformed; issuance is refused"
        private const val AUX_DATA_ADVERTISEMENT_MALFORMED_CODE = "auxiliary_data_advertisement_malformed"

        /** Largest registry answer accepted on the `transaction_data` path. */
        private const val TRANSACTION_METADATA_MAX_BYTES = 256L * 1024

        /** Slot of [defaultTransactionLogStore] in its encrypted preferences. */
        private const val TRANSACTION_LOG_KEY = "transaction_log"

        /** Thrown wherever a signing step needs a server challenge it did not get. */
        private const val MISSING_CHALLENGE = "Missing challenge"

        /**
         * How many reloaded credentials [hydrateReloadedCredentials] fetches
         * metadata for at once. Small: the common case after the first launch
         * is answered from [displayMetadataCache] with no network at all, and
         * when the network is involved a handful of concurrent connections to
         * (usually) one or two issuers is plenty.
         */
        private const val HYDRATION_PARALLELISM = 4
        /** Builds the WMP peer for an engine URL; replaceable so a test can run the production connect path without a socket. */
        internal var createWmpPeer: (String) -> org.siros.sdk.transport.wmp.WmpPeer = { wsUrl ->
            org.siros.sdk.transport.wmp.WmpPeer(org.siros.sdk.transport.wmp.WmpSession(org.siros.sdk.transport.wmp.WmpWebSocketTransport(wsUrl)))
        }

        /**
         * Builds the WMP peer over a [org.siros.sdk.transport.Transport] - the
         * HTTP+SSE and LOCAL engine modes' entry (the same peer/session
         * stack over a different transport; replaceable for the same reason
         * [createWmpPeer] is). The session config rides along so the
         * connect path's binding decision (the mTLS binding, the bearer
         * default) reaches the session create's `auth` — see
         * [WmpSessionConfig.mtlsBinding].
         */
        internal var createWmpPeerFromTransport: (org.siros.sdk.transport.Transport, org.siros.sdk.transport.wmp.WmpSessionConfig) -> org.siros.sdk.transport.wmp.WmpPeer = { transport, config ->
            org.siros.sdk.transport.wmp.WmpPeer(org.siros.sdk.transport.wmp.WmpSession(transport, config = config))
        }

        internal var createEngineSession: (String, String) -> WalletEngineSession =
            { baseUrl, tenantId -> WalletEngineSession(baseUrl, tenantId) }

        private val b64 = Base64.getEncoder()
        private val b64Dec = Base64.getDecoder()
        private val b64Url = Base64.getUrlEncoder().withoutPadding()

        private fun b64Encode(data: ByteArray): String = b64.encodeToString(data)
        private fun b64Decode(data: String): ByteArray = b64Dec.decode(data)
        private fun b64UrlEncode(data: ByteArray): String = b64Url.encodeToString(data)
        private fun b64UrlDecode(data: String): ByteArray = Base64.getUrlDecoder().decode(data)

        /**
         * Create the appropriate [AuthProvider] based on config.
         *
         * Defaults to [CredentialManagerAuthProvider], which delegates to the
         * system Credential Manager: it handles biometric/device-credential
         * authorization itself and supports roaming authenticators (hybrid
         * phone-as-authenticator, USB/NFC/BLE security keys) — required for
         * SIROS ID's passkey-protects-private-data model. Set
         * [WalletConfig.useSystemCredentialManager] to `false` to use
         * [LocalAuthProvider] instead: a from-scratch KeyStore-backed passkey
         * manager with no roaming-authenticator support, intended only as a
         * fallback for environments without a working Credential Manager
         * provider (e.g. some emulators).
         */
        private fun createAuthProvider(activity: Activity, config: WalletConfig): AuthProvider {
            return if (config.useSystemCredentialManager) {
                Timber.i("Using system CredentialManager for passkeys")
                CredentialManagerAuthProvider(activity)
            } else {
                Timber.i("Using local KeyStore-backed passkey provider")
                LocalAuthProvider(activity, requireUserAuth = config.requireUserAuth)
            }
        }

        /**
         * Create a new [SirosWallet] instance.
         *
         * @param activity The host Activity (required for passkey UI).
         * @param config   Backend URL and tenant ID.
         */
        fun create(activity: Activity, config: WalletConfig): SirosWallet {
            return SirosWallet(activity, config)
        }
    }
}

/**
 * Pick the key a Status List Token's `kid` names, or the only usable one when
 * it named none.
 *
 * A set with several keys and no `kid` is ambiguous, and guessing there would
 * mean accepting a signature from whichever key happened to be first. A key
 * carrying private material is not something an Issuer publishes for
 * verification, so a misconfigured JWKS does not get one treated as a
 * verification key.
 *
 * Top-level rather than a member because it is pure: no wallet state is
 * involved, and it is the part worth testing directly.
 */
/**
 * Whether a third-party URL may be fetched at all.
 *
 * Everything reached this way - a Status List Token, an issuer's metadata, the
 * `jwks_uri` it points at - is used to decide whether a credential is still
 * valid and which key says so. Over plaintext, anyone on the path can answer
 * those questions instead of the issuer: serve a status list that says
 * "valid", or a JWKS holding their own key. An issuer identifier is an HTTPS
 * URL to begin with, so this rejects nothing a well-formed deployment does.
 */
/** How many redirects a third-party fetch will follow before giving up. */
private const val MAX_PUBLIC_REDIRECTS = 5

/**
 * Builds the [WscdSelectionPolicy] [SirosWallet] uses internally from
 * [config] and the two already-Context-free persistence interfaces
 * ([tofuStore]/[userOverrideStore], both backed by [sessionStore] in
 * production) - extracted to a standalone, testable function specifically
 * so a test can prove [config].wscdAssuranceScheme actually reaches the
 * real policy instance [SirosWallet] constructs, without needing a real
 * `Activity`/`Context` (see `SirosWallet.create`'s doc comment for why
 * [SirosWallet] itself can't be constructed in a plain, non-Robolectric
 * JUnit test). A real, found bug this guards against: an earlier version
 * threaded every other [WalletConfig] WSCD field through here except
 * `wscdAssuranceScheme`, which was silently never consulted by real wallet
 * issuance even though [WscdSelectionPolicy] itself fully supported it.
 */
internal fun buildWscdSelectionPolicy(
    config: WalletConfig,
    tofuStore: WscdTofuStore,
    userOverrideStore: WscdUserOverrideStore,
): WscdSelectionPolicy = WscdSelectionPolicy(
    tofuStore = tofuStore,
    defaultMapping = config.defaultWscdMapping,
    requestChoice = config.requestWscdChoice,
    userOverrideStore = userOverrideStore,
    assuranceScheme = config.wscdAssuranceScheme,
)

internal fun isPublicFetchAllowed(url: String): Boolean = runCatching {
    val uri = java.net.URI(url)
    // Userinfo means nothing for an issuer's metadata or status list, and a
    // URL carrying it is the classic way to make a host look like one it is
    // not (`https://issuer.example@evil.example/`).
    uri.scheme?.lowercase() == "https" && uri.userInfo == null && uri.host != null
}.getOrDefault(false)

internal fun selectIssuerKey(
    keys: List<com.nimbusds.jose.jwk.JWK>,
    kid: String?,
): com.nimbusds.jose.jwk.JWK? {
    val usable = keys.filter { !it.isPrivate }
    if (kid != null) return usable.firstOrNull { it.keyID == kid }
    return usable.singleOrNull()
}
