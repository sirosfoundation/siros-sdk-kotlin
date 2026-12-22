// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import org.siros.sdk.credentials.CircuitZkRequestValidator
import org.siros.sdk.wallet.dcapi.DCAPIRequestRules
import org.siros.sdk.wallet.dcapi.ExpectedOriginsMode
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import org.siros.sdk.credentials.interop.DiipProfile
import org.siros.sdk.credentials.interop.InteropProfile
import org.siros.sdk.credentials.CredentialStore
import org.siros.sdk.keystore.Iso18045AssuranceScheme
import org.siros.sdk.keystore.KeystoreManager
import org.siros.sdk.keystore.NativeAttestationProvider
import org.siros.sdk.keystore.UserAuthenticator
import org.siros.sdk.keystore.WscdAssuranceScheme
import org.siros.sdk.keystore.WscdKeyPolicy

/**
 * Configuration for [SirosWallet].
 *
 * @param backendUrl The wallet backend URL (e.g. "https://wallet.sirosid.dev").
 * @param tenantId  Tenant identifier. Defaults to "default".
 * @param redirectUri OAuth redirect URI for authorization code flows. For native
 *        apps this is typically a custom-scheme URI or an app-link URL.
 * @param useSystemCredentialManager When `true` (default), use the system Credential
 *        Manager picker for passkeys — this is required for roaming authenticator
 *        support (hybrid/phone-as-authenticator, USB/NFC/BLE security keys) and
 *        handles biometric/device-credential authorization itself. Set to `false`
 *        to use the SDK's built-in KeyStore-backed passkey manager instead (local
 *        platform authenticator only, no roaming support) — mainly useful as a
 *        fallback on emulators/environments without a working Credential Manager
 *        provider.
 * @param credentialStore Custom [CredentialStore] implementation. When `null`
 *        (default), the SDK uses an encrypted file-backed store. Pass your own
 *        implementation if you need custom storage (e.g. Room, SQLCipher).
 * @param httpClient Custom [OkHttpClient] for all HTTP/WS communication.
 *        Use this to configure timeouts, certificate pinning, proxy settings,
 *        or logging interceptors. When `null`, a default client is created.
 * @param urlRewriter Optional function to rewrite URLs before they are opened
 *        in the browser (e.g. to map Docker-internal hostnames to external addresses).
 *        Applied to authorization URLs in [WalletEventListener.onAuthorizationRequired].
 * @param nativeAttestationProvider Optional platform attestation provider (e.g.
 *        [org.siros.sdk.keystore.PlayIntegrityProvider]) used to attach real device
 *        attestation evidence to Wallet Instance Attestation requests, so the backend's
 *        Key Attestation trust gate can lift its software-key clamp for genuinely
 *        Tier-1-attested instances. `SirosWallet` has no `Context` of its own (this
 *        is a plain Kotlin class, not Android-aware), so - unlike [keystore] - this
 *        can't be lazily constructed internally from a bare config value: the host
 *        app must construct it (it has the `Context`/`Activity` a provider like
 *        `PlayIntegrityProvider` needs) and inject the ready instance here. `null`
 *        (default) omits `native_attestation` entirely, matching today's behavior.
 * @param availableKeystores Optional registry of every [KeystoreManager] the
 *        host app has ready to use, keyed by WSCD plugin ID (e.g.
 *        `"softkey"`, `"fido2"`, `"r2ps"` - see the sample app's plugin
 *        chooser). Each entry's instance must already have its own platform
 *        transport wired up (BLE/USB/etc.) - like [keystore], the SDK cannot
 *        construct these itself. When set, [SirosWallet] can pick among
 *        these (see [WscdSelectionPolicy]) to satisfy a credential type's
 *        declared key-storage assurance requirement
 *        (`Vctm.requiredKeyStorage` / `MddlSchema.requiredKeyStorage`)
 *        before generating that batch's issuance keys, instead of using
 *        [keystore] unconditionally. **Fully backward compatible**: `null`
 *        (default) or an empty map disables this selection logic entirely -
 *        [keystore] is used exactly as before, with no tier-checking or
 *        prompting.
 * @param defaultWscdMapping Optional pre-populated default plugin choice per
 *        credential type, keyed by `"issuer|credentialType"` (e.g.
 *        `"https://issuer.example.com|urn:eu.europa.ec.eudi:pid:1"` ->
 *        `"fido2"`), consulted before asking the user (see
 *        [WscdSelectionPolicy]'s resolution order) - lets an integrator that
 *        already knows the right plugin for a given (issuer, credentialType)
 *        pair skip the [requestWscdChoice] prompt entirely. Only consulted
 *        when [availableKeystores] is non-empty.
 * @param requestWscdChoice Optional suspending callback the SDK invokes when
 *        [availableKeystores] contains more than one plugin capable of a
 *        credential type's required tier and neither a persisted TOFU choice
 *        nor [defaultWscdMapping] resolves it unambiguously - mirrors
 *        `org.siros.sdk.keystore.mdoc.RequestProximityConsent`'s shape
 *        exactly. See [RequestWscdChoice]'s doc comment.
 *        service (read-only REST API for discovering/downloading ZK-proof
 *        circuit artifacts used by the Longfellow-ZKP-pseudonym feature).
 *        Tried in order, first-success-wins (see [org.siros.sdk.credentials.ZkCircuitClient]'s
 *        doc comment for why this is ordered fallback across mirrors of the
 *        SAME catalog, not merging like [registryUrl]'s TS11 registry
 *        sources). Defaults to a single entry, the pre-DNS Fly.io deployment
 *        (`https://zk-circuits.fly.dev`) - add `https://api.circuits.siros.org`
 *        (or another mirror) once available, without removing the default.
 * @param registryUrl Base URL for go-wallet-backend's credential-type
 *        registry service (TS11-backed, ingests the external canonical
 *        credential-type registry; includes `attestation_los`/
 *        `Vctm.requiredKeyStorage`/`MddlSchema.requiredKeyStorage` data) -
 *        queried as `<registryUrl>/type-metadata?vct=<vct-or-doctype>`. This
 *        is the SAME service the reference wallet-frontend implementation
 *        always calls for VCT/mdoc type metadata lookups, via its own
 *        distinct, independently-settable `VCT_REGISTRY_URL` config value -
 *        set this explicitly if your registry is deployed separately from
 *        your main wallet backend (e.g. a different host/environment). When
 *        `null` (the common case), derived automatically as
 *        `<backendUrl>/registry`, which covers the common case (registry
 *        mounted on the same host as the rest of go-wallet-backend's public
 *        API) with zero extra configuration.
 */
/**
 * Which engine the WMP protocol connects to, when
 * [WalletConfig.useWmpProtocol] is enabled.
 *
 * - [LEGACY_WS]: the Go engine's WebSocket (`engineUrl`, the historic
 *   default - `go-wallet-backend --mode=engine`).
 * - [HTTP_SSE]: the Rust engine's WMP HTTP+SSE binding
 *   ([WalletConfig.wmpSendUrl]/[WalletConfig.wmpSseUrl] -
 *   `siros-wallet-core` engine-server, the drop-in replacement).
 * - [LOCAL]: the engine in-process ([WalletConfig.wmpTransport] over the
 *   `WmpUniFFITransport` - the AAR's engine core; the app supplies the
 *   transport wired to its ports).
 */
enum class WmpEngineMode {
    /** The Go engine's WebSocket transport. */
    LEGACY_WS,
    /** The Rust engine's WMP over HTTP+SSE, remote. */
    HTTP_SSE,
    /** The Rust engine core in-process, over the AAR. */
    LOCAL,
}

/** How a WMP multi-configuration offer's acceptance maps to the configurations issued. */
enum class IssuanceSelectionPolicy {
    /** Accepting the offer issues every configuration; the consent answer cannot select a subset. */
    ISSUE_ALL,

    /** The consent surface may return any non-empty subset; selecting nothing declines the offer. */
    CHOOSE,
}

data class WalletConfig(
    val backendUrl: String,
    val tenantId: String = "default",
    val redirectUri: String = "",
    val useSystemCredentialManager: Boolean = true,
    val credentialStore: CredentialStore? = null,
    val httpClient: OkHttpClient? = null,
    val urlRewriter: ((String) -> String)? = null,
    val requireUserAuth: Boolean = true,
    /**
     * The user authenticator the wallet registers with the `android-keystore`
     * WSCD plugin ([WscdManager.registerAndroidKeystorePlugin]) when that
     * plugin's challenge-bound WIA instance-key path runs. The manager
     * provisions the WIA instance key per-use user-authenticated by design
     * (siros-wscd-manager bakes biometric/device-credential into its
     * generation and expects the host to run the ceremony inside the plugin's
     * sign callback) — without an authenticator here the key can never sign:
     * every use fails `auth required`, the WIA silently degrades to
     * unattested and the one ask with no fallback (the OID4VCI proof sign)
     * fails the flow. siros-wscd-manager stays the sole key interface; this
     * only supplies the ceremony callback its plugin contract demands.
     * [org.siros.sdk.keystore.BiometricPromptAuthenticator] is the ready-made
     * implementation. Null keeps today's degraded behavior and logs a warning
     * at registration.
     */
    val androidKeystoreAuthenticator: UserAuthenticator? = null,
    /**
     * The key policy the wallet's WIA instance-key generation supplies to the android-keystore
     * plugin (siros-wscd-manager #183: the manager never invents one — the host states it, the
     * Keystore bakes exactly it into the key and its attestation chain, and the backend's
     * instance-key gate reads it back and decides). A SETTINGS surface per the tree-root
     * AGENTS.md rule: the SDK exposes it here, the sample apps expose every knob in their
     * settings UI. The default is the strict per-use shape — the highest assurance an attested
     * hardware key offers on Android (its cost, on a flow that signs N times, is N ceremonies;
     * [org.siros.sdk.keystore.WscdKeyPolicy.deviceCredentialWindow] trades one ceremony per flow
     * for a weaker, but honestly-disclosed, policy).
     */
    val androidKeystoreWiaKeyPolicy: WscdKeyPolicy = WscdKeyPolicy.strictPerUse(),
    val keystore: KeystoreManager? = null,
    val nativeAttestationProvider: NativeAttestationProvider? = null,
    /** Engine WebSocket URL. Defaults to backendUrl with port replaced by 8082. */
    val engineUrl: String? = null,
    /**
     * Use the WMP (Wallet Messaging Protocol) JSON-RPC 2.0 transport instead
     * of the legacy engine protocol. Requires go-wallet-backend with WMP support.
     */
    val useWmpProtocol: Boolean = false,
    val availableKeystores: Map<String, KeystoreManager>? = null,
    val defaultWscdMapping: Map<String, String>? = null,
    val requestWscdChoice: RequestWscdChoice? = null,
    val registryUrl: String? = null,
    /**
     * The credential types (`vct` values) this wallet handles as blind BBS
     * credentials — empty by default, which leaves BBS entirely inactive.
     *
     * Unlike the circuit-based proof systems, BBS constrains no credential
     * type at all: anything issued this way can be proved. That makes the
     * set of types a deployment decision rather than something the SDK can
     * derive, and the wallet has to know it *before* the first credential
     * exists — the wallet must commit to messages during issuance, so a type
     * missing from this set is not a credential presented the ordinary way,
     * it is a credential that never gets issued.
     *
     * Non-empty also registers the presentation half, so a listed type is
     * both issuable and presentable.
     */
    val bbsCredentialTypes: Set<String> = emptySet(),
    /**
     * PEM-encoded RICAL (Reader Identity CA List, ISO/IEC 18013-5 second
     * edition Annex F) root certificate(s) for [SirosWallet.evaluateReaderTrust]'s
     * local fallback path - plain X.509 path validation against these
     * anchors, with none of the RICAL CBOR/COSE document parsing or
     * `trustConstraints` enforcement the remote go-trust `mdocrical`
     * registry does (see that registry for the full RICAL semantics). Empty
     * by default: until an operator configures at least one root here,
     * local reader-trust evaluation always reports untrusted rather than
     * silently no-oping.
     */
    val readerTrustRootCertificatesPem: List<String> = emptyList(),
    /**
     * Forces [SirosWallet.evaluateReaderTrust] to always use the local
     * X.509 fallback (see [readerTrustRootCertificatesPem]) instead of
     * attempting the remote AuthZEN call first.
     *
     * Superseded by [readerTrustEvaluationMode], which can also express
     * "remotely, and fail closed if go-trust is unreachable" - a choice a
     * boolean cannot make. Still honored: `true` means
     * [MdocTrustEvaluationMode.LOCAL_ONLY], but only while
     * [readerTrustEvaluationMode] is left at its default.
     */
    @Deprecated(
        "Use readerTrustEvaluationMode instead; true is equivalent to LOCAL_ONLY.",
        ReplaceWith("readerTrustEvaluationMode = MdocTrustEvaluationMode.LOCAL_ONLY"),
    )
    val preferLocalReaderTrustEvaluation: Boolean = false,
    /**
     * PEM-encoded VICAL (Verified Issuer CA List, ISO/IEC 18013-5 Annex C)
     * root certificate(s) for [SirosWallet.evaluateIssuerTrust]'s local
     * fallback path - plain X.509 path validation against these anchors,
     * with none of the VICAL CBOR/COSE document parsing or per-certificate
     * `docType` enforcement the remote go-trust `vical` registry does (see
     * that registry for the full VICAL semantics). Empty by default: until
     * an operator configures at least one root here, local issuer-trust
     * evaluation always reports untrusted rather than silently no-oping -
     * same convention as [readerTrustRootCertificatesPem].
     */
    val issuerTrustRootCertificatesPem: List<String> = emptyList(),
    /**
     * Forces [SirosWallet.evaluateIssuerTrust] to always use the local
     * X.509 fallback (see [issuerTrustRootCertificatesPem]) instead of
     * attempting the remote AuthZEN call first.
     *
     * Superseded by [issuerTrustEvaluationMode]. Same convention as
     * [preferLocalReaderTrustEvaluation].
     */
    @Deprecated(
        "Use issuerTrustEvaluationMode instead; true is equivalent to LOCAL_ONLY.",
        ReplaceWith("issuerTrustEvaluationMode = MdocTrustEvaluationMode.LOCAL_ONLY"),
    )
    val preferLocalIssuerTrustEvaluation: Boolean = false,
    /**
     * Called right before [SirosWallet] is about to invoke a WSCD signing
     * operation (`generateProof`/`generateKeyAttestation`/`generateKeypairs`)
     * on [resolveEffectiveKeystoreForIssuance]'s resolved plugin, with that
     * plugin's ID - lets a host app prefetch a PIN and/or show a "present
     * your key" guide up front, mirroring the sample app's existing
     * enroll/rotate dev-screen pattern (collect the PIN BEFORE any transport
     * work starts, since a hardware-backed key's physical presentation and
     * PIN entry both need the user's hands, and forcing a mid-ceremony PIN
     * prompt can drop a live NFC session). Found necessary via live hardware
     * testing: without this hook, real credential issuance's only PIN
     * surface was a blocking dialog popped lazily mid-CTAP2-ceremony, with
     * zero "you can present the key now" feedback for the transport-connect
     * wait that happens first - the user had no way to know when to actually
     * tap/plug in the authenticator. Always paired with [onWscdOperationEnd]
     * (success or failure). `null` (default) preserves today's lazy-PIN
     * behavior with no guide shown.
     */
    val onWscdOperationStart: (suspend (pluginId: String) -> Unit)? = null,
    /**
     * Called once the WSCD operation [onWscdOperationStart] announced has
     * concluded (success or failure) - lets a host app dismiss any "present
     * your key" guide and clear a prefetched PIN. Always called exactly
     * once for every [onWscdOperationStart] call.
     */
    val onWscdOperationEnd: (suspend () -> Unit)? = null,
    /**
     * How [SirosWallet.evaluateReaderTrust] answers a RICAL question:
     * remotely against go-trust, locally against
     * [readerTrustRootCertificatesPem], or remotely with local as a
     * fallback. Read [effectiveReaderTrustEvaluationMode] rather than this.
     *
     * `null` means "not configured", which resolves to
     * [MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK] - what every
     * previous release did - unless the deprecated
     * [preferLocalReaderTrustEvaluation] says otherwise. It is nullable
     * precisely so that "unset" and "explicitly REMOTE_WITH_LOCAL_FALLBACK"
     * are distinguishable: comparing against the default value cannot tell
     * them apart, and would silently downgrade a caller who asked for the
     * fallback mode by name while a legacy flag happened to be set.
     */
    val readerTrustEvaluationMode: MdocTrustEvaluationMode? = null,
    /**
     * How [SirosWallet.evaluateIssuerTrust] answers a VICAL question. Same
     * convention as [readerTrustEvaluationMode], and independent of it: a
     * wallet may reasonably insist on remote issuer trust at issuance time
     * while tolerating local reader trust at an offline checkpoint. Read
     * [effectiveIssuerTrustEvaluationMode] rather than this.
     */
    val issuerTrustEvaluationMode: MdocTrustEvaluationMode? = null,
    /**
     * Talk to [backendUrl] using the legacy `/user` webauthn + HMAC
     * `appToken` auth flow instead of the standalone Authorization Server's
     * session-mode passkey flow (the `/auth/passkey` endpoints with
     * `X-Token-Mode: session`). `false` (default): every wallet talks only
     * to the new AS.
     *
     * `SirosWallet` used to auto-detect this per-backend by probing the AS's
     * login-begin endpoint at connect time (a 404 meant "legacy backend").
     * That probe is gone - go-wallet-backend is retiring the legacy
     * endpoints (`as.legacy.enabled=false` answers HTTP 410
     * `legacy_tokens_disabled`), and every backend this SDK talks to already
     * runs the new AS, so auto-detection is no longer needed and the extra
     * round-trip on every connect was pure waste. Set `true` only to reach a
     * deliberately old/pinned backend still running with legacy enabled.
     */
    val useLegacyAuth: Boolean = false,
    /**
     * Initial value of [SirosWallet.transactionDataEnabled]: whether the
     * wallet handles OpenID4VP `transaction_data` requests (EC TS12 payment
     * SCA). `false` by default. This is a runtime setting, not a build flag:
     * it can be changed on the wallet at any time and applies to flows
     * started afterwards. It only takes effect once a
     * [SirosWallet.transactionConsentHandler] is registered, because the
     * wallet cannot show a transaction without one.
     */
    val transactionDataEnabled: Boolean = false,
    // The interoperability options below are appended rather than grouped
    // with the transport options above on purpose: this is a data class, so
    // a property's position is part of the binary API (componentN, copy, the
    // constructor descriptor). Inserting them mid-list silently re-numbered
    // component19 onwards and broke destructuring for existing consumers.
    // New options go at the end.
    /**
     * The interoperability profile this wallet speaks when nothing more
     * specific is known - see [InteropProfile]. Both HAIP and DIIP are
     * implemented and a wallet holds credentials from both; this decides only
     * which shape an OID4VCI proof takes when the Issuer has not been
     * classified. Presentation always follows the credential's own `cnf`, so
     * this never affects a credential the wallet already holds.
     */
    val interopProfile: InteropProfile = InteropProfile.DEFAULT,
    /**
     * Per-Issuer overrides of [interopProfile], keyed by credential issuer
     * identifier (the `credential_issuer` URL, matched by prefix so a path
     * under it counts).
     *
     * A wallet talking to both a HAIP and a DIIP Issuer needs this: OID4VCI
     * allows only one of `jwk` and `kid` in a proof header, so the choice is
     * per issuance and there is no shape both Issuers accept.
     */
    val issuerInteropProfiles: Map<String, InteropProfile> = emptyMap(),
    /**
     * The DIIP profile version this wallet targets when it speaks
     * [InteropProfile.DIIP] - see [DiipProfile].
     *
     * Defaults to the newest this SDK implements. Each version is additive
     * over the one before, so the default does not drop support for an
     * ecosystem still on an older release; pin an older one only when a
     * deployment needs the wire details of that release exactly.
     */
    val diipProfile: DiipProfile = DiipProfile.LATEST,
    /**
     * Leeway, in seconds, applied when checking a credential's validity
     * window and a Status List Token's own lifetime - so a credential is not
     * shown as expired because of a few seconds of clock skew. Matches the
     * tolerance wallet-frontend applies to signature verification.
     */
    val clockToleranceSeconds: Long = 60,
        /**
     * Origin binding is mandatory for every signed DC API request. The
     * legacy mode is retained for source compatibility and defaults to
     * [ExpectedOriginsMode.REQUIRED], but OFF/IF_PRESENT cannot disable the
     * exact `expected_origins` membership check.
     */
    val dcApiExpectedOrigins: ExpectedOriginsMode = ExpectedOriginsMode.REQUIRED,
    /**
     * Which DC API requests must be signed and name the calling origin, given
     * the request's DCQL query. The default is any query with a credential of
     * `format: "zkp_req"`.
     */
    val dcApiRequiresSignedRequest: (kotlinx.serialization.json.JsonObject?) -> Boolean =
        DCAPIRequestRules.DEFAULT_REQUIRES_SIGNED_REQUEST,
                                    /**
     * The claims the wallet never matches on, registers, presents or displays,
     * by credential type. The default protects the nym_auth `ssc` and `psc`;
     * [NonDisclosurePolicy.NONE] turns it off. A type without an entry is
     * unaffected. Installed process-wide when the wallet is built.
     */
    val nonDisclosurePolicy: org.siros.sdk.credentials.NonDisclosurePolicy = org.siros.sdk.credentials.NonDisclosurePolicy.DEFAULT,
        /**
     * How long a successful remote trust decision (`POST /v1/evaluate`, allow
     * or deny) is reused for the identical request: same action, subject,
     * certificate chain / key material and context. Errors, timeouts and
     * unreachable-backend outcomes are never cached, and an expired entry is
     * never used, not even while the backend is unreachable. In memory only,
     * cleared on logout and when the backend connection changes.
     *
     * Trade-off: a trust revocation can take up to this long to take effect
     * for requests already answered within the window. [java.time.Duration.ZERO]
     * disables the cache. Default 5 minutes.
     */
    val trustDecisionCacheTtl: java.time.Duration = java.time.Duration.ofMinutes(5),
    /**
     * Optional claimed plugin type PER KEYSTORE: the id of a keystore as registered in [availableKeystores] to the name of its
     * plugin type (for example `"softkey" to "soft"`, `"fido2" to "fido2"`). When a key attestation is requested, `security_properties.plugin`
     * is sent ONLY for the keystore that generated (and will hold) those keys, i.e. the keystore the issuance resolved; a keystore with no
     * entry sends nothing, and never another keystore's claim. A keystore that is not registered in [availableKeystores] (the wallet's
     * plain default one) cannot be named here and sends no claim.
     *
     * It is a CLAIM: the wallet provider backend records it as unverified evidence and alone decides what assurance, if any, it earns; the
     * wallet never overrides or asserts a tier because of it. Every key must be a registered keystore id and every value 1-64 characters of
     * `[a-z0-9_-]`; anything else is refused when the configuration is built. Empty (the default) sends nothing.
     */
    val wscdPluginClaims: Map<String, String> = emptyMap(),
        /**
     * The credential catalog (TS11 registry) as the BASELINE for the key-storage tier a credential type requires at issuance. With
     * one set, the tier is the catalog's for the type, raised (never lowered) by the issuer's own `attestation_los`, and issuance is
     * refused when the tier cannot be determined (type not listed, catalog unavailable, unknown tier): there is no fallback to a weaker
     * keystore, and no onboarded plugin that meets the tier is the same refusal as before ([NoOnboardedWscdException],
     * [NoEligibleWscdPluginException]). A user override can only choose among plugins that meet the resulting tier. Null (the default)
     * keeps the previous behaviour: only the issuer's own metadata gives a tier. Needs [availableKeystores]: the tier is met by one of
     * the registered keystores or not at all.
     */
    val credentialTierCatalog: org.siros.sdk.credentials.CredentialTierCatalog? = null,
    /**
     * The assurance-label vocabulary [SirosWallet]'s internal
     * [WscdSelectionPolicy] (and [resolveEffectiveKeystoreForIssuance]'s/
     * [catalogBaselineTier]'s own eligibility checks) compare a plugin's
     * nominal tier against a credential type's declared requirement with -
     * [Iso18045AssuranceScheme.DEFAULT] unless overridden here. A deployment
     * whose audit should map a plugin id (or a WSCD certification-level/
     * key-storage fact) to a different ISO-18045 tier - or that speaks an
     * entirely different assurance vocabulary - constructs its own
     * [WscdAssuranceScheme] (an [Iso18045AssuranceScheme] with different
     * mapping tables, or a wholly different implementation) and passes it
     * here. See [WscdAssuranceScheme]'s doc comment for why this is a
     * deployment decision the SDK (never `siros-wscd-manager`) owns.
     *
     * Deliberately not grouped next to the other WSCD-related fields above:
     * [WalletConfig] is a public `data class` whose `component*`/`copy`/constructor
     * signatures are generated in declaration order. New fields are appended
     * rather than inserted, so existing field numbers and binary call sites are
     * preserved - the exact class of bug a Copilot review caught on
     * [WscdSelectionPolicy]'s constructor during this same change. Hidden compatibility overloads below
     * retain the previous constructor and `copy` JVM descriptors as well.
     */
    val wscdAssuranceScheme: WscdAssuranceScheme = Iso18045AssuranceScheme.DEFAULT,
        /**
     * Which engine [useWmpProtocol] connects to. Default (0.26.4, the
     * owner's call): [WmpEngineMode.HTTP_SSE], the REMOTE RUST ENGINE —
     * the WMP HTTP+SSE binding over the engine-server, the same engine
     * the deployment class runs. The empty send/SSE endpoint fields
     * DERIVE from the engine base ladder (the [engineUrl] override >
     * the backend's well-known discovery > the backend itself), so the
     * default connects with zero endpoint configuration.
     * [WmpEngineMode.LEGACY_WS] keeps the historic Go-WebSocket path,
     * still selectable; callers that pinned it explicitly are
     * unchanged.
     *
     * Appended last (after [circuitZkProfiles]), like every later-added
     * member: a data class's property order is its binary API, and the
     * pre-[circuitZkProfiles] constructor pins the first fifty.
     */
    val wmpEngineMode: WmpEngineMode = WmpEngineMode.HTTP_SSE,
    /**
     * The WMP send endpoint ([WmpEngineMode.HTTP_SSE]):
     * `http://<engine>:8780/wmp` (POST /wmp - the request/response
     * binding; the reply rides the SSE stream).
     */
    val wmpSendUrl: String? = null,
    /**
     * The WMP SSE endpoint ([WmpEngineMode.HTTP_SSE]):
     * `http://<engine>:8780/wmp/events` (the engine's messages: flow
     * progress, sub-flow asks, completions - with `Last-Event-ID` replay).
     */
    val wmpSseUrl: String? = null,
    /**
     * The transport factory for [WmpEngineMode.LOCAL]: the app constructs
     * `WmpUniFFITransport` over its own ports - the engine's outgoing fetches
     * (`OkHttp`/`URLSession`-shaped `HttpClient`) and its trust stack (`Pdp`,
     * or null to fail closed) - wrapping the SDK's ask handler in
     * `UniFfiEngineAskHost` so the engine's asks (the signs, the consent, the
     * match, the tx code, the authorization hand-over) reach the WALLET's
     * handlers, exactly as they do on the remote engine:
     *
     * ```kotlin
     * wmpTransport = { asks ->
     *     WmpUniFFITransport(http = appHttpClient(), host = UniFfiEngineAskHost(asks), pdp = null)
     * }
     * ```
     *
     * The AAR's engine core runs in-process. Null refuses the local mode with
     * a clear error (an app that has not wired the engine's ports).
     */
    val wmpTransport: (suspend (org.siros.sdk.transport.wmp.WmpEngineAskHandler) -> org.siros.sdk.transport.Transport)? = null,
    /**
     * Whether the remote engine runs tenant-bound
     * (`ENGINE_PRINCIPAL_MODE=tenant`, engine-parity.md §8): the bearer
     * the HTTP_SSE transport mints is then the AS's pseudonymous engine
     * kind — the wallet's traffic attributes to the tenant, never to a
     * person. Default false: the backend token (the user's own
     * subject), the historic shape — matching a user-mode engine.
     *
     * The flag must match the deployment: a tenant-mode engine with
     * user tokens keeps its sessions but loses the privacy point; a
     * user-mode engine with pseudonym tokens strands every session at
     * the token's mint (the subject rotates per mint, and the user-mode
     * owner key names it).
     */
    val wmpTenantTokens: Boolean = false,
    /**
     * The PRIORITIZED engine providers (first to try first): each is
     * connected in order with [engineConnectRetries] attempts before
     * failing over to the next; the first that connects carries the
     * session. Empty (the default) keeps the single-mode shape -
     * [wmpEngineMode] (and its endpoint fields) selects the one engine,
     * failover none.
     *
     * Failover is a CONNECT-time behavior only: a connected session is
     * pinned to its provider for its life - never mid-flow.
     */
    val engineProviders: List<WmpEngineProvider> = emptyList(),
    /**
     * Connect attempts per engine provider before failing over to the
     * next ([engineProviders] in priority order). Default 2: one retry
     * rides out a blip; a dead provider costs one extra attempt, not a
     * hang.
     */
    val engineConnectRetries: Int = 2,
    /**
     * Issue #77: the wallet's group message store (the inbox + the outbox
     * + the poll cursors) — CLIENT-SIDE ONLY (never the backend: the relay
     * is the Delivery Service). The app constructs its own persistence
     * (its files, its database) against [WmpMessageStore]; `null` (the
     * default) runs the in-memory store, gone with the process.
     *
     * Appended after the earlier fields: the source-compat pins
     * (WalletConfigCompatibilityTest) keep the pre-field constructors'
     * prefixes stable — a new field goes after every existing one.
     */
    val wmpMessageStore: WmpMessageStore? = null,
    /**
     * WMP-only multi-credential issuance policy (#402). [IssuanceSelectionPolicy.ISSUE_ALL] is the
     * protocol default: accepting an offer issues all of its configurations. [IssuanceSelectionPolicy.CHOOSE]
     * lets the offer-consent answer carry a non-empty subset on flow-start. The legacy WebSocket
     * protocol keeps its existing mid-flow pick-one selection ask and ignores this setting.
     */
    val issuanceSelectionPolicy: IssuanceSelectionPolicy = IssuanceSelectionPolicy.ISSUE_ALL,
) {
    init {
        wscdPluginClaims.forEach { (keystoreId, claim) ->
            require(availableKeystores?.containsKey(keystoreId) == true) { "wscdPluginClaims names a keystore that is not registered in availableKeystores" }
            require(Regex("[a-z0-9_-]{1,64}").matches(claim)) { "a wscdPluginClaims value must be 1-64 characters of [a-z0-9_-]" }
        }
        require(credentialTierCatalog == null || !availableKeystores.isNullOrEmpty()) {
            "credentialTierCatalog needs availableKeystores: the tier is met by one of the registered keystores"
        }
    }

    /** The effective reader-trust evaluation mode (see [effectiveReaderTrustEvaluationMode]). */
    @Suppress("DEPRECATION")
    val effectiveReaderTrustEvaluationMode: MdocTrustEvaluationMode
        get() = readerTrustEvaluationMode ?: if (preferLocalReaderTrustEvaluation) {
            MdocTrustEvaluationMode.LOCAL_ONLY
        } else {
            MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK
        }

    /** See [effectiveReaderTrustEvaluationMode]. */
    @Suppress("DEPRECATION")
    val effectiveIssuerTrustEvaluationMode: MdocTrustEvaluationMode
        get() = issuerTrustEvaluationMode ?: if (preferLocalIssuerTrustEvaluation) {
            MdocTrustEvaluationMode.LOCAL_ONLY
        } else {
            MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK
        }

    companion object {
        private val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }

        /**
         * Discover the engine base URL from the backend's
         * `/.well-known/wallet-configuration` endpoint.
         *
         * Returns `null` if discovery fails — the caller should fall back
         * to [backendUrl] (single-port deployment).
         */
        suspend fun discoverEngineUrl(backendUrl: String): String? {
            val url = backendUrl.trimEnd('/') + "/.well-known/wallet-configuration"
            return try {
                val client = okhttp3.OkHttpClient.Builder()
                    .connectTimeout(5, java.util.concurrent.TimeUnit.SECONDS)
                    .readTimeout(5, java.util.concurrent.TimeUnit.SECONDS)
                    .build()
                val request = okhttp3.Request.Builder().url(url).build()
                val response = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    client.newCall(request).execute()
                }
                response.use { resp ->
                    if (!resp.isSuccessful) return@use null
                    val body = resp.body?.string() ?: return@use null
                    val parsed = json.parseToJsonElement(body).jsonObject
                    val engineUrl = parsed["engine_url"]?.jsonPrimitive?.contentOrNull
                    if (engineUrl.isNullOrBlank()) null else engineUrl
                }
            } catch (_: Exception) {
                null
            }
        }
    }
}

/** See [SirosWallet.capabilities]. */
data class WalletCapabilities(
    val nativeAttestation: Boolean,
    val wscd: Boolean,
)
