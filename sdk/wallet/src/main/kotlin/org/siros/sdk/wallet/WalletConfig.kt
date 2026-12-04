// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import org.siros.sdk.credentials.CircuitZkCircuitSource
import org.siros.sdk.credentials.CircuitZkPlanner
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
import org.siros.sdk.credentials.ZkCircuitClient
import org.siros.sdk.keystore.Iso18045AssuranceScheme
import org.siros.sdk.keystore.KeystoreManager
import org.siros.sdk.keystore.NativeAttestationProvider
import org.siros.sdk.keystore.WscdAssuranceScheme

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
 * @param zkCircuitUrls Mirror base URLs for the go-zk-circuits catalog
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

data class WalletConfig(
    val backendUrl: String,
    val tenantId: String = "default",
    val redirectUri: String = "",
    val useSystemCredentialManager: Boolean = true,
    val credentialStore: CredentialStore? = null,
    val httpClient: OkHttpClient? = null,
    val urlRewriter: ((String) -> String)? = null,
    val requireUserAuth: Boolean = true,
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
    val zkCircuitUrls: List<String> = listOf(ZkCircuitClient.DEFAULT_ZK_CIRCUIT_URL),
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
     * Collects structured `prep_prove`/`prove` timing data for every VEGA ZK
     * proof this wallet generates, as one JSON-Lines record per call,
     * appended to a file under the app's external-files directory
     * (`<applicationId>/vega_profiling.jsonl`) - retrievable with
     * `adb pull /sdcard/Android/data/<applicationId>/files/vega_profiling.jsonl`
     * on a debuggable build, no root needed. `false` by default: this is a
     * diagnostic for investigating VEGA's own performance (see
     * [org.siros.sdk.keystore.VegaProofSystem]'s `profilingSink` parameter),
     * not something a production deployment needs on by default - the
     * [org.siros.sdk.keystore.VegaProfilingEntry] data is harmless (timing
     * numbers and device model/ABI, no credential content) but there is no
     * reason to write it to disk unasked. Applied once, at [SirosWallet]
     * construction - unlike [transactionDataEnabled], there is no runtime
     * toggle; flip this and rebuild the wallet to change it.
     */
    val vegaProfilingEnabled: Boolean = false,
    /**
     * How strictly a signed DC API request's `expected_origins` is enforced
     * for the formats other than `circuit_zk`: [ExpectedOriginsMode.OFF]
     * (default, ignore it, as always), `IF_PRESENT` or `REQUIRED`.
     * `circuit_zk` always requires a signed request whose `expected_origins`
     * lists the calling origin, whatever this says.
     */
    val dcApiExpectedOrigins: ExpectedOriginsMode = ExpectedOriginsMode.OFF,
    /**
     * Which DC API requests must be signed and name the calling origin, given
     * the request's DCQL query. The default is any query with a credential of
     * `format: "zkp_req"`.
     */
    val dcApiRequiresSignedRequest: (kotlinx.serialization.json.JsonObject?) -> Boolean =
        DCAPIRequestRules.DEFAULT_REQUIRES_SIGNED_REQUEST,
    /**
     * Turns on `circuit_zk` matching. `false` (default): a `circuit_zk` query
     * matches nothing, exactly as before. With `true` it is matched through
     * [circuitZkPlanner], [circuitZkValidator] and [circuitZkCircuits]; without
     * a circuit source it still matches nothing (fail closed).
     * `handleDCAPIRequest` presents a matched `circuit_zk` request with [circuitZkProver],
     * by default the catalog prover, which answers access-denied until a native prover is supplied.
     * A circuit that declares `capabilities` or a `credential_type` is selected
     * only when the shared matcher serves it (never assumed unrestricted).
     */
    val circuitZk: Boolean = false,
    /**
     * Turns a `circuit_zk` credential query into a plan; see [circuitZk]. `null`
     * (default) means the shared matcher's planner,
     * [org.siros.sdk.credentials.SharedCircuitZkPlanner].
     */
    val circuitZkPlanner: CircuitZkPlanner? = null,
    /**
     * The wallet's satisfiability rules for a plan. `null` (default) means the
     * rulebook rules ([org.siros.sdk.credentials.RulebookCircuitZkValidator]),
     * accepting any `verifier_id_type` the request names (the wallet picks the
     * type itself, see [circuitZkVerifierIdTypes]).
     */
    val circuitZkValidator: CircuitZkRequestValidator? = null,
    /**
     * The prover behind `circuit_zk` presentations. `null` (default) means the real one,
     * [org.siros.sdk.keystore.CatalogCircuitZkProver] over the wallet's circuit catalog client and
     * [circuitZkNativeProver]; it refuses every request while that is absent. Only a host that opts in
     * explicitly (see [WalletPolicyOptions.fakeProver]) gets a prover that makes no real proof.
     */
    val circuitZkProver: org.siros.sdk.keystore.CircuitZkProver? = null,
    /**
     * The native half of the default `circuit_zk` prover: builds the `nymauth-*` circuit witnesses and
     * runs the proof system (see [org.siros.sdk.keystore.NymAuthNativeProver]). Ignored when
     * [circuitZkProver] is set. `null` (default): the UniFFI bindings of `zk-cred-vega` and
     * `nymauth-native` (Longfellow on Google's longfellow-zk) ([org.siros.sdk.keystore.UniffiNymAuthNativeProver]);
     * ISRG's `zk-cred-longfellow` is `UniffiNymAuthNativeProver.withBindings(ZkCredLongfellowNymAuthBinding)`. A build
     * whose native libraries lack the nymauth entry points refuses every nymauth request instead of crashing. To swap
     * the implementation of one system and keep the others, pass `UniffiNymAuthNativeProver.withBindings(yourBinding)`
     * ([org.siros.sdk.keystore.NymAuthBinding]). This configures only the nym_auth profile; other
     * credential/circuit profiles are supplied through [circuitZkProfiles].
     */
    val circuitZkNativeProver: org.siros.sdk.keystore.NymAuthNativeProver? = null,
    /**
     * The wallet's ORDERED supported `verifier_id_type`s (default
     * `["semantic", "x509_san_dns"]`, see [VerifierIdTypeOrder]). The type is agreed in the
     * trust framework, so for a pseudonym the wallet walks this list in order and uses the first
     * type for which an identifier is available; the `verifier_id_type` a request names is
     * IGNORED for selection (and a request naming another type is not refused for that).
     * Entries must be non-blank, trimmed, comma-free and unique (checked at construction).
     * An EMPTY list means no type is supported: a request needing a pseudonym is refused.
     *
     * The strings must equal what the policy decision point returns in `context.verifier_ids`. The policy decision point
     * ([AuthZENSource]) yields a verifier id only for `semantic` (the value, which carries `semantic_id:`) and `x509_san_dns`
     * (`x509_san_dns:` + the bare SAN it returns): the rulebook v0.4 forms. Any other type is never taken from it.
     */
    val circuitZkVerifierIdTypes: List<String> = VerifierIdTypeOrder.DEFAULT,
    /**
     * Additional (optional) sources of `verifier_id`, for hosts that want their own. The
     * policy decision point ([AuthZENSource]) is the default source for every supported type and
     * is always tried first; these are tried after it, for the types they produce. Empty by default.
     */
    val circuitZkVerifierIdSources: List<VerifierIdSource> = emptyList(),
    /**
     * The predicate functions the wallet can describe to the user, pre-check locally and merge-check across
     * queries (see [org.siros.sdk.credentials.PredicateFunctions]). The set of `circuit_zk` functions is
     * open-ended: a function that is not declared here (and is not a pseudonym or the legacy disclosure) is
     * refused before consent, because the wallet cannot say what it discloses. Declaring one here is not
     * enough to answer it: its validator rules and its prover must exist too. Default: `age_check`.
     */
    val circuitZkPredicateFunctions: org.siros.sdk.credentials.PredicateFunctions = org.siros.sdk.credentials.PredicateFunctions.DEFAULT,
    /**
     * The claims the wallet never matches on, registers, presents or displays,
     * by credential type. The default protects the nym_auth `ssc` and `psc`;
     * [NonDisclosurePolicy.NONE] turns it off. A type without an entry is
     * unaffected. Installed process-wide when the wallet is built.
     */
    val nonDisclosurePolicy: org.siros.sdk.credentials.NonDisclosurePolicy = org.siros.sdk.credentials.NonDisclosurePolicy.DEFAULT,
    /** The circuits the wallet can prove with, from the circuit catalog. */
    val circuitZkCircuits: CircuitZkCircuitSource? = null,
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
     * Which zero-knowledge proof system answers a `circuit_zk` request that OFFERS several (the verifier's `system_id_values` and
     * `proof_system_values`): an ordered ALLOW-list of circuit ids / aliases (`urn:circuits:vega:nym_auth:v1`,
     * `urn:circuits:longfellow:nym_auth:v1`) or proof systems (`vega-v1`, `longfellow-libzk-v1`). Empty (the default) is no preference:
     * the first offered circuit in catalog order, as before. A non-empty list narrows the choice to the systems it names, tried in its
     * order: a system that is not listed is never chosen, and when the verifier offered none of the listed ones the request is
     * refused like any request nothing offered can answer. It never reaches outside what the verifier offered. Blank, untrimmed or
     * repeated entries are refused when the configuration is built. Unknown profile/proof-system ids are allowed here and select
     * nothing unless the verifier offers them, the catalog publishes them and a registered profile admits them.
     */
    val zkProofSystemPreference: List<String> = emptyList(),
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
     * Additional credential/circuit profiles for the standard catalog prover and presenter. The
     * built-in nym_auth and legacy mdoc Longfellow/Vega profiles stay registered; these adapters
     * and their function handlers are appended. Duplicate catalog `(system, systemVersion)` keys or
     * function ids are rejected at construction. This is the generic circuit-ZK extension point;
     * [circuitZkNativeProver] configures only the built-in nym_auth adapter's native implementation.
     * Appended last to preserve the constructor-field order of this public data class.
     */
    val circuitZkProfiles: List<org.siros.sdk.keystore.CircuitZkProfile> = emptyList(),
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
     * LAST in the constructor on purpose: the source-compat pins
     * (WalletConfigCompatibilityTest) keep the pre-field constructors'
     * prefixes stable — a new field goes after every existing one.
     */
    val wmpMessageStore: WmpMessageStore? = null,
) {
    init {
        org.siros.sdk.keystore.CircuitZkProfile.validateAdditional(circuitZkProfiles, circuitZkPredicateFunctions)
        wscdPluginClaims.forEach { (keystoreId, claim) ->
            require(availableKeystores?.containsKey(keystoreId) == true) { "wscdPluginClaims names a keystore that is not registered in availableKeystores" }
            require(Regex("[a-z0-9_-]{1,64}").matches(claim)) { "a wscdPluginClaims value must be 1-64 characters of [a-z0-9_-]" }
        }
        VerifierIdTypeOrder.require(circuitZkVerifierIdTypes)
        org.siros.sdk.credentials.ZkProofSystemPreference.require(zkProofSystemPreference)
        require(credentialTierCatalog == null || !availableKeystores.isNullOrEmpty()) {
            "credentialTierCatalog needs availableKeystores: the tier is met by one of the registered keystores"
        }
    }

    /**
     * The pre-[circuitZkProfiles] constructor, retained only for already-compiled callers. Hiding it
     * from Kotlin overload resolution keeps the new primary constructor unambiguous while preserving
     * both the old ordinary and default-mask JVM descriptors.
     */
    @Deprecated("Binary compatibility with the pre-circuitZkProfiles constructor", level = DeprecationLevel.HIDDEN)
    constructor(
        backendUrl: String,
        tenantId: String = "default",
        redirectUri: String = "",
        useSystemCredentialManager: Boolean = true,
        credentialStore: CredentialStore? = null,
        httpClient: OkHttpClient? = null,
        urlRewriter: ((String) -> String)? = null,
        requireUserAuth: Boolean = true,
        keystore: KeystoreManager? = null,
        nativeAttestationProvider: NativeAttestationProvider? = null,
        engineUrl: String? = null,
        useWmpProtocol: Boolean = false,
        availableKeystores: Map<String, KeystoreManager>? = null,
        defaultWscdMapping: Map<String, String>? = null,
        requestWscdChoice: RequestWscdChoice? = null,
        registryUrl: String? = null,
        zkCircuitUrls: List<String> = listOf(ZkCircuitClient.DEFAULT_ZK_CIRCUIT_URL),
        bbsCredentialTypes: Set<String> = emptySet(),
        readerTrustRootCertificatesPem: List<String> = emptyList(),
        preferLocalReaderTrustEvaluation: Boolean = false,
        issuerTrustRootCertificatesPem: List<String> = emptyList(),
        preferLocalIssuerTrustEvaluation: Boolean = false,
        onWscdOperationStart: (suspend (pluginId: String) -> Unit)? = null,
        onWscdOperationEnd: (suspend () -> Unit)? = null,
        readerTrustEvaluationMode: MdocTrustEvaluationMode? = null,
        issuerTrustEvaluationMode: MdocTrustEvaluationMode? = null,
        useLegacyAuth: Boolean = false,
        transactionDataEnabled: Boolean = false,
        interopProfile: InteropProfile = InteropProfile.DEFAULT,
        issuerInteropProfiles: Map<String, InteropProfile> = emptyMap(),
        diipProfile: DiipProfile = DiipProfile.LATEST,
        clockToleranceSeconds: Long = 60,
        vegaProfilingEnabled: Boolean = false,
        dcApiExpectedOrigins: ExpectedOriginsMode = ExpectedOriginsMode.OFF,
        dcApiRequiresSignedRequest: (kotlinx.serialization.json.JsonObject?) -> Boolean =
            DCAPIRequestRules.DEFAULT_REQUIRES_SIGNED_REQUEST,
        circuitZk: Boolean = false,
        circuitZkPlanner: CircuitZkPlanner? = null,
        circuitZkValidator: CircuitZkRequestValidator? = null,
        circuitZkProver: org.siros.sdk.keystore.CircuitZkProver? = null,
        circuitZkNativeProver: org.siros.sdk.keystore.NymAuthNativeProver? = null,
        circuitZkVerifierIdTypes: List<String> = VerifierIdTypeOrder.DEFAULT,
        circuitZkVerifierIdSources: List<VerifierIdSource> = emptyList(),
        circuitZkPredicateFunctions: org.siros.sdk.credentials.PredicateFunctions = org.siros.sdk.credentials.PredicateFunctions.DEFAULT,
        nonDisclosurePolicy: org.siros.sdk.credentials.NonDisclosurePolicy = org.siros.sdk.credentials.NonDisclosurePolicy.DEFAULT,
        circuitZkCircuits: CircuitZkCircuitSource? = null,
        trustDecisionCacheTtl: java.time.Duration = java.time.Duration.ofMinutes(5),
        wscdPluginClaims: Map<String, String> = emptyMap(),
        zkProofSystemPreference: List<String> = emptyList(),
        credentialTierCatalog: org.siros.sdk.credentials.CredentialTierCatalog? = null,
        wscdAssuranceScheme: WscdAssuranceScheme = Iso18045AssuranceScheme.DEFAULT,
    ) : this(
        backendUrl = backendUrl,
        tenantId = tenantId,
        redirectUri = redirectUri,
        useSystemCredentialManager = useSystemCredentialManager,
        credentialStore = credentialStore,
        httpClient = httpClient,
        urlRewriter = urlRewriter,
        requireUserAuth = requireUserAuth,
        keystore = keystore,
        nativeAttestationProvider = nativeAttestationProvider,
        engineUrl = engineUrl,
        useWmpProtocol = useWmpProtocol,
        // The engine-mode members are deliberately absent: this is the
        // pre-profile constructor, whose 50-parameter JVM descriptor is
        // pinned (WalletConfigCompatibilityTest) - a pre-profile caller
        // takes the mode defaults (HTTP_SSE, the remote Rust engine
        // since 0.26.4); the current constructor is where the mode is
        // chosen.
        availableKeystores = availableKeystores,
        defaultWscdMapping = defaultWscdMapping,
        requestWscdChoice = requestWscdChoice,
        registryUrl = registryUrl,
        zkCircuitUrls = zkCircuitUrls,
        bbsCredentialTypes = bbsCredentialTypes,
        readerTrustRootCertificatesPem = readerTrustRootCertificatesPem,
        preferLocalReaderTrustEvaluation = preferLocalReaderTrustEvaluation,
        issuerTrustRootCertificatesPem = issuerTrustRootCertificatesPem,
        preferLocalIssuerTrustEvaluation = preferLocalIssuerTrustEvaluation,
        onWscdOperationStart = onWscdOperationStart,
        onWscdOperationEnd = onWscdOperationEnd,
        readerTrustEvaluationMode = readerTrustEvaluationMode,
        issuerTrustEvaluationMode = issuerTrustEvaluationMode,
        useLegacyAuth = useLegacyAuth,
        transactionDataEnabled = transactionDataEnabled,
        interopProfile = interopProfile,
        issuerInteropProfiles = issuerInteropProfiles,
        diipProfile = diipProfile,
        clockToleranceSeconds = clockToleranceSeconds,
        vegaProfilingEnabled = vegaProfilingEnabled,
        dcApiExpectedOrigins = dcApiExpectedOrigins,
        dcApiRequiresSignedRequest = dcApiRequiresSignedRequest,
        circuitZk = circuitZk,
        circuitZkPlanner = circuitZkPlanner,
        circuitZkValidator = circuitZkValidator,
        circuitZkProver = circuitZkProver,
        circuitZkNativeProver = circuitZkNativeProver,
        circuitZkVerifierIdTypes = circuitZkVerifierIdTypes,
        circuitZkVerifierIdSources = circuitZkVerifierIdSources,
        circuitZkPredicateFunctions = circuitZkPredicateFunctions,
        nonDisclosurePolicy = nonDisclosurePolicy,
        circuitZkCircuits = circuitZkCircuits,
        trustDecisionCacheTtl = trustDecisionCacheTtl,
        wscdPluginClaims = wscdPluginClaims,
        zkProofSystemPreference = zkProofSystemPreference,
        credentialTierCatalog = credentialTierCatalog,
        wscdAssuranceScheme = wscdAssuranceScheme,
        circuitZkProfiles = emptyList(),
    )

    /** The old-shape `copy` and its generated `copy$default`, for binary callers only. */
    @Deprecated("Binary compatibility with the pre-circuitZkProfiles copy", level = DeprecationLevel.HIDDEN)
    @Suppress("DEPRECATION")
    fun copy(
        backendUrl: String = this.backendUrl,
        tenantId: String = this.tenantId,
        redirectUri: String = this.redirectUri,
        useSystemCredentialManager: Boolean = this.useSystemCredentialManager,
        credentialStore: CredentialStore? = this.credentialStore,
        httpClient: OkHttpClient? = this.httpClient,
        urlRewriter: ((String) -> String)? = this.urlRewriter,
        requireUserAuth: Boolean = this.requireUserAuth,
        keystore: KeystoreManager? = this.keystore,
        nativeAttestationProvider: NativeAttestationProvider? = this.nativeAttestationProvider,
        engineUrl: String? = this.engineUrl,
        useWmpProtocol: Boolean = this.useWmpProtocol,
        // The engine-mode members are not parameters here (this is the
        // pre-[circuitZkProfiles] copy, whose 50-parameter JVM descriptor
        // is pinned) - the delegation below preserves this instance's mode.
        availableKeystores: Map<String, KeystoreManager>? = this.availableKeystores,
        defaultWscdMapping: Map<String, String>? = this.defaultWscdMapping,
        requestWscdChoice: RequestWscdChoice? = this.requestWscdChoice,
        registryUrl: String? = this.registryUrl,
        zkCircuitUrls: List<String> = this.zkCircuitUrls,
        bbsCredentialTypes: Set<String> = this.bbsCredentialTypes,
        readerTrustRootCertificatesPem: List<String> = this.readerTrustRootCertificatesPem,
        preferLocalReaderTrustEvaluation: Boolean = this.preferLocalReaderTrustEvaluation,
        issuerTrustRootCertificatesPem: List<String> = this.issuerTrustRootCertificatesPem,
        preferLocalIssuerTrustEvaluation: Boolean = this.preferLocalIssuerTrustEvaluation,
        onWscdOperationStart: (suspend (pluginId: String) -> Unit)? = this.onWscdOperationStart,
        onWscdOperationEnd: (suspend () -> Unit)? = this.onWscdOperationEnd,
        readerTrustEvaluationMode: MdocTrustEvaluationMode? = this.readerTrustEvaluationMode,
        issuerTrustEvaluationMode: MdocTrustEvaluationMode? = this.issuerTrustEvaluationMode,
        useLegacyAuth: Boolean = this.useLegacyAuth,
        transactionDataEnabled: Boolean = this.transactionDataEnabled,
        interopProfile: InteropProfile = this.interopProfile,
        issuerInteropProfiles: Map<String, InteropProfile> = this.issuerInteropProfiles,
        diipProfile: DiipProfile = this.diipProfile,
        clockToleranceSeconds: Long = this.clockToleranceSeconds,
        vegaProfilingEnabled: Boolean = this.vegaProfilingEnabled,
        dcApiExpectedOrigins: ExpectedOriginsMode = this.dcApiExpectedOrigins,
        dcApiRequiresSignedRequest: (kotlinx.serialization.json.JsonObject?) -> Boolean = this.dcApiRequiresSignedRequest,
        circuitZk: Boolean = this.circuitZk,
        circuitZkPlanner: CircuitZkPlanner? = this.circuitZkPlanner,
        circuitZkValidator: CircuitZkRequestValidator? = this.circuitZkValidator,
        circuitZkProver: org.siros.sdk.keystore.CircuitZkProver? = this.circuitZkProver,
        circuitZkNativeProver: org.siros.sdk.keystore.NymAuthNativeProver? = this.circuitZkNativeProver,
        circuitZkVerifierIdTypes: List<String> = this.circuitZkVerifierIdTypes,
        circuitZkVerifierIdSources: List<VerifierIdSource> = this.circuitZkVerifierIdSources,
        circuitZkPredicateFunctions: org.siros.sdk.credentials.PredicateFunctions = this.circuitZkPredicateFunctions,
        nonDisclosurePolicy: org.siros.sdk.credentials.NonDisclosurePolicy = this.nonDisclosurePolicy,
        circuitZkCircuits: CircuitZkCircuitSource? = this.circuitZkCircuits,
        trustDecisionCacheTtl: java.time.Duration = this.trustDecisionCacheTtl,
        wscdPluginClaims: Map<String, String> = this.wscdPluginClaims,
        zkProofSystemPreference: List<String> = this.zkProofSystemPreference,
        credentialTierCatalog: org.siros.sdk.credentials.CredentialTierCatalog? = this.credentialTierCatalog,
        wscdAssuranceScheme: WscdAssuranceScheme = this.wscdAssuranceScheme,
    ): WalletConfig = copy(
        backendUrl = backendUrl,
        tenantId = tenantId,
        redirectUri = redirectUri,
        useSystemCredentialManager = useSystemCredentialManager,
        credentialStore = credentialStore,
        httpClient = httpClient,
        urlRewriter = urlRewriter,
        requireUserAuth = requireUserAuth,
        keystore = keystore,
        nativeAttestationProvider = nativeAttestationProvider,
        engineUrl = engineUrl,
        useWmpProtocol = useWmpProtocol,
        wmpEngineMode = wmpEngineMode,
        wmpSendUrl = wmpSendUrl,
        wmpSseUrl = wmpSseUrl,
        wmpTransport = wmpTransport,
        availableKeystores = availableKeystores,
        defaultWscdMapping = defaultWscdMapping,
        requestWscdChoice = requestWscdChoice,
        registryUrl = registryUrl,
        zkCircuitUrls = zkCircuitUrls,
        bbsCredentialTypes = bbsCredentialTypes,
        readerTrustRootCertificatesPem = readerTrustRootCertificatesPem,
        preferLocalReaderTrustEvaluation = preferLocalReaderTrustEvaluation,
        issuerTrustRootCertificatesPem = issuerTrustRootCertificatesPem,
        preferLocalIssuerTrustEvaluation = preferLocalIssuerTrustEvaluation,
        onWscdOperationStart = onWscdOperationStart,
        onWscdOperationEnd = onWscdOperationEnd,
        readerTrustEvaluationMode = readerTrustEvaluationMode,
        issuerTrustEvaluationMode = issuerTrustEvaluationMode,
        useLegacyAuth = useLegacyAuth,
        transactionDataEnabled = transactionDataEnabled,
        interopProfile = interopProfile,
        issuerInteropProfiles = issuerInteropProfiles,
        diipProfile = diipProfile,
        clockToleranceSeconds = clockToleranceSeconds,
        vegaProfilingEnabled = vegaProfilingEnabled,
        dcApiExpectedOrigins = dcApiExpectedOrigins,
        dcApiRequiresSignedRequest = dcApiRequiresSignedRequest,
        circuitZk = circuitZk,
        circuitZkPlanner = circuitZkPlanner,
        circuitZkValidator = circuitZkValidator,
        circuitZkProver = circuitZkProver,
        circuitZkNativeProver = circuitZkNativeProver,
        circuitZkVerifierIdTypes = circuitZkVerifierIdTypes,
        circuitZkVerifierIdSources = circuitZkVerifierIdSources,
        circuitZkPredicateFunctions = circuitZkPredicateFunctions,
        nonDisclosurePolicy = nonDisclosurePolicy,
        circuitZkCircuits = circuitZkCircuits,
        trustDecisionCacheTtl = trustDecisionCacheTtl,
        wscdPluginClaims = wscdPluginClaims,
        zkProofSystemPreference = zkProofSystemPreference,
        credentialTierCatalog = credentialTierCatalog,
        wscdAssuranceScheme = wscdAssuranceScheme,
        circuitZkProfiles = this.circuitZkProfiles,
    )

    /**
     * The reader-trust mode actually in force: [readerTrustEvaluationMode] if
     * one was chosen, otherwise whatever the deprecated
     * [preferLocalReaderTrustEvaluation] implies.
     *
     * An explicitly chosen mode always wins, including an explicit
     * [MdocTrustEvaluationMode.REMOTE_WITH_LOCAL_FALLBACK].
     */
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
