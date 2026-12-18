package org.siros.sdk.keystore

import org.siros.sdk.credentials.KeystoreException
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jwt.JWTClaimsSet
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.contentOrNull
import org.siros.sdk.credentials.interop.DidRelationship
import org.siros.sdk.credentials.interop.HolderBinding
import org.siros.sdk.credentials.interop.InteropProfile
import org.siros.sdk.credentials.interop.createDidJwk
import org.siros.sdk.credentials.interop.didJwkKeyId
import org.siros.sdk.credentials.interop.jwkThumbprint
import org.siros.sdk.credentials.interop.resolveDidJwk
import timber.log.Timber
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Date
import java.util.UUID

private const val WSCD_STATE_KEY_NAMESPACE = "org.siros.wscd"
private const val WSCD_STATE_KEY_ENTRY = "mainKey"
private const val WSCD_STATE_KEY_SIZE = 32

/**
 * Adapts a [Signer] (e.g. backed by WSCD/UniFFI bindings) into the
 * full [KeystoreManager] interface expected by [SirosWallet].
 *
 * Delegates raw key operations (generate, sign, list) to the underlying
 * [Signer] implementation while handling higher-level operations
 * (JWT construction, SD-JWT VP tokens, credential storage) locally.
 *
 * Usage:
 * ```kotlin
 * val wscdSigner: Signer = ... // UniFFI-generated WSCD binding
 * val keystore = WscdKeystoreAdapter(wscdSigner)
 * val wallet = SirosWallet.create(activity, config.copy(keystore = keystore))
 * ```
 */
class WscdKeystoreAdapter private constructor(
    private val signer: Signer,
    /**
     * Owns the PRF-protected container (mainKey/prfKeys/jwe → V3
     * WalletStateContainer) for this adapter's *credentials* - the
     * WSCD manages its own signing-key protection, but SIROS ID's core tenet
     * is that private data, including issued credentials, is always
     * protected by the passkey's PRF-derived secret independent of whichever
     * WSCD backs key signing. Reusing [JweKeystore] here (rather than a
     * WSCD-adapter-local format) guarantees byte-for-byte compatibility with
     * wallet-frontend and JweKeystore-backed native clients per
     * privatedata-spec - the SAME passkey must unlock the SAME credentials
     * on any client.
     *
     * For a hardware-backed or remote-HSM-backed [signer] (FIDO2/CTAP2,
     * R2PS), private key material never leaves that plugin - it persists on
     * its own (a secure element, a remote server), so this instance's own
     * `keypairs` legitimately stays empty forever. For the software
     * ("softkey") plugin, though, there IS real private key material that
     * only ever lives in that plugin's own process memory (see
     * [Signer.exportPrivateKeypairs]'s doc comment) - without folding it in
     * here too, on [unlock]/[exportEncryptedContainer], those keys would be
     * silently lost every time the app process restarts, even though the
     * credentials they're bound to persist fine. [Signer.exportPrivateKeypairs]/
     * [Signer.importPrivateKeypairs] default to a no-op for plugins that
     * don't support this, so this round-trip is harmless for those.
     *
     * A constructor parameter rather than a body property only so the
     * [ExtensionStore] half can be `by`-delegated to it in the class
     * header; the primary constructor is private so no caller can hand this
     * adapter a container it does not own.
     */
    private val credentialsKeystore: JweKeystore,
    /**
     * The interoperability profile this keystore signs for - see
     * [InteropProfile]. Unlike [JweKeystore], the key ids themselves come from
     * the WSCD (which assigns RFC 7638 thumbprints) and are not changed by
     * this setting; what it controls is the identifier presented to Issuers.
     * A `did:jwk` carries the public key inside the identifier, so a
     * `cnf.kid` naming one can always be mapped back to the WSCD key that
     * signs for it - see [resolveSignerKey].
     */
    private val profile: InteropProfile = InteropProfile.DEFAULT,
    /**
     * The ISO-18045 mapping this adapter uses to encode the OID4VCI Key
     * Attestation JWT's registered `key_storage`/`user_authentication`
     * claims (see [toIso18045AttackPotential]) - [Iso18045AssuranceScheme.DEFAULT]
     * unless a deployment constructs this adapter with its own
     * [Iso18045AssuranceScheme] instance. Always this concrete class, never
     * the generic [WscdAssuranceScheme] interface: those two claims are a
     * registered external wire format that IS the ISO-18045 vocabulary by
     * spec, not a deployment's free choice of label scheme (see
     * [WscdAssuranceScheme]'s doc comment) - only which objective fact maps
     * to which of the three real ISO-18045 tiers is configurable here.
     */
    private val assuranceScheme: Iso18045AssuranceScheme = Iso18045AssuranceScheme.DEFAULT,
) : KeystoreManager,
    WscdManager,
    // Extension state has to land in the same blob the credentials do, or
    // it does not reach the account's other devices - and [credentialsKeystore]
    // is the JweKeystore that owns this adapter's container.
    ExtensionStore by credentialsKeystore,
    // The mainKey lives in [credentialsKeystore]; a wallet whose signing keys
    // are in a WSCD still derives its private seed from that same key.
    HolderWitnessSource by credentialsKeystore {

    constructor(signer: Signer) : this(signer, JweKeystore())

    constructor(signer: Signer, profile: InteropProfile) :
        this(signer, JweKeystore(profile = profile), profile)

    /**
     * Construct with a deployment's own [Iso18045AssuranceScheme] (e.g. a
     * different [Iso18045AssuranceScheme.DEFAULT_KEY_STORAGE_TYPE_LABELS]
     * mapping for this adapter's Key Attestation JWT) instead of accepting
     * the default - see [assuranceScheme]'s doc comment.
     */
    constructor(signer: Signer, assuranceScheme: Iso18045AssuranceScheme) :
        this(signer, JweKeystore(), InteropProfile.DEFAULT, assuranceScheme)

    /**
     * Construct with BOTH a non-default [InteropProfile] (e.g. a DIIP
     * integration that wants `did:jwk` holder binding) AND a deployment's
     * own [Iso18045AssuranceScheme] - a Copilot review correctly caught that
     * [constructor] (profile-only) and [constructor] (scheme-only) above
     * each force the other setting to its default, so a caller needing both
     * had no way to get them together. Forwards [profile] to both this
     * adapter and its [JweKeystore], exactly like the profile-only
     * constructor does.
     */
    constructor(signer: Signer, profile: InteropProfile, assuranceScheme: Iso18045AssuranceScheme) :
        this(signer, JweKeystore(profile = profile), profile, assuranceScheme)

    /**
     * Non-null only when [signer] is itself WSCD-backed (i.e. a
     * [UniFFISigner]) - a plain software [Signer] has no lifecycle or
     * plugin-registration concept.
     */
    private val wscdManager: WscdManager? = signer as? WscdManager

    /** Serializes the read-generate-write sequence so concurrent callers can never receive different state keys. */
    private val wscdStateKeyMutex = Mutex()

    private fun requireWscdManager(): WscdManager = wscdManager
        ?: throw UnsupportedOperationException(
            "WSCD lifecycle/plugin registration not supported - this keystore's signer is not WSCD-backed"
        )

    /**
     * Key ids [markInstanceKey] has named as the wallet's own instance key, excluded from
     * [generateProofWithJsonClaims]'s auto-selection so an ordinary credential issuance never picks up the instance
     * key as its holder key: the instance key can be replaced (rotated) by the wallet's own retry logic at any time
     * without knowing a credential has come to depend on it for signing, which would permanently break that
     * credential's presentation. [sign]/[generateKeyProof] (an explicit `keyId`) are unaffected - only the "any
     * available key" auto-selection path is narrowed. In-memory only: [markInstanceKey] must be called again after a
     * process restart for a RESTORED instance key id, not only when one is freshly generated.
     */
    private val attestedKeyIds: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    override suspend fun lifecycleStatus(pluginId: String, contextId: String): LifecycleStatus =
        requireWscdManager().lifecycleStatus(pluginId, contextId)

    override suspend fun registerLifecycle(request: RegisterLifecycleRequest): RegistrationOutcome =
        requireWscdManager().registerLifecycle(request)

    override suspend fun activateLifecycle(request: ActivateLifecycleRequest): ActivationOutcome =
        requireWscdManager().activateLifecycle(request)

    override suspend fun rotateLifecycle(request: RotateLifecycleRequest): RotationOutcome =
        requireWscdManager().rotateLifecycle(request)

    override suspend fun destroyLifecycle(request: DestroyLifecycleRequest): DestructionOutcome =
        requireWscdManager().destroyLifecycle(request)

    override suspend fun isWscdOnboarded(): Boolean = signer.isWscdOnboarded()

    override fun registerFido2Plugin(transport: Ctap2TransportProvider) =
        requireWscdManager().registerFido2Plugin(transport)

    override fun registerFido2PluginWithState(transport: Ctap2TransportProvider, state: ByteArray, stateKey: ByteArray) =
        requireWscdManager().registerFido2PluginWithState(transport, state, stateKey)

    override fun exportFido2State(stateKey: ByteArray): ByteArray =
        requireWscdManager().exportFido2State(stateKey)

    override suspend fun describeFido2Authenticator(): Fido2AuthenticatorInfo =
        requireWscdManager().describeFido2Authenticator()

    /**
     * The persisted (privatedata-synced) copy of every hardware-backed WSCD
     * plugin's key metadata - see [JweKeystore.exportWscdCredentials]'s doc
     * comment. Read this after [unlock] to restore a previously-enrolled
     * key via e.g. [registerFido2PluginWithState], rather than
     * [exportFido2State] which only reflects the CURRENT process's live
     * plugin state.
     */
    suspend fun exportWscdCredentialsState(): Map<String, String> =
        credentialsKeystore.exportWscdCredentials()

    /**
     * Record a WSCD plugin's freshly-exported key metadata so it round-trips
     * through privatedata on the next [exportEncryptedContainer] - see
     * [JweKeystore.setWscdCredentials].
     */
    suspend fun setWscdCredentialsState(pluginId: String, state: String) =
        credentialsKeystore.setWscdCredentials(pluginId, state)

    /**
     * Return the account's WSCD state-encryption key, generating and storing
     * it once when absent. The 32-byte key is base64url-encoded in the
     * PRF-protected, privatedata-synced `S.extensions["org.siros.wscd"]`
     * container under `mainKey`, the single container entity this account-wide
     * key belongs to (ExtensionStore entries must not be keyed by subsystem).
     *
     * The adapter persists the key into its in-memory container before
     * returning. A [org.siros.sdk.wallet.SirosWallet] caller must use its
     * `wscdStateKey()` helper, which also persists and syncs that container
     * before returning the key for an export or restore. Malformed stored
     * keys fail closed; they are never logged or silently replaced.
     */
    suspend fun getOrCreateWscdStateKey(): ByteArray = wscdStateKeyMutex.withLock {
        checkUnlocked()
        credentialsKeystore.extensionEntries(WSCD_STATE_KEY_NAMESPACE)[WSCD_STATE_KEY_ENTRY]?.let { encoded ->
            val decoded = try {
                Base64.getUrlDecoder().decode(encoded)
            } catch (e: IllegalArgumentException) {
                throw KeystoreException("Stored WSCD state key is not valid base64url", e)
            }
            if (decoded.size != WSCD_STATE_KEY_SIZE) {
                throw KeystoreException("Stored WSCD state key must be exactly $WSCD_STATE_KEY_SIZE bytes")
            }
            return@withLock decoded
        }

        val generated = ByteArray(WSCD_STATE_KEY_SIZE)
        SecureRandom().nextBytes(generated)
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(generated)
        credentialsKeystore.setExtensionEntry(WSCD_STATE_KEY_NAMESPACE, WSCD_STATE_KEY_ENTRY, encoded)
        generated
    }

    /**
     * The persisted (privatedata-synced) renewal candidates for every
     * credential batch - see [JweKeystore.exportCredentialRefreshTokens]'s
     * doc comment.
     */
    suspend fun exportCredentialRefreshTokens(): Map<Long, CredentialRefreshTokenEntry> =
        credentialsKeystore.exportCredentialRefreshTokens()

    /** See [JweKeystore.setCredentialRefreshToken]. */
    suspend fun setCredentialRefreshToken(batchId: Long, entry: CredentialRefreshTokenEntry) =
        credentialsKeystore.setCredentialRefreshToken(batchId, entry)

    /** See [JweKeystore.getCredentialMetadata]. */
    suspend fun getCredentialMetadata(id: Long): kotlinx.serialization.json.JsonArray? =
        credentialsKeystore.getCredentialMetadata(id)

    /** See [JweKeystore.setCredentialMetadata]. */
    suspend fun setCredentialMetadata(id: Long, metadata: kotlinx.serialization.json.JsonArray?) =
        credentialsKeystore.setCredentialMetadata(id, metadata)

    /** See [JweKeystore.removeCredentialRefreshToken]. */
    suspend fun removeCredentialRefreshToken(batchId: Long) =
        credentialsKeystore.removeCredentialRefreshToken(batchId)

    override fun registerR2psPlugin(config: R2psConfig, transport: R2psTransportProvider) =
        requireWscdManager().registerR2psPlugin(config, transport)

    override fun registerAndroidKeystorePlugin(backend: AndroidKeyStoreBackend, authenticator: UserAuthenticator?) =
        requireWscdManager().registerAndroidKeystorePlugin(backend, authenticator)

    override fun registerAndroidKeystorePluginWithState(
        state: ByteArray,
        stateKey: ByteArray,
        backend: AndroidKeyStoreBackend,
        authenticator: UserAuthenticator?,
    ) = requireWscdManager().registerAndroidKeystorePluginWithState(state, stateKey, backend, authenticator)

    override fun exportAndroidKeystoreState(stateKey: ByteArray): ByteArray =
        requireWscdManager().exportAndroidKeystoreState(stateKey)

    override suspend fun generateAndroidKeystoreKeyWithChallenge(attestationChallenge: ByteArray): String =
        requireWscdManager().generateAndroidKeystoreKeyWithChallenge(attestationChallenge)

    override suspend fun generateKeyForLevel(
        requiredLevel: WscdCertificationLevel,
        candidatePluginIds: List<String>,
    ): GeneratedKeyWithPlugin = requireWscdManager().generateKeyForLevel(requiredLevel, candidatePluginIds)

    override fun supportedKeyForms(pluginId: String): List<KeyForm> =
        requireWscdManager().supportedKeyForms(pluginId)

    override val isUnlocked: Boolean get() = credentialsKeystore.isUnlocked

    override suspend fun unlock(
        prfOutput: ByteArray,
        encryptedContainer: ByteArray,
        hkdfSalt: ByteArray,
        hkdfInfo: ByteArray,
        prfSalt: ByteArray,
    ) {
        credentialsKeystore.unlock(prfOutput, encryptedContainer, hkdfSalt, hkdfInfo, prfSalt)
        // Restore the signer's own private keys (if it has any exportable -
        // see the class doc comment) from what credentialsKeystore just
        // parsed out of privatedata's own S.keypairs. Must happen before any
        // signer.generateKey() call in this session, since some plugins'
        // import replaces their whole registration.
        // Each keypair is restored with the algorithm of its own key form
        // (#480): ES256/ES384 for EC2 keys, Ed25519 for the OKP keys the
        // softkey plugin serves - so an OKP keypair folded into the
        // container survives a restart instead of failing an EC-only
        // curve lookup at this exact spot. A keypair of a form or algorithm
        // the WSCD vocabulary cannot name (an AKP key, an unknown curve)
        // stays in the container - the keystore layer still stores and
        // identifies it - and is skipped for the signer, whose import
        // would otherwise refuse the whole batch.
        val restorable = credentialsKeystore.exportKeypairJwks().mapNotNull { (kid, jwk) ->
            val keypair = runCatching { StoredKeypair.parse(jwk) }.getOrNull()
                ?: return@mapNotNull null
            // The names the wscd-manager FFI itself carries
            // (FfiAlgorithm); anything else cannot cross into it.
            if (WSCD_ALGORITHM_NAMES.none { it.equals(keypair.algorithmName, ignoreCase = true) }) {
                Timber.w("Keypair $kid is a ${keypair.algorithmName} key the WSCD signer cannot hold; it stays in the container")
                return@mapNotNull null
            }
            ExportedPrivateKeypair(keyId = kid, algorithm = keypair.algorithmName, privateJwk = jwk)
        }
        if (restorable.isNotEmpty()) {
            signer.importPrivateKeypairs(restorable)
        }
    }

    override fun lock() {
        credentialsKeystore.lock()
    }

    /**
     * Attach the passkey's credential ID to a first-time (just-created) PRF
     * key entry once it's known after registration - see
     * [SirosWallet.finishRegistration].
     */
    override fun setCredentialId(credentialId: ByteArray) {
        credentialsKeystore.setCredentialId(credentialId)
    }

    override suspend fun generateKey(algorithm: String): String {
        checkUnlocked()
        val keyId = signer.generateKey(algorithm)
        persistGeneratedKey(keyId)
        return keyId
    }

    /**
     * Folds a freshly generated key into the credentials container NOW —
     * the persistence invariant: a generated key survives the process that
     * made it, whatever later happens to the flow that requested it.
     *
     * Found on-device (2026-11-14, the Spherity PID re-presentation): a
     * softkey signer's generated key lives only in ITS process memory; the
     * fold into `S.keypairs` happened only at the wallet's next
     * `exportEncryptedContainer()` (a flow-completion-triggered sync). An
     * app restart in that window left the credential stored but its bound
     * key gone — `unlock()` re-imports from the container, the key was
     * never in it, and every later presentation of that credential fails
     * "key not resolvable" forever. Generation is the keystore's own
     * event; its persistence cannot depend on a wallet-level flow later
     * choosing to sync.
     *
     * Fail-soft toward the signer's own success: the key IS generated and
     * usable this session (the pre-fix behaviour); the fold failure is
     * logged loudly, not thrown — but the next
     * [exportEncryptedContainer] retries the fold (every export includes
     * every key the signer reports), so the window closes on the next
     * sync even when this direct fold fails.
     */
    private suspend fun persistGeneratedKey(keyId: String) {
        try {
            val exported = signer.exportPrivateKeypairs().firstOrNull { it.keyId == keyId } ?: return
            credentialsKeystore.importKeypairJwk(keyId, exported.privateJwk)
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            // Loud, never fatal: see the doc comment.
            Timber.e(e, "Generated key not folded into the container immediately; the next export retries")
        }
    }

    override val supportsAttestedKeyGeneration: Boolean get() = signer.supportsAttestedKeyGeneration

    override suspend fun generateAttestedKey(algorithm: String, attestationChallenge: ByteArray): String {
        checkUnlocked()
        val keyId = signer.generateAttestedKey(algorithm, attestationChallenge)
        persistGeneratedKey(keyId)
        return keyId
    }

    override suspend fun deleteKey(keyId: String) {
        checkUnlocked()
        signer.deleteKey(keyId)
        attestedKeyIds -= keyId
        // For an exportable software signer (see the class doc comment), the key's private JWK may already be folded
        // into credentialsKeystore by an earlier exportEncryptedContainer() - remove it there too, or it stays in
        // S.keypairs forever and the next unlock() imports it straight back into the signer, resurrecting a key this
        // call just reported deleted.
        credentialsKeystore.removeKeypair(keyId)
    }

    override suspend fun markInstanceKey(keyId: String) {
        attestedKeyIds += keyId
    }

    override suspend fun sign(keyId: String, payload: ByteArray, algorithm: String): ByteArray {
        checkUnlocked()
        return signer.sign(keyId, payload)
    }

    override suspend fun signJwsSignature(keyId: String, signingInput: ByteArray, algorithm: String): ByteArray? {
        // The signer's own contract is raw signature bytes over the bytes
        // given - exactly what siros-wallet-core's bare `sign` ask carries
        // (the engine built the proof's `header.payload` signing input).
        // Found driving the GDC issuance: without this override the interface's
        // fail-closed default refused the ask and the engine's key proofs
        // failed ("host cannot answer: proof signing failed") while the
        // credentials request was already underway.
        return try {
            checkUnlocked()
            // The engine built the header naming [algorithm]. A key that signs
            // with another algorithm is refused: its signature would not match
            // the header the engine already wrote.
            val keyAlgorithm = signer.listKeys().firstOrNull { it.keyId == keyId }?.algorithm
                ?: throw KeystoreException("Key not found: $keyId", errorCode = "key_not_found")
            if (jwsAlgorithm(keyAlgorithm) != jwsAlgorithm(algorithm)) {
                throw KeystoreException(
                    "Key $keyId signs $keyAlgorithm, not the requested $algorithm",
                    errorCode = "unsupported_algorithm",
                )
            }
            signer.sign(keyId, signingInput)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // wallet-core #72's diagnostics: the CAUSE rides the log - the
            // fail-closed null was untellable (key missing? locked? the
            // signer's own refusal?), and the phone's issuance stall named
            // only the wrapper. The message names the step and the key id,
            // never key material.
            Timber.e(e, "signJwsSignature cannot sign for key $keyId (algorithm $algorithm): ${e.message}")
            null
        }
    }

    override suspend fun publicKeyJwk(keyId: String?): KeypairInfo? {
        // The `signing_key` ask: the signer exports the JWK (JSON-encoded
        // bytes); the default proof key is its first listed key. A nil answer
        // keeps the proof header bare (the engine's legacy shape) rather than
        // inventing a key.
        return try {
            checkUnlocked()
            val keys = signer.listKeys()
            val key = if (keyId != null) {
                keys.firstOrNull { it.keyId == keyId } ?: return null
            } else {
                keys.firstOrNull() ?: return null
            }
            val jwkBytes = signer.exportPublicKey(key.keyId)
            val jwkElement = kotlinx.serialization.json.Json.parseToJsonElement(String(jwkBytes, Charsets.UTF_8))
            KeypairInfo(
                keyId = key.keyId,
                publicKeyJWK = (jwkElement as? kotlinx.serialization.json.JsonObject) ?: return null,
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        }
    }

    override suspend fun publicKeyJwk(keyId: String?, algorithm: String?, fresh: Boolean): KeypairInfo? {
        // The #270 ask: the algorithm the engine negotiated and the OID4VCI
        // batch rule ride the ask, and BOTH are honoured - a key of another
        // algorithm is never answered (the proof header the engine builds
        // names the ask's algorithm), and a fresh ask never reuses a key
        // another credential already binds to (that is what would make a
        // batch linkable).
        return try {
            checkUnlocked()
            if (fresh) {
                // One fresh key per ask, on the asked algorithm - generated
                // through the same gate every key creation passes, and
                // persisted with it (see [generateKey]), so the engine's
                // later `sign` ask naming this kid reaches the same key.
                val newKeyId = generateKey(algorithm ?: "ES256")
                val jwkBytes = signer.exportPublicKey(newKeyId)
                val jwkElement = kotlinx.serialization.json.Json.parseToJsonElement(String(jwkBytes, Charsets.UTF_8))
                return KeypairInfo(
                    keyId = newKeyId,
                    publicKeyJWK = (jwkElement as? kotlinx.serialization.json.JsonObject) ?: return null,
                )
            }
            val keys = signer.listKeys()
            val key = if (keyId != null) {
                keys.firstOrNull { it.keyId == keyId } ?: return null
            } else {
                // The default proof key OF THE ASKED ALGORITHM - never the
                // bare first key: an ES384 ask must not be answered with the
                // P-256 key that happens to be listed first.
                val candidates = if (algorithm != null) {
                    keys.filter { key -> jwsAlgorithm(key.algorithm) == jwsAlgorithm(algorithm) }
                } else {
                    keys
                }
                candidates.firstOrNull() ?: return null
            }
            // The key the ask names must sign with the asked algorithm -
            // the same refusal [signJwsSignature] makes, as a nil answer.
            if (algorithm != null && jwsAlgorithm(key.algorithm) != jwsAlgorithm(algorithm)) {
                return null
            }
            val jwkBytes = signer.exportPublicKey(key.keyId)
            val jwkElement = kotlinx.serialization.json.Json.parseToJsonElement(String(jwkBytes, Charsets.UTF_8))
            KeypairInfo(
                keyId = key.keyId,
                publicKeyJWK = (jwkElement as? kotlinx.serialization.json.JsonObject) ?: return null,
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        }
    }


    /** The pre-DIIP call shape: this keystore's own profile decides. */
    override suspend fun generateProof(audience: String, nonce: String, freshKey: Boolean): String =
        generateProof(audience, nonce, freshKey, holderBinding = null)

    override suspend fun generateProof(
        audience: String,
        nonce: String,
        freshKey: Boolean,
        holderBinding: HolderBinding?,
    ): String = generateProof(audience, nonce, freshKey, holderBinding, emptyMap())

    override suspend fun generateProof(
        audience: String,
        nonce: String,
        freshKey: Boolean,
        holderBinding: HolderBinding?,
        extraClaims: Map<String, String>,
    ): String = generateProofWithJsonClaims(audience, nonce, freshKey, holderBinding, extraClaims.mapValues { kotlinx.serialization.json.JsonPrimitive(it.value) })

    /**
     * The proof with claims of any JSON type (the v0.1 `auxiliary_data` array), signed by the WSCD with the rest. The conversion is
     * [ProofClaims], shared with the software keystore, so the claim is byte-identical either way; a claim it cannot carry is refused.
     */
    override suspend fun generateProofWithJsonClaims(
        audience: String,
        nonce: String,
        freshKey: Boolean,
        holderBinding: HolderBinding?,
        extraJsonClaims: Map<String, kotlinx.serialization.json.JsonElement>,
    ): String {
        checkUnlocked()
        // Converted (and refused) BEFORE any key is generated or used.
        val converted = ProofClaims.toJava(extraJsonClaims)
        // Instance keys are never eligible for auto-selection here - see attestedKeyIds' doc comment.
        var keys = signer.listKeys().filterNot { it.keyId in attestedKeyIds }
        if (keys.isEmpty() || freshKey) {
            // Auto-generate a key for VCI proof-of-possession
            val newKeyId = signer.generateKey("ES256")
            keys = if (freshKey) {
                // Use only the freshly generated key
                signer.listKeys().filter { it.keyId == newKeyId }
            } else {
                signer.listKeys().filterNot { it.keyId in attestedKeyIds }
            }
        }
        val key = keys.firstOrNull()
            ?: throw IllegalStateException("No keys available")
        val pubKeyJson = String(signer.exportPublicKey(key.keyId), Charsets.UTF_8)

        // DIIP requires the `jwt` proof type to carry the Holder's did:jwk as
        // `iss` and to name the key with a `kid` from that DID document; HAIP
        // carries the key in the header instead. The caller may know which
        // this issuer speaks; when it does not, this keystore's own profile
        // decides. The DID is derived from the public key rather than stored:
        // a did:jwk *is* its key, so it needs no bookkeeping and cannot drift
        // out of sync with the WSCD.
        val did = holderDidFor(pubKeyJson, holderBinding ?: profile.holderBinding)

        val headerBuilder = JWSHeader.Builder(jwsAlgorithm(key.algorithm))
            .type(com.nimbusds.jose.JOSEObjectType("openid4vci-proof+jwt"))
        if (did != null) {
            headerBuilder.keyID(didJwkKeyId(did))
        } else {
            headerBuilder.jwk(com.nimbusds.jose.jwk.JWK.parse(pubKeyJson))
        }
        val header = headerBuilder.build()

        val claimsBuilder = JWTClaimsSet.Builder()
            .audience(audience)
            .issueTime(Date())
            .claim("nonce", nonce)
        did?.let { claimsBuilder.issuer(it) }
        converted.forEach { (k, v) -> claimsBuilder.claim(k, v) }
        val claims = claimsBuilder.build()

        val signingInput = "${base64Url(header.toJSONObject())}.${base64Url(claims.toJSONObject())}"
        val signature = signer.sign(key.keyId, signingInput.toByteArray(Charsets.UTF_8))
        return "$signingInput.${base64UrlEncode(signature)}"
    }

    override suspend fun generateKeyProof(
        keyId: String,
        typ: String,
        issuer: String,
        audience: String,
        extraClaims: Map<String, String>,
    ): String {
        checkUnlocked()
        val key = signer.listKeys().firstOrNull { it.keyId == keyId }
            ?: throw IllegalStateException("Key not found: $keyId")
        val pubKeyJson = String(signer.exportPublicKey(keyId), Charsets.UTF_8)
        val pubJwk = com.nimbusds.jose.jwk.JWK.parse(pubKeyJson)

        val header = JWSHeader.Builder(jwsAlgorithm(key.algorithm))
            .type(com.nimbusds.jose.JOSEObjectType(typ))
            .jwk(pubJwk)
            .build()

        val claimsBuilder = JWTClaimsSet.Builder()
            .issuer(issuer)
            .audience(audience)
            .issueTime(Date())
            .expirationTime(Date(System.currentTimeMillis() + 5 * 60 * 1000))
            .jwtID(UUID.randomUUID().toString())
        extraClaims.forEach { (k, v) -> claimsBuilder.claim(k, v) }
        val claims = claimsBuilder.build()

        val signingInput = "${base64Url(header.toJSONObject())}.${base64Url(claims.toJSONObject())}"
        val signature = signer.sign(keyId, signingInput.toByteArray(Charsets.UTF_8))
        return "$signingInput.${base64UrlEncode(signature)}"
    }

    override suspend fun generateDPoPProof(
        keyId: String,
        htm: String,
        htu: String,
        nonce: String?,
        accessTokenHash: String?,
    ): String {
        checkUnlocked()
        val key = signer.listKeys().firstOrNull { it.keyId == keyId }
            ?: throw IllegalStateException("Key not found: $keyId")
        val pubJwk = com.nimbusds.jose.jwk.JWK.parse(String(signer.exportPublicKey(keyId), Charsets.UTF_8))

        val header = JWSHeader.Builder(jwsAlgorithm(key.algorithm))
            .type(com.nimbusds.jose.JOSEObjectType("dpop+jwt"))
            .jwk(pubJwk)
            .build()
        val claims = dpopClaims(htm, htu, nonce, accessTokenHash)

        val signingInput = "${base64Url(header.toJSONObject())}.${base64Url(claims.toJSONObject())}"
        val signature = signer.sign(keyId, signingInput.toByteArray(Charsets.UTF_8))
        return "$signingInput.${base64UrlEncode(signature)}"
    }

    override suspend fun signPresentation(nonce: String, audience: String, credentialIds: List<Long>, kid: String?): String {
        checkUnlocked()
        val keys = signer.listKeys()
        val key = selectSigningKey(keys, kid)

        val header = JWSHeader.Builder(jwsAlgorithm(key.algorithm))
            .keyID(key.keyId)
            .build()

        val claims = JWTClaimsSet.Builder()
            .audience(audience)
            .issueTime(Date())
            .claim("nonce", nonce)
            .jwtID(UUID.randomUUID().toString())
            .build()

        val signingInput = "${base64Url(header.toJSONObject())}.${base64Url(claims.toJSONObject())}"
        val signature = signer.sign(key.keyId, signingInput.toByteArray(Charsets.UTF_8))
        return "$signingInput.${base64UrlEncode(signature)}"
    }

    override suspend fun signVpToken(
        credential: String,
        disclosedClaims: List<String>?,
        nonce: String,
        audience: String,
        kid: String?,
    ): String = buildVpToken(credential, disclosedClaims, nonce, audience, kid, null)

    override suspend fun signVpToken(
        credential: String,
        disclosedClaims: List<String>?,
        nonce: String,
        audience: String,
        kid: String?,
        transaction: TransactionBinding,
    ): String = buildVpToken(credential, disclosedClaims, nonce, audience, kid, transaction)

    /**
     * The `amr` side of a non-SCA KB-JWT, unchanged: the signer's last-operation
     * `amr`, when it reports one. (An SCA KB-JWT takes its `amr` from the signing
     * operation itself; see [buildVpToken].)
     */
    private suspend fun addLegacyAuthenticationClaims(claims: JWTClaimsSet.Builder, keyId: String) {
        try {
            val props = signer.securityProperties(keyId)
            if (props.amr.isNotEmpty()) {
                claims.claim("amr", props.amr)
            }
        } catch (_: Exception) {
            // Security properties not available: omit amr
        }
    }

    override suspend fun scaAuthenticationCapability(credential: String, kid: String?): ScaAuthenticationCapability {
        checkUnlocked()
        val key = try {
            val cnfKid = resolveCnfKid(cnfOf(credential))
            selectSigningKey(signer.listKeys(), kid ?: cnfKid)
        } catch (e: Exception) {
            return ScaAuthenticationCapability.cannot("The key for the credential could not be determined")
        }
        return try {
            signer.scaAuthenticationCapability(key.keyId)
        } catch (e: Exception) {
            ScaAuthenticationCapability.cannot("The signer could not say which authentication it can perform")
        }
    }

    private suspend fun buildVpToken(
        credential: String,
        disclosedClaims: List<String>?,
        nonce: String,
        audience: String,
        kid: String?,
        transaction: TransactionBinding?,
    ): String {
        checkUnlocked()
        val keys = signer.listKeys()
        // The credential's own `cnf` is authoritative about which key it is
        // bound to and how that key is named - an issuer may bind by
        // `cnf.jwk` even when this wallet presents did:jwk identifiers, and
        // vice versa.
        val cnf = cnfOf(credential)
        val cnfKid = resolveCnfKid(cnf)
        val key = selectSigningKey(keys, kid ?: cnfKid)

        // Split SD-JWT
        val parts = credential.split("~")
        val issuerJwt = parts[0]
        val disclosures = parts.drop(1).filter { it.isNotEmpty() }

        val selected = SdJwtDisclosureFilter.select(credential, disclosedClaims)

        // Fail closed: never disclose (or silently strip) a protected claim.
        org.siros.sdk.credentials.CredentialDisclosureGuard.requireNoneProtectedSdJwt(credential, selected)

        // Build SD-JWT presentation
        val sdJwtPresentation = buildString {
            append(issuerJwt)
            selected.forEach { append("~$it") }
            append("~")
        }

        // sd_hash
        val sdHash = base64UrlEncode(
            MessageDigest.getInstance("SHA-256")
                .digest(sdJwtPresentation.toByteArray(Charsets.UTF_8))
        )

        // KB-JWT
        val pubKeyJson = String(signer.exportPublicKey(key.keyId), Charsets.UTF_8)
        // When the credential binds the holder by name (`cnf.kid`, which is
        // what DIIP requires), the KB-JWT names the same verification method
        // rather than re-embedding the key. A `cnf.jwk` binding keeps the
        // embedded-key form it was issued under.
        val bindsByKid = cnf?.get("jwk") == null && cnfKid != null
        val headerBuilder = JWSHeader.Builder(jwsAlgorithm(key.algorithm))
            .type(com.nimbusds.jose.JOSEObjectType("kb+jwt"))
        if (bindsByKid) {
            headerBuilder.keyID(cnfKid)
        } else {
            headerBuilder.jwk(com.nimbusds.jose.jwk.JWK.parse(pubKeyJson))
        }
        val header = headerBuilder.build()

        val claims = JWTClaimsSet.Builder()
            .audience(audience)
            .issueTime(Date())
            .claim("nonce", nonce)
            .claim("sd_hash", sdHash)

        val kbJwt = if (transaction != null) {
            signScaKbJwt(key.keyId, header, claims, transaction)
        } else {
            addLegacyAuthenticationClaims(claims, key.keyId)
            val signingInput = "${base64Url(header.toJSONObject())}.${base64Url(claims.build().toJSONObject())}"
            val signature = signer.sign(key.keyId, signingInput.toByteArray(Charsets.UTF_8))
            "$signingInput.${base64UrlEncode(signature)}"
        }

        return sdJwtPresentation + kbJwt
    }

    /**
     * Signs an SCA KB-JWT. The factors are settled by the signing operation, which is
     * started here (after consent) so a PIN asked for ahead of it is for THIS sign. The
     * KB-JWT claims exactly those factors, and the signature is discarded unless the sign
     * itself reports the same ones. The claim is snapshotted once: the report is compared
     * with the very list that was serialised, whatever the session's getter returns later.
     */
    private suspend fun signScaKbJwt(
        keyId: String,
        header: JWSHeader,
        claims: JWTClaimsSet.Builder,
        transaction: TransactionBinding,
    ): String {
        val session = signer.beginScaSign(keyId)
        try {
            val declared = session.declaredFactors.toList()
            transaction.applyTo(claims, declared)
            val signingInput = "${base64Url(header.toJSONObject())}.${base64Url(claims.build().toJSONObject())}"
            val signed = session.sign(signingInput.toByteArray(Charsets.UTF_8))
            ScaSignSession.requireMatching(declared, signed.factors)
            return "$signingInput.${base64UrlEncode(signed.signature)}"
        } finally {
            session.close()
        }
    }

    override suspend fun signMdocPresentation(
        credentialBytes: ByteArray,
        disclosedClaims: List<String>?,
        nonce: String,
        audience: String,
        responseUri: String,
        verifierJwkThumbprint: String?,
        kid: String?,
    ): ByteArray {
        checkUnlocked()
        val keys = signer.listKeys()
        val key = selectSigningKey(keys, kid)

        val builder = MdocDeviceResponseBuilder(
            credentialBytes = credentialBytes,
            algorithm = key.algorithm,
        )

        return builder.build(
            nonce = nonce,
            audience = audience,
            responseUri = responseUri,
            verifierJwkThumbprint = verifierJwkThumbprint,
            disclosedClaims = disclosedClaims,
            signer = { data -> signer.sign(key.keyId, data) },
        )
    }

    override suspend fun signMdocPresentationForDCAPI(
        credentialBytes: ByteArray,
        disclosedClaims: List<String>?,
        nonce: String,
        origin: String,
        encryptionPublicJwkThumbprint: String?,
        kid: String?,
    ): ByteArray {
        checkUnlocked()
        val keys = signer.listKeys()
        val key = selectSigningKey(keys, kid)

        val builder = MdocDeviceResponseBuilder(
            credentialBytes = credentialBytes,
            algorithm = key.algorithm,
        )

        return builder.buildForDCAPI(
            nonce = nonce,
            origin = origin,
            encryptionPublicJwkThumbprint = encryptionPublicJwkThumbprint,
            disclosedClaims = disclosedClaims,
            signer = { data -> signer.sign(key.keyId, data) },
        )
    }

    override suspend fun signMdocPresentationForProximity(
        credentialBytes: ByteArray,
        disclosedClaims: List<String>?,
        sessionTranscriptBytes: ByteArray,
        kid: String?,
    ): ByteArray {
        checkUnlocked()
        val keys = signer.listKeys()
        val key = selectSigningKey(keys, kid)

        val builder = MdocDeviceResponseBuilder(
            credentialBytes = credentialBytes,
            algorithm = key.algorithm,
        )

        return builder.buildForProximity(
            sessionTranscriptBytes = sessionTranscriptBytes,
            disclosedClaims = disclosedClaims,
            signer = { data -> signer.sign(key.keyId, data) },
        )
    }

    override suspend fun exportEncryptedContainer(): ByteArray {
        // Fold the signer's own private keys (if any are exportable - see
        // the class doc comment) into credentialsKeystore's own keypairs
        // before serializing, so they round-trip through privatedata
        // instead of only living in that signer's process memory.
        for (kp in signer.exportPrivateKeypairs()) {
            credentialsKeystore.importKeypairJwk(kp.keyId, kp.privateJwk)
        }
        return credentialsKeystore.exportEncryptedContainer()
    }

    override suspend fun preparePrfKey(
        credentialId: ByteArray,
        prfOutput: ByteArray,
        prfSalt: ByteArray,
        hkdfSalt: ByteArray,
        hkdfInfo: ByteArray,
    ): PreparedPrfKey {
        // Fold the signer's keys in first, as exportEncryptedContainer does, so
        // the container this returns is as complete as the one it replaces.
        for (kp in signer.exportPrivateKeypairs()) {
            credentialsKeystore.importKeypairJwk(kp.keyId, kp.privateJwk)
        }
        return credentialsKeystore.preparePrfKey(credentialId, prfOutput, prfSalt, hkdfSalt, hkdfInfo)
    }

    override suspend fun commitPrfKey(prepared: PreparedPrfKey) = credentialsKeystore.commitPrfKey(prepared)

    override fun listKeys(): List<KeyInfo> {
        return runBlocking {
            signer.listKeys().map { KeyInfo(it.keyId, it.algorithm, 0L) }
        }
    }

    // ── Attestation (WSCD-specific) ─────────────────────────────────

    /**
     * Returns the attestation certificate chain for a key, if available.
     * For hardware-backed keys (FIDO2/CTAP2), this provides attestation
     * proving key provenance for OID4VCI proof of possession.
     */
    override suspend fun attestationChain(keyId: String): AttestationChain? {
        return signer.attestationChain(keyId)
    }

    /**
     * Export the public key in JWK format.
     */
    suspend fun exportPublicKey(keyId: String): ByteArray {
        return signer.exportPublicKey(keyId)
    }

    // ── Migration ───────────────────────────────────────────────────

    /**
     * Migrate a key to a different WSCD plugin.
     *
     * If the result is [MigrationResult.ReEnrollmentRequired], the wallet
     * should trigger credential re-issuance with the issuer.
     */
    suspend fun migrateKey(keyId: String, targetPlugin: String): MigrationResult {
        return signer.migrateKey(keyId, targetPlugin)
    }

    /**
     * Return the security properties for a key.
     */
    override suspend fun securityProperties(keyId: String): SignerSecurityProperties {
        return signer.securityProperties(keyId)
    }

    // ── Credential storage (delegated to credentialsKeystore) ───────

    override suspend fun saveCredential(id: Long, json: String) {
        credentialsKeystore.saveCredential(id, json)
    }

    override suspend fun getCredential(id: Long): String? {
        return credentialsKeystore.getCredential(id)
    }

    override suspend fun getAllCredentials(): Map<Long, String> {
        return credentialsKeystore.getAllCredentials()
    }

    override suspend fun deleteCredential(id: Long) {
        credentialsKeystore.deleteCredential(id)
    }

    override suspend fun clearCredentials() {
        credentialsKeystore.clearCredentials()
    }

    override suspend fun resetLocalKeys() {
        signer.resetLocalKeys()
    }

    // ── Presentation-history storage (delegated to credentialsKeystore) ─

    override suspend fun savePresentationRecord(id: Long, json: String) {
        credentialsKeystore.savePresentationRecord(id, json)
    }

    override suspend fun getAllPresentationRecords(): Map<Long, String> {
        return credentialsKeystore.getAllPresentationRecords()
    }

    override suspend fun clearPresentationRecords() {
        credentialsKeystore.clearPresentationRecords()
    }

    override suspend fun generateKeypairs(count: Int): List<KeypairInfo> {
        checkUnlocked()
        require(count >= 1) { "count must be >= 1" }
        return (1..count).map {
            val keyId = generateKey("ES256")
            val pubData = signer.exportPublicKey(keyId)
            val pubJwk = kotlinx.serialization.json.Json.parseToJsonElement(
                String(pubData, Charsets.UTF_8)
            ) as kotlinx.serialization.json.JsonObject
            KeypairInfo(keyId = keyId, publicKeyJWK = pubJwk)
        }
    }

    override suspend fun generateKeyAttestation(nonce: String, count: Int): String {
        checkUnlocked()
        val keypairs = generateKeypairs(count)
        // Self-attestation: signed by one of the freshly generated keys
        // itself, matching the spec's "issued... by the Wallet's key
        // storage component itself" option - there's no separate wallet
        // provider or hardware attestation authority in this WSCD plugin.
        val signingKey = keypairs.first()
        val securityProps = try {
            signer.securityProperties(signingKey.keyId)
        } catch (_: Exception) {
            null
        }

        val signingJwk = com.nimbusds.jose.jwk.JWK.parse(signingKey.publicKeyJWK.toString())
        val header = JWSHeader.Builder(jwsAlgorithmOfJwk(signingJwk))
            .type(com.nimbusds.jose.JOSEObjectType("key-attestation+jwt"))
            .jwk(signingJwk)
            .build()

        val claimsBuilder = JWTClaimsSet.Builder()
            .issueTime(Date())
            .claim("nonce", nonce)
            .claim(
                "attested_keys",
                keypairs.map { com.nimbusds.jose.jwk.JWK.parse(it.publicKeyJWK.toString()).toJSONObject() },
            )
        val keyStorage = securityProps?.keyStorage
            ?.takeIf { it.isNotEmpty() }
            ?.map { toIso18045AttackPotential(it) }
            ?.distinct()
            ?: listOf("iso_18045_basic")
        claimsBuilder.claim("key_storage", keyStorage)
        securityProps?.userAuthentication
            ?.takeIf { it.isNotEmpty() }
            ?.mapNotNull { toIso18045AttackPotential(it, omitIfNone = true) }
            ?.distinct()
            ?.takeIf { it.isNotEmpty() }
            ?.let { claimsBuilder.claim("user_authentication", it) }
        val claims = claimsBuilder.build()

        val signingInput = "${base64Url(header.toJSONObject())}.${base64Url(claims.toJSONObject())}"
        val signature = signer.sign(signingKey.keyId, signingInput.toByteArray(Charsets.UTF_8))
        return "$signingInput.${base64UrlEncode(signature)}"
    }

    // ── Private helpers ─────────────────────────────────────────────

    private fun checkUnlocked() {
        if (!isUnlocked) throw IllegalStateException("Keystore is locked")
    }

    /**
     * Pick the key to sign a presentation with. When [kid] is given (the
     * credential being presented has a known bound key - see
     * [StoredCredential.kid]), that EXACT key must be used - a wallet
     * holding more than one key (e.g. after a batch issuance where each
     * credential instance is bound to its own device key) would otherwise
     * silently sign every credential with whichever key happens to be
     * first, producing a structurally valid but cryptographically wrong
     * signature for every credential except that one. Throws rather than
     * silently falling back if the specified key isn't found, since signing
     * with a different key is never a safe substitute. [kid] is null only
     * for genuinely credential-less call shapes (e.g. [signPresentation]'s
     * legacy no-credential form), where "first available key" is the only
     * meaningful choice.
     */
    private suspend fun selectSigningKey(keys: List<SignerKeyInfo>, kid: String?): SignerKeyInfo {
        if (kid != null) {
            return resolveSignerKey(keys, kid)
                ?: throw IllegalStateException(
                    // Key ids are PUBLIC values (they ARE the kid names) -
                    // safe to log. Found on-device: the Spherity PID
                    // re-presentation fails while the first presentation
                    // worked.
                    "Signing key not resolvable (wanted kid: $kid, visible key ids: ${keys.map { it.keyId }.joinToString(",")})",
                )
        }
        return keys.firstOrNull() ?: throw IllegalStateException("No keys available for signing")
    }

    /**
     * Map the `kid` a credential names its holder key by onto the WSCD key
     * that signs for it.
     *
     * The WSCD assigns its own key ids (RFC 7638 thumbprints), but a
     * credential may name the key any of three ways: by that id, by a
     * `did:jwk` verification method, or by a thumbprint computed elsewhere
     * (an mdoc device key, an SD-JWT `cnf.jwk`). A `did:jwk` resolves
     * offline - the key is the identifier - so all three reduce to a
     * thumbprint comparison, and no mapping needs to be persisted.
     */
    private suspend fun resolveSignerKey(keys: List<SignerKeyInfo>, kid: String): SignerKeyInfo? {
        keys.firstOrNull { it.keyId == kid }?.let { return it }

        val wanted = thumbprintOfDidJwk(kid) ?: kid
        keys.firstOrNull { it.keyId == wanted }?.let { return it }

        return keys.firstOrNull { key ->
            // The one thumbprint helper (#480), over the exported public
            // JWK directly - whatever form the signer's key takes, its
            // kid is the digest of the same member table.
            runCatching {
                jwkThumbprint(String(signer.exportPublicKey(key.keyId), Charsets.UTF_8)) == wanted
            }.getOrDefault(false)
        }
    }

    /**
     * The JWK thumbprint of the key a `did:jwk` embeds, or null if [kid] is
     * not one of its verification methods - see
     * [org.siros.sdk.keystore.thumbprintOfDidJwk], which this mirrors for the
     * WSCD path. A did:jwk document has only `#0`, so any other fragment names
     * nothing and must not select a key.
     */
    private fun thumbprintOfDidJwk(kid: String): String? =
        org.siros.sdk.keystore.thumbprintOfDidJwk(kid)

    /**
     * The `did:jwk` for a public key, when this issuance identifies the
     * holder that way. Null for [HolderBinding.EMBEDDED_JWK], where the proof
     * carries the key instead of naming it.
     */
    private fun holderDidFor(publicKeyJson: String, binding: HolderBinding): String? {
        if (binding != HolderBinding.DID_JWK) return null
        return runCatching {
            createDidJwk(Json.parseToJsonElement(publicKeyJson) as kotlinx.serialization.json.JsonObject)
        }.getOrElse {
            // No fallback: DID_JWK is what this issuance negotiated, and the
            // embedded-jwk shape is a different profile the Issuer did not
            // agree to. Falling back would send a proof the Issuer cannot
            // verify and report it as success.
            throw KeystoreException("Could not derive a did:jwk for the negotiated DIIP holder binding", it)
        }
    }

    /**
     * The `cnf` claim of an SD-JWT credential, or null if it has none.
     */
    private fun cnfOf(credential: String): kotlinx.serialization.json.JsonObject? = runCatching {
        val payload = credential.substringBefore('~').split('.').getOrNull(1) ?: return@runCatching null
        val padded = payload.padEnd((payload.length + 3) / 4 * 4, '=')
        val decoded = String(Base64.getUrlDecoder().decode(padded), Charsets.UTF_8)
        (Json.parseToJsonElement(decoded) as? kotlinx.serialization.json.JsonObject)
            ?.get("cnf") as? kotlinx.serialization.json.JsonObject
    }.getOrNull()

    /**
     * Translate SIROS's internal WSCD key-storage/user-authentication
     * vocabulary (`software`/`hardware`/`trusted_execution`/`remote_hsm`,
     * see [SignerSecurityProperties]) into the OID4VCI Key Attestation JWT's
     * registered `iso_18045_*` attack-potential-resistance values, via
     * [assuranceScheme] - see [WscdAssuranceScheme.labelForKeyStorageType]'s
     * doc comment for why this goes through the SAME configurable mapping
     * [WscdPluginCapabilities] uses, instead of its own separate guess (what
     * this method used to be, independently of
     * [WscdPluginCapabilities]'s own table - a real, found bug: the two
     * disagreed about what `"trusted_execution"` meant).
     *
     * `"none"`/[omitIfNone] stay local to this method rather than moving
     * into [assuranceScheme]: whether to emit the claim AT ALL for "no
     * security property reported" is a decision about this JWT's shape, not
     * about what an objective fact is worth.
     *
     * Confirmed via a real conformance-test issuer that passing the raw
     * internal string through unmapped (e.g. `"software"`) produces a
     * `key_storage`/`user_authentication` value the issuer doesn't
     * recognize - independently verified that our attestation JWT's
     * signature itself is cryptographically valid, so an unrecognized enum
     * value reaching a strict validator is the far more likely explanation
     * for a rejection than the signature math.
     */
    private fun toIso18045AttackPotential(raw: String, omitIfNone: Boolean = false): String? {
        if (raw.equals("none", ignoreCase = true)) return if (omitIfNone) null else assuranceScheme.labelFor(WscdCertificationLevel.UNATTESTED)
        return assuranceScheme.labelForKeyStorageType(raw)
    }

    /**
     * The JWS `alg` for a signer's key algorithm name (a JOSE `alg` or a JWK
     * `crv`). A name this keystore cannot sign JWS with is refused, never
     * passed through as an `alg` the signature does not use.
     */
    private fun jwsAlgorithm(algorithm: String): JWSAlgorithm {
        return when (algorithm.uppercase()) {
            "EDDSA", "ED25519" -> JWSAlgorithm.EdDSA
            else -> EcCurve.entries.firstOrNull {
                it.jwsAlgorithm.equals(algorithm, ignoreCase = true) || it.jwkCrv.equals(algorithm, ignoreCase = true)
            }?.jws ?: throw KeystoreException("Unsupported signing algorithm $algorithm", errorCode = "unsupported_algorithm")
        }
    }

    /** The JWS `alg` of a public JWK, from its curve. */
    private fun jwsAlgorithmOfJwk(jwk: com.nimbusds.jose.jwk.JWK): JWSAlgorithm = when (jwk) {
        is com.nimbusds.jose.jwk.ECKey -> EcCurve.of(jwk).jws
        is com.nimbusds.jose.jwk.OctetKeyPair -> jwsAlgorithm(jwk.curve.name)
        else -> throw KeystoreException("Unsupported key type ${jwk.keyType}", errorCode = "unsupported_algorithm")
    }

    /**
     * The JWS segment of [obj]: serialised by Nimbus (`JSONObjectUtils`), the same serialiser [JweKeystore] signs through, so a
     * claim is encoded identically by both keystores (including the escaping of U+2028 / U+2029, which kotlinx.serialization
     * emits literally).
     */
    private fun base64Url(obj: Map<String, Any>): String =
        base64UrlEncode(com.nimbusds.jose.util.JSONObjectUtils.toJSONString(obj).toByteArray(Charsets.UTF_8))

    private fun toJsonElement(value: Any?): kotlinx.serialization.json.JsonElement {
        return when (value) {
            null -> kotlinx.serialization.json.JsonNull
            is Number -> kotlinx.serialization.json.JsonPrimitive(value)
            is Boolean -> kotlinx.serialization.json.JsonPrimitive(value)
            is String -> kotlinx.serialization.json.JsonPrimitive(value)
            is Map<*, *> -> kotlinx.serialization.json.JsonObject(
                (value as Map<String, Any?>).mapValues { (_, v) -> toJsonElement(v) }
            )
            is List<*> -> kotlinx.serialization.json.JsonArray(value.map { toJsonElement(it) })
            else -> kotlinx.serialization.json.JsonPrimitive(value.toString())
        }
    }

    private fun base64UrlEncode(data: ByteArray): String {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data)
    }
}
