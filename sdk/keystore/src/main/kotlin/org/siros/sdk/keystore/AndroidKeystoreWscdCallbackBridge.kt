// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import android.security.keystore.UserNotAuthenticatedException
import java.security.Signature

import kotlinx.coroutines.runBlocking
import org.siros.sdk.credentials.interop.jwkThumbprint
import timber.log.Timber
import uniffi.siros_wscd_manager.FfiAlgorithm
import uniffi.siros_wscd_manager.FfiAndroidKeystoreCallback
import uniffi.siros_wscd_manager.FfiAndroidKeystoreSecurityLevel
import uniffi.siros_wscd_manager.FfiWscdException

/**
 * Bridges [AndroidKeyStoreBackend] - already fully implemented and tested
 * (see [SystemAndroidKeyStore], [AndroidKeystoreSigner]) - to the
 * [FfiAndroidKeystoreCallback] UniFFI callback interface siros-wscd-manager's
 * `AndroidKeystorePlugin` drives. This is a thin adapter: every method here
 * is a direct 1:1 forward to the corresponding [AndroidKeyStoreBackend] call
 * (or, for [sign], the same `newSignature`/authenticate/finish sequence
 * [AndroidKeystoreSigner.sign] already performs) - no new low-level Keystore
 * logic is added here. See [AndroidKeystoreCallback]'s Rust-side doc
 * comment (siros-wscd-manager's `callbacks.rs`) for the full contract this
 * implements, including why [sign] collapses `newSignature`/authenticate/
 * `finish` into one call rather than exposing a stateful `Signature` across
 * UniFFI (a `java.security.Signature`/`CryptoObject` cannot cross it).
 *
 * Every method is invoked from Rust's own background FFI thread pool, never
 * the Android main thread - same as [Ctap2TransportBridge] - so a blocking
 * [AndroidKeyStoreBackend] call (StrongBox key generation can take seconds)
 * or a blocking [runBlocking] (for [sign]'s suspend [UserAuthenticator] call)
 * is safe here.
 *
 * @param backend The platform seam this plugin's generation/signing/deletion
 *   ultimately runs against.
 * @param authenticator Asks the user to authenticate for a key that requires
 *   it, exactly as [AndroidKeystoreSigner] uses it - `null` if the host app
 *   never registers a key requiring per-use authentication through this
 *   path (today: never - see [AndroidKeystoreSigner.sign]'s doc comment on
 *   this plugin's generate paths never requesting user-authentication
 *   methods yet).
 */
class AndroidKeystoreWscdCallbackBridge @JvmOverloads constructor(
    private val backend: AndroidKeyStoreBackend = SystemAndroidKeyStore(),
    private val authenticator: UserAuthenticator? = null,
) : FfiAndroidKeystoreCallback {

    override fun generate(
        alias: String,
        algorithm: FfiAlgorithm,
        attestationChallenge: ByteArray?,
        strongBox: Boolean,
        userAuthenticationMethods: List<String>,
        authenticationValiditySeconds: UInt,
        unlockedDeviceRequired: Boolean,
    ): FfiAndroidKeystoreSecurityLevel {
        // An unrecognized name is rejected, not dropped: silently generating
        // with fewer methods than requested can turn "requires biometric or
        // device credential" into "requires nothing" (an empty set means no
        // user-authentication requirement at all to the Keystore) the moment
        // the only requested method here is one this bridge does not
        // recognize - an unenforceable policy must never silently succeed as
        // an unauthenticated key.
        val curve = algorithm.toCurve()
        // StrongBox holds P-256 keys only; the plugin never asks for it with ES384.
        if (strongBox && curve != EcCurve.P256) {
            throw FfiWscdException.Plugin("StrongBox cannot hold a ${curve.jwkCrv} key")
        }
        val methods = userAuthenticationMethods.map {
            it.toAuthenticationMethodOrNull()
                ?: throw FfiWscdException.Plugin("Unsupported Android Keystore authentication method requested: '$it'")
        }.toSet()
        return wrapPlatformExceptions("generate $alias") {
            try {
                backend.generate(alias, curve.jwsAlgorithm, attestationChallenge, strongBox, methods, unlockedDeviceRequired, authenticationValiditySeconds.toInt()).toFfi()
            } catch (e: AndroidKeyStoreBackend.StrongBoxUnavailable) {
                throw FfiWscdException.StrongBoxUnavailable("StrongBox is unavailable on this device")
            }
        }
    }

    override fun certificateChain(alias: String): List<ByteArray> =
        wrapPlatformExceptions("certificateChain $alias") { backend.certificateChain(alias) }

    /**
     * Includes the RFC 7638 JWK thumbprint as `kid`, computed by the ONE
     * thumbprint helper ([jwkThumbprint] - #480) the same way
     * [KeypairIdentity]'s own thumbprint matching does - this MUST equal
     * the key id `AndroidKeystorePlugin::finish_generate_key`
     * (siros-wscd-manager) independently derives via its own
     * `jwk_thumbprint`, which reads only the canonical `crv`/`kty`/`x`/`y`
     * members and ignores any `kid` already present, so embedding the
     * matching thumbprint here is self-consistent, not circular. Without
     * it, `SirosWallet.extractProofKeyId` cannot recover which key a proof
     * was made with in a multi-key wallet - see
     * [EcdsaSignatures.publicJwk]'s doc comment.
     */
    override fun publicKeyJwk(alias: String): String = wrapPlatformExceptions("publicKeyJwk $alias") {
        val key = backend.publicKey(alias)
        val jwk = EcdsaSignatures.publicJwk(key)
        val kid = jwkThumbprint(jwk)
        EcdsaSignatures.publicJwk(key, kid)
    }

    override fun securityLevel(alias: String): FfiAndroidKeystoreSecurityLevel =
        wrapPlatformExceptions("securityLevel $alias") { backend.securityLevel(alias).toFfi() }

    override fun userAuthenticationMethods(alias: String): List<String> =
        wrapPlatformExceptions("userAuthenticationMethods $alias") {
            backend.userAuthenticationMethods(alias).map { it.toWireName() }
        }

    /**
     * Mirrors [AndroidKeystoreSigner.sign]/its private `finish` exactly: a
     * [java.security.Signature]/`CryptoObject` cannot cross UniFFI, so the
     * whole per-use-authentication dance happens here, host-side, in one
     * call - see this class's own doc comment and
     * [AndroidKeystoreCallback]'s Rust-side one for why.
     *
     * A WINDOWED key (siros-wscd-manager #183's policy, [validity] > 0) is
     * tried FIRST: the Keystore accepts the signature whenever a
     * device-credential authentication happened within the window, so most
     * signs need no ceremony at all; only the Keystore's own refusal
     * (the window closed) prompts, without a CryptoObject — binding per-use
     * semantics to a windowed key is exactly the eight-prompts-per-issuance
     * bug the policy exists to fix.
     */
    override fun sign(alias: String, algorithm: FfiAlgorithm, data: ByteArray): ByteArray {
        // The digest follows the key's curve; a key on another curve than the
        // algorithm asked for is refused rather than answered with a signature
        // the caller does not expect.
        val curve = wrapPlatformExceptions("publicKey $alias") { EcCurve.of(backend.publicKey(alias)) }
        if (curve != algorithm.toCurve()) {
            throw FfiWscdException.Plugin("Android Keystore key $alias is ${curve.jwkCrv}, not a $algorithm key")
        }
        val methods = wrapPlatformExceptions("userAuthenticationMethods $alias") { backend.userAuthenticationMethods(alias) }
        val validity = wrapPlatformExceptions("userAuthenticationValidity $alias") { backend.userAuthenticationValidity(alias) }
        if (methods.isNotEmpty() && validity > 0) {
            // A WINDOWED key (siros-wscd-manager #183's policy): the Keystore
            // accepts the signature whenever a device-credential authentication
            // happened within the window, so most signs need no ceremony at all.
            // Only the Keystore's own refusal prompts — WITHOUT a CryptoObject:
            // the platform has no crypto-bound device-credential prompt, and
            // binding per-use semantics to a windowed key is exactly the
            // eight-prompts-per-issuance bug the policy exists to fix.
            //
            // The WHOLE first attempt — initSign included — sits in the try:
            // the Keystore refuses a windowed key's use at initSign time, so a
            // try that started after newSignature() would never reach its own
            // catch (#510). The retry uses a FRESH Signature: the first one may
            // be half-consumed (its update() already ran), and reusing it would
            // sign data || data.
            val der = try {
                val first = backend.newSignature(alias)
                first.update(data)
                first.sign()
            } catch (e: UserNotAuthenticatedException) {
                // The window's own semantics are biometric-OR-credential: the prompt
                // offers the FACE (the weak class — a Class 3 unlock satisfies it),
                // with the credential as the fallback. The readback's method set may
                // not carry the weak class (KeyProperties has no weak bit), so the
                // windowed prompt always names it.
                prompt(alias, methods + AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK, null, validity)
                val second = backend.newSignature(alias)
                second.update(data)
                second.sign()
            }
            return EcdsaSignatures.derToRawLowS(der, curve)
        }
        if (methods.isNotEmpty()) {
            // Per-use: the ceremony binds to THIS Signature as a CryptoObject —
            // the Keystore then lets exactly this ONE object sign. The sign below
            // MUST use this very object: a fresh one was never authenticated,
            // and using it means every instance-key sign fails AFTER its prompt
            // — the morning build's total issuance break, found on-device
            // 2026-12-23.
            val bound = backend.newSignature(alias)
            prompt(alias, methods, bound, validity)
            val der = wrapPlatformExceptions("Android Keystore could not sign with $alias") {
                bound.update(data)
                bound.sign()
            }
            return EcdsaSignatures.derToRawLowS(der, curve)
        }
        val der = wrapPlatformExceptions("Android Keystore could not sign with $alias") {
            val signature = backend.newSignature(alias)
            signature.update(data)
            signature.sign()
        }
        return EcdsaSignatures.derToRawLowS(der, curve)
    }

    /**
     * The ceremony itself: [UserAuthenticator.authenticate] with the key's own policy shape.
     * [signature] is null for a windowed key (no CryptoObject exists for the device-credential
     * prompt); the per-use path passes the exact Signature the Keystore must unlock.
     */
    private fun prompt(
        alias: String,
        methods: Set<AndroidKeystoreSigner.AuthenticationMethod>,
        signature: Signature?,
        validity: Int,
    ) {
        val auth = authenticator
            ?: throw FfiWscdException.AuthRequired("key $alias requires user authentication and no authenticator was configured")
        val used = try {
            runBlocking { auth.authenticate(UserAuthenticationRequest(alias, methods, signature, validity)) }
        } catch (e: Exception) {
            Timber.w(e, "User authentication failed for Android Keystore key $alias")
            throw FfiWscdException.AuthCancelled("user authentication failed or was cancelled: ${e.message}")
        }
        if (used !in methods) {
            throw FfiWscdException.AuthCancelled("authenticated with $used, which key $alias does not allow")
        }
    }

    override fun aliases(): List<String> = wrapPlatformExceptions("aliases") { backend.aliases() }

    override fun delete(alias: String) {
        wrapPlatformExceptions("delete $alias") { backend.delete(alias) }
    }

    /**
     * Every method here runs on Rust's own FFI callback thread, never the
     * Android main thread (see this class's doc comment) - an ordinary
     * platform exception escaping uncaught would reach UniFFI as an
     * `UnexpectedUniFFICallbackError` instead of a typed [FfiWscdException],
     * bypassing the Rust side's typed cleanup/fallback handling (e.g. a
     * generate-then-fails-to-read-back-the-attestation sequence that should
     * delete the orphaned key). A [FfiWscdException] already thrown deeper
     * (e.g. [FfiWscdException.StrongBoxUnavailable], [sign]'s
     * [FfiWscdException.AuthRequired]/`AuthCancelled`) passes through
     * unchanged; anything else becomes a plain [FfiWscdException.Plugin].
     */
    private inline fun <T> wrapPlatformExceptions(what: String, block: () -> T): T = try {
        block()
    } catch (e: FfiWscdException) {
        throw e
    } catch (e: Exception) {
        throw FfiWscdException.Plugin("Android Keystore $what failed: ${e.message}")
    }

    private fun AndroidKeystoreSigner.SecurityLevel.toFfi(): FfiAndroidKeystoreSecurityLevel = when (this) {
        AndroidKeystoreSigner.SecurityLevel.STRONGBOX -> FfiAndroidKeystoreSecurityLevel.STRONG_BOX
        AndroidKeystoreSigner.SecurityLevel.TRUSTED_ENVIRONMENT -> FfiAndroidKeystoreSecurityLevel.TRUSTED_EXECUTION
        AndroidKeystoreSigner.SecurityLevel.SOFTWARE -> FfiAndroidKeystoreSecurityLevel.SOFTWARE
        AndroidKeystoreSigner.SecurityLevel.UNKNOWN -> FfiAndroidKeystoreSecurityLevel.UNKNOWN
    }

    private fun AndroidKeystoreSigner.AuthenticationMethod.toWireName(): String = when (this) {
        AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC -> "biometric"
        AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK -> "biometric_weak"
        AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL -> "device_credential"
    }

    /**
     * The reverse of [toWireName] - `null` for an unrecognized string, which
     * [generate] turns into a thrown [FfiWscdException.Plugin] rather than
     * silently dropping the method (see [generate]'s doc comment on why
     * dropping is unsafe).
     */
    private fun String.toAuthenticationMethodOrNull(): AndroidKeystoreSigner.AuthenticationMethod? = when (this) {
        "biometric" -> AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC
        "biometric_weak" -> AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK
        "device_credential" -> AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL
        else -> null
    }

    /**
     * The curve of an algorithm the Android Keystore plugin asks for: ES256 or ES384. Anything else is refused - the OKP variants
     * (`EdDSA`/`Ed25519`/`Ed448`, siros-wscd-manager #178) included, since the Android Keystore makes EC keys only.
     */
    private fun FfiAlgorithm.toCurve(): EcCurve = when (this) {
        FfiAlgorithm.ES256 -> EcCurve.P256
        FfiAlgorithm.ES384 -> EcCurve.P384
        FfiAlgorithm.ED_DSA, FfiAlgorithm.ED25519, FfiAlgorithm.ED448, FfiAlgorithm.BLS12381_G1_SCHNORR ->
            throw FfiWscdException.Plugin("The Android Keystore makes no $this keys")
    }
}
