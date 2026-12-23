// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

/**
 * The key policy a HOST supplies for an android-keystore generation (siros-wscd-manager #183):
 * siros-wscd-manager never invents one — every member is the host's decision, the Keystore bakes
 * exactly these into the key and its attestation chain, and the backend's instance-key gate reads
 * them back. What the trust decision reads is what the host chose.
 *
 * This is a SETTINGS surface (the tree-root AGENTS.md rule): the SDK exposes it on its config,
 * the sample apps expose every knob in their settings UI.
 *
 * @property userAuthenticationMethods the per-use authentication methods: [AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC]
 *   (STRONG biometric, one ceremony per signature) and/or [AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL].
 *   Empty = no per-use user authentication.
 * @property authenticationValiditySeconds one successful `device_credential` authentication unlocks the key for this many
 *   seconds (0 = per-use). A window > 0 is only valid with `device_credential`-only methods — the platform has no
 *   validity window for STRONG biometric keys, and siros-wscd-manager refuses the combination at its own boundary.
 * @property unlockedDeviceRequired no signing while the phone is locked.
 */
class WscdKeyPolicy(
    val userAuthenticationMethods: Set<AndroidKeystoreSigner.AuthenticationMethod>,
    val authenticationValiditySeconds: Int,
    val unlockedDeviceRequired: Boolean,
) {
    init {
        require(authenticationValiditySeconds >= 0) { "authenticationValiditySeconds must not be negative" }
        if (authenticationValiditySeconds > 0) {
            // The platform's window-compatible set: weak biometrics and/or the
            // device credential. A class 3 biometric (face, fingerprint)
            // satisfies the weak class, so the windowed shape prompts with the
            // face ONCE per flow — the STRONG class is per-use by platform
            // design, and a windowed credential-only key's ceremony is the
            // lockscreen PIN pad, which this product never surfaces
            // (siros-wscd-manager #186, the 2026-12-23 design error).
            for (method in userAuthenticationMethods) {
                require(method != AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC) {
                    "a validity window (authenticationValiditySeconds > 0) is incompatible with BIOMETRIC (STRONG) methods"
                }
                require(
                    method == AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK ||
                        method == AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL
                ) {
                    "a validity window may only name BIOMETRIC_WEAK or DEVICE_CREDENTIAL, not $method"
                }
            }
            require(userAuthenticationMethods.isNotEmpty()) {
                "a validity window must name what one authentication unlocks (no methods given)"
            }
        }
    }

    override fun equals(other: Any?): Boolean =
        other is WscdKeyPolicy &&
            other.userAuthenticationMethods == userAuthenticationMethods &&
            other.authenticationValiditySeconds == authenticationValiditySeconds &&
            other.unlockedDeviceRequired == unlockedDeviceRequired

    override fun hashCode(): Int =
        31 * (31 * userAuthenticationMethods.hashCode() + authenticationValiditySeconds) + unlockedDeviceRequired.hashCode()

    override fun toString(): String =
        "WscdKeyPolicy(methods=$userAuthenticationMethods, window=${authenticationValiditySeconds}s, unlocked=$unlockedDeviceRequired)"

    /** The manager's wire form: exactly the members siros-wscd-manager's FfiKeyPolicy carries. */
    internal fun toFfi(): uniffi.siros_wscd_manager.FfiKeyPolicy =
        uniffi.siros_wscd_manager.FfiKeyPolicy(
            userAuthenticationMethods = userAuthenticationMethods.map { wireNames.getValue(it) },
            authenticationValiditySeconds = authenticationValiditySeconds.toUInt(),
            unlockedDeviceRequired = unlockedDeviceRequired,
        )

    companion object {
        /**
         * H8: the ONE wire vocabulary on this side of the FFI — the exact strings
         * siros-wscd-manager's KeyPolicy::validate accepts (v0.18.1). The manager is
         * the authority: a method without a wire name here cannot be expressed to it.
         */
        val wireNames: Map<AndroidKeystoreSigner.AuthenticationMethod, String> = mapOf(
            AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC to "biometric",
            AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK to "biometric_weak",
            AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL to "device_credential",
        )

        /**
         * The strict shape the pre-#183 hard-coding described: per-use STRONG biometric or device
         * credential, unlocked device — one ceremony per signature. The highest assurance an
         * attested hardware key offers on Android; its cost (on a flow that signs N times) is N
         * ceremonies.
         */
        fun strictPerUse(): WscdKeyPolicy = WscdKeyPolicy(
            userAuthenticationMethods = setOf(
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC,
                AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
            ),
            authenticationValiditySeconds = 0,
            unlockedDeviceRequired = true,
        )

        /**
         * The biometric window: ONE biometric prompt per flow. A weak-class
         * (Class 2) biometric key with a validity window — the platform's
         * documented window-compatible set, which a Class 3 face/fingerprint
         * unlock satisfies: the user is prompted with their face once, and
         * every signature inside [windowSeconds] needs no ceremony at all.
         * Never the lockscreen PIN pad (siros-wscd-manager #186).
         */
        fun biometricWindow(windowSeconds: Int): WscdKeyPolicy = WscdKeyPolicy(
            userAuthenticationMethods = setOf(
                AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC_WEAK,
                AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL,
            ),
            authenticationValiditySeconds = windowSeconds,
            unlockedDeviceRequired = true,
        )
    }
}
