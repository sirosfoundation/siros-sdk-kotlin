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
            require(AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC !in userAuthenticationMethods) {
                "a validity window (authenticationValiditySeconds > 0) is incompatible with BIOMETRIC (STRONG) methods"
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
            userAuthenticationMethods = userAuthenticationMethods.map {
                when (it) {
                    AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC -> "biometric"
                    AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL -> "device_credential"
                }
            },
            authenticationValiditySeconds = authenticationValiditySeconds.toUInt(),
            unlockedDeviceRequired = unlockedDeviceRequired,
        )

    companion object {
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
         * The windowed shape: one device-credential authentication unlocks the key for
         * [windowSeconds] — ONE ceremony per flow instead of one per signature. The attestation
         * chain discloses exactly this weaker policy, and the backend's gate decides whether the
         * deployment accepts it — the host never silently downgrades.
         */
        fun deviceCredentialWindow(windowSeconds: Int): WscdKeyPolicy = WscdKeyPolicy(
            userAuthenticationMethods = setOf(AndroidKeystoreSigner.AuthenticationMethod.DEVICE_CREDENTIAL),
            authenticationValiditySeconds = windowSeconds,
            unlockedDeviceRequired = true,
        )
    }
}
