// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

/**
 * H2 (docs/wscd-wia-settings-harmonization.md): the key CEREMONY layer, named
 * apart from the session-auth layer ([org.siros.sdk.wallet.WalletConfig.requireUserAuth])
 * and the key-POLICY layer ([org.siros.sdk.keystore.WscdKeyPolicy]). This is what the
 * user experiences as "unlock to sign": the WSCD plugin's per-use-authenticated keys
 * demand a ceremony the host must supply at registration, and the wallet's default is
 * the platform's own prompt — the null default of earlier releases was a dead key
 * (every use "auth required"), the 2026-12-22 GDC regression's root.
 */
sealed class WscdUserAuthenticator {
    /**
     * The platform's own authenticator: [BiometricPromptAuthenticator] over the host
     * activity on Android, the (implicit) LAContext gesture on platforms without a
     * callback. The default — the ceremony always exists unless deliberately refused.
     */
    data object PlatformDefault : WscdUserAuthenticator()

    /** A custom ceremony: the host's own prompt implementation. */
    data class Custom(val authenticator: UserAuthenticator) : WscdUserAuthenticator()

    /**
     * The explicit opt-out: a keystore whose keys can never satisfy their per-use
     * authentication. Every use of such a key fails "auth required" — the dead-key
     * state that used to be the silent null default, now only reachable on purpose.
     */
    data object None : WscdUserAuthenticator()

    companion object {
        /** The wallet's default: the platform's own prompt. */
        fun platformDefault(): WscdUserAuthenticator = PlatformDefault

        /** The default "unlock to sign" prompt title, for hosts that supply none. */
        const val DEFAULT_PROMPT_TITLE: String = "Confirm it's you to sign"
    }
}

