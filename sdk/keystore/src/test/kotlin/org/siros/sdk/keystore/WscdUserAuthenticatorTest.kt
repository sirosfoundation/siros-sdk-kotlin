// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * H2 (the ceremony layer, named apart from the session-auth and key-policy
 * layers): the three shapes a host can give the WSCD plugin's per-use
 * ceremony — the platform's own prompt (the default; the null default of
 * earlier releases was a dead key, the 2026-12-22 GDC regression's root),
 * a custom prompt, and the explicit opt-out.
 */
class WscdUserAuthenticatorTest {

    @Test
    fun theDefaultIsThePlatformsOwnPrompt() {
        assertEquals(WscdUserAuthenticator.PlatformDefault, WscdUserAuthenticator.platformDefault())
    }

    @Test
    fun aCustomCeremonyWrapsTheHostsAuthenticator() {
        val authenticator = UserAuthenticator { _ -> AndroidKeystoreSigner.AuthenticationMethod.BIOMETRIC }
        val custom = WscdUserAuthenticator.Custom(authenticator)
        assertEquals(authenticator, custom.authenticator)
    }

    @Test
    fun theOptOutIsDeliberateAndDistinct() {
        assertEquals(WscdUserAuthenticator.None, WscdUserAuthenticator.None)
        assertTrue(WscdUserAuthenticator.None != WscdUserAuthenticator.PlatformDefault)
    }

    @Test
    fun theDefaultPromptTitleIsTheDocumentedString() {
        assertEquals("Confirm it's you to sign", WscdUserAuthenticator.DEFAULT_PROMPT_TITLE)
    }
}
