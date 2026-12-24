// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import io.mockk.every
import io.mockk.mockk
import kotlin.reflect.full.callSuspend
import kotlin.reflect.full.declaredMemberFunctions
import kotlin.reflect.jvm.isAccessible
import io.mockk.slot
import io.mockk.verify
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.siros.sdk.auth.BackendApiClient
import org.siros.sdk.keystore.KeystoreManager
import org.siros.sdk.keystore.UserAuthenticator
import org.siros.sdk.keystore.WscdKeyPolicy
import org.siros.sdk.keystore.WscdManager
import org.siros.sdk.keystore.WscdUserAuthenticator
import org.siros.sdk.keystore.BiometricPromptAuthenticator
import org.siros.sdk.keystore.WscdKeystoreAdapter

/**
 * H2/H3 (docs/wscd-wia-settings-harmonization.md): the ceremony layer resolves from
 * [WalletConfig.wscdUserAuthenticator] — the platform's own prompt by DEFAULT, the host's
 * custom one, or the deliberate, warned dead-key opt-out. The silent null default that
 * caused the 2026-12-22 GDC regression must be unreachable by omission: PlatformDefault
 * resolves to a real authenticator with no host wiring at all.
 */
class WscdUserAuthenticatorResolutionTest {

    private fun walletWith(ceremony: WscdUserAuthenticator): Pair<SirosWallet, KeystoreManager> {
        val keystore = mockk<KeystoreManager>(relaxed = true, moreInterfaces = arrayOf(WscdManager::class))
        val wscd = keystore as WscdManager
        every { wscd.registerAndroidKeystorePlugin(any(), any()) } returns Unit
        val api = mockk<BackendApiClient>(relaxed = true)
        val wallet = SirosWalletTest().newWallet(
            "keystore" to keystore,
            "apiClient" to api,
            "instanceKeyMutex" to kotlinx.coroutines.sync.Mutex(),
            "wiaMutex" to kotlinx.coroutines.sync.Mutex(),
            "dpopBoundInstanceKeys" to java.util.concurrent.ConcurrentHashMap.newKeySet<String>(),
            "config" to WalletConfig(
                backendUrl = "https://wallet.example.com",
                redirectUri = "siros-sample://callback",
                wscdUserAuthenticator = ceremony,
                wscdWiaKeyPolicy = WscdKeyPolicy.strictPerUse(),
            ),
        )
        wallet.instanceKeyClock = { 1_000_000L }
        wallet.deviceStateFingerprint = { "os-1" }
        return wallet to keystore
    }

    private fun register(wallet: SirosWallet) {
        val m = SirosWallet::class.declaredMemberFunctions.first { it.name == "ensureAndroidKeystorePluginRegisteredWithState" }
        m.isAccessible = true
        // The private method's signature: (wallet, wscd: WscdManager) — the test passes the
        // mocked keystore (a WscdManager), the same way generateInstanceKey's helper passes
        // the bare receiver.
        @Suppress("UNCHECKED_CAST")
        val suspendFun = m as kotlin.reflect.KFunction<Unit>
        val wscd = (wallet.toString().let { }) // unused
        kotlinx.coroutines.runBlocking {
            // The function takes (this: SirosWallet, wscd: WscdManager): Unit. Reflectively:
            suspendFun.callSuspend(wallet, keystoreOf(wallet))
        }
    }

    private fun keystoreOf(wallet: SirosWallet): org.siros.sdk.keystore.WscdManager {
        val f = SirosWallet::class.java.getDeclaredField("keystore")
        f.isAccessible = true
        return f.get(wallet) as org.siros.sdk.keystore.WscdManager
    }

    @Test
    fun platformDefault_resolvesToARealAuthenticator_withNoHostWiring() = runTest {
        // H3: the default is the platform's own BiometricPrompt — the 2026-12-22 regression's
        // silent null (a dead key) is unreachable without the explicit None.
        val (wallet, keystore) = walletWith(WscdUserAuthenticator.PlatformDefault)
        register(wallet)
        val registered = slot<org.siros.sdk.keystore.UserAuthenticator>()
        verify(exactly = 1) { (keystore as WscdManager).registerAndroidKeystorePlugin(any(), capture(registered)) }
        assertTrue(
            "PlatformDefault must register the platform's own prompt",
            registered.captured is BiometricPromptAuthenticator,
        )
    }

    @Test
    fun custom_resolvesToTheHostsOwnAuthenticator() = runTest {
        val custom = mockk<org.siros.sdk.keystore.UserAuthenticator>()
        val (wallet, keystore) = walletWith(WscdUserAuthenticator.Custom(custom))
        register(wallet)
        verify(exactly = 1) { (keystore as WscdManager).registerAndroidKeystorePlugin(any(), custom) }
    }

    @Test
    fun none_resolvesToNull_TheDeliberateDeadKeyOptOut() = runTest {
        val (wallet, keystore) = walletWith(WscdUserAuthenticator.None)
        register(wallet)
        // The None opt-out registers null: verified by the slot staying empty after
        // an any()-matched call — mockk's nullable capture.
        io.mockk.verify(exactly = 1) { (keystore as WscdManager).registerAndroidKeystorePlugin(any(), null) }
    }
}
