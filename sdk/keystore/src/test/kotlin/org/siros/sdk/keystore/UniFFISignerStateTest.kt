package org.siros.sdk.keystore

import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.Assert.assertArrayEquals
import org.junit.Test
import uniffi.siros_wscd_manager.FfiWscdConfig
import uniffi.siros_wscd_manager.FfiWscdManager

/** Pins the v0.16 caller-owned state key through the UniFFI boundary. */
class UniFFISignerStateTest {
    @Test
    fun exportAndRestorePassTheExactStateKeyToFfi() {
        val ffi = mockk<FfiWscdManager>(relaxed = true)
        val key = ByteArray(32) { (it + 1).toByte() }
        val state = byteArrayOf(9, 8, 7)
        val sealed = byteArrayOf(1, 2, 3)
        every { ffi.exportFido2State(key) } returns sealed
        every { ffi.exportAndroidKeystoreState(key) } returns sealed
        every { ffi.registerFido2PluginWithState(any(), state, key) } returns Unit
        every { ffi.registerAndroidKeystorePluginWithState(any(), state, key) } returns Unit
        val signer = UniFFISigner(
            FfiWscdConfig(defaultPlugin = "fido2", softkeyKeysFile = "", allowPlaintextSoftkeyFile = false),
            authProvider = null,
            ffi = ffi,
        )
        val transport = mockk<Ctap2TransportProvider>()
        val backend = mockk<AndroidKeyStoreBackend>()

        assertArrayEquals(sealed, signer.exportFido2State(key))
        assertArrayEquals(sealed, signer.exportAndroidKeystoreState(key))
        signer.registerFido2PluginWithState(transport, state, key)
        signer.registerAndroidKeystorePluginWithState(state, key, backend, null)

        verify(exactly = 1) { ffi.registerSoftkeyPlugin() }
        verify(exactly = 1) { ffi.exportFido2State(key) }
        verify(exactly = 1) { ffi.exportAndroidKeystoreState(key) }
        verify(exactly = 1) { ffi.registerFido2PluginWithState(any(), state, key) }
        verify(exactly = 1) { ffi.registerAndroidKeystorePluginWithState(any(), state, key) }
    }
}
