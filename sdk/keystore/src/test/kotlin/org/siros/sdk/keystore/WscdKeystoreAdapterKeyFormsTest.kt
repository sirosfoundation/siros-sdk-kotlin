// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.Test

/**
 * [WscdKeystoreAdapter]'s unlock-time restore of the signer's own
 * exportable keys (#480): an OKP key pair folded into the container - a
 * softkey plugin's Ed25519 key, the exact shape siros-wscd-manager #178
 * started serving - restores into the signer under its OWN algorithm
 * name instead of dying on the EC-only curve lookup this path used to
 * run. A key pair the WSCD vocabulary cannot name (an AKP key) stays in
 * the container and is skipped for the signer, so one exotic key never
 * bricks the whole restore.
 */
class WscdKeystoreAdapterKeyFormsTest {

    private val prfOutput = ByteArray(32) { it.toByte() }
    private val hkdfSalt = ByteArray(32) { (it + 0x10).toByte() }
    private val hkdfInfo = "SIROS Wallet PRF".toByteArray(Charsets.UTF_8)

    /** RFC 8037 §A.1/A.2's Ed25519 key pair, verbatim (published vector). */
    private val ed25519PrivateJwk =
        """{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
            "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""

    private fun createMockSigner(): Signer = mockk<Signer>(relaxed = true).also {
        coEvery { it.generateKey(any()) } returns "test-key-1"
        coEvery { it.listKeys() } returns listOf(SignerKeyInfo("test-key-1", "ES256"))
        coEvery { it.exportPrivateKeypairs() } returns emptyList()
    }

    /** A container holding one EC2, one OKP and one AKP key pair. */
    private suspend fun containerWithAllThreeForms(): ByteArray {
        val keystore = JweKeystore().also { it.unlock(prfOutput, ByteArray(0), hkdfSalt, hkdfInfo) }
        keystore.generateKey("ES256")
        keystore.importKeypairJwk("ed-kid", ed25519PrivateJwk)
        keystore.importKeypairJwk(
            "akp-kid",
            """{"kid":"akp-kid","kty":"AKP","alg":"ML-DSA-44","pub":"${pub1312()}",
                "priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""",
        )
        return keystore.exportEncryptedContainer()
    }

    /** A syntactically valid ML-DSA-44 `pub` (1312 zero bytes, base64url) - a size-shaped stand-in, not a published key. */
    private fun pub1312(): String =
        java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(1312))

    @Test
    fun `unlock restores an OKP keypair under its own algorithm and skips what the WSCD cannot name`() = runTest {
        val container = containerWithAllThreeForms()
        val signer = createMockSigner()
        val adapter = WscdKeystoreAdapter(signer)

        adapter.unlock(prfOutput, container, hkdfSalt, hkdfInfo)

        // The OKP key pair crossed into the signer with the
        // fully-specified name the wscd vocabulary carries - this is the
        // fold-in that used to be impossible, losing a softkey
        // credential's key on every restart.
        coVerify(atLeast = 1) {
            signer.importPrivateKeypairs(match { pairs ->
                pairs.any { it.keyId == "ed-kid" && it.algorithm == "Ed25519" }
            })
        }
        // And the AKP key pair did NOT cross (no ML-DSA in the wscd
        // vocabulary) - while staying in the container the keystore
        // layer holds (JweKeystoreGenericKeysTest covers that side).
        coVerify(atLeast = 1) {
            signer.importPrivateKeypairs(match { pairs -> pairs.none { it.keyId == "akp-kid" } })
        }
    }

    @Test
    fun `a container with only EC keys restores exactly as before`() = runTest {
        val keystore = JweKeystore().also { it.unlock(prfOutput, ByteArray(0), hkdfSalt, hkdfInfo) }
        val es256 = keystore.generateKey("ES256")
        val container = keystore.exportEncryptedContainer()

        val signer = createMockSigner()
        WscdKeystoreAdapter(signer).unlock(prfOutput, container, hkdfSalt, hkdfInfo)

        coVerify(atLeast = 1) {
            signer.importPrivateKeypairs(match { pairs ->
                pairs.size == 1 && pairs[0].keyId == es256 && pairs[0].algorithm == "ES256"
            })
        }
    }
}
