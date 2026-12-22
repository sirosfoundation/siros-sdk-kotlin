// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDHEncrypter
import com.nimbusds.jose.jwk.ECKey
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.siros.sdk.transport.wmp.WmpEngineAskHandler
import org.siros.sdk.transport.wmp.openid4x.EngineDecryptCredentialResponseParams
import org.siros.sdk.transport.wmp.openid4x.EngineResponseEncryptionKeyParams

/**
 * Local/remote ask parity for issue #59 (wallet-core's client-held response keys): the LOCAL
 * engine's [WmpEngineAskHandler] — the wallet's private `WalletEngineAskHandler` — must answer
 * `response_encryption_key` and `decrypt_credential_response` with the SAME client-held-key
 * machinery the remote profile's `onResponseEncryptionKey`/`onDecryptCredentialResponse` reach.
 *
 * The gap this pins: without the overrides the interface's null default made the in-process
 * engine fall back to its OWN ephemeral pair — the engine decrypted the issuer's JWE itself,
 * flagged the completion `credential_response_encrypted`, and the delivered-metadata gate
 * (correctly) refused what the wallet never opened: RESPONSE_UNAVAILABLE, the GDC diploma
 * refusal of 2026-12-22.
 */
class WmpLocalEngineAskParityTest {

    /** The wallet's private local-engine ask handler, built the way `connectViaWmp` builds it. */
    private fun localHandler(wallet: SirosWallet): WmpEngineAskHandler {
        val clazz = wallet.javaClass.declaredClasses.first { it.simpleName == "WalletEngineAskHandler" }
        val ctor = clazz.getDeclaredConstructor(SirosWallet::class.java, Int::class.javaPrimitiveType)
        ctor.isAccessible = true
        return ctor.newInstance(wallet, 0) as WmpEngineAskHandler
    }

    private fun wallet() = SirosWalletTest().newWallet(
        "blindIssuance" to BlindIssuance(),
        "config" to WalletConfig(backendUrl = "https://wallet.example.com"),
    )

    @Test
    fun theLocalEngineAnswersTheResponseEncryptionKeyAskWithTheClientHeldPair() = runTest {
        val handler = localHandler(wallet())

        val result = handler.requestResponseEncryptionKey(
            "flow-parity-1",
            EngineResponseEncryptionKeyParams(
                flowId = "flow-parity-1",
                credentialConfigurationId = "diploma",
                alg = "ECDH-ES",
                enc = "A256GCM",
                required = true,
            ),
        )

        // Pre-fix this was null (the interface default): the engine fell back to
        // its own pair and the completion was refused at the delivered-metadata gate.
        assertNotNull(result)
        assertEquals("EC", result!!.publicJwk["kty"]?.jsonPrimitive?.content)
    }

    @Test
    fun theLocalEngineAnswersTheDecryptAskByOpeningTheRelayedJweItself() = runTest {
        val handler = localHandler(wallet())
        val key = handler.requestResponseEncryptionKey(
            "flow-parity-2",
            EngineResponseEncryptionKeyParams(
                flowId = "flow-parity-2",
                credentialConfigurationId = "diploma",
                alg = "ECDH-ES",
                enc = "A256GCM",
                required = true,
            ),
        )!!

        // The issuer's shape: a JWE to the wallet's public JWK, carrying a credential.
        val body = buildJsonObject {
            put(
                "credentials",
                JsonArray(listOf(buildJsonObject { put("credential", JsonPrimitive("diploma-jwt")) })),
            )
        }
        val jwe = JWEObject(
            JWEHeader.Builder(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM).build(),
            Payload(body.toString()),
        ).apply {
            encrypt(ECDHEncrypter(ECKey.parse(key.publicJwk.toString())))
        }.serialize()

        val result = handler.requestDecryptCredentialResponse(
            "flow-parity-2",
            EngineDecryptCredentialResponseParams(
                flowId = "flow-parity-2",
                credentialConfigurationId = "diploma",
                deferred = false,
                jwe = jwe,
            ),
        )

        // The plaintext response the engine parses — opened by the WALLET's held
        // private half, never by the engine.
        assertNotNull(result)
        assertEquals(
            "diploma-jwt",
            result!!.response["credentials"]?.let { (it as? JsonArray)?.first() }
                ?.let { (it as? kotlinx.serialization.json.JsonObject)?.get("credential") }?.jsonPrimitive?.content,
        )
    }
}
