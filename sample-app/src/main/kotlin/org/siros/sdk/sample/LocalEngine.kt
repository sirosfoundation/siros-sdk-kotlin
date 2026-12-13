// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.sample

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.RequestBody.Companion.toRequestBody
import uniffi.engine_adapter_sdk.FetchPurpose
import uniffi.engine_adapter_sdk.HeaderPair
import uniffi.engine_adapter_sdk.HttpRequest
import uniffi.engine_adapter_sdk.HttpResponse
import uniffi.engine_adapter_sdk.RedirectPolicy
import uniffi.engine_adapter_sdk.SdkException

/**
 * The LOCAL engine mode's HTTP port: the engine's outgoing fetches over OkHttp -
 * the same client the app already uses for everything else (native TLS, system
 * roots, VPNs).
 *
 * The engine's other ports are the SDK's own now: the wallet's asks (the signs,
 * the consent, the match, the tx code, the authorization hand-over) are answered
 * by `WalletEngineAskHandler` inside the SDK and carried by
 * `UniFfiEngineAskHost`, exactly as the remote engine's child flows carry them -
 * see WalletViewModel's `wmpTransport` factory. The first-cut
 * `KeystoreEngineHost` (which fail-closed every ask but the named-key sign) is
 * gone with that.
 *
 * The trust ([uniffi.engine_adapter_sdk.Pdp]) is deliberately absent (null): the
 * local engine fails closed at the trust step until the app wires a trust stack,
 * exactly as the remote engine does unconfigured - the local mode is not a
 * permissive mode.
 */

/** The engine's HTTP port over OkHttp - every fetch the engine makes. */
class OkHttpEngineHttp(
    private val client: OkHttpClient = OkHttpClient.Builder().build(),
) : uniffi.engine_adapter_sdk.HttpClient {

    private companion object {
        /** The methods OkHttp requires a RequestBody for, even an empty one. */
        private val BODY_METHODS = setOf("POST", "PUT", "PATCH")
    }


    override suspend fun send(request: HttpRequest): HttpResponse = withContext(Dispatchers.IO) {
        val contentType = request.headers
            .firstOrNull { it.name.equals("content-type", ignoreCase = true) }
            ?.value
            ?.toMediaTypeOrNull()
        // An EMPTY body on a body-method is not a missing one: OkHttp refuses
        // POST/PUT/PATCH without a RequestBody ("method POST must have a
        // request body") while the engine's own server-side port (reqwest)
        // sends empty-bodied POSTs fine - found at the GDC token exchange,
        // where the throw killed the flow (the adapter must never throw).
        val body = request.body.takeIf { it.isNotEmpty() }?.toRequestBody(contentType)
            ?: if (request.method.uppercase() in BODY_METHODS) ByteArray(0).toRequestBody(contentType) else null
        val builder = Request.Builder()
            .url(request.url)
            .method(request.method, body)
        for (header in request.headers) {
            builder.header(header.name, header.value)
        }
        // Redirects: the engine declares its policy; OkHttp follows them or
        // not (the engine's fetches are none-following by policy).
        val totalTimeoutMs = request.timeoutMs.coerceAtMost(60_000uL).toLong().coerceAtLeast(1L)
        val followed = client.newBuilder()
            .followRedirects(request.redirects != RedirectPolicy.None)
            .callTimeout(totalTimeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
            .build()
        followed.newCall(builder.build()).execute().use { executed ->
            if (request.maxResponseBytes >= Int.MAX_VALUE.toULong()) {
                throw SdkException.Transport("engine response limit exceeds the adapter maximum")
            }
            val bytes = org.siros.sdk.credentials.fetch.BoundedHttp.readBody(
                executed,
                request.maxResponseBytes.toLong(),
            ) ?: throw SdkException.Transport("response exceeded the engine's declared limit")
            if (executed.code !in 200..299) {
                // Error bodies can reflect authorization material; status alone is safe to log.
                timber.log.Timber.w("EngineHttp request answered HTTP %d", executed.code)
            }
            HttpResponse(
                status = executed.code.toUShort(),
                body = bytes,
            )
        }
    }
}
