// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.credentials.fetch

import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.Authenticator
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okio.Buffer
import timber.log.Timber

/** The single pre-append response-body bound used by SDK and sample HTTP adapters. */
object BoundedHttp {
    /**
     * Reads at most [maxBytes] + 1 bytes and returns null on overflow. A large
     * declared Content-Length is rejected before the body is touched.
     */
    @JvmStatic
    fun readBody(response: Response, maxBytes: Long): ByteArray? {
        require(maxBytes >= 0 && maxBytes < Int.MAX_VALUE - 1)
        val body = response.body ?: return ByteArray(0)
        if (body.contentLength() > maxBytes) return null
        val buffer = Buffer()
        val source = body.source()
        val limit = maxBytes + 1
        while (buffer.size < limit) {
            val read = source.read(buffer, limit - buffer.size)
            if (read == -1L) break
        }
        if (buffer.size > maxBytes) return null
        return buffer.readByteArray()
    }
}

/**
 * Credential-less, bounded HTTPS fetching for issuer/verifier-selected URLs.
 * Redirects are refused, IP literals and userinfo are rejected, and the pinned
 * resolver refuses every non-public DNS answer before OkHttp connects to it.
 * The [allowInsecureHttp] and [allowNonPublicAddresses] switches exist solely
 * for local tests/development and must never be enabled by production callers.
 */
class SafeDocumentFetcher(
    client: OkHttpClient = OkHttpClient(),
    dns: Dns = client.dns,
    private val allowInsecureHttp: Boolean = false,
    private val allowNonPublicAddresses: Boolean = false,
    private val maxBytes: Long = MAX_DOCUMENT_BYTES,
    timeoutMillis: Long = TIMEOUT_MILLIS,
) {
    internal sealed interface Outcome {
        data class Response(val code: Int, val body: ByteArray, val contentType: String?) : Outcome
        data object PolicyRefusal : Outcome
        data object TooLarge : Outcome
        data class Io(val cause: IOException) : Outcome
    }

    private val http: OkHttpClient = client.newBuilder()
        .apply {
            interceptors().clear()
            networkInterceptors().clear()
        }
        .cookieJar(CookieJar.NO_COOKIES)
        .authenticator(Authenticator.NONE)
        .proxyAuthenticator(Authenticator.NONE)
        .cache(null)
        .dns(if (allowNonPublicAddresses) dns else PublicOnlyDns(dns))
        .followRedirects(false)
        .followSslRedirects(false)
        .callTimeout(timeoutMillis, TimeUnit.MILLISECONDS)
        .build()

    init {
        require(maxBytes >= 0 && maxBytes < Int.MAX_VALUE - 1)
        require(timeoutMillis > 0)
    }

    /** A fresh credential-less client carrying no app interceptors, cache, cookies, or authenticators. */
    fun buildClient(): OkHttpClient = http

    internal fun newCall(uri: String, headers: Map<String, String> = emptyMap()): okhttp3.Call? {
        val url = fetchableUrl(uri, allowInsecureHttp, allowNonPublicAddresses) ?: return null
        val request = Request.Builder().url(url).get().header("Accept-Encoding", "identity")
        for ((name, value) in headers) {
            if (name.equals("Authorization", true) || name.equals("Proxy-Authorization", true) ||
                name.equals("Cookie", true) || name.equals("Cookie2", true)
            ) continue
            request.header(name, value)
        }
        return http.newCall(request.build())
    }

    internal fun execute(call: okhttp3.Call): Outcome = try {
        call.execute().use { response ->
            if (!response.isSuccessful) {
                Outcome.Response(response.code, ByteArray(0), null)
            } else if (response.header("Content-Encoding")?.trim()?.lowercase()
                ?.let { it.isNotEmpty() && it != "identity" } == true
            ) {
                Outcome.PolicyRefusal
            } else {
                val bytes = BoundedHttp.readBody(response, maxBytes) ?: return@use Outcome.TooLarge
                Outcome.Response(response.code, bytes, response.header("Content-Type"))
            }
        }
    } catch (e: IOException) {
        Outcome.Io(e)
    }

    suspend fun get(uri: String, headers: Map<String, String> = emptyMap()): String? =
        getBytes(uri, headers)?.toString(Charsets.UTF_8)

    suspend fun getBytes(uri: String, headers: Map<String, String> = emptyMap()): ByteArray? =
        withContext(Dispatchers.IO) {
            val call = newCall(uri, headers) ?: return@withContext null
            when (val outcome = execute(call)) {
                is Outcome.Response -> outcome.body.takeIf { outcome.code in 200..299 }
                Outcome.PolicyRefusal, Outcome.TooLarge -> null
                is Outcome.Io -> {
                    Timber.d("Bounded document fetch failed (%s)", outcome.cause.javaClass.simpleName)
                    null
                }
            }
        }

    /** Resolves through [delegate] and refuses the whole answer if any address is non-public. */
    class PublicOnlyDns(private val delegate: Dns) : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val addresses = delegate.lookup(hostname)
            if (addresses.isEmpty() || addresses.any { !isPublic(it) }) {
                throw UnknownHostException("host does not resolve exclusively to public addresses")
            }
            return addresses
        }
    }

    companion object {
        const val MAX_DOCUMENT_BYTES = 256L * 1024
        const val TIMEOUT_MILLIS = 10_000L

        fun isIpLiteral(host: String): Boolean =
            host.contains(':') || host.all { it.isDigit() || it == '.' } ||
                host.split('.').all {
                    it.startsWith("0x", ignoreCase = true) || (it.isNotEmpty() && it.all(Char::isDigit))
                }

        fun isPublic(a: InetAddress): Boolean {
            if (a.isAnyLocalAddress || a.isLoopbackAddress || a.isLinkLocalAddress ||
                a.isSiteLocalAddress || a.isMulticastAddress
            ) return false
            val b = a.address
            return when (a) {
                is Inet4Address -> {
                    val b0 = b[0].toInt() and 0xff
                    val b1 = b[1].toInt() and 0xff
                    val b2 = b[2].toInt() and 0xff
                    !(b0 == 0 || (b0 == 100 && b1 in 64..127) || b0 >= 240 ||
                        (b0 == 192 && b1 == 0) || (b0 == 192 && b1 == 168) ||
                        (b0 == 192 && b1 == 0 && b2 == 2) || (b0 == 198 && b1 in 18..19) ||
                        (b0 == 198 && b1 == 51 && b2 == 100) || (b0 == 203 && b1 == 0 && b2 == 113))
                }
                is Inet6Address -> {
                    val b0 = b[0].toInt() and 0xff
                    val b1 = b[1].toInt() and 0xff
                    val b2 = b[2].toInt() and 0xff
                    val b3 = b[3].toInt() and 0xff
                    (b0 and 0xfe) != 0xfc && !(b0 == 0xfe && (b1 and 0xc0) == 0xc0) &&
                        !(b0 == 0x20 && b1 == 0x01 && b2 == 0x0d && b3 == 0xb8) &&
                        !(b.take(10).all { it.toInt() == 0 } && (b[10].toInt() and 0xff) == 0xff &&
                            (b[11].toInt() and 0xff) == 0xff)
                }
                else -> false
            }
        }

        internal fun fetchableUrl(uri: String, allowHttp: Boolean, allowNonPublic: Boolean): HttpUrl? {
            val url = uri.toHttpUrlOrNull() ?: return null
            val refused = (!url.isHttps && !allowHttp) || url.host.isEmpty() ||
                url.username.isNotEmpty() || url.password.isNotEmpty() ||
                (!allowNonPublic && isIpLiteral(url.host))
            return if (refused) null else url
        }
    }
}
