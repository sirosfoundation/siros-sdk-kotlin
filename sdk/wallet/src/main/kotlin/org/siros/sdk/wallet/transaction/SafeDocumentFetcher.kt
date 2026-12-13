// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet.transaction

import okhttp3.Dns
import java.net.InetAddress

/** Wallet-facing compatibility wrapper over the shared bounded public HTTPS fetcher. */
internal class SafeDocumentFetcher(
    dns: Dns = Dns.SYSTEM,
    allowInsecureHttp: Boolean = false,
    allowNonPublicAddresses: Boolean = false,
    maxBytes: Long = MAX_DOCUMENT_BYTES,
    timeoutSeconds: Long = TIMEOUT_SECONDS,
) {
    private val delegate = org.siros.sdk.credentials.fetch.SafeDocumentFetcher(
        dns = dns,
        allowInsecureHttp = allowInsecureHttp,
        allowNonPublicAddresses = allowNonPublicAddresses,
        maxBytes = maxBytes,
        timeoutMillis = timeoutSeconds * 1000,
    )

    internal fun buildClient() = delegate.buildClient()
    suspend fun get(uri: String): String? = delegate.get(uri)

    companion object {
        const val MAX_DOCUMENT_BYTES = org.siros.sdk.credentials.fetch.SafeDocumentFetcher.MAX_DOCUMENT_BYTES
        const val TIMEOUT_SECONDS = org.siros.sdk.credentials.fetch.SafeDocumentFetcher.TIMEOUT_MILLIS / 1000
        fun isIpLiteral(host: String): Boolean = org.siros.sdk.credentials.fetch.SafeDocumentFetcher.isIpLiteral(host)
        fun isPublic(a: InetAddress): Boolean = org.siros.sdk.credentials.fetch.SafeDocumentFetcher.isPublic(a)
    }
}
