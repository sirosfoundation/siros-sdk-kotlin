// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.credentials.logo

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import org.siros.sdk.credentials.fetch.SafeDocumentFetcher
import kotlin.coroutines.resume

/** Outcome of [LogoFetcher.load]. Only [Loaded] carries something renderable. */
sealed interface LogoLoad {
    class Loaded(val image: DisplayLogo.Image) : LogoLoad
    data class Rejected(val reason: LogoRejection) : LogoLoad
    data class Transient(val cause: String) : LogoLoad
}

/**
 * Fetches display logos through the shared public-only, credential-less,
 * bounded HTTPS implementation and returns only sanitizer-produced PNGs.
 * Redirects and private/IP-literal destinations are refused.
 */
class LogoFetcher internal constructor(
    client: OkHttpClient,
    val timeoutMillis: Long,
    allowNonPublicAddresses: Boolean,
) {
    @JvmOverloads
    constructor(
        client: OkHttpClient = OkHttpClient(),
        timeoutMillis: Long = DEFAULT_TIMEOUT_MILLIS,
    ) : this(client, timeoutMillis, allowNonPublicAddresses = false)

    init {
        require(timeoutMillis in 1..MAX_TIMEOUT_MILLIS) { "timeoutMillis must be in 1..$MAX_TIMEOUT_MILLIS" }
    }

    private val documents = SafeDocumentFetcher(
        client = client,
        allowNonPublicAddresses = allowNonPublicAddresses,
        maxBytes = LogoSanitizer.MAX_DECODED_BYTES.toLong(),
        timeoutMillis = timeoutMillis,
    )
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Mutex()
    private val inFlight = HashMap<String, Flight>()

    private class Flight(val deferred: Deferred<LogoLoad>) { var waiters = 0 }

    suspend fun load(uri: String): LogoLoad {
        if (!uri.trim().startsWith("https://", ignoreCase = true)) {
            return LogoLoad.Rejected(LogoRejection.UnsupportedScheme)
        }
        val remote = when (val r = LogoSanitizer.sanitize(uri)) {
            is LogoResult.Rejected -> return LogoLoad.Rejected(r.reason)
            is LogoResult.Accepted -> r.logo as? DisplayLogo.Remote
                ?: return LogoLoad.Rejected(LogoRejection.UnsupportedScheme)
        }
        val flight = lock.withLock {
            inFlight.getOrPut(remote.url) { Flight(scope.async { fetch(remote.url) }) }.also { it.waiters++ }
        }
        try {
            return flight.deferred.await()
        } finally {
            withContext(NonCancellable) {
                lock.withLock {
                    flight.waiters--
                    if (flight.waiters == 0) {
                        if (inFlight[remote.url] === flight) inFlight.remove(remote.url)
                        if (flight.deferred.isActive) flight.deferred.cancel()
                    }
                }
            }
        }
    }

    private suspend fun fetch(url: String): LogoLoad = suspendCancellableCoroutine { cont ->
        val call = documents.newCall(url)
        if (call == null) {
            cont.resume(LogoLoad.Rejected(LogoRejection.InvalidUrl))
            return@suspendCancellableCoroutine
        }
        cont.invokeOnCancellation { call.cancel() }
        cont.resume(when (val outcome = documents.execute(call)) {
            is SafeDocumentFetcher.Outcome.Response -> when {
                outcome.code >= 500 -> LogoLoad.Transient("HTTP ${outcome.code}")
                outcome.code !in 200..299 -> LogoLoad.Rejected(LogoRejection.FetchRejected)
                else -> when (val r = LogoSanitizer.sanitizeBytes(outcome.body, outcome.contentType)) {
                    is LogoResult.Accepted -> LogoLoad.Loaded(r.logo as DisplayLogo.Image)
                    is LogoResult.Rejected -> LogoLoad.Rejected(r.reason)
                }
            }
            SafeDocumentFetcher.Outcome.PolicyRefusal -> LogoLoad.Rejected(LogoRejection.FetchRejected)
            SafeDocumentFetcher.Outcome.TooLarge -> LogoLoad.Rejected(LogoRejection.TooLarge)
            is SafeDocumentFetcher.Outcome.Io -> LogoLoad.Transient(outcome.cause.javaClass.simpleName)
        })
    }

    companion object {
        const val DEFAULT_TIMEOUT_MILLIS = 10_000L
        const val MAX_TIMEOUT_MILLIS = 60_000L
    }
}
