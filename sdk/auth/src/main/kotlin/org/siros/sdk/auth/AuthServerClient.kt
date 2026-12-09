// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

package org.siros.sdk.auth

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.siros.sdk.credentials.AuthException
import timber.log.Timber

/**
 * Response from the AS token endpoint.
 */
@Serializable
data class TokenResponse(
    @SerialName("access_token") val accessToken: String,
    @SerialName("token_type") val tokenType: String,
    @SerialName("expires_in") val expiresIn: Int,
)

/**
 * HTTP client for the new Authorization Server endpoints.
 *
 * Handles passkey login/register flows via `/auth/passkey/` and token
 * requests via `/auth/token`. Uses session cookies for authentication
 * (set by the AS on successful login/register).
 *
 * By default uses [PersistentCookieJar] so that the session cookie survives
 * app process death (e.g., when the OS offloads the app during an issuance flow).
 *
 * Mirrors the TypeScript `AuthServerClient` from wallet-frontend PR 177.
 */
class AuthServerClient(
    baseUrl: String,
    private val tenantId: String = "default",
    private val httpClient: OkHttpClient,
    private val json: Json = Json { ignoreUnknownKeys = true },
) {
    private val baseUrl = baseUrl.trimEnd('/')
    /**
     * Create with persistent cookie storage (recommended for production).
     * Session cookies survive process death.
     */
    constructor(
        context: Context,
        baseUrl: String,
        tenantId: String = "default",
        json: Json = Json { ignoreUnknownKeys = true },
    ) : this(
        baseUrl = baseUrl,
        tenantId = tenantId,
        httpClient = OkHttpClient.Builder()
            .cookieJar(PersistentCookieJar(context))
            .build(),
        json = json,
    )

    private val pendingTokenMutex = Mutex()
    private val pendingTokenRequests = mutableMapOf<String, AccessToken>()

    private fun defaultHeaders(): MutableMap<String, String> = mutableMapOf(
        HEADER_TOKEN_MODE to "session",
        HEADER_TENANT_ID to tenantId,
    )

    // ---- Passkey Login ----

    /**
     * Begin a passkey login flow.
     *
     * @param oidcIdToken Optional OIDC ID token for pre-authenticated login.
     * @return Parsed challenge response with `challengeId` and `getOptions`.
     */
    suspend fun loginBegin(oidcIdToken: String? = null): JsonObject = withContext(Dispatchers.IO) {
        val headers = defaultHeaders()
        oidcIdToken?.let { headers["Authorization"] = "Bearer $it" }

        val response = post("/auth/passkey/login/begin", buildJsonObject {}, headers)
        TaggedBinary.decode(response).jsonObject
    }

    /**
     * Finish a passkey login flow.
     *
     * @param challengeId The challenge ID from loginBegin.
     * @param credential The serialized WebAuthn credential assertion.
     * @param oidcIdToken Optional OIDC ID token.
     * @return Login result with `uuid`, `displayName`, `tenantId`.
     */
    suspend fun loginFinish(
        challengeId: String,
        credential: JsonObject,
        oidcIdToken: String? = null,
    ): LoginFinishResult = withContext(Dispatchers.IO) {
        val headers = defaultHeaders()
        oidcIdToken?.let { headers["Authorization"] = "Bearer $it" }

        val body = buildJsonObject {
            put("challengeId", challengeId)
            put("credential", credential)
        }
        val response = post("/auth/passkey/login/finish", body, headers)
        json.decodeFromJsonElement(LoginFinishResult.serializer(), response)
    }

    // ---- Passkey Registration ----

    /**
     * Begin a passkey registration flow.
     *
     * @param inviteCode Optional invite code for gated registration.
     * @param oidcIdToken Optional OIDC ID token for pre-authenticated registration.
     * @return Parsed challenge response with `challengeId` and `createOptions`.
     */
    suspend fun registerBegin(
        inviteCode: String? = null,
        oidcIdToken: String? = null,
    ): JsonObject = withContext(Dispatchers.IO) {
        val headers = defaultHeaders()
        oidcIdToken?.let { headers["Authorization"] = "Bearer $it" }

        val body = buildJsonObject {
            put("tenantId", tenantId)
            inviteCode?.let { put("inviteCode", it) }
        }
        val response = post("/auth/passkey/register/begin", body, headers)
        TaggedBinary.decode(response).jsonObject
    }

    /**
     * Finish a passkey registration flow.
     *
     * @param challengeId The challenge ID from registerBegin.
     * @param credential The serialized WebAuthn credential attestation.
     * @param displayName Display name for the new user.
     * @param privateData Optional initial private data (encrypted keystore, as a string).
     * @param oidcIdToken Optional OIDC ID token.
     * @return Registration result with `uuid`, `displayName`, `tenantId`.
     */
    suspend fun registerFinish(
        challengeId: String,
        credential: JsonObject,
        displayName: String,
        privateData: String? = null,
        oidcIdToken: String? = null,
    ): RegisterFinishResult = withContext(Dispatchers.IO) {
        val headers = defaultHeaders()
        oidcIdToken?.let { headers["Authorization"] = "Bearer $it" }

        val body = buildJsonObject {
            put("challengeId", challengeId)
            put("displayName", displayName)
            put("credential", credential)
            if (privateData != null) {
                put("privateData", privateData)
            }
        }
        val response = post("/auth/passkey/register/finish", body, headers)
        json.decodeFromJsonElement(RegisterFinishResult.serializer(), response)
    }

    // ---- Token Endpoint ----

    /**
     * Request an access token from the AS token endpoint.
     * De-duplicates concurrent requests for the same audience/TAC combination.
     *
     * @param aud Target audience (e.g., "wallet-backend").
     * @param tac Token Access Control string (e.g., "rwlid").
     * @return Parsed [AccessToken] with claims.
     */
    suspend fun requestAccessToken(aud: String, tac: String? = null): AccessToken {
        val key = "$tenantId::$aud::${tac ?: ""}"

        // Check cache and perform network under same lock to prevent concurrent
        // duplicate requests - and, just as importantly, so that a
        // [clearTokenCache] taking the same lock cannot interleave between the
        // await and the store. Releasing it across the await would let a token
        // minted before a lifecycle cut-off be cached after the clear that
        // cut-off triggered (SID-AUTH-06).
        return pendingTokenMutex.withLock {
            pendingTokenRequests[key]?.let { cached ->
                if (!cached.isExpired()) return@withLock cached
                pendingTokenRequests.remove(key)
            }

            val token = withContext(Dispatchers.IO) {
                val body = buildJsonObject {
                    put("aud", aud)
                    tac?.let { put("tac", it) }
                    put("tenant_id", tenantId)
                }
                val response = post("/auth/token", body, defaultHeaders())
                val tokenResponse = json.decodeFromJsonElement(TokenResponse.serializer(), response)
                AccessToken(tokenResponse.accessToken)
            }

            pendingTokenRequests[key] = token
            token
        }
    }

    /**
     * Request an anonymous access token (no session cookie required).
     *
     * @param aud Target audience (e.g., "wallet-backend").
     * @param tac Token Access Control string (e.g., "rl").
     * @return Parsed [AccessToken] with claims.
     */
    suspend fun requestAnonymousToken(aud: String, tac: String? = null): AccessToken =
        requestKindedToken(aud, tac, kindFlag = "anonymous" to true)

    /**
     * Request the pseudonymous engine token (engine-parity.md §8 G3): a real,
     * authenticated session behind the mint, a fresh random pseudonym in the
     * token - rotating per mint, so the traffic it carries attributes to the
     * tenant, never to a person. The server caps the kind to `tac ⊆ "ri"`
     * (the engine's two flow gates).
     *
     * @param aud Target audience (`wallet-engine`).
     * @param tac Token Access Control string (defaults server-side to "ri").
     * @return Parsed [AccessToken] with claims.
     */
    suspend fun requestPseudonymousToken(aud: String, tac: String? = null): AccessToken =
        requestKindedToken(aud, tac, kindFlag = "pseudonymous" to true)

    /**
     * The AS's `/auth/token` request behind every kind: the pending-request
     * cache keyed by tenant/audience/tac/kind, the body built over the
     * common claims plus the kind's own flag (the anonymous and
     * pseudonymous kinds differ only in it - a `null` kindFlag is the
     * plain session form [requestAccessToken] posts).
     */
    private suspend fun requestKindedToken(
        aud: String,
        tac: String?,
        kindFlag: Pair<String, Boolean>? = null,
    ): AccessToken {
        val kind = kindFlag?.first ?: ""
        val key = "$tenantId::$aud::${tac ?: ""}::$kind"
        return pendingTokenMutex.withLock {
            pendingTokenRequests[key]?.let { cached ->
                if (!cached.isExpired()) return@withLock cached
                pendingTokenRequests.remove(key)
            }

            val token = withContext(Dispatchers.IO) {
                val body = buildJsonObject {
                    put("aud", aud)
                    tac?.let { put("tac", it) }
                    put("tenant_id", tenantId)
                    kindFlag?.let { put(it.first, it.second) }
                }
                val response = post("/auth/token", body, defaultHeaders())
                val tokenResponse = json.decodeFromJsonElement(TokenResponse.serializer(), response)
                AccessToken(tokenResponse.accessToken)
            }

            pendingTokenRequests[key] = token
            token
        }
    }

    // ---- Logout ----

    /**
     * End the current session.
     */
    /**
     * Drop every cached access token without touching the server session.
     *
     * [logout] clears this cache too, but it ends the session first, so it is
     * the wrong tool when the session must survive: after a wallet lifecycle
     * cut-off the SDK re-logs in, and a token minted before the cut-off is
     * refused with 401 however fresh it looks. Clearing here keeps the next
     * [requestAccessToken] from serving that stale token out of cache.
     */
    suspend fun clearTokenCache() {
        pendingTokenMutex.withLock {
            pendingTokenRequests.clear()
        }
    }

    /**
     * Clear every stored session cookie - including the persisted copy in
     * `siros_auth_cookies` if this client uses [PersistentCookieJar] - with
     * no network call. [clearTokenCache] alone leaves the AS session cookie
     * itself untouched: a device wipe that only cleared the token cache
     * could report complete while that cookie, in memory and on disk, still
     * re-authenticates this installation to the AS.
     */
    fun clearCookies() {
        when (val jar = httpClient.cookieJar) {
            is PersistentCookieJar -> jar.clear()
            is InMemoryCookieJar -> jar.clear()
        }
    }

    suspend fun logout(): Unit = withContext(Dispatchers.IO) {
        val request = Request.Builder()
            .url("$baseUrl/auth/session")
            .header(HEADER_TOKEN_MODE, "session")
            .header(HEADER_TENANT_ID, tenantId)
            .delete()
            .build()
        httpClient.newCall(request).execute().close()
        pendingTokenMutex.withLock {
            pendingTokenRequests.clear()
        }
    }

    // ---- HTTP Helpers ----

    private fun post(
        path: String,
        body: JsonObject,
        headers: Map<String, String> = emptyMap(),
    ): JsonObject {
        val requestBuilder = Request.Builder()
            .url("$baseUrl$path")
            .header("Content-Type", "application/json")
            .post(body.toString().toRequestBody("application/json".toMediaType()))

        headers.forEach { (k, v) -> requestBuilder.header(k, v) }

        val url = "$baseUrl$path"
        Timber.d("AS request: POST $url (tenant=$tenantId)")
        // One retry on the transport-level failure. THE INVARIANT: every
        // POST this client makes to the AS is idempotent — the token mints
        // issue a fresh token per call and the login steps are replayed by
        // their callers anyway — so a retry can never duplicate a side
        // effect. The transport failures (DNS, TCP connect, the TLS
        // handshake — the *.fly.dev resolution flake being the live case)
        // almost always mean the request never reached the server at all;
        // the POST-send timeouts are covered by the idempotency above. The
        // AS's own HTTP error codes (the 4xx/5xx responses) are NOT retried:
        // the server answered, and a retry would just draw the same refusal
        // (the session-dead family must surface immediately — the
        // handleAsTokenFailure contract).
        return runCatching {
            httpClient.newCall(requestBuilder.build()).execute()
        }.recoverCatching { first ->
            if (first !is java.io.IOException) throw first
            Timber.w(first, "AS request transport failure (retrying once): POST $url")
            Thread.sleep(250)
            try {
                httpClient.newCall(requestBuilder.build()).execute()
            } catch (second: java.io.IOException) {
                // The second transport failure surfaces — the raw evidence
                // for the flow's error, never swallowed.
                first.addSuppressed(second)
                throw first
            }
        }.getOrThrow().use { response ->
            val responseBody = response.body?.string()
                ?: throw AuthException("Empty response from $path")

            if (!response.isSuccessful) {
                Timber.e("AS request failed: ${response.code} — $url")
                // Carry the AS's stable error code (e.g. WALLET_SUSPENDED /
                // WALLET_REVOKED from a SID-AUTH-06 login refusal) so callers
                // can tell a lifecycle refusal from a plain 401/403.
                val errorBody = runCatching { json.parseToJsonElement(responseBody).jsonObject }.getOrNull()
                val errorCode = (errorBody?.get("error") as? kotlinx.serialization.json.JsonPrimitive)
                    ?.content?.takeIf { it.isNotBlank() } ?: "auth_failed"
                // The AS also sends a user-facing `message` - for a lifecycle
                // refusal it is what tells a suspended wallet from a revoked
                // one for the user - so carry it separately from the
                // developer-facing diagnostic below.
                val serverMessage = (errorBody?.get("message") as? kotlinx.serialization.json.JsonPrimitive)
                    ?.content?.takeIf { it.isNotBlank() }
                // `scope` says whether a lifecycle refusal is about this one
                // wallet instance or the whole wallet. The codes cannot carry
                // it - WALLET_REVOKED has meant both since the first release -
                // and it is what decides whether anything local may be
                // forgotten, so it must never be inferred from the message.
                val serverScope = (errorBody?.get("scope") as? kotlinx.serialization.json.JsonPrimitive)
                    ?.content?.takeIf { it.isNotBlank() }
                throw AuthException(
                    message = "AS request failed: ${response.code} — $path",
                    cause = null,
                    errorCode = errorCode,
                    code = response.code,
                    serverMessage = serverMessage,
                    serverScope = serverScope,
                )
            }

            Timber.d("AS response: ${response.code} — $path")
            json.parseToJsonElement(responseBody).jsonObject
        }
    }

    companion object {
        private const val HEADER_TOKEN_MODE = "X-Token-Mode"
        private const val HEADER_TENANT_ID = "X-Tenant-ID"
    }
}

/**
 * Result of a successful login via the AS.
 */
@Serializable
data class LoginFinishResult(
    val uuid: String,
    val displayName: String,
    val tenantId: String,
    val tenantDisplayName: String = "",
)

/**
 * Result of a successful registration via the AS.
 */
@Serializable
data class RegisterFinishResult(
    val uuid: String,
    val displayName: String,
    val tenantId: String,
    val tenantDisplayName: String = "",
)
