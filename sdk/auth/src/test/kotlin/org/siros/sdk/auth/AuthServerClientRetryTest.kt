// The retry-once transport test for the AS client — the live finding
// (2026-12-09): a delete flow's first token mint failed with the request
// never reaching the AS (the *.fly.dev DNS/TLS flake on the phone's
// network; the AS's logs carried no request at all), the retry seconds
// later worked. The transport failure class must be absorbed by ONE retry
// before surfacing — the invariant that makes it safe: every POST this
// client makes to the AS is idempotent (the mints issue fresh tokens, the
// login steps replay), and the transport failures almost always mean the
// request never left. Pinned here: the first transport failure is
// absorbed and the mint succeeds on the second attempt; and the AS's own
// HTTP error codes are NOT retried — the session-dead family surfaces
// immediately (the handleAsTokenFailure contract).

package org.siros.sdk.auth

import kotlinx.coroutines.runBlocking
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.siros.sdk.credentials.AuthException
import java.io.IOException
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

class AuthServerClientRetryTest {

    private lateinit var server: MockWebServer
    private lateinit var client: AuthServerClient
    private val flakeCount = AtomicInteger(0)

    /** Throws once on the first request, passes every later one through. */
    private val flakeOnceInterceptor = Interceptor { chain ->
        if (flakeCount.getAndIncrement() == 0) {
            throw IOException("the request never left: the DNS/TLS flake")
        }
        chain.proceed(chain.request())
    }

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        client = AuthServerClient(
            baseUrl = server.url("/").toString().trimEnd('/'),
            tenantId = "test-tenant",
            httpClient = OkHttpClient.Builder()
                .addInterceptor(flakeOnceInterceptor)
                .cookieJar(InMemoryCookieJar())
                .build(),
        )
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    private fun buildJwt(payload: String): String {
        val header = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("""{"alg":"RS256","typ":"JWT"}""".toByteArray())
        val body = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(payload.toByteArray())
        val signature = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("fake".toByteArray())
        return "$header.$body.$signature"
    }

    @Test
    fun `a transport failure is retried once and the mint succeeds`() = runBlocking {
        val exp = (System.currentTimeMillis() / 1000) + 3600
        val jwt = buildJwt("""{"sub":"u","aud":"wallet-backend","tenant_id":"t1","tac":"rwl","exp":$exp}""")
        server.enqueue(MockResponse()
            .setBody("""{"access_token":"$jwt","token_type":"Bearer","expires_in":3600}""")
            .setHeader("Content-Type", "application/json"))

        val token = client.requestAccessToken("wallet-backend", "rwl")

        assertEquals("wallet-backend", token.aud)
        assertEquals("the retry reached the server exactly once",
                     1, server.requestCount)
        assertEquals("exactly two transport attempts: the flake and the pass",
                     2, flakeCount.get())
    }

    @Test
    fun `the AS's own 401 is NOT retried - the session-dead family surfaces immediately`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(401)
            .setBody("""{"error":"auth_failed"}""")
            .setHeader("Content-Type", "application/json"))

        try {
            client.requestAccessToken("wallet-backend", "rwl")
            fail("the 401 must surface")
        } catch (e: AuthException) {
            assertEquals(401, e.code)
        }
        assertEquals("the HTTP refusal is never replayed", 1, server.requestCount)
    }
}
