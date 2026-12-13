package org.siros.sdk.credentials.fetch

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class BoundedHttpTest {
    private lateinit var server: MockWebServer
    private val client = OkHttpClient()

    @Before fun setUp() { server = MockWebServer().apply { start() } }
    @After fun tearDown() { server.shutdown() }

    private fun response() = client.newCall(Request.Builder().url(server.url("/")).build()).execute()

    @Test fun `overflow is rejected before the complete body is buffered`() {
        server.enqueue(MockResponse().setChunkedBody("01234567890", 2))
        response().use { assertNull(BoundedHttp.readBody(it, 10)) }
    }

    @Test fun `a declared oversized body is rejected and exact cap passes`() {
        server.enqueue(MockResponse().setBody("01234567890").setHeader("Content-Length", "11"))
        response().use { assertNull(BoundedHttp.readBody(it, 10)) }
        server.enqueue(MockResponse().setBody("0123456789"))
        response().use { assertArrayEquals("0123456789".toByteArray(), BoundedHttp.readBody(it, 10)) }
    }
}
