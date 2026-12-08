package io.mosip.vercred.vcverifier.networkManager

import io.mosip.vercred.vcverifier.exception.NetworkManagerClientExceptions
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.Buffer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

class NetworkManagerClientBytesTest {

    private lateinit var server: MockWebServer

    @BeforeEach
    fun setup() {
        server = MockWebServer()
        server.start()
        NetworkManagerClient.callTimeoutSeconds = NetworkManagerClient.HTTP_CALL_TIMEOUT_SECONDS
    }

    @AfterEach
    fun teardown() {
        NetworkManagerClient.callTimeoutSeconds = NetworkManagerClient.HTTP_CALL_TIMEOUT_SECONDS
        server.shutdown()
    }

    @Test
    fun `certificate resource does not follow redirects`() {
        val url = server.url("/certificate").toString()
        for (location in listOf(server.url("/redirect-target"), server.url("/redirect-target").newBuilder().scheme("https").build())) {
            server.enqueue(MockResponse().setResponseCode(302).setHeader("Location", location.toString()))
            val failure = assertThrows(NetworkManagerClientExceptions.NetworkRequestFailed::class.java) {
                NetworkManagerClient.sendHTTPRequestForResource(url)
            }
            assertTrue(failure.message.orEmpty().contains("302"))
            assertEquals("/certificate", server.takeRequest().path)
        }
        assertEquals(2, server.requestCount)
    }

    @Test
    fun `certificate resource reports server errors and rejects oversized responses`() {
        val url = server.url("/certificate").toString()
        for (status in listOf(404, 500)) {
            server.enqueue(MockResponse().setResponseCode(status))
            val failure = assertThrows(NetworkManagerClientExceptions.NetworkRequestFailed::class.java) {
                NetworkManagerClient.sendHTTPRequestForResource(url)
            }
            assertTrue(failure.message.orEmpty().contains(status.toString()))
        }
        server.enqueue(MockResponse().setChunkedBody(Buffer().write(ByteArray(64 * 1024 + 1)), 8192))
        val oversized = assertThrows(NetworkManagerClientExceptions.NetworkRequestFailed::class.java) {
            NetworkManagerClient.sendHTTPRequestForResource(url)
        }
        assertTrue(oversized.message.orEmpty().contains("65536 bytes"))
    }

    @Test
    fun `certificate resource times out when the response exceeds its deadline`() {
        server.enqueue(MockResponse().setHeadersDelay(11, TimeUnit.SECONDS))
        assertThrows(NetworkManagerClientExceptions.NetworkRequestTimeout::class.java) {
            NetworkManagerClient.sendHTTPRequestForResource(server.url("/certificate").toString())
        }
    }

    @Test
    fun `body within maxBytes is returned`() {
        val payload = "status-list-cwt".toByteArray(StandardCharsets.UTF_8)
        server.enqueue(MockResponse().setResponseCode(200).setBody(String(payload, StandardCharsets.UTF_8)))

        val result = NetworkManagerClient.sendHTTPRequestForBytes(
            server.url("/status").toString(),
            HttpMethod.GET,
            maxBytes = 1024
        )

        assertTrue(result.contentEquals(payload))
    }

    @Test
    fun `content-length larger than maxBytes is rejected`() {
        val payload = ByteArray(32) { 1 }
        server.enqueue(MockResponse().setResponseCode(200).setBody(Buffer().write(payload)))

        val exception = assertThrows(NetworkManagerClientExceptions.NetworkRequestFailed::class.java) {
            NetworkManagerClient.sendHTTPRequestForBytes(
                server.url("/status").toString(),
                HttpMethod.GET,
                maxBytes = 8
            )
        }
        assertTrue(exception.message!!.contains("exceeds"))
    }

    @Test
    fun `chunked body larger than maxBytes is rejected`() {
        val payload = ByteArray(32) { 2 }
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setChunkedBody(Buffer().write(payload), 5)
        )

        val exception = assertThrows(NetworkManagerClientExceptions.NetworkRequestFailed::class.java) {
            NetworkManagerClient.sendHTTPRequestForBytes(
                server.url("/status").toString(),
                HttpMethod.GET,
                maxBytes = 8
            )
        }
        assertTrue(exception.message!!.contains("exceeds"))
        assertEquals("/status", server.takeRequest().path)
    }

    @Test
    fun `unsuccessful response is closed and reported as a failed request`() {
        server.enqueue(MockResponse().setResponseCode(404).setBody("not found"))

        val exception = assertThrows(NetworkManagerClientExceptions.NetworkRequestFailed::class.java) {
            NetworkManagerClient.sendHTTPRequestForBytes(
                server.url("/status").toString(),
                HttpMethod.GET
            )
        }
        assertTrue(exception.message!!.contains("404"))
        assertEquals("/status", server.takeRequest().path)
    }

    @Test
    fun `slow chunked response exceeds call timeout`() {
        NetworkManagerClient.callTimeoutSeconds = 1L
        val payload = ByteArray(4) { 3 }
        server.enqueue(
            MockResponse()
                .setResponseCode(200)
                .setChunkedBody(Buffer().write(payload), 1)
                .throttleBody(1, 600, TimeUnit.MILLISECONDS)
        )

        assertThrows(NetworkManagerClientExceptions.NetworkRequestTimeout::class.java) {
            NetworkManagerClient.sendHTTPRequestForBytes(
                server.url("/status").toString(),
                HttpMethod.GET,
                maxBytes = 1024
            )
        }
    }
}
