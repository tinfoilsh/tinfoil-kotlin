package sh.tinfoil

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import sh.tinfoil.internal.RouterDiscovery
import sh.tinfoil.testing.TestEnclave
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The attestation and router attestation relays, and the enclave client's use of a fetcher. */
class FetchersTest {
    private val enclave = TestEnclave()
    private val nonce = ByteArray(32) { it.toByte() }
    private val hex = nonce.joinToString("") { "%02x".format(it) }

    @AfterTest
    fun shutDown() {
        enclave.close()
    }

    private fun test(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(60.seconds) { block() } }

    @Test
    fun aRelaysPathsJoinUnderItsUrlWithOrWithoutATrailingSlash() {
        for (url in listOf("https://app.example/tinfoil", "https://app.example/tinfoil/")) {
            assertEquals(
                "https://app.example/tinfoil/.well-known/tinfoil-attestation?nonce=$hex&enclave=enclave.example",
                AttestationRelay(url).documentUrl("enclave.example", nonce).toString(),
                url,
            )
            assertEquals(
                "https://app.example/tinfoil/router-attestation?nonce=$hex",
                RouterDiscovery.url(RouterAttestationRelay(url).url, nonce, emptyList()).toString(),
                url,
            )
        }
        assertEquals(
            "https://app.example/.well-known/tinfoil-attestation?nonce=$hex&enclave=enclave.example",
            AttestationRelay("https://app.example").documentUrl("enclave.example", nonce).toString(),
        )
        assertEquals(
            "https://app.example/router-attestation?nonce=$hex",
            RouterDiscovery.url(RouterAttestationRelay("https://app.example").url, nonce, emptyList()).toString(),
        )
        assertEquals(
            "https://app.example:8443/a/b/.well-known/tinfoil-attestation?nonce=$hex&enclave=enclave.example%3A8443",
            AttestationRelay("https://app.example:8443/a/b").documentUrl("enclave.example:8443", nonce).toString(),
            "the enclave's host and port are one encoded query value",
        )
        assertEquals(
            "http://localhost:8080/tinfoil/router-attestation?nonce=$hex",
            RouterDiscovery.url(RouterAttestationRelay("http://localhost:8080/tinfoil").url, nonce, emptyList()).toString(),
        )
        assertEquals(AttestationRelay("https://app.example/x/"), AttestationRelay("https://app.example/x"))
        assertEquals(RouterAttestationRelay("https://app.example/x/"), RouterAttestationRelay("https://app.example/x"))
    }

    @Test
    fun excludedHostsAreEachEncodedAsAQueryValueAndJoinedByCommas() {
        val base = RouterAttestationRelay("https://app.example/tinfoil").url
        assertEquals(
            "https://app.example/tinfoil/router-attestation?nonce=$hex&exclude=a.example,b.example%3A8443,%5B2001%3Adb8%3A%3A1%5D%3A443",
            RouterDiscovery.url(base, nonce, listOf("a.example", "b.example:8443", "[2001:db8::1]:443")).toString(),
        )
        assertEquals(
            "https://app.example/tinfoil/router-attestation?nonce=$hex&exclude=a%2Cb%26c%3Dd%20e~f",
            RouterDiscovery.url(base, nonce, listOf("a,b&c=d e~f")).toString(),
            "nothing in a host can add a parameter or split the list",
        )
        assertEquals(
            "https://atc.tinfoil.sh/router-attestation?nonce=$hex",
            RouterDiscovery.url(RouterDiscovery.Settings().endpoint, nonce, emptyList()).toString(),
            "Tinfoil's endpoint",
        )
        assertFailsWith<ConfigurationException> { RouterDiscovery.url(base, ByteArray(16), emptyList()) }
    }

    @Test
    fun aRelayUrlThatBreaksTheRulesForRouteUrlsIsRefusedWhenTheRelayIsMade() {
        val refused = listOf(
            "", "/tinfoil", "app.example/tinfoil", "ftp://app.example/", "http://app.example/tinfoil",
            "http://app.localhost/", "http://0.0.0.0:8080/", "https://user:hunter2@app.example/", "https://@app.example/",
            "https://app.example/?hunter2", "https://app.example/?", "https://app.example/#hunter2", "https://app.example/#",
        )
        for (url in refused) {
            for (make in listOf<(String) -> Any>(::AttestationRelay, ::RouterAttestationRelay)) {
                val error = assertFailsWith<ConfigurationException>(url) { make(url) }
                assertFalse(error.toString().contains("hunter2"), "$url: $error")
            }
        }
        for (url in listOf("http://localhost:8080/tinfoil", "http://127.0.0.1:8080/", "http://[::1]:8080/", "https://app.example")) {
            AttestationRelay(url)
            RouterAttestationRelay(url)
        }
    }

    @Test
    fun aRelayOnThisMachineIsReachedOverHttp() = test {
        val relay = MockWebServer().apply { start() }
        try {
            relay.enqueue(MockResponse().setBody("the document"))
            relay.enqueue(MockResponse().setBody("the router's document").setHeader("Tinfoil-Router-Host", "router.example:8443"))
            val url = "http://localhost:${relay.port}/tinfoil"

            assertContentEquals("the document".toByteArray(), AttestationRelay(url).fetchAttestation("enclave.example", nonce))
            val candidate = RouterAttestationRelay(url).fetchRouterAttestation(nonce, listOf("a.example", "b.example:8443"))
            assertEquals(RouterAttestation("router.example:8443", "the router's document".toByteArray()), candidate)

            for (request in listOf(relay.takeRequest(), relay.takeRequest())) {
                assertEquals("tinfoil-kt", request.getHeader("Tinfoil-SDK"))
                assertNotNull(request.getHeader("Tinfoil-SDK-Version"))
                assertNull(request.getHeader("Authorization"))
                assertEquals(
                    if (request.path!!.contains("router-attestation")) {
                        "/tinfoil/router-attestation?nonce=$hex&exclude=a.example,b.example%3A8443"
                    } else {
                        "/tinfoil/.well-known/tinfoil-attestation?nonce=$hex&enclave=enclave.example"
                    },
                    request.path,
                )
            }
        } finally {
            relay.shutdown()
        }
    }

    @Test
    fun aRelaysErrorStatusIsANetworkFailure() = test {
        val relay = MockWebServer().apply { start() }
        try {
            relay.enqueue(MockResponse().setResponseCode(502))
            val error = assertFailsWith<NetworkException> {
                AttestationRelay("http://localhost:${relay.port}/").fetchAttestation("enclave.example", nonce)
            }
            assertEquals(502, error.status)

            relay.enqueue(MockResponse().setResponseCode(503).setHeader("Tinfoil-Router-Host", "router.example"))
            val routers = assertFailsWith<NetworkException> {
                RouterAttestationRelay("http://localhost:${relay.port}/").fetchRouterAttestation(nonce, emptyList())
            }
            assertEquals(503, routers.status)
        } finally {
            relay.shutdown()
        }
    }

    @Test
    fun aRouterAttestationResponseThatNamesNoValidRouterIsANetworkFailure() = test {
        val relay = MockWebServer().apply { start() }
        try {
            val url = "http://localhost:${relay.port}/"
            val responses = mapOf(
                "no header" to MockResponse().setBody("document"),
                "an empty header" to MockResponse().setBody("document").setHeader("Tinfoil-Router-Host", ""),
                "a URL" to MockResponse().setBody("document").setHeader("Tinfoil-Router-Host", "https://router.example/"),
                "a path" to MockResponse().setBody("document").setHeader("Tinfoil-Router-Host", "router.example/v1"),
                "user information" to MockResponse().setBody("document").setHeader("Tinfoil-Router-Host", "user@router.example"),
                "a query" to MockResponse().setBody("document").setHeader("Tinfoil-Router-Host", "router.example?x"),
                "two routers" to MockResponse().setBody("document")
                    .addHeader("Tinfoil-Router-Host", "a.example").addHeader("Tinfoil-Router-Host", "b.example"),
                "a body over the limit" to MockResponse().setBody(okio.Buffer().write(ByteArray((32 shl 20) + 1)))
                    .setHeader("Tinfoil-Router-Host", "router.example"),
            )
            for ((name, response) in responses) {
                relay.enqueue(response)
                assertFailsWith<NetworkException>(name) { RouterAttestationRelay(url).fetchRouterAttestation(nonce, emptyList()) }
            }
        } finally {
            relay.shutdown()
        }
    }

    @Test
    fun aRelayFetchThatTheCallerCancelsIsCancelled() = test {
        val relay = MockWebServer().apply { start() }
        try {
            relay.enqueue(MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE))
            relay.enqueue(MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE))
            val url = "http://localhost:${relay.port}/"
            val fetches = listOf<suspend () -> Any>(
                { AttestationRelay(url).fetchAttestation("enclave.example", nonce) },
                { RouterAttestationRelay(url).fetchRouterAttestation(nonce, emptyList()) },
            )
            for ((i, fetch) in fetches.withIndex()) {
                val fetching = async(Dispatchers.Default) { fetch() }
                while (relay.requestCount <= i) {
                    delay(10)
                }
                fetching.cancel()
                val error = assertFailsWith<CancellationException> { fetching.await() }
                assertFalse(TinfoilException::class.isInstance(error), "no SDK category")
            }
        } finally {
            relay.shutdown()
        }
    }

    @Test
    fun aRouterAttestationCopiesItsDocumentAndDoesNotPrintIt() {
        val bytes = "document".toByteArray()
        val attestation = RouterAttestation("router.example", bytes)
        bytes[0] = 'X'.code.toByte()
        attestation.document[1] = 'X'.code.toByte()
        assertContentEquals("document".toByteArray(), attestation.document)
        assertEquals("RouterAttestation(host=router.example, document=8 bytes)", attestation.toString())
        assertEquals(RouterAttestation("router.example", "document".toByteArray()).hashCode(), attestation.hashCode())
    }

    @Test
    fun anEnclaveClientObtainsEveryDocumentFromItsFetcher() = test {
        val asked = CopyOnWriteArrayList<String>()
        val client = enclave.client(fetchAttestation = { host, nonce ->
            asked += host
            assertEquals(32, nonce.size)
            "a document".toByteArray()
        })

        client.reverify()
        enclave.clock.advance(enclave.lifetimeSeconds)
        client.ensureVerified()

        assertEquals(listOf(enclave.host, enclave.host, enclave.host), asked.toList())
        assertEquals(0, enclave.fetches, "nothing was fetched through any other way")
        assertEquals(0, enclave.server.requestCount)
    }

    @Test
    fun aFetchersFailureIsTriedOnceMoreAndAConfigurationErrorIsNot() = test {
        val calls = CopyOnWriteArrayList<String>()
        assertFailsWith<NetworkException> {
            enclave.client(fetchAttestation = { _, _ -> calls += "network"; throw java.io.IOException("down") })
        }
        assertFailsWith<ConfigurationException> {
            enclave.client(fetchAttestation = { _, _ -> calls += "configuration"; throw ConfigurationException("no") })
        }
        assertEquals(listOf("network", "network", "configuration"), calls.toList())
        assertTrue(enclave.server.requestCount == 0)
    }
}
