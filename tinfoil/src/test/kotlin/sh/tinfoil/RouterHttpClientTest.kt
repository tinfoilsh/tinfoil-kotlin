package sh.tinfoil

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import sh.tinfoil.internal.EnclaveConnection
import sh.tinfoil.internal.Internals
import sh.tinfoil.internal.RouterDiscovery
import sh.tinfoil.internal.transport.HttpSettings
import sh.tinfoil.internal.transport.UserCacheSecret
import sh.tinfoil.internal.verification.DocumentFetcher
import sh.tinfoil.internal.verification.AttestationVerifier
import sh.tinfoil.testing.FakeVerifier
import sh.tinfoil.testing.ENCAPSULATED_KEY_HEADER
import sh.tinfoil.testing.ENCLAVE_URL_HEADER
import sh.tinfoil.testing.SealingDispatcher
import sh.tinfoil.testing.SealingKey
import sh.tinfoil.testing.containsText
import sh.tinfoil.testing.TestAuthority
import sh.tinfoil.testing.VerifierRequest
import sh.tinfoil.testing.standInVerifiers
import sh.tinfoil.testing.TestClock
import sh.tinfoil.testing.awaitUntil
import sh.tinfoil.testing.facts
import sh.tinfoil.testing.rejection
import sh.tinfoil.testing.sentCacheMembers
import sh.tinfoil.testing.sentCacheSalt
import sh.tinfoil.testing.sentCacheSecret
import sh.tinfoil.testing.fingerprint
import sh.tinfoil.testing.httpsServer
import sh.tinfoil.testing.verification
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource
import kotlin.time.TimeSource

class RouterHttpClientTest {
    private val authority = TestAuthority()
    private val clock = TestClock()
    private val closeables = CopyOnWriteArrayList<AutoCloseable>()

    /** Every pin that a document was verified against. */
    private val pins = CopyOnWriteArrayList<Pin>()

    /**
     * Endorses the TLS key that a document names, so that each router
     * decides what its own attestation says. A document that names the
     * nonce that it answers passes only against that nonce.
     */
    private val verifier = FakeVerifier { document, nonce, pin ->
        pins += pin
        val match = DOCUMENT.matchEntire(document.toString(Charsets.UTF_8))
            ?: throw rejection(VerificationLayer.QUOTE, "the document does not verify")
        val (fingerprint, answered) = match.destructured
        if (answered.isNotEmpty() && answered != hex(nonce)) {
            throw rejection(VerificationLayer.QUOTE, "the document answers another nonce")
        }
        verification(fingerprint, clock().plusSeconds(3600), hpkePublicKey = hpkeKeys[fingerprint]?.publicKey)
    }

    /** The HPKE key that each router holds, by the TLS key that its attestation names. */
    private val hpkeKeys = java.util.concurrent.ConcurrentHashMap<String, SealingKey>()

    /**
     * A router: one HTTPS server that serves its attestation document and
     * takes requests. Discovery obtains its document through the router
     * endpoint instead, which asks [attestation] for it.
     */
    private inner class Router {
        val certificate = authority.issue()
        var server: MockWebServer = httpsServer(certificate)
            private set
        val host = "localhost:${server.port}"

        /** Fetches of the router's attestation document from the router itself. */
        val fetches = AtomicInteger()

        /** Times that the router endpoint proposed the router. */
        val proposals = AtomicInteger()
        val requests = CopyOnWriteArrayList<RecordedRequest>()

        /** The HPKE key that the router holds, and what it does with sealed requests. */
        val key = SealingKey()
        val sealing = SealingDispatcher({ key }) { it.reply("sealed by $host") }

        /** The router's attestation document for a nonce, in hex, as a response. */
        @Volatile
        var attestation: (nonce: String) -> MockResponse = { nonce -> MockResponse().setBody(documentFor(certificate.fingerprint, nonce)) }

        private val dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse =
                if (request.path!!.startsWith("/.well-known/tinfoil-attestation?nonce=")) {
                    fetches.incrementAndGet()
                    attestation(request.requestUrl!!.queryParameter("nonce")!!)
                } else if (request.getHeader(ENCAPSULATED_KEY_HEADER) != null) {
                    requests += request
                    sealing.dispatch(request)
                } else {
                    requests += request
                    MockResponse().setBody("from $host")
                }
        }

        init {
            closeables += AutoCloseable { server.shutdown() }
            hpkeKeys[certificate.fingerprint] = key
            server.dispatcher = dispatcher
        }

        /**
         * Replaces the server with one at the same address that holds a
         * certificate with another key, which the test authority issued
         * too, and that still serves the first attestation document: what
         * a host does that passes on an attestation that is not its own.
         */
        fun presentAnotherKey() {
            server.shutdown()
            server = httpsServer(authority.issue(), server.port).also { it.dispatcher = dispatcher }
        }

        fun unreachable() = apply { attestation = { MockResponse().setResponseCode(503) } }

        fun unverifiable() = apply { attestation = { MockResponse().setBody("not a document that verifies") } }

        /** Has the router answer every fetch of its document with one for another nonce. */
        fun stale() = apply { attestation = { MockResponse().setBody(documentFor(certificate.fingerprint, "00".repeat(32))) } }
    }

    /**
     * A host that accepts connections and never completes a TLS handshake,
     * with a document that verifies.
     */
    private inner class StalledHost : AutoCloseable {
        private val listener = ServerSocket(0)
        val host = "localhost:${listener.localPort}"
        val accepted = AtomicInteger()
        private val held = CopyOnWriteArrayList<Socket>()
        val fingerprint = authority.issue().fingerprint

        init {
            closeables += this
            thread(isDaemon = true) {
                while (true) {
                    val socket = try {
                        listener.accept()
                    } catch (_: java.io.IOException) {
                        return@thread
                    }
                    held += socket
                    accepted.incrementAndGet()
                }
            }
        }

        /** Whether every connection that it accepted has been closed by the client. */
        fun allClosedByClient(): Boolean = held.all { socket ->
            try {
                socket.soTimeout = 1
                // What the client sent, its handshake's first message, is
                // read past.
                while (socket.getInputStream().read() != -1) {
                    continue
                }
                true
            } catch (_: java.net.SocketTimeoutException) {
                false
            } catch (_: java.io.IOException) {
                true
            }
        }

        override fun close() {
            listener.close()
            held.forEach { it.close() }
        }
    }

    private val fallback = Router()

    /** Tinfoil's router endpoint, as each test has it answer. */
    private val endpoint: MockWebServer = httpsServer(authority.issue()).also { server ->
        closeables += AutoCloseable { server.shutdown() }
    }

    /** Every request that the router endpoint received, in order. */
    private val asked = CopyOnWriteArrayList<RecordedRequest>()

    /** Has the router endpoint answer each request with [answer]. */
    private fun serveEndpoint(answer: (RecordedRequest) -> MockResponse) {
        endpoint.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                asked += request
                return answer(request)
            }
        }
    }

    /**
     * Has the router endpoint propose the first of [routers] that a
     * request does not exclude, with its document for the request's nonce,
     * and answer `503` once none is left, as Tinfoil's does.
     */
    private fun serveRouters(vararg routers: Router) = serveEndpoint { request ->
        val exclude = excludeOf(request)
        val router = routers.firstOrNull { router -> exclude.none { it.equals(router.host, ignoreCase = true) } }
            ?: return@serveEndpoint MockResponse().setResponseCode(503)
        router.proposals.incrementAndGet()
        router.attestation(nonceOf(request)).setHeader(HOST_HEADER, router.host)
    }

    init {
        serveRouters()
    }

    /** What each client asked of the verifier library's constructor. */
    private val verifierRequests = CopyOnWriteArrayList<VerifierRequest>()

    private fun internals(
        budget: Duration = 30.seconds,
        fetchTimeout: Duration = 30.seconds,
        timeSource: TimeSource = TimeSource.Monotonic,
        fallbackHost: String = fallback.host,
        verifier: AttestationVerifier = this.verifier,
    ) = Internals(
        http = HttpSettings(trust = authority.trust),
        clock = clock,
        retryDelay = 1.milliseconds,
        discovery = RouterDiscovery.Settings(
            endpoint = endpoint.url("/"),
            fallback = fallbackHost,
            budget = budget,
            fetchTimeout = fetchTimeout,
            timeSource = timeSource,
        ),
        newVerifier = standInVerifiers(verifier, verifierRequests),
    )

    private suspend fun client(
        transport: Transport = Transport.Tls,
        fetchAttestation: AttestationFetcher? = null,
        fetchRouterAttestation: RouterAttestationFetcher? = null,
        policy: Policy = Policy(),
        userCacheSecret: String? = null,
        verificationCheck: VerificationCheck? = null,
        onVerificationAttempt: ((host: String, attempt: VerificationAttempt) -> Unit)? = null,
        internals: Internals = internals(),
    ): RouterHttpClient = RouterHttpClient.create(internals) {
        this.transport = transport
        this.fetchAttestation = fetchAttestation
        this.fetchRouterAttestation = fetchRouterAttestation
        this.policy = policy
        this.userCacheSecret = userCacheSecret
        this.verificationCheck = verificationCheck
        this.onVerificationAttempt = onVerificationAttempt
    }.also { closeables += it }

    @AfterTest
    fun shutDown() {
        closeables.reversed().forEach { it.close() }
    }

    private fun test(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(60.seconds) { block() } }

    private val routerPin = Pin(repo = "tinfoilsh/confidential-model-router", project = "tinfoilsh/confidential-model-router")

    // Choosing a router.

    @Test
    fun theFirstCandidateThatVerifiesIsChosenWithTheDocumentThatCameWithIt() = test {
        val first = Router()
        val second = Router()
        serveRouters(first, second)
        val results = CopyOnWriteArrayList<Pair<String, VerificationAttempt>>()

        val client = client(onVerificationAttempt = { host, result -> results += host to result })

        assertEquals(first.host, client.enclave)
        assertEquals("https://${first.host}/", client.baseUrl.toString())
        assertEquals(Transport.Tls, client.transport)
        assertEquals(first.certificate.fingerprint, client.lastVerificationAttempt().facts?.tlsPublicKeyFingerprint)
        assertSame(client.lastVerificationAttempt()?.report, client.ensureVerified())
        assertEquals(0, first.fetches.get(), "the candidate's document came with it, and it is not verified a second time")
        assertEquals(1, first.proposals.get())
        assertEquals(0, second.proposals.get() + second.fetches.get() + fallback.fetches.get())
        assertEquals(listOf(routerPin), pins.distinct(), "every router is verified against the router's pin")
        awaitUntil { results.isNotEmpty() }
        assertEquals(first.host, results.single().first)
        assertSame(client.lastVerificationAttempt()?.report, results.single().second.report)

        val request = asked.single()
        assertEquals("GET", request.method)
        assertEquals("/router-attestation", request.requestUrl!!.encodedPath)
        assertEquals(listOf("nonce"), request.requestUrl!!.queryParameterNames.toList(), "the first fetch excludes nothing")
        assertTrue(Regex("[0-9a-f]{64}").matches(nonceOf(request)))
        assertEquals(listOf(nonceOf(request)), verifier.nonces.toList(), "the document is verified against the nonce that was sent")
        assertEquals("tinfoil-kt", request.getHeader(DocumentFetcher.SDK_NAME_HEADER))
        assertNotNull(request.getHeader(DocumentFetcher.SDK_VERSION_HEADER))
        assertNull(request.getHeader("Authorization"))

        client.execute(Request.Builder().url(client.baseUrl.resolve("v1/models")!!).build()).use {
            assertEquals("from ${first.host}", it.body!!.string())
        }
        client.newCall(Request.Builder().url(client.baseUrl.resolve("v1/models")!!).build()).execute().close()
        assertEquals(2, first.requests.size)
        assertEquals(0, second.requests.size + fallback.requests.size)
    }

    @Test
    fun aCandidateThatFailsIsExcludedFromTheNextFetchWhichHasAFreshNonce() = test {
        val unverifiable = Router().unverifiable()
        val stale = Router().stale()
        val rejected = Router()
        val keyless = Router().apply { attestation = { MockResponse().setBody("malformed") } }
        val closed = Router().apply { server.shutdown() }
        val good = Router()
        val later = Router()
        serveRouters(unverifiable, stale, rejected, keyless, closed, good, later)
        val checked = CopyOnWriteArrayList<String?>()
        val results = CopyOnWriteArrayList<Pair<String, VerificationAttempt>>()

        val client = client(
            verificationCheck = {
                checked += it.tlsPublicKeyFingerprint
                if (it.tlsPublicKeyFingerprint == rejected.certificate.fingerprint) {
                    throw IllegalStateException("not this router")
                }
            },
            onVerificationAttempt = { host, result -> results += host to result },
        )

        assertEquals(good.host, client.enclave)
        val tried = listOf(unverifiable, stale, rejected, keyless, closed, good)
        for (router in tried) {
            assertEquals(1, router.proposals.get(), "each candidate is tried once")
            assertEquals(0, router.fetches.get(), "and not fetched again")
        }
        assertEquals(0, later.proposals.get())
        assertEquals(0, fallback.fetches.get())
        assertEquals(
            tried.indices.map { n -> tried.take(n).map { it.host } },
            asked.map(::excludeOf),
            "each fetch excludes the candidates that failed, in the order that they failed",
        )
        assertEquals(tried.size, asked.map(::nonceOf).toSet().size, "a fresh nonce for each candidate")
        assertEquals(asked.map(::nonceOf), verifier.nonces.toList(), "each document against the nonce that was sent for it")
        assertEquals<List<String?>>(
            listOf(rejected.certificate.fingerprint, "malformed", closed.certificate.fingerprint, good.certificate.fingerprint),
            checked,
        )
        // Every candidate is reported, with its own host; the client
        // describes the one that it chose.
        awaitUntil { results.size >= tried.size }
        Thread.sleep(50)
        assertEquals(tried.map { it.host }, results.map { it.first })
        // A key that no connection can be pinned to fails the verification;
        // a host that cannot be reached fails after it.
        assertEquals(listOf(false, false, false, false, true, true), results.map { it.second.report != null })
        assertIs<VerificationException>(assertIs<AttestationException>(results[0].second.error).cause)
        assertTrue(rejectedReport(results[1].second.error).steps.any { it.message == "the document answers another nonce" })
        assertSame(client.lastVerificationAttempt()?.report, results.last().second.report)
        assertSame(client.lastVerificationAttempt()?.report, client.currentVerification(), "the chosen router's")
        assertEquals(0, listOf(unverifiable, stale, rejected, keyless, closed, later).sumOf { it.requests.size })
    }

    @Test
    fun eachCandidatesReportNamesItsOwnRouter() = test {
        val unverifiable = Router().unverifiable()
        val good = Router()
        serveRouters(unverifiable, good)
        val results = CopyOnWriteArrayList<Pair<String, VerificationAttempt>>()

        val client = client(onVerificationAttempt = { host, result -> results += host to result })

        awaitUntil { results.size == 2 }
        assertEquals(unverifiable.host, jsonHost(rejectedReport(results[0].second.error)))
        assertEquals(good.host, jsonHost(results[1].second.report))
        assertEquals(good.host, jsonHost(client.currentVerification()))
        assertEquals(good.host, jsonHost(client.lastVerificationAttempt()?.report))
        assertEquals(good.host, jsonHost(client.ensureVerified()))
        assertEquals(good.host, jsonHost(client.reverify()))
    }

    @Test
    fun discoveryHasTinfoilsEndpointFallbackPinAndBounds() {
        assertEquals("https://atc.tinfoil.sh/", RouterDiscovery.ENDPOINT)
        assertEquals("https://atc.tinfoil.sh/", RouterDiscovery.Settings().endpoint.toString())
        assertEquals("router-attestation", RouterDiscovery.PATH)
        assertEquals("Tinfoil-Router-Host", RouterDiscovery.HOST_HEADER)
        assertEquals("inference.tinfoil.sh", RouterDiscovery.FALLBACK_ROUTER)
        assertEquals(30.seconds, RouterDiscovery.BUDGET)
        assertEquals(30.seconds, RouterDiscovery.Settings().fetchTimeout)
        assertEquals(32L shl 20, RouterDiscovery.MAX_DOCUMENT_BYTES)
        assertEquals(routerPin, RouterDiscovery.ROUTER_PIN)
    }

    @Test
    fun aRouterHostIsAcceptedInOnlyOneSpelling() {
        val accepted = listOf(
            "router.example", "ROUTER.example", "router.example:8443", "a", "192.0.2.1", "192.0.2.1:8443",
            "[2001:db8::1]", "[2001:DB8::1]:8443", "[::1]", "a.example:444", "a.example:4430", "a".repeat(63) + ".example", "a.example:65535",
            (1..63).joinToString(".") { "abc" }.take(253).trimEnd('.'),
            "0.0.0.0", "255.255.255.255", "1x.example", "a.0b",
        )
        for (host in accepted) {
            assertTrue(RouterDiscovery.isRouterHost(host), host)
        }
        val rejected = listOf(
            "", "router-%61.example", "a.example%3A443", "a.example,b.example", "a.example, b.example", "a.example.",
            "a..example", ".a.example", "a_b.example", "router .example", "https://a.example", "a.example/path",
            "user@a.example", "a.example?q", "a.example#f", "[fe80::1%25en0]", "[fe80::1%en0]", "[2001:0db8::1]",
            "[2001:db8:0:0:0:0:0:1]", "[192.0.2.1]", "[::1", "[::1]x", "[::1]:0", "a.example:", "a.example:0",
            "a.example:0443", "a.example:65536", "a.example:+443", "a:b:c", "a".repeat(64) + ".example",
            (1..64).joinToString(".") { "abc" }.take(254),
            // The default port is left out, and IPv4-mapped IPv6 is refused.
            "a.example:443", "[::1]:443", "192.0.2.1:443", "[::ffff:192.0.2.1]", "[::ffff:c000:201]", "[::FFFF:192.0.2.1]:8443",
            // A name that ends in a number must be one dotted-decimal IPv4
            // address.
            "127.1", "127.000.0.1", "256.0.0.1", "1.2.3.4.5", "0x7f.0.0.1", "a.0x7f", "a.0X7F", "a.123", "01.2.3.4",
        )
        for (host in rejected) {
            assertFalse(RouterDiscovery.isRouterHost(host), host)
        }
        assertFalse(RouterDiscovery.isRouterHost(null))
    }

    @Test
    fun anAliasOfAnExcludedRouterEndsDiscovery() = test {
        val bad = Router().unverifiable()
        val port = bad.server.port
        serveEndpoint { request ->
            val host = if (asked.size == 1) bad.host else "local%68ost:$port"
            bad.attestation(nonceOf(request)).setHeader(HOST_HEADER, host)
        }

        assertEquals(fallback.host, client().enclave)
        assertEquals(2, asked.size)
        assertEquals(1 + fallback.fetches.get(), verifier.nonces.size, "the alias was not verified")
    }

    // Falling back.

    @Test
    fun aFetchThatFailsEndsDiscoveryWithTheFallback() = test {
        val good = Router()
        val document = documentFor(good.certificate.fingerprint, null)
        val port = good.server.port
        val elsewhere = MockWebServer().also { server ->
            closeables += AutoCloseable { server.shutdown() }
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest) = MockResponse().setBody(document).setHeader(HOST_HEADER, good.host)
            }
            server.start()
        }
        fun proposing(host: String) = MockResponse().setBody(document).setHeader(HOST_HEADER, host)
        val responses = mapOf(
            "no router left" to MockResponse().setResponseCode(503).setHeader(HOST_HEADER, good.host).setBody(document),
            "no document" to MockResponse().setResponseCode(502),
            "a malformed query" to MockResponse().setResponseCode(400),
            "a server error" to MockResponse().setResponseCode(500),
            "no host" to MockResponse().setBody(document),
            "an empty host" to proposing(""),
            "a URL" to proposing("https://localhost:$port/"),
            "a path" to proposing("localhost:$port/v1"),
            "user information" to proposing("user@localhost:$port"),
            "a query" to proposing("localhost:$port?x"),
            "a fragment" to proposing("localhost:$port#x"),
            "a space" to proposing("localhost :$port"),
            "a number that is not an address" to proposing("127.1:$port"),
            "a port that is not a number" to proposing("localhost:port"),
            "two hosts" to proposing(good.host).addHeader(HOST_HEADER, good.host),
            "a document that is too large" to MockResponse().setHeader(HOST_HEADER, good.host)
                .setBody(okio.Buffer().write(ByteArray(RouterDiscovery.MAX_DOCUMENT_BYTES.toInt() + 1))),
            "a redirect to plain HTTP" to
                MockResponse().setResponseCode(302).setHeader("Location", elsewhere.url("/router-attestation").toString()),
            "a connection that drops" to MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START),
        )
        for ((name, response) in responses) {
            serveEndpoint { response }

            val client = client()

            assertEquals(fallback.host, client.enclave, name)
            client.close()
        }
        assertEquals(responses.size, asked.size, "a failed fetch is not followed by another")
        assertEquals(0, good.fetches.get() + good.requests.size)
        assertEquals(0, elsewhere.requestCount, "a candidate is never fetched in cleartext")
        assertEquals(responses.size, fallback.fetches.get())
    }

    @Test
    fun aRedirectToHttpsIsFollowed() = test {
        val good = Router()
        serveEndpoint { request ->
            if (request.requestUrl!!.encodedPath == "/router-attestation") {
                MockResponse().setResponseCode(307).setHeader("Location", "/moved?nonce=${nonceOf(request)}")
            } else {
                MockResponse().setBody(documentFor(good.certificate.fingerprint, nonceOf(request))).setHeader(HOST_HEADER, good.host)
            }
        }

        assertEquals(good.host, client().enclave)
    }

    @Test
    fun aHostThatWasExcludedEndsDiscoveryWhateverItsCase() = test {
        val bad = Router().unverifiable()
        val never = Router()
        // An endpoint that ignores what is excluded.
        serveEndpoint { request ->
            bad.attestation(nonceOf(request)).setHeader(HOST_HEADER, if (asked.size == 1) bad.host else bad.host.uppercase())
        }

        val client = client()

        assertEquals(fallback.host, client.enclave)
        assertEquals(2, asked.size)
        assertEquals(listOf(bad.host), excludeOf(asked[1]))
        assertEquals(0, never.proposals.get())
        assertEquals(1, verifier.nonces.size - fallback.fetches.get(), "the excluded host was not verified again")
    }

    @Test
    fun theFallbackIsUsedWhenNoRouterIsLeftAndGetsASecondAttempt() = test {
        val bad = Router().unverifiable()
        serveRouters(bad)
        val answers = ArrayDeque(listOf(MockResponse().setResponseCode(503), MockResponse().setBody(fallback.certificate.fingerprint)))
        fallback.attestation = { answers.removeFirst() }

        val client = client()

        assertEquals(fallback.host, client.enclave)
        assertEquals(2, asked.size)
        assertEquals(1, bad.proposals.get())
        assertEquals(2, fallback.fetches.get())
        assertEquals(fallback.certificate.fingerprint, client.lastVerificationAttempt().facts?.tlsPublicKeyFingerprint)
        assertEquals(listOf(routerPin), pins.distinct())
    }

    @Test
    fun aFallbackThatFailsFailsTheCreationWithItsError() = test {
        val unverifiable = Router().unverifiable()
        serveRouters(unverifiable)
        val results = CopyOnWriteArrayList<Pair<String, VerificationAttempt>>()

        fallback.unreachable()
        val network = assertFailsWith<NetworkException> { client(onVerificationAttempt = { host, result -> results += host to result }) }
        assertEquals(503, network.status)
        assertEquals(2, fallback.fetches.get())
        // The candidate that was excluded, then each attempt at the fallback.
        awaitUntil { results.size >= 3 }
        assertEquals(listOf(unverifiable.host, fallback.host, fallback.host), results.map { it.first })
        assertSame(network.suppressed.single(), results[1].second.error)
        assertSame(network, results[2].second.error)

        fallback.unverifiable()
        val attestation = assertFailsWith<AttestationException> { client() }
        assertEquals(VerificationLayer.QUOTE, assertIs<VerificationException>(attestation.cause).layer)

        fallback.attestation = { MockResponse().setBody(fallback.certificate.fingerprint) }
        val rejection = assertFailsWith<AttestationException> { client(verificationCheck = { error("no router at all") }) }
        assertTrue(rejection.detail.contains("no router at all"), rejection.detail)
        assertEquals(0, fallback.requests.size)
    }

    @Test
    fun aCandidateThatIsAlsoTheFallbackIsTriedAsBoth() = test {
        serveRouters(fallback)
        val answers = ArrayDeque(listOf(MockResponse().setBody("not a document"), MockResponse().setBody(fallback.certificate.fingerprint)))
        fallback.attestation = { answers.removeFirst() }

        val client = client()

        assertEquals(fallback.host, client.enclave)
        assertEquals(1, fallback.proposals.get())
        assertEquals(1, fallback.fetches.get(), "the fallback is verified with a document of its own")
    }

    // Bounds.

    @Test
    fun oneBudgetCoversEveryCandidateAndThenTheFallbackIsUsed() = test {
        val stalled = StalledHost()
        val never = Router()
        serveEndpoint { request ->
            if (excludeOf(request).isEmpty()) {
                MockResponse().setBody(documentFor(stalled.fingerprint, nonceOf(request))).setHeader(HOST_HEADER, stalled.host)
            } else {
                never.attestation(nonceOf(request)).setHeader(HOST_HEADER, never.host)
            }
        }
        val started = System.nanoTime()

        val client = client(internals = internals(budget = 400.milliseconds))

        val elapsedMillis = (System.nanoTime() - started) / 1_000_000
        assertEquals(fallback.host, client.enclave)
        assertTrue(elapsedMillis in 400..10_000, "took $elapsedMillis ms")
        assertEquals(1, stalled.accepted.get())
        assertEquals(1, asked.size, "no candidate is fetched once the budget is spent")
        awaitUntil(5_000) { stalled.allClosedByClient() }
    }

    @Test
    fun aSlowFetchCountsAgainstTheBudget() = test {
        val never = Router()
        serveEndpoint { request ->
            never.attestation(nonceOf(request)).setHeader(HOST_HEADER, never.host).setHeadersDelay(2, java.util.concurrent.TimeUnit.SECONDS)
        }
        val started = System.nanoTime()

        val client = client(internals = internals(budget = 300.milliseconds))

        assertEquals(fallback.host, client.enclave)
        assertTrue((System.nanoTime() - started) / 1_000_000 < 1_500)
        assertEquals(0, never.requests.size)
    }

    @Test
    fun eachFetchIsBoundedByItsOwnTimeout() = test {
        val ended = kotlinx.coroutines.CompletableDeferred<Throwable>()
        val started = System.nanoTime()

        val client = client(
            fetchRouterAttestation = { _, _ ->
                try {
                    kotlinx.coroutines.awaitCancellation()
                } catch (e: Throwable) {
                    ended.complete(e)
                    throw e
                }
            },
            internals = internals(fetchTimeout = 200.milliseconds),
        )

        assertEquals(fallback.host, client.enclave)
        assertTrue((System.nanoTime() - started) / 1_000_000 < 5_000)
        assertIs<kotlinx.coroutines.CancellationException>(ended.await(), "the fetcher's coroutine ended with its time")
    }

    @Test
    fun noCandidateIsFetchedOnceTheBudgetIsSpentEvenIfItsTimerHasNotFired() = test {
        val first = Router()
        val second = Router()
        serveRouters(first, second)
        val time = TestTimeSource()

        val client = client(
            verificationCheck = {
                if (it.tlsPublicKeyFingerprint == first.certificate.fingerprint) {
                    // The first candidate uses up all of the time, and fails.
                    time += 30.seconds
                    error("too slow")
                }
            },
            internals = internals(timeSource = time),
        )

        assertEquals(fallback.host, client.enclave)
        assertEquals(1, asked.size)
        assertEquals(0, second.proposals.get())
    }

    @Test
    fun aCandidateJustInsideTheBudgetIsStillTried() = test {
        val first = Router()
        val second = Router()
        serveRouters(first, second)
        val time = TestTimeSource()

        val client = client(
            verificationCheck = {
                if (it.tlsPublicKeyFingerprint == first.certificate.fingerprint) {
                    time += 30.seconds - 1.milliseconds
                    error("slow")
                }
            },
            internals = internals(timeSource = time),
        )

        assertEquals(second.host, client.enclave)
    }

    @Test
    fun cancellingWhileACandidateIsTriedLeavesNothingRunning() = test {
        val stalled = StalledHost()
        serveEndpoint { request ->
            MockResponse().setBody(documentFor(stalled.fingerprint, nonceOf(request))).setHeader(HOST_HEADER, stalled.host)
        }

        val creating = async(Dispatchers.Default) { client() }
        awaitUntil { stalled.accepted.get() == 1 }
        creating.cancelAndJoin()

        assertTrue(creating.isCancelled)
        awaitUntil(5_000) { stalled.allClosedByClient() }
        Thread.sleep(200)
        assertEquals(1, asked.size)
        assertEquals(0, fallback.fetches.get(), "a cancelled creation does not go on to the fallback")
    }

    @Test
    fun cancellingWhileACandidateIsFetchedOrTheFallbackIsVerifiedStopsThere() = test {
        serveEndpoint { MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE) }
        val fetching = async(Dispatchers.Default) { client() }
        awaitUntil { asked.size == 1 }
        fetching.cancelAndJoin()
        Thread.sleep(100)
        assertEquals(0, fallback.fetches.get())

        serveRouters()
        fallback.attestation = { MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE) }
        val verifyingFallback = async(Dispatchers.Default) { client() }
        awaitUntil { fallback.fetches.get() == 1 }
        verifyingFallback.cancelAndJoin()
        Thread.sleep(100)
        assertEquals(1, fallback.fetches.get(), "no second attempt after the caller gave up")
        assertEquals(0, fallback.requests.size)
    }

    @Test
    fun everyConnectionThatIsNotChosenIsClosed() = test {
        val bad = Router().unverifiable()
        val closed = Router().apply { server.shutdown() }
        val good = Router()
        val later = Router()
        val opened = CopyOnWriteArrayList<EnclaveConnection>()
        val settings = internals()
        val open = { host: String ->
            EnclaveConnection.create(
                host, RouterDiscovery.ROUTER_PIN, Transport.Tls, null, verifier, null,
                null, null, settings,
            ).also {
                opened += it
                closeables += AutoCloseable(it::close)
            }
        }
        fun proposing(vararg routers: Router): suspend (ByteArray, List<String>) -> RouterAttestation {
            val queue = ArrayDeque(routers.toList())
            return { nonce, _ ->
                val router = queue.removeFirst()
                val document = if (router === bad) "not a document" else documentFor(router.certificate.fingerprint, hex(nonce))
                RouterAttestation(router.host, document.toByteArray())
            }
        }
        fun discovery(source: suspend (ByteArray, List<String>) -> RouterAttestation) =
            RouterDiscovery(settings.discovery, verifier::newNonce, source)

        val chosen = discovery(proposing(bad, closed, good, later)).discover(open)

        assertEquals(listOf(bad.host, closed.host, good.host), opened.map { it.enclave })
        assertSame(opened[2], chosen)
        assertEquals(listOf(true, true, false), opened.map { it.isClosed })
        assertNotNull(chosen!!.lastVerificationAttempt?.report)

        // With no candidate that verifies, there is nothing to return.
        opened.clear()
        assertNull(discovery(proposing(bad)).discover(open), "a source that has nothing more fails")
        assertEquals(listOf(true), opened.map { it.isClosed })
        // Whatever the source throws, but the caller's cancellation, is a
        // failed fetch.
        assertNull(discovery { _, _ -> throw NetworkException("nothing") }.discover(open))
        assertNull(discovery { _, _ -> throw IllegalStateException("broken") }.discover(open))
        assertNull(discovery { _, _ -> throw kotlinx.coroutines.CancellationException("its own") }.discover(open))
        assertEquals(1, opened.size, "a failed fetch opens nothing")
    }

    // After creation.

    @Test
    fun aRejectedReverificationStopsRequestsToTheRouterUntilItPassesAgain() = test {
        val router = Router()
        serveRouters(router)
        val client = client()
        val request = Request.Builder().url(client.baseUrl).build()
        client.execute(request).close()

        val serving = router.attestation
        router.unverifiable()
        assertFailsWith<AttestationException> { client.reverify() }
        assertFailsWith<AttestationException> { client.execute(request) }
        assertEquals(1, router.requests.size, "nothing was sent after the rejection")

        router.attestation = serving
        val fetched = router.fetches.get()
        client.execute(request).close()
        assertEquals(fetched + 1, router.fetches.get(), "the request verified the router first")
        assertEquals(2, router.requests.size)
        assertEquals(router.host, client.enclave, "the client keeps its router")
        assertEquals(1, asked.size, "the router is verified again without discovery")
    }

    @Test
    fun aClientKeepsItsRouterAndEachCreationChoosesAgain() = test {
        val first = Router()
        val second = Router()
        serveRouters(first, second)
        val client = client()
        assertEquals(first.host, client.enclave)

        // The endpoint now prefers another router, and the first one fails.
        serveRouters(second, first)
        val again = client.reverify()
        assertEquals(first.certificate.fingerprint, again.verifiedFacts?.tlsPublicKeyFingerprint)
        assertEquals(1, first.fetches.get(), "the same router is verified again, from the router itself")
        assertEquals(1, asked.size, "verifying again does not consult the endpoint")

        first.unverifiable()
        assertFailsWith<AttestationException> { client.reverify() }
        assertEquals(first.host, client.enclave, "a client never moves to another router")
        assertEquals(0, second.proposals.get() + second.fetches.get())

        val other = client()
        assertEquals(second.host, other.enclave)
        assertEquals(2, asked.size)

        client.close()
        assertFailsWith<ConfigurationException> { client.ensureVerified() }
        assertFailsWith<ConfigurationException> { client.execute(Request.Builder().url(client.baseUrl).build()) }
        other.execute(Request.Builder().url(other.baseUrl).build()).close()
    }

    @Test
    fun aRequestOffTheRoutersOriginIsRefused() = test {
        val first = Router()
        val second = Router()
        serveRouters(first)
        val client = client()

        assertFailsWith<ConfigurationException> {
            client.execute(Request.Builder().url("https://${second.host}/v1/models").build())
        }
        assertFailsWith<ConfigurationException> {
            client.newCall(Request.Builder().url("https://${fallback.host}/v1/models").build()).execute()
        }
        assertEquals(0, second.requests.size + fallback.requests.size)
    }

    // Sealed bodies and proxies.

    @Test
    fun aRouterClientSealsBodiesToTheRouterThatItChose() = test {
        val first = Router().unverifiable()
        val second = Router()
        serveRouters(first, second)

        val client = client(transport = Transport.Ehbp(), userCacheSecret = "cache-secret-91ab3e")

        assertEquals(second.host, client.enclave)
        assertEquals(Transport.Ehbp(), client.transport)
        assertEquals("https://${second.host}/", client.baseUrl.toString())
        assertEquals(second.key.publicKey, client.lastVerificationAttempt().facts?.hpkePublicKey)
        val request = Request.Builder().url(client.baseUrl.resolve("v1/chat/completions")!!)
            .post("""{"prompt":"plaintext-marker-0c77d1"}""".toRequestBody()).build()
        val recoverable = client.executeRecoverable(request)
        assertEquals("sealed by ${second.host}", recoverable.response.use { it.body!!.string() })
        assertNotNull(recoverable.recoveryToken)
        val received = second.sealing.received.single()
        assertEquals("""{"prompt":"plaintext-marker-0c77d1",${sentCacheMembers("cache-secret-91ab3e")}}""", received.text)
        assertFalse(received.wire.containsText("plaintext-marker-0c77d1"))
        assertFalse(received.wire.containsText(sentCacheSecret("cache-secret-91ab3e")), "what is derived from the secret is sealed too")
        assertNull(received.request.getHeader(ENCLAVE_URL_HEADER))
        assertEquals(0, first.requests.size + fallback.requests.size)
    }

    @Test
    fun throughAProxyDiscoveryRunsAndTheChosenRouterIsNamedToTheProxy() = test {
        val proposed = Router()
        serveRouters(proposed)
        val atProxy = SealingDispatcher({ proposed.key }) { it.reply("through the proxy") }
        val proxy = MockWebServer().apply {
            dispatcher = atProxy
            start()
        }
        closeables += AutoCloseable { proxy.shutdown() }

        val client = client(transport = Transport.Ehbp("http://localhost:${proxy.port}/v1/"))

        // The proxy forwards a request, headers and all, to the host that
        // the request names, which the endpoint proposed: the endpoint is
        // trusted with the headers there.
        assertEquals(proposed.host, client.enclave)
        assertEquals(1, asked.size, "discovery ran")
        assertEquals("http://localhost:${proxy.port}/v1/", client.baseUrl.toString())
        assertEquals(0, fallback.fetches.get())
        assertEquals(0, proxy.requestCount, "creating the client sends the proxy nothing")
        client.reverify()
        assertEquals(1, proposed.fetches.get(), "the router is verified again directly, and not through the proxy")
        val request = Request.Builder().url(client.baseUrl.resolve("chat/completions")!!)
            .post("""{"prompt":"plaintext-marker-0c77d1"}""".toRequestBody()).build()
        client.execute(request).use { assertEquals("through the proxy", it.body!!.string()) }
        client.execute(Request.Builder().url(client.baseUrl.resolve("models")!!).build()).close()

        val (sealed, bodyless) = atProxy.received
        assertTrue(sealed.sealed)
        assertFalse(sealed.wire.containsText("plaintext-marker-0c77d1"))
        assertEquals("/v1/chat/completions", sealed.request.path)
        assertFalse(bodyless.sealed)
        for (received in atProxy.received) {
            assertEquals("https://${proposed.host}", received.request.getHeader(ENCLAVE_URL_HEADER))
        }
        assertEquals(0, fallback.requests.size + proposed.requests.size, "requests go to the proxy only")
        assertFailsWith<ConfigurationException> {
            client.execute(Request.Builder().url("https://${fallback.host}/v1/models").build())
        }
    }

    @Test
    fun aRouterThatEndorsesNoHpkeKeyIsExcludedWhenBodiesAreSealed() = test {
        val keyless = Router().also { hpkeKeys.remove(it.certificate.fingerprint) }
        val good = Router()
        serveRouters(keyless, good)

        val client = client(transport = Transport.Ehbp())

        assertEquals(good.host, client.enclave)
        assertEquals(listOf(keyless.host), excludeOf(asked[1]))
        assertEquals(0, keyless.requests.size)
    }

    // The attested TLS key.

    /** A host with a valid certificate of its own that passes on [genuine]'s attestation document. */
    private fun relaying(genuine: Router): Router = Router().apply { attestation = genuine.attestation }

    private fun RouterHttpClient.chatRequest(): Request =
        Request.Builder().url(baseUrl.resolve("v1/chat/completions")!!).post("""{"prompt":"hello"}""".toRequestBody(json)).build()

    @Test
    fun aProposedHostThatDoesNotHoldTheAttestedTlsKeyIsExcludedAndReceivesNothing() = test {
        for (mode in listOf(Transport.Tls, Transport.Ehbp())) {
            asked.clear()
            val genuine = Router()
            val impostor = relaying(genuine)
            val next = Router()
            serveRouters(impostor, next)

            val client = client(transport = mode)

            assertEquals(next.host, client.enclave, "$mode: the host that presented another key was not chosen")
            assertEquals(listOf(impostor.host), excludeOf(asked[1]), "$mode")
            client.execute(client.chatRequest()).close()
            client.execute(Request.Builder().url(client.baseUrl.resolve("v1/models")!!).build()).close()
            assertEquals(2, next.requests.size, "$mode")
            assertEquals(0, impostor.requests.size, "$mode: the impostor was sent a request")
            assertEquals(0, impostor.server.requestCount, "$mode: nothing was asked of it")
            assertEquals(0, genuine.requests.size + fallback.requests.size, "$mode")
        }
    }

    @Test
    fun aHostThatIsExcludedForItsKeyLeavesTheFallback() = test {
        val impostor = relaying(Router())
        serveRouters(impostor)

        val client = client(transport = Transport.Ehbp())

        assertEquals(fallback.host, client.enclave)
        assertEquals(0, impostor.requests.size)
    }

    @Test
    fun aRouterThatStopsPresentingItsAttestedKeyReceivesNothingWhenBodiesAreSealed() = test {
        val router = Router()
        serveRouters(router)
        val client = client(transport = Transport.Ehbp())
        client.execute(client.chatRequest()).close()
        assertEquals(1, router.requests.size)

        router.presentAnotherKey()

        val sealed = assertFailsWith<AttestationException> { client.execute(client.chatRequest()) }
        assertTrue(sealed.message!!.contains("does not carry the attested TLS key"), sealed.message)
        // A request without a body is all headers, an API key among them.
        assertFailsWith<AttestationException> {
            client.execute(Request.Builder().url(client.baseUrl.resolve("v1/models")!!).header("Authorization", "Bearer k").build())
        }
        assertEquals(1, router.requests.size, "nothing was sent to the server with the other key")
        assertEquals(router.fetches.get(), router.server.requestCount, "it was asked only for attestation documents")
    }

    @Test
    fun theFallbackRouterIsHeldToItsAttestedKeyWhenBodiesAreSealed() = test {
        fallback.attestation = Router().attestation

        val client = client(transport = Transport.Ehbp())

        assertEquals(fallback.host, client.enclave)
        assertFailsWith<AttestationException> { client.execute(client.chatRequest()) }
        assertEquals(0, fallback.requests.size)
    }

    // Options.

    @Test
    fun invalidOptionsAreRefusedBeforeAnyIo() = test {
        val router = Router()
        serveRouters(router)
        val refused: Map<String, suspend () -> Unit> = mapOf(
            "a proxy over HTTP that is not on this machine" to {
                client(transport = Transport.Ehbp("http://proxy.example/"))
            },
            "a proxy with credentials under EHBP" to {
                client(transport = Transport.Ehbp("https://user:hunter2@proxy.example/"))
            },
            "a proxy with a query" to { client(transport = Transport.Ehbp("https://proxy.example/?key=hunter2")) },
            "a proxy that is not a URL" to { client(transport = Transport.Ehbp("hunter2")) },
            "a relay with a query" to { client(fetchAttestation = AttestationRelay("https://relay.example/?hunter2")) },
            "a relay with user information" to { client(fetchAttestation = AttestationRelay("https://hunter2@relay.example/")) },
            "a router attestation relay over HTTP off this machine" to {
                client(fetchRouterAttestation = RouterAttestationRelay("http://relay.example/hunter2"))
            },
            "a router attestation relay with a fragment" to {
                client(fetchRouterAttestation = RouterAttestationRelay("https://relay.example/#hunter2"))
            },
            "a negative freshness bound" to { client(policy = Policy(freshnessMaxAge = (-1).seconds)) },
            "a cache secret that is not well-formed text" to { client(userCacheSecret = "hunter2\ud800") },
            "proxy URL must not be empty" to { client(transport = Transport.Ehbp("")) },
            "attestation relay URL must not be empty" to { client(fetchAttestation = AttestationRelay("")) },
            "router attestation relay URL must not be empty" to { client(fetchRouterAttestation = RouterAttestationRelay("")) },
        )
        for ((name, create) in refused) {
            val error = try {
                create()
                null
            } catch (e: ConfigurationException) {
                e
            } catch (e: Exception) {
                throw AssertionError("$name failed with $e, not a ConfigurationException", e)
            }
            assertNotNull(error, "$name was accepted")
            assertFalse(error.message!!.contains("hunter2"), "$name: ${error.message}")
            if (name.contains("must not be empty")) {
                assertTrue(error.detail.startsWith(name.substringBefore(" under")), "$name: ${error.detail}")
            }
            assertEquals(0, asked.size, "$name: a candidate was fetched")
            assertEquals(0, router.proposals.get() + router.fetches.get() + fallback.fetches.get(), "$name: a router was contacted")
            assertEquals(0, verifier.verifications.get(), name)
        }
        // Null is how an option is left unset.
        assertEquals(
            router.host,
            client(transport = Transport.Ehbp(null), fetchAttestation = null, fetchRouterAttestation = null, userCacheSecret = null).enclave,
        )
    }

    @Test
    fun aPolicyThatNoPinCanSatisfyIsRefusedBeforeAnyIo() = test {
        serveRouters(Router())
        val strict = object : AttestationVerifier by verifier {
            override fun checkPinVerifiability(pin: Pin) = throw ConfigurationException("this policy takes no pin")
        }

        val error = assertFailsWith<ConfigurationException> { client(internals = internals(verifier = strict)) }

        assertEquals("this policy takes no pin", error.detail)
        assertEquals(0, asked.size)
    }

    // Attestation and router attestation fetchers.

    /**
     * A relay on this machine's loopback address, over HTTPS, that serves
     * each router's document from its own server, and candidates as the
     * router endpoint does.
     */
    private inner class Relay {
        val server: MockWebServer = httpsServer(authority.issue()).also { server -> closeables += AutoCloseable { server.shutdown() } }
        val url = "https://localhost:${server.port}/tinfoil"
        val requests = CopyOnWriteArrayList<RecordedRequest>()

        /** The routers by host, whose documents the relay serves. */
        val routers = java.util.concurrent.ConcurrentHashMap<String, Router>()

        /** What the relay answers a request for a candidate with. */
        @Volatile
        var candidates: (RecordedRequest) -> MockResponse = { MockResponse().setResponseCode(503) }

        init {
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    requests += request
                    val url = request.requestUrl!!
                    return when (url.encodedPath) {
                        "/tinfoil/router-attestation" -> candidates(request)
                        "/tinfoil/.well-known/tinfoil-attestation" ->
                            routers[url.queryParameter("enclave")]?.attestation?.invoke(url.queryParameter("nonce")!!)
                                ?: MockResponse().setResponseCode(502)
                        else -> MockResponse().setResponseCode(404)
                    }
                }
            }
        }

        fun serve(vararg served: Router) = apply { served.forEach { routers[it.host] = it } }

        /** Has the relay propose [proposed], as [serveRouters] has the endpoint do. */
        fun propose(vararg proposed: Router) = apply {
            candidates = { request ->
                val exclude = excludeOf(request)
                proposed.firstOrNull { router -> router.host !in exclude }
                    ?.let { it.attestation(nonceOf(request)).setHeader(HOST_HEADER, it.host) }
                    ?: MockResponse().setResponseCode(503)
            }
        }
    }

    @Test
    fun withAnAttestationRelayCandidatesStillComeFromTheEndpointAndEveryOtherDocumentThroughTheRelay() = test {
        val bad = Router().unverifiable()
        val proposed = Router()
        serveRouters(bad, proposed)
        val relay = Relay().serve(proposed, fallback)

        val client = client(fetchAttestation = AttestationRelay(relay.url))

        assertEquals(proposed.host, client.enclave, "the router endpoint was consulted")
        assertEquals(2, asked.size)
        assertEquals(0, relay.requests.size, "a candidate's document comes with it")
        client.reverify()
        val fetched = relay.requests.map { it.requestUrl!!.queryParameter("enclave") }
        assertEquals(listOf(proposed.host), fetched, "the verification again")
        assertEquals(0, bad.fetches.get() + proposed.fetches.get() + fallback.fetches.get(), "nothing was fetched directly")
        for (request in relay.requests) {
            assertEquals("tinfoil-kt", request.getHeader("Tinfoil-SDK"))
            assertNotNull(request.getHeader("Tinfoil-SDK-Version"))
            assertNull(request.getHeader("Authorization"))
            assertTrue(Regex("[0-9a-f]{64}").matches(request.requestUrl!!.queryParameter("nonce")!!))
        }
    }

    @Test
    fun aCallersFetcherIsUsedForTheFallbackAndEveryLaterVerificationButNotForCandidates() = test {
        val proposed = Router().unverifiable()
        serveRouters(proposed)
        val asked = CopyOnWriteArrayList<String>()
        val fetcher = AttestationFetcher { host, nonce ->
            assertEquals(32, nonce.size)
            asked += host
            assertEquals(fallback.host, host)
            documentFor(fallback.certificate.fingerprint, hex(nonce)).toByteArray()
        }

        val client = client(fetchAttestation = fetcher)
        client.reverify()

        assertEquals(fallback.host, client.enclave)
        assertEquals(listOf(fallback.host, fallback.host), asked.toList())
        assertEquals(1, proposed.proposals.get())
        assertEquals(0, proposed.fetches.get() + fallback.fetches.get(), "nothing was fetched directly")
    }

    @Test
    fun aCallersAttestationFetchersFailuresAreClassified() = test {
        val cause = IllegalStateException("the relay is down")
        val network = assertFailsWith<NetworkException> {
            client(fetchAttestation = { _, _ -> throw cause })
        }
        // The fetcher's error is the cause. Under a JVM with assertions on,
        // coroutines may rethrow a copy of it, with the original as its cause.
        val kept = assertIs<IllegalStateException>(network.cause)
        assertTrue(kept === cause || kept.cause === cause, "$kept")
        assertTrue(network.detail.contains("the relay is down"), network.detail)

        val own = ConfigurationException("not a host that this app expects")
        val configuration = assertFailsWith<ConfigurationException> { client(fetchAttestation = { _, _ -> throw own }) }
        assertSame(own, configuration, "an SDK error keeps its category, and is not wrapped")

        val cancelled = assertFailsWith<NetworkException> {
            client(fetchAttestation = { _, _ -> throw kotlinx.coroutines.CancellationException("its own") })
        }
        assertIs<kotlinx.coroutines.CancellationException>(cancelled.cause, "a fetcher's own cancellation is not the caller's")

        val refused = assertFailsWith<AttestationException> {
            client(fetchAttestation = { _, _ -> "a document that does not verify".toByteArray() })
        }
        assertEquals(VerificationLayer.QUOTE, assertIs<VerificationException>(refused.cause).layer)

        val stale = assertFailsWith<AttestationException> {
            client(fetchAttestation = { _, _ -> documentFor(fallback.certificate.fingerprint, "00".repeat(32)).toByteArray() })
        }
        assertIs<VerificationException>(stale.cause, "a document for another nonce")
    }

    @Test
    fun aFetcherThatTakesTooLongTimesOutAsANetworkFailure() = test {
        val error = assertFailsWith<NetworkException> {
            sh.tinfoil.internal.verification.DocumentSources.fromCaller(
                { _, _ -> kotlinx.coroutines.delay(60_000); ByteArray(0) },
                "enclave.example",
                ByteArray(32),
                timeout = 50.milliseconds,
            )
        }
        assertIs<kotlinx.coroutines.TimeoutCancellationException>(error.cause)
        assertTrue(error.detail.contains("timed out"), error.detail)
    }

    @Test
    fun theCallersCancellationPassesThroughAndDiscoveryDoesNotFallBack() = test {
        val entered = kotlinx.coroutines.CompletableDeferred<Unit>()
        val creating = async {
            client(
                fetchRouterAttestation = { _, _ ->
                    entered.complete(Unit)
                    kotlinx.coroutines.awaitCancellation()
                },
            )
        }
        entered.await()
        creating.cancel()
        val error = assertFailsWith<kotlinx.coroutines.CancellationException> { creating.await() }
        assertFalse(TinfoilException::class.isInstance(error), "no SDK category")
        assertEquals(0, fallback.fetches.get(), "the fallback was not tried")
    }

    @Test
    fun aCallersRouterAttestationFetcherIsGivenFreshNoncesAndTheExcludedHosts() = test {
        val bad = Router().unverifiable()
        val good = Router()
        val calls = CopyOnWriteArrayList<Pair<String, List<String>>>()
        val proposals = ArrayDeque(listOf(bad, good))

        val client = client(
            fetchRouterAttestation = { nonce, exclude ->
                calls += hex(nonce) to exclude.toList()
                val router = proposals.removeFirst()
                val document = if (router === bad) "not a document" else documentFor(router.certificate.fingerprint, hex(nonce))
                // What the fetcher does to its arguments afterwards changes
                // nothing.
                nonce.fill(0)
                runCatching { (exclude as MutableList<String>).add("changed.example") }
                RouterAttestation(router.host, document.toByteArray())
            },
        )

        assertEquals(good.host, client.enclave)
        assertEquals(listOf(emptyList(), listOf(bad.host)), calls.map { it.second })
        assertEquals(2, calls.map { it.first }.toSet().size)
        assertTrue(calls.all { Regex("[0-9a-f]{64}").matches(it.first) }, "32 bytes each")
        assertEquals(calls.map { it.first }, verifier.nonces.toList(), "each document is verified against the nonce that was given")
        assertEquals(0, asked.size, "Tinfoil's endpoint is not contacted")
        assertEquals(0, bad.fetches.get() + good.fetches.get())
    }

    @Test
    fun aCallersRouterAttestationFetcherThatFailsEndsDiscoveryAndTinfoilsEndpointIsNotContacted() = test {
        val good = Router()
        serveRouters(good)
        val document = documentFor(good.certificate.fingerprint, null).toByteArray()
        val failures: Map<String, RouterAttestationFetcher> = mapOf(
            "an exception" to RouterAttestationFetcher { _, _ -> throw java.io.IOException("no router") },
            "an SDK exception" to RouterAttestationFetcher { _, _ -> throw ConfigurationException("no router") },
            "its own cancellation" to RouterAttestationFetcher { _, _ -> throw kotlinx.coroutines.CancellationException("its own") },
            "a URL" to RouterAttestationFetcher { _, _ -> RouterAttestation("https://${good.host}/", document) },
            "an empty host" to RouterAttestationFetcher { _, _ -> RouterAttestation("", document) },
            "a document that is too large" to RouterAttestationFetcher { _, _ ->
                RouterAttestation(good.host, ByteArray(RouterDiscovery.MAX_DOCUMENT_BYTES.toInt() + 1))
            },
        )
        for ((name, fetcher) in failures) {
            assertEquals(fallback.host, client(fetchRouterAttestation = fetcher).enclave, name)
        }
        assertEquals(0, asked.size)
        assertEquals(0, good.requests.size + good.fetches.get())

        // A host that it was asked to exclude.
        val bad = Router().unverifiable()
        var calls = 0
        val repeating = client(
            fetchRouterAttestation = { nonce, _ ->
                calls++
                RouterAttestation(if (calls == 1) bad.host else bad.host.uppercase(), "not a document".toByteArray())
                    .also { assertEquals(32, nonce.size) }
            },
        )
        assertEquals(fallback.host, repeating.enclave)
        assertEquals(2, calls)
    }

    @Test
    fun aRelayedRouterAttestationIsReadAsTinfoilsIs() = test {
        val bad = Router().unverifiable()
        val proposed = Router()
        val relay = Relay().propose(bad, proposed)

        val client = client(fetchRouterAttestation = RouterAttestationRelay(relay.url))

        assertEquals(proposed.host, client.enclave)
        assertEquals(listOf("/tinfoil/router-attestation", "/tinfoil/router-attestation"), relay.requests.map { it.requestUrl!!.encodedPath })
        assertEquals(listOf(emptyList(), listOf(bad.host)), relay.requests.map(::excludeOf))
        for (request in relay.requests) {
            assertEquals("tinfoil-kt", request.getHeader("Tinfoil-SDK"))
            assertNotNull(request.getHeader("Tinfoil-SDK-Version"))
            assertNull(request.getHeader("Authorization"))
        }
        assertEquals(0, asked.size)

        val failures = listOf(
            MockResponse().setResponseCode(502),
            MockResponse().setBody(documentFor(proposed.certificate.fingerprint, null)),
            MockResponse().setBody(documentFor(proposed.certificate.fingerprint, null)).setHeader(HOST_HEADER, "${proposed.host}/x"),
            MockResponse().setHeader(HOST_HEADER, proposed.host)
                .setBody(okio.Buffer().write(ByteArray(RouterDiscovery.MAX_DOCUMENT_BYTES.toInt() + 1))),
        )
        for (failure in failures) {
            relay.candidates = { failure }
            assertEquals(fallback.host, client(fetchRouterAttestation = RouterAttestationRelay(relay.url)).enclave)
        }
    }

    @Test
    fun withAProxyAndBothRelaysDiscoveryRunsRequestsGoToTheProxyAndFetchesToTheRelays() = test {
        val proposed = Router()
        val relay = Relay().serve(proposed).propose(proposed)
        val proxy = httpsServer(authority.issue()).also { server -> closeables += AutoCloseable { server.shutdown() } }
        proxy.dispatcher = proposed.sealing

        val client = client(
            transport = Transport.Ehbp("https://localhost:${proxy.port}/"),
            fetchAttestation = AttestationRelay(relay.url),
            fetchRouterAttestation = RouterAttestationRelay(relay.url),
        )

        assertEquals(proposed.host, client.enclave, "discovery ran")
        client.reverify()
        assertEquals(
            listOf("/tinfoil/router-attestation", "/tinfoil/.well-known/tinfoil-attestation"),
            relay.requests.map { it.requestUrl!!.encodedPath },
        )
        val request = Request.Builder().url(client.baseUrl.resolve("v1/chat/completions")!!)
            .post("""{"prompt":"hi"}""".toRequestBody()).build()
        assertEquals("sealed by ${proposed.host}", client.execute(request).use { it.body!!.string() })
        assertEquals("https://${proposed.host}", proposed.sealing.received.single().request.getHeader(ENCLAVE_URL_HEADER))
        assertEquals(0, asked.size + proposed.fetches.get() + proposed.requests.size)
    }

    // The cache secret.

    private val json = "application/json".toMediaType()

    private fun secretOf(recorded: RecordedRequest): String? =
        Regex("\"user_cache_secret\":\"([^\"]*)\"").find(recorded.body.readUtf8())?.groupValues?.get(1)

    private suspend fun RouterHttpClient.chat(body: String) {
        execute(Request.Builder().url(baseUrl.resolve("v1/chat/completions")!!).post(body.toRequestBody(json)).build()).close()
    }

    @Test
    fun clientsWithoutASecretShareOneRandomSecretForTheProcess() = test {
        val router = Router()
        serveRouters(router)
        val first = client()
        val second = client(userCacheSecret = null)
        val failures = mutableListOf<Throwable>()

        first.chat("""{"model":"m","n":9007199254740993}""")
        second.chat("""{"model":"m"}""")
        first.newCall(
            Request.Builder().url(first.baseUrl.resolve("v1/responses")!!).post("""{"user_cache_secret":""}""".toRequestBody(json)).build(),
        ).execute().close()

        val bodies = router.requests.map { it.body.clone().readUtf8() }
        val secrets = router.requests.map { secretOf(it) }
        assertEquals(3, secrets.size)
        // What is sent is derived from the process's secret, which is not sent.
        val secret = UserCacheSecret.PROCESS.get().value
        assertTrue(Regex("[0-9a-f]{64}").matches(secret), "256 random bits in hex")
        assertEquals(List(3) { sentCacheSecret(secret) }, secrets, "one secret for every client in the process")
        assertEquals("""{"model":"m","n":9007199254740993,${sentCacheMembers(secret)}}""", bodies[0])
        assertEquals("""{"user_cache_secret":"${sentCacheSecret(secret)}","cache_salt":"${sentCacheSalt(secret)}"}""", bodies[2])
        assertFalse(bodies.any { it.contains(secret) })

        // Nothing that the client says about itself or its failures holds it.
        failures += assertFailsWith<ConfigurationException> {
            first.execute(Request.Builder().url("https://other.example/v1/responses").post("{}".toRequestBody(json)).build())
        }
        first.close()
        failures += assertFailsWith<ConfigurationException> { first.chat("{}") }
        router.unverifiable()
        failures += assertFailsWith<AttestationException> { second.reverify() }
        for (text in failures.map { it.toString() + it.stackTraceToString() } + first.toString() + second.toString()) {
            assertFalse(text.contains(secret), text)
        }
    }

    @Test
    fun aGivenSecretScopesTheClientsRequestsAndARequestsOwnSecretWins() = test {
        val router = Router()
        serveRouters(router)
        val client = client(userCacheSecret = "tenant \"A\"")

        client.chat("""{"model":"m"}""")
        client.chat("""{"model":"m","user_cache_secret":"end-user-7"}""")
        client.execute(Request.Builder().url(client.baseUrl.resolve("v1/embeddings")!!).post("""{"input":"x"}""".toRequestBody(json)).build()).close()

        val bodies = router.requests.map { it.body.readUtf8() }
        assertEquals(
            listOf(
                """{"model":"m",${sentCacheMembers("tenant \"A\"")}}""",
                """{"model":"m","user_cache_secret":"${sentCacheSecret("end-user-7")}","cache_salt":"${sentCacheSalt("end-user-7")}"}""",
                """{"input":"x"}""",
            ),
            bodies,
        )
    }

    @Test
    fun requestsToTheFallbackRouterAreScopedToo() = test {
        serveRouters()
        val client = client(userCacheSecret = "scope")

        client.chat("{}")

        assertEquals("""{${sentCacheMembers("scope")}}""", fallback.requests.single().body.readUtf8())
    }
}

/** The header that names the router whose document a response carries. */
private const val HOST_HEADER = "Tinfoil-Router-Host"

/** A test document: the TLS key that it endorses, and the nonce that it answers, if it names one. */
private val DOCUMENT = Regex("([0-9a-f]{64}|malformed)(?:;nonce=([0-9a-f]{64}))?")

private fun documentFor(fingerprint: String, nonce: String?): String =
    if (nonce == null) fingerprint else "$fingerprint;nonce=$nonce"

private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

/** The nonce of a request for a candidate router. */
private fun nonceOf(request: RecordedRequest): String = request.requestUrl!!.queryParameter("nonce")!!

/** The hosts that a request for a candidate router excludes, in order. */
private fun excludeOf(request: RecordedRequest): List<String> =
    request.requestUrl!!.queryParameter("exclude")?.split(",") ?: emptyList()
