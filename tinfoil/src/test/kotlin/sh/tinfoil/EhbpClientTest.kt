package sh.tinfoil

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import okio.Buffer
import okio.BufferedSink
import okio.buffer
import okio.source
import sh.tinfoil.ehbp.protocol.ProtocolError
import sh.tinfoil.internal.RouteSettings
import sh.tinfoil.testing.ENCAPSULATED_KEY_HEADER
import sh.tinfoil.testing.ENCLAVE_URL_HEADER
import sh.tinfoil.testing.HPKE_MLKEM768_X25519_FORMAT
import sh.tinfoil.testing.HPKE_X25519_FORMAT
import sh.tinfoil.testing.RESPONSE_NONCE_HEADER
import sh.tinfoil.testing.RawTlsServer
import sh.tinfoil.testing.SealingDispatcher
import sh.tinfoil.testing.SealingKey
import sh.tinfoil.testing.TLS_1_2_ONLY
import sh.tinfoil.testing.TLS_KEY_FORMAT
import sh.tinfoil.testing.TestEnclave
import sh.tinfoil.testing.awaitUntil
import sh.tinfoil.testing.containsText
import sh.tinfoil.testing.failingMlKemCheck
import sh.tinfoil.testing.facts
import sh.tinfoil.testing.fingerprint
import sh.tinfoil.testing.lengthPrefixed
import sh.tinfoil.testing.sentCacheMembers
import sh.tinfoil.testing.sentCacheSecret
import sh.tinfoil.testing.verification
import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket
import kotlin.experimental.xor
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The clients with [Transport.Ehbp]: what is sealed, what is refused and what fails closed. */
class EhbpClientTest {
    private val enclave = TestEnclave()

    /** The HPKE key that the enclave holds, and that its attestation endorses unless a test says otherwise. */
    @Volatile
    private var key = SealingKey()

    /** What the enclave's own server does with requests. */
    private val atEnclave = SealingDispatcher({ key })

    /** What a proxy in front of the enclave does with requests: it forwards them, and the enclave answers. */
    private val atProxy = SealingDispatcher({ key })

    /** A proxy on this machine, over cleartext HTTP. */
    private val proxy = MockWebServer().apply {
        dispatcher = atProxy
        start()
    }
    private val proxyUrl = "http://localhost:${proxy.port}/"

    init {
        enclave.endorsedHpke = { key.publicKey }
        enclave.server.dispatcher = atEnclave
    }

    @AfterTest
    fun shutDown() {
        enclave.close()
        proxy.shutdown()
    }

    private fun test(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(60.seconds) { block() } }

    private suspend fun direct(): EnclaveHttpClient = enclave.client(transport = Transport.Ehbp())

    private suspend fun proxied(): EnclaveHttpClient = enclave.client(transport = Transport.Ehbp(proxyUrl))

    private fun EnclaveHttpClient.post(body: String, path: String = "v1/echo"): Request =
        Request.Builder().url(baseUrl.resolve(path)!!).post(body.toRequestBody(JSON)).build()

    private fun RouterHttpClient.post(body: String, path: String = "v1/echo"): Request =
        Request.Builder().url(baseUrl.resolve(path)!!).post(body.toRequestBody(JSON)).build()

    private fun EnclaveHttpClient.get(path: String = "v1/models"): Request =
        Request.Builder().url(baseUrl.resolve(path)!!).build()

    private fun Response.text(): String = use { it.body!!.string() }

    private fun assertNoIo() {
        assertEquals(0, enclave.fetches, "attestation fetches")
        assertEquals(0, enclave.verifier.verifications.get(), "verifications")
        assertEquals(0, enclave.server.requestCount + proxy.requestCount, "requests")
    }

    /** A client that is checked but has verified nothing, so that any I/O shows. */
    private fun unverified(transport: Transport = Transport.Ehbp(proxyUrl)): EnclaveHttpClient =
        EnclaveHttpClient.unverified(
            enclave.host, Trust.RepoPin("tinfoilsh/example"),
            RouteSettings(transport, enclave.relayFetcher),
            enclave.internals(),
        )

    // Options.

    @Test
    fun aBaseUrlOnThisMachineIsNeverReachedThroughAProxy() = test {
        // What a device's proxy setting would send requests through.
        val systemProxy = MockWebServer().apply { start() }
        try {
            val settings = enclave.internals(proxy = java.net.Proxy(java.net.Proxy.Type.HTTP, systemProxy.toProxyAddress().address()))
            val overHttp = enclave.client(transport = Transport.Ehbp(proxyUrl), internals = settings)
            val overTls = enclave.client(transport = Transport.Ehbp(), internals = settings)

            for (client in listOf(overHttp, overTls)) {
                assertEquals("ok", client.execute(client.post("""{"q":"$MARKER"}""").newBuilder().header("Authorization", "Bearer k").build()).text())
                client.execute(client.get()).close()
            }

            assertEquals(0, systemProxy.requestCount, "a request for this machine was handed to a proxy")
            assertEquals(2, atProxy.received.size)
            assertEquals(2, atEnclave.received.size)
        } finally {
            systemProxy.shutdown()
        }
    }

    @Test
    fun aBodyWhoseLengthChangesAfterItWasJudgedNeverLeavesInTheClear() = test {
        val marker = "plaintext-marker-5e1f0a"
        val router = enclave.router(transport = Transport.Ehbp(), userCacheSecret = "cache-secret-0a1b2c")
        val proxied = proxied()
        for ((baseUrl, execute) in listOf(router.baseUrl to router::execute, proxied.baseUrl to proxied::execute)) {
            for (path in listOf("v1/echo", "v1/chat/completions")) {
                // However often the body is asked before it admits to a
                // length, as a file does that is written while it is sent.
                for (zeros in 0..6) {
                    val asked = AtomicInteger()
                    val body = object : RequestBody() {
                        override fun contentType(): MediaType = JSON

                        override fun contentLength(): Long = if (asked.incrementAndGet() <= zeros) 0L else marker.length.toLong()

                        override fun writeTo(sink: BufferedSink) {
                            sink.writeUtf8(marker)
                        }
                    }
                    val outcome = runCatching {
                        execute(Request.Builder().url(baseUrl.resolve(path)!!).post(body).build()).close()
                    }
                    // The first answer stands: a body that said that it was
                    // empty is not sealed, and what it writes is not sent.
                    if (zeros == 0) {
                        outcome.getOrThrow()
                    } else {
                        assertIs<IOException>(outcome.exceptionOrNull(), "$path, $zeros")
                    }
                }
            }
        }

        val received = atEnclave.received + atProxy.received
        assertEquals(4, received.count { it.sealed })
        for (request in received) {
            assertFalse(request.wire.containsText(marker), "sealed=${request.sealed}")
            if (!request.sealed) {
                assertEquals(0, request.wire.size, "a request that is not sealed carries no body")
            }
        }
    }

    @Test
    fun onlyARoutersDirectConnectionsNeedTls13() = test {
        val withoutTls13 = enclave.authority.trustEnabling("TLSv1.2")

        val refused = assertFailsWith<ConfigurationException> {
            enclave.router(transport = Transport.Ehbp(), internals = enclave.routerInternals(trust = withoutTls13))
        }
        assertTrue(refused.detail.contains("TLS 1.3"), refused.detail)
        assertNoIo()

        // Neither a host that the caller named nor a proxy is pinned.
        val direct = enclave.client(transport = Transport.Ehbp(), internals = enclave.internals(trust = withoutTls13))
        assertEquals("ok", direct.execute(direct.post("""{"a":1}""")).text())
        val router = enclave.router(transport = Transport.Ehbp(proxyUrl), internals = enclave.routerInternals(trust = withoutTls13))
        assertEquals("ok", router.execute(router.post("""{"a":1}""")).text())
    }

    @Test
    fun aRouterThatAcceptsOnlyTls12IsNotSentARequest() = test {
        val tls12 = TestEnclave(protocols = TLS_1_2_ONLY)
        try {
            tls12.endorsedHpke = { key.publicKey }
            val atTls12 = SealingDispatcher({ key })
            tls12.server.dispatcher = atTls12

            // A host that the caller named keeps the HTTP client's default TLS.
            val direct = tls12.client(transport = Transport.Ehbp())
            assertEquals("ok", direct.execute(direct.post("""{"a":1}""")).text())
            val sent = tls12.server.requestCount

            // One that the client chose itself is pinned, so it needs TLS 1.3.
            val router = tls12.router(transport = Transport.Ehbp())
            val error = assertFailsWith<NetworkException> { router.execute(router.post("""{"a":1}""")).close() }
            assertTrue(error.detail.contains("TLS handshake"), error.detail)
            assertEquals(sent, tls12.server.requestCount)
            assertEquals(1, atTls12.received.size, "only the direct client's request arrived")
        } finally {
            tls12.close()
        }
    }

    @Test
    fun aConnectionToAnEnclaveThatTheCallerNamedIsNotPinned() = test {
        // The host is the caller's choice, and may be anything that
        // forwards to the enclave; only the body is tied to the attestation.
        enclave.endorsed = { "ab".repeat(32) }
        val client = direct()

        assertEquals("ok", client.execute(client.post("""{"a":1}""")).text())
        assertTrue(atEnclave.received.single().sealed)
    }

    @Test
    fun aProxyMustUseHttpsUnlessItIsOnThisMachine() = test {
        val refused = listOf(
            "http://proxy.example/",
            "http://proxy.example:8080/v1/",
            "http://192.168.1.10/",
            "http://10.0.0.1:8080/",
            "http://0.0.0.0/",
            "http://localhost.example/",
            "http://localhost./",
            "http://127.0.0.1.example/",
            "http://128.0.0.1/",
            "http://[::2]/",
            "http://[fe80::1]/",
            "http://${enclave.host.substringBefore(':')}.example/",
        )
        for (url in refused) {
            val error = assertFailsWith<ConfigurationException>(url) { unverified(Transport.Ehbp(url)) }
            assertTrue(error.message!!.contains("loopback"), "$url: ${error.message}")
        }
        val accepted = listOf(
            "http://localhost/",
            "http://localhost:8080/v1/",
            "HTTP://LOCALHOST:8080/",
            "http://127.0.0.1/",
            "http://127.0.0.1:9000/",
            "http://127.8.9.10:1/",
            "http://[::1]/",
            "http://[::1]:8080/",
            "https://proxy.example/",
            "https://proxy.example:8443/v1/",
            "https://proxy.example:8443/v1",
        )
        for (url in accepted) {
            unverified(Transport.Ehbp(url)).use { client ->
                assertEquals(Transport.Ehbp(url), client.transport)
                // Request paths join under the proxy's path, whether or not it ends with a slash.
                assertEquals(url.removeSuffix("/").plus("/").toHttpUrl(), client.baseUrl, url)
            }
        }
        assertNoIo()
    }

    @Test
    fun requestsThatTheProtocolCannotProtectOrOwnsAreRefusedBeforeAnyIo() = test {
        val client = unverified()
        val url = client.baseUrl.resolve("v1/realtime")!!
        fun request(configure: Request.Builder.() -> Unit) = Request.Builder().url(url).apply(configure).build()
        val duplex = object : RequestBody() {
            override fun contentType(): MediaType? = null
            override fun isDuplex() = true
            override fun writeTo(sink: BufferedSink) = Unit
        }
        val refused = mapOf(
            "a WebSocket upgrade" to request { header("Connection", "Upgrade").header("Upgrade", "websocket") },
            "an Upgrade header alone" to request { header("Upgrade", "h2c") },
            "an empty Upgrade header" to request { header("upgrade", "") },
            "a Connection header that asks for an upgrade" to request { header("Connection", "keep-alive, UPGRADE") },
            "a CONNECT" to request { method("CONNECT", null) },
            "a connect in lowercase" to request { method("connect", null) },
            "the encapsulated key header" to request { header("Ehbp-Encapsulated-Key", "00".repeat(32)) },
            "the response nonce header" to request { header("ehbp-response-nonce", "00".repeat(32)) },
            "another header of the protocol's" to request { header("EHBP-Anything", "x") },
            "the enclave URL header" to request { header("x-tinfoil-enclave-url", "https://evil.example") },
            "the Host header" to request { header("Host", "evil.example") },
            "a duplex body" to request { post(duplex) },
            "the enclave's own origin, past the proxy" to Request.Builder().url("https://${enclave.host}/v1/models").build(),
            "another origin" to Request.Builder().url("https://evil.example/v1/models").build(),
            "the proxy over HTTPS" to Request.Builder().url("https://localhost:${proxy.port}/").build(),
            "the proxy on another port" to Request.Builder().url("http://localhost:1/").build(),
            "credentials in the URL" to Request.Builder().url("http://user:hunter2@localhost:${proxy.port}/").build(),
        )
        for ((name, request) in refused) {
            val error = assertFailsWith<ConfigurationException>(name) { client.execute(request) }
            assertFalse(error.message!!.contains("hunter2"), name)
            assertFailsWith<ConfigurationException>(name) { client.executeRecoverable(request) }
            assertIs<ConfigurationException>(assertFailsWith<IOException>(name) { client.newCall(request).execute() }, name)
        }
        client.close()
        assertNoIo()
    }

    @Test
    fun aTokenIsNotOfferedWithoutSealing() = test {
        val client = unverified(Transport.Tls)

        val error = assertFailsWith<ConfigurationException> { client.executeRecoverable(enclave.get()) }

        assertTrue(error.message!!.contains("Transport.Ehbp"), error.message)
        client.close()
        assertNoIo()
    }

    // Keys.

    @Test
    fun anEnclaveWhoseAttestationEndorsesNoHpkeKeyIsRefused() = test {
        enclave.endorsedHpke = { null }

        val error = assertFailsWith<AttestationException> { direct() }

        assertTrue(error.message!!.contains("no HPKE key"), error.message)
        assertEquals(0, enclave.server.requestCount)
    }

    @Test
    fun anAttestedHpkeKeyThatIsMalformedIsRefused() = test {
        val malformed = listOf(
            "ab".repeat(31),
            "ab".repeat(33),
            "AB".repeat(32),
            "zz".repeat(32),
            "0x" + "ab".repeat(31),
            " " + "ab".repeat(32),
        )
        for (hpke in malformed) {
            enclave.endorsedHpke = { hpke }
            val error = assertFailsWith<AttestationException>(hpke) { direct() }
            assertTrue(error.message!!.contains("HPKE key"), error.message)
        }
        assertEquals(0, enclave.server.requestCount)
    }

    /** Verified facts that endorse the enclave's TLS key and [items]. */
    private fun endorsing(vararg items: CryptoMaterial): VerifiedFacts = verification(
        enclave.certificate.fingerprint,
        enclave.clock().plusSeconds(enclave.lifetimeSeconds),
        cryptoMaterial = listOf(CryptoMaterial("tls", TLS_KEY_FORMAT, enclave.certificate.fingerprint)) + items,
    )

    @Test
    fun aPostQuantumKeyIsSealedToBeforeTheHpkeKeyAndKeyDiscoveryIsNotAsked() = test {
        // The enclave holds both keys; the client seals to the hybrid one,
        // and key discovery, which offers the X25519 one first and then
        // another hybrid key, is not asked.
        val classical = SealingKey()
        val discovered = SealingKey(hybrid = true)
        key = SealingKey(hybrid = true)
        enclave.verifyWith { _, _ ->
            endorsing(
                CryptoMaterial("hpke", HPKE_X25519_FORMAT, classical.publicKey),
                CryptoMaterial("hpke-pq", HPKE_MLKEM768_X25519_FORMAT, key.publicKey),
            )
        }
        atEnclave.answer = { received ->
            if (received.request.path == "/.well-known/hpke-keys") {
                MockResponse().setHeader("Content-Type", "application/ohttp-keys")
                    .setBody(Buffer().write(classical.config).write(discovered.config))
            } else {
                received.reply("ok")
            }
        }
        atProxy.answer = atEnclave.answer
        for (client in listOf(direct(), proxied())) {
            val facts = client.lastVerificationAttempt().facts!!
            assertEquals(classical.publicKey, facts.hpkePublicKey)
            assertEquals(HPKE_X25519_FORMAT, facts.hpkePublicKeyFormat)
            assertEquals(key.publicKey, facts.hpkePqPublicKey)

            assertEquals("ok", client.execute(client.post("""{"q":"$MARKER"}""")).text())
        }

        val received = atEnclave.received + atProxy.received
        assertEquals(2, received.size)
        for (request in received) {
            assertEquals("/v1/echo", request.request.path)
            // MLKEM768-X25519's encapsulated key is 1120 bytes.
            assertEquals(2 * 1120, request.request.getHeader(ENCAPSULATED_KEY_HEADER)?.length)
            assertEquals("""{"q":"$MARKER"}""", request.text)
        }
    }

    @Test
    fun noFailureOfARequestSealedToThePostQuantumKeyLeadsToTheHpkeKey() = test {
        // The enclave holds both keys and answers every request sealed to
        // the hybrid one with a failure. The request fails, and each attempt,
        // the one after the enclave is verified again included, is sealed to
        // the hybrid key; none is sealed to the X25519 key.
        val classical = SealingKey()
        key = SealingKey(hybrid = true)
        enclave.verifyWith { _, _ ->
            endorsing(
                CryptoMaterial("hpke", HPKE_X25519_FORMAT, classical.publicKey),
                CryptoMaterial("hpke-pq", HPKE_MLKEM768_X25519_FORMAT, key.publicKey),
            )
        }
        val failures: Map<String, (sh.tinfoil.testing.Received) -> MockResponse> = mapOf(
            "a key configuration problem" to { _ -> SealingDispatcher.keyConfigProblem() },
            "a 400" to { _ -> MockResponse().setResponseCode(400).setBody("bad request") },
            "a 500" to { received -> received.reply("failed", code = 500) },
            "a dropped connection" to { _ -> MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST) },
            "a response that does not open" to { received ->
                MockResponse().setHeader(RESPONSE_NONCE_HEADER, received.respond().nonce)
                    .setBody(Buffer().write(lengthPrefixed(ByteArray(48))))
            },
            "a success that is not sealed" to { _ -> MockResponse().setBody("""{"answer":"$FORGED"}""") },
        )
        // A response that fails EHBP's authentication is an attestation
        // failure, as with the hpke key, and is never sent again.
        val unauthenticated = setOf("a response that does not open", "a success that is not sealed")
        for ((failure, answer) in failures) {
            atProxy.received.clear()
            atProxy.answer = answer
            val fetchedBefore = enclave.fetches
            val client = proxied()

            // The body is read, which is where a response that does not open fails.
            val outcome = runCatching {
                client.execute(client.post("""{"q":"$MARKER"}""")).use { response ->
                    response.body!!.string()
                    response.code
                }
            }

            assertTrue(outcome.isFailure || outcome.getOrNull() != 200, "$failure: $outcome")
            assertTrue(atProxy.received.isNotEmpty(), failure)
            for (received in atProxy.received) {
                assertEquals(2 * 1120, received.request.getHeader(ENCAPSULATED_KEY_HEADER)?.length, failure)
            }
            if (failure in unauthenticated) {
                assertTrue(outcome.exceptionOrNull() is AttestationException, "$failure: $outcome")
                assertEquals(1, atProxy.received.size, failure)
                assertEquals(fetchedBefore + 1, enclave.fetches, failure)
            }
            if (failure == "a key configuration problem") {
                // The enclave was verified again, and the request sealed
                // once more, to the hybrid key of the new verification.
                assertEquals(fetchedBefore + 2, enclave.fetches, failure)
                assertEquals(2, atProxy.received.size, failure)
            }
            client.close()
        }
    }

    @Test
    fun aPostQuantumKeyThatFailsTheMlKemCheckIsRefusedAndTheHpkeKeyIsNotUsedInstead() = test {
        // The enclave holds a good X25519 key; the client does not fall
        // back to it.
        val failing = failingMlKemCheck(SealingKey(hybrid = true).publicKey)
        enclave.verifyWith { _, _ ->
            endorsing(
                CryptoMaterial("hpke", HPKE_X25519_FORMAT, key.publicKey),
                CryptoMaterial("hpke-pq", HPKE_MLKEM768_X25519_FORMAT, failing),
            )
        }

        val error = assertFailsWith<AttestationException> { direct() }
        assertTrue(error.message!!.contains("hpke-pq"), error.message)
        assertFailsWith<AttestationException> { proxied() }

        assertEquals(0, enclave.server.requestCount + proxy.requestCount)
    }

    @Test
    fun anEnclaveWithoutAnHpkeKeyIsRefusedForSealingButNotForTls() = test {
        // There is no key to seal to without the hpke item, even with an
        // hpke-pq item; TLS needs neither.
        val pq = SealingKey(hybrid = true)
        for (items in listOf(emptyList(), listOf(CryptoMaterial("hpke-pq", HPKE_MLKEM768_X25519_FORMAT, pq.publicKey)))) {
            enclave.verifyWith { _, _ -> endorsing(*items.toTypedArray()) }
            for (transport in listOf(Transport.Ehbp(), Transport.Ehbp(proxyUrl))) {
                val error = assertFailsWith<AttestationException>("$items, $transport") { enclave.client(transport = transport) }
                assertTrue(error.message!!.contains("no HPKE key"), error.message)
            }
            val client = enclave.client(transport = Transport.Tls)
            assertEquals(items, client.lastVerificationAttempt().facts!!.cryptoMaterial.drop(1))
            client.execute(client.get()).close()
        }
        assertEquals(0, proxy.requestCount)
        assertEquals(0, atEnclave.received.count { it.sealed })
    }

    @Test
    fun aPostQuantumKeyInAnotherFormatIsRefusedWithEitherTransport() = test {
        val hybrid = SealingKey(hybrid = true).publicKey
        val cases = mapOf(
            "hpke-pq in the X25519 format" to listOf(
                CryptoMaterial("hpke", HPKE_X25519_FORMAT, key.publicKey),
                CryptoMaterial("hpke-pq", HPKE_X25519_FORMAT, key.publicKey),
            ),
            "hpke-pq in an unknown format" to listOf(
                CryptoMaterial("hpke", HPKE_X25519_FORMAT, key.publicKey),
                CryptoMaterial("hpke-pq", "https://tinfoil.sh/key/other-hpke/v1", hybrid),
            ),
        )
        for ((name, items) in cases) {
            enclave.verifyWith { _, _ -> endorsing(*items.toTypedArray()) }
            for (transport in listOf(Transport.Ehbp(), Transport.Ehbp(proxyUrl), Transport.Tls)) {
                assertFailsWith<AttestationException>("$name, $transport") { enclave.client(transport = transport) }
            }
        }
        assertEquals(0, enclave.server.requestCount + proxy.requestCount)
    }

    @Test
    fun aHybridKeyIsSealedToWithItsOwnKemAndKeyDiscoveryIsNotAsked() = test {
        key = SealingKey(hybrid = true)
        // The enclave also offers an X25519 key, as key discovery would
        // find it; the attested key alone decides what is sealed to.
        val offered = SealingKey()
        atEnclave.answer = { received ->
            if (received.request.path == "/.well-known/hpke-keys") {
                MockResponse().setHeader("Content-Type", "application/ohttp-keys").setBody(Buffer().write(offered.config))
            } else {
                received.reply("ok")
            }
        }
        atProxy.answer = atEnclave.answer
        for (client in listOf(direct(), proxied())) {
            assertEquals(HPKE_MLKEM768_X25519_FORMAT, client.lastVerificationAttempt().facts?.hpkePublicKeyFormat)
            assertEquals(key.publicKey, client.lastVerificationAttempt().facts?.hpkePublicKey)

            assertEquals("ok", client.execute(client.post("""{"q":"$MARKER"}""")).text())
        }

        val received = atEnclave.received + atProxy.received
        assertEquals(2, received.size)
        for (request in received) {
            assertEquals("/v1/echo", request.request.path)
            // MLKEM768-X25519's encapsulated key is 1120 bytes.
            assertEquals(2 * 1120, request.request.getHeader(ENCAPSULATED_KEY_HEADER)?.length)
            assertEquals("""{"q":"$MARKER"}""", request.text)
            assertFalse(request.wire.containsText(MARKER))
        }
    }

    @Test
    fun anX25519KeyIsSealedToWithX25519() = test {
        val client = direct()
        assertEquals(HPKE_X25519_FORMAT, client.lastVerificationAttempt().facts?.hpkePublicKeyFormat)

        assertEquals("ok", client.execute(client.post("""{"q":"$MARKER"}""")).text())

        assertEquals(2 * 32, atEnclave.received.single().request.getHeader(ENCAPSULATED_KEY_HEADER)?.length)
    }

    @Test
    fun aHybridKeyThatFailsTheMlKemCheckIsRefusedAndNothingIsSent() = test {
        val hybrid = SealingKey(hybrid = true)
        enclave.endorsedHpke = { failingMlKemCheck(hybrid.publicKey) }

        val error = assertFailsWith<AttestationException> { direct() }
        assertTrue(error.message!!.contains("MLKEM768-X25519"), error.message)
        assertFailsWith<AttestationException> { proxied() }

        assertEquals(0, enclave.server.requestCount + proxy.requestCount)
    }

    @Test
    fun anHpkeKeyInAFormatThatIsNotKnownIsRefusedWithEitherTransport() = test {
        val unknown = "https://tinfoil.sh/key/other-hpke/v1"
        enclave.verifyWith { _, _ ->
            verification(
                enclave.certificate.fingerprint,
                enclave.clock().plusSeconds(enclave.lifetimeSeconds),
                cryptoMaterial = listOf(
                    CryptoMaterial("tls", TLS_KEY_FORMAT, enclave.certificate.fingerprint),
                    CryptoMaterial("hpke", unknown, key.publicKey),
                ),
            )
        }

        for (transport in listOf(Transport.Ehbp(), Transport.Ehbp(proxyUrl), Transport.Tls)) {
            val error = assertFailsWith<AttestationException>("$transport") { enclave.client(transport = transport) }
            assertTrue(error.message!!.contains(unknown), error.message)
        }
        assertEquals(0, enclave.server.requestCount + proxy.requestCount)
    }

    @Test
    fun anItemUnderAnotherIdInAnUnknownFormatIsKept() = test {
        val other = CryptoMaterial("other", "https://example.com/key/unknown/v1", "not even hex")
        enclave.verifyWith { _, _ ->
            verification(
                enclave.certificate.fingerprint,
                enclave.clock().plusSeconds(enclave.lifetimeSeconds),
                cryptoMaterial = listOf(
                    CryptoMaterial("tls", TLS_KEY_FORMAT, enclave.certificate.fingerprint),
                    CryptoMaterial("hpke", HPKE_X25519_FORMAT, key.publicKey),
                    other,
                ),
            )
        }
        val client = direct()

        assertEquals("ok", client.execute(client.post("""{"q":"$MARKER"}""")).text())
        assertTrue(other in client.lastVerificationAttempt().facts!!.cryptoMaterial)
    }

    @Test
    fun aKeyThatStopsBeingEndorsedStopsRequests() = test {
        val client = direct()
        enclave.endorsedHpke = { null }
        enclave.clock.advance(enclave.lifetimeSeconds)

        assertFailsWith<AttestationException> { client.execute(client.post("""{"q":"$MARKER"}""")) }

        assertEquals(0, enclave.server.requestCount, "nothing is sealed to a key that is no longer endorsed")
    }

    @Test
    fun anExpiredVerificationIsReplacedBeforeAnythingIsSealed() = test {
        val client = proxied()
        val expired = key
        key = SealingKey()
        enclave.clock.advance(enclave.lifetimeSeconds)

        client.execute(client.post("""{"q":"$MARKER"}""")).close()

        assertEquals(2, enclave.fetches)
        val received = atProxy.received.single()
        assertEquals("""{"q":"$MARKER"}""", received.text, "the body was sealed to the key of the new verification")
        assertNotEquals(expired.publicKey, client.lastVerificationAttempt().facts?.hpkePublicKey)
    }

    // What is sealed.

    @Test
    fun aRequestThroughAProxyIsSealedBothWaysAndNamesTheEnclave() = test {
        val client = proxied()
        atProxy.answer = { it.reply("""{"answer":"$ANSWER"}""") }

        val response = client.execute(client.post("""{"question":"$MARKER"}"""))

        assertEquals(200, response.code)
        assertEquals("""{"answer":"$ANSWER"}""", response.text())
        val received = atProxy.received.single()
        assertTrue(received.sealed)
        assertEquals("""{"question":"$MARKER"}""", received.text, "the enclave opens what the client sealed")
        assertFalse(received.wire.containsText(MARKER), "the proxy saw the request's plaintext")
        assertFalse(received.wire.containsText("question"), "the proxy saw the request's plaintext")
        assertEquals("https://${enclave.host}", received.request.getHeader(ENCLAVE_URL_HEADER))
        assertEquals("/v1/echo", received.request.path)
        assertEquals("POST", received.request.method)
        assertEquals("application/json; charset=utf-8", received.request.getHeader("Content-Type"))
        assertNull(received.request.getHeader("Content-Length"), "the sealed body's length is not the plaintext's")
        assertEquals(0, enclave.server.requestCount, "requests go to the proxy only")
        assertEquals(1, enclave.fetches)
    }

    @Test
    fun aRequestToTheEnclaveItselfIsSealedOverAnOrdinaryTlsConnection() = test {
        // The connection is not pinned in this mode: the body is sealed to
        // the attested HPKE key, whatever TLS key the attestation endorses.
        val other = enclave.authority.issue()
        enclave.endorsed = { other.fingerprint }
        val client = direct()
        assertEquals("https://${enclave.host}/".toHttpUrl(), client.baseUrl)
        assertEquals(key.publicKey, client.lastVerificationAttempt().facts?.hpkePublicKey)

        val response = client.execute(client.post("""{"question":"$MARKER"}"""))

        assertEquals("ok", response.text())
        val received = atEnclave.received.single()
        assertTrue(received.sealed)
        assertEquals("""{"question":"$MARKER"}""", received.text)
        assertFalse(received.wire.containsText(MARKER))
        assertNull(received.request.getHeader(ENCLAVE_URL_HEADER), "no proxy is told where to forward")
        assertNotNull(received.request.handshake, "the enclave is reached over TLS")
    }

    @Test
    fun theEnclavesCertificateIsStillValidatedWithoutAPin() = test {
        val client = direct()
        val untrusted = sh.tinfoil.testing.TestAuthority().issue()
        RawTlsServer(untrusted) { countWhatArrives(it) }.use { server ->
            val stranger = enclave.client(enclave = "localhost:${server.port}", transport = Transport.Ehbp())

            assertFailsWith<IOException> { stranger.execute(stranger.post("""{"q":"$MARKER"}""")) }

            assertEquals(0, server.bytesReceived.get(), "nothing is sent over a connection that the platform refuses")
        }
        client.close()
    }

    @Test
    fun aRequestWithoutABodyIsNotSealedAndNeitherIsItsResponse() = test {
        val client = proxied()
        atProxy.answer = { it.reply("""{"models":[]}""") }
        val empty = Request.Builder().url(client.baseUrl.resolve("v1/empty")!!).post(ByteArray(0).toRequestBody()).build()

        val got = client.executeRecoverable(client.get())
        val posted = client.executeRecoverable(empty)

        assertEquals("""{"models":[]}""", got.response.text())
        assertEquals("""{"models":[]}""", posted.response.text())
        assertNull(got.recoveryToken, "a response that is not sealed has no token")
        assertNull(posted.recoveryToken)
        for (received in atProxy.received) {
            assertFalse(received.sealed)
            assertNull(received.request.getHeader(ENCAPSULATED_KEY_HEADER))
            assertEquals("https://${enclave.host}", received.request.getHeader(ENCLAVE_URL_HEADER))
        }
        assertEquals(listOf("GET", "POST"), atProxy.received.map { it.request.method })
    }

    @Test
    fun aBodyThatDeclaresNoBytesSendsNone() = test {
        val client = proxied()
        val lying = object : RequestBody() {
            override fun contentType(): MediaType? = null
            override fun contentLength() = 0L
            override fun writeTo(sink: BufferedSink) {
                sink.writeUtf8(MARKER)
            }
        }

        val outcome = runCatching {
            client.execute(Request.Builder().url(client.baseUrl.resolve("v1/echo")!!).post(lying).build()).close()
        }

        assertIs<IOException>(outcome.exceptionOrNull())
        for (received in atProxy.received) {
            assertFalse(received.wire.containsText(MARKER), "an unsealed body reached the wire")
        }
    }

    @Test
    fun aBodyOfUnknownLengthIsSealedIfAndOnlyIfItWritesSomething() = test {
        val client = proxied()
        val writes = AtomicInteger()
        fun body(text: String) = object : RequestBody() {
            override fun contentType(): MediaType = JSON

            override fun writeTo(sink: BufferedSink) {
                writes.incrementAndGet()
                sink.writeUtf8(text)
            }
        }
        fun post(text: String) = Request.Builder().url(client.baseUrl.resolve("v1/echo")!!).post(body(text)).build()
        atProxy.answer = { it.reply(ANSWER) }

        val full = client.executeRecoverable(post("""{"q":"$MARKER"}"""))
        val empty = client.executeRecoverable(post(""))

        assertEquals(ANSWER, full.response.text())
        assertNotNull(full.recoveryToken)
        // A body that turns out to be empty is sent like no body: nothing
        // is sealed, and nothing authenticates the response.
        assertEquals(ANSWER, empty.response.text())
        assertNull(empty.recoveryToken)
        assertNull(empty.response.header(RESPONSE_NONCE_HEADER))
        val (sealed, bare) = atProxy.received
        assertTrue(sealed.sealed)
        assertEquals("""{"q":"$MARKER"}""", sealed.text)
        assertFalse(sealed.wire.containsText(MARKER))
        assertFalse(bare.sealed)
        assertEquals(0, bare.wire.size)
        assertEquals("0", bare.request.getHeader("Content-Length"))
        assertEquals(2, writes.get(), "each body was asked to write once")
    }

    @Test
    fun aRouterClientScopesTheBodyBeforeItIsSealed() = test {
        val client = enclave.router(transport = Transport.Ehbp(proxyUrl), userCacheSecret = CACHE_SECRET)

        val chat = Request.Builder().url(client.baseUrl.resolve("v1/chat/completions")!!)
            .post("""{"model":"m","prompt":"$MARKER"}""".toRequestBody(JSON)).build()
        client.execute(chat).close()

        val received = atProxy.received.single()
        assertEquals("""{"model":"m","prompt":"$MARKER",${sentCacheMembers(CACHE_SECRET)}}""", received.text)
        assertFalse(received.wire.containsText(sentCacheSecret(CACHE_SECRET)), "the proxy saw what the body carries for the cache secret")
        assertFalse(received.wire.containsText("user_cache_secret"), "the proxy saw the body's plaintext")
        assertFalse(received.wire.containsText(MARKER))
    }

    @Test
    fun aLargeBodyIsSealedAsItStreams() = test {
        val client = proxied()
        val piece = "$MARKER-".repeat(1024).toByteArray()
        val pieces = 512
        val streamed = object : RequestBody() {
            override fun contentType(): MediaType? = null
            override fun writeTo(sink: BufferedSink) {
                repeat(pieces) { sink.write(piece) }
            }
        }
        atProxy.answer = { it.reply(it.plaintext!!.size.toString()) }

        val response = client.execute(Request.Builder().url(client.baseUrl.resolve("v1/upload")!!).post(streamed).build())

        assertEquals((piece.size.toLong() * pieces).toString(), response.text())
        val received = atProxy.received.single()
        assertFalse(received.wire.containsText(MARKER))
        // Sealed in frames of a few KiB each, and not as one buffered piece.
        assertTrue(received.wire.size > piece.size * pieces + 16 * 256, "the body was sealed in ${received.wire.size} bytes")
    }

    // Responses that are not what was asked for.

    @Test
    fun aSuccessThatIsNotSealedFailsClosed() = test {
        val client = proxied()
        atProxy.answer = { MockResponse().setBody("""{"answer":"$FORGED"}""") }

        val error = assertFailsWith<AttestationException> { client.execute(client.post("""{"q":"$MARKER"}""")) }

        assertTrue(error.message!!.contains("MISSING_RESPONSE_NONCE"), error.message)
        assertFalse(error.isRetryable)
        assertFalse(error.toString().contains(FORGED))
        assertEquals(1, atProxy.received.size)
        assertEquals(1, enclave.fetches, "an answer that is not sealed is not a reason to verify again")
    }

    @Test
    fun anInformationalAnswerToASealedRequestFailsClosed() = test {
        val client = proxied()
        // It is not an error, so it is not handed on as one that a proxy
        // may have answered, and nothing of it is sealed.
        atProxy.answer = { MockResponse().setStatus("HTTP/1.1 101 Switching Protocols") }
        val bare = assertFailsWith<IOException> { client.execute(client.post("""{"q":"$MARKER"}""")) }
        assertTrue(bare.message!!.contains("MISSING_RESPONSE_NONCE"), bare.message)

        atProxy.answer = { MockResponse().setStatus("HTTP/1.1 101 Switching Protocols").setHeader(RESPONSE_NONCE_HEADER, "5c".repeat(32)) }
        val marked = assertFailsWith<IOException> { client.execute(client.post("""{"q":"$MARKER"}""")).text() }
        assertTrue(marked.message!!.contains("FRAMING_TRUNCATED"), marked.message)
    }

    @Test
    fun aNonceThatIsNotOneFailsClosed() = test {
        val client = proxied()
        val nonces = listOf("", "abcd", "zz".repeat(32), "ab".repeat(33))
        for (nonce in nonces) {
            atProxy.answer = { MockResponse().setHeader(RESPONSE_NONCE_HEADER, nonce).setBody(FORGED) }
            val error = assertFailsWith<AttestationException>(nonce) { client.execute(client.post("""{"q":"$MARKER"}""")) }
            assertTrue(error.message!!.contains("INVALID_RESPONSE_NONCE"), error.message)
        }
        atProxy.answer = { it.reply(ANSWER).addHeader(RESPONSE_NONCE_HEADER, "ab".repeat(32)) }
        val two = assertFailsWith<AttestationException>("two nonces") { client.execute(client.post("""{"q":"$MARKER"}""")) }
        assertTrue(two.message!!.contains("DUPLICATE_RESPONSE_NONCE"), two.message)
        assertEquals(nonces.size + 1, atProxy.received.size, "no request was sent again")
        assertEquals(1, enclave.fetches, "and none made the client verify again")
    }

    @Test
    fun aSuccessWhoseSealedBodyProvesNothingFailsClosed() = test {
        val client = proxied()
        val forgedNonce = "5c".repeat(32)
        val empty = listOf<(sh.tinfoil.testing.Received) -> MockResponse>(
            // Any 32 bytes pass for a nonce, so the header alone proves nothing.
            { MockResponse().setHeader(RESPONSE_NONCE_HEADER, forgedNonce) },
            { MockResponse().setHeader(RESPONSE_NONCE_HEADER, forgedNonce).setBody(Buffer().writeInt(0).writeInt(0)) },
            { MockResponse().setResponseCode(201).setHeader(RESPONSE_NONCE_HEADER, forgedNonce).setChunkedBody("", 8) },
            // A piece that seals no bytes proves something only under the
            // nonce that it was sealed with.
            { MockResponse().setHeader(RESPONSE_NONCE_HEADER, forgedNonce).setBody(Buffer().write(it.respond().frame(""))) },
        )
        for (answer in empty) {
            atProxy.answer = answer
            // The response is held back until a piece authenticates, so
            // the call fails, and no status, header or token is returned.
            val error = assertFailsWith<IOException> { client.executeRecoverable(client.post("""{"q":"$MARKER"}""")) }
            assertTrue(Regex("FRAMING_TRUNCATED|AEAD_DECRYPT_FAILED").containsMatchIn(error.message!!), error.message)
        }
        for (code in listOf(204, 205)) {
            atProxy.answer = { MockResponse().setResponseCode(code).setHeader(RESPONSE_NONCE_HEADER, forgedNonce) }
            val error = assertFailsWith<IOException>("$code") { client.execute(client.post("""{"q":"$MARKER"}""")) }
            assertTrue(error.message!!.contains("FRAMING_TRUNCATED"), error.message)
        }
        assertEquals(1, enclave.fetches, "a response that proves nothing is not a reason to verify again")
        assertEquals(empty.size + 2, atProxy.received.size, "and the request was not sent again")
    }

    @Test
    fun anErrorWhoseSealedBodyProvesNothingFailsClosedToo() = test {
        val client = proxied()
        val forgedNonce = "5c".repeat(32)
        // The header that marks a response as sealed is not itself sealed,
        // so with nothing behind it an error is no more the enclave's than
        // a success is.
        for (code in listOf(400, 401, 404, 422, 500, 503)) {
            atProxy.answer = { MockResponse().setResponseCode(code).setHeader(RESPONSE_NONCE_HEADER, forgedNonce) }
            val recoverable = client.executeRecoverable(client.post("""{"q":"$MARKER"}"""))
            assertEquals(code, recoverable.response.code)
            val error = assertFailsWith<IOException>("$code") { recoverable.response.text() }
            assertTrue(error.message!!.contains("FRAMING_TRUNCATED"), error.message)
        }
        // An error that the enclave sealed is read as before.
        atProxy.answer = { it.reply("""{"error":"$ANSWER"}""", code = 500) }
        assertEquals("""{"error":"$ANSWER"}""", client.execute(client.post("""{"q":"$MARKER"}""")).text())
        // One that the enclave sealed with an empty body is refused with
        // the forged ones: from 400 on, a read that yields nothing does
        // not show whether anything authenticated.
        for (code in listOf(404, 500)) {
            atProxy.answer = { it.reply("", code = code) }
            val response = client.execute(client.post("""{"q":"$MARKER"}"""))
            assertEquals(code, response.code)
            val error = assertFailsWith<IOException>("$code") { response.text() }
            assertTrue(error.message!!.contains("FRAMING_TRUNCATED"), error.message)
        }
    }

    @Test
    fun aSealedSuccessWithAnEmptyBodyIsReadAsEmpty() = test {
        val client = proxied()
        val stored = CopyOnWriteArrayList<Pair<String, ByteArray>>()
        for (code in listOf(200, 201, 202)) {
            // What the enclave sends for an empty body: one piece, which
            // seals no bytes and authenticates.
            atProxy.answer = { received ->
                val sealing = received.respond()
                val frames = sealing.frame("")
                stored += sealing.nonce to frames
                MockResponse().setResponseCode(code).setHeader(RESPONSE_NONCE_HEADER, sealing.nonce).setBody(Buffer().write(frames))
            }
            val recoverable = client.executeRecoverable(client.post("""{"q":"$MARKER"}"""))
            val token = assertNotNull(recoverable.recoveryToken)

            assertEquals(code, recoverable.response.code)
            assertEquals("", recoverable.response.text())

            // And so is a stored copy of it, opened with the token.
            val (nonce, frames) = stored.last()
            assertEquals(16, frames.size - 4, "the piece is an authentication tag and nothing else")
            assertEquals("", token.decryptResponse(storedResponse(nonce, frames).newBuilder().code(code).build()).text())
            // The same piece under another response's nonce does not
            // authenticate, and the response is not opened.
            val error = assertFailsWith<IOException> {
                token.decryptResponse(storedResponse("5c".repeat(32), frames).newBuilder().code(code).build())
            }
            assertTrue(error.message!!.contains("AEAD_DECRYPT_FAILED"), error.message)
        }
        // The test enclave's own way of answering sends the same.
        atProxy.answer = { it.reply("") }
        assertEquals("", client.execute(client.post("""{"q":"$MARKER"}""")).text())
    }

    @Test
    fun aStoredResponseWhoseSealedBodyProvesNothingIsNotOpened() = test {
        val client = proxied()
        val recoverable = client.executeRecoverable(client.post("""{"q":"$MARKER"}"""))
        val token = assertNotNull(recoverable.recoveryToken)
        recoverable.response.close()
        val forgedNonce = "5c".repeat(32)

        for (code in listOf(200, 201, 404, 500)) {
            for (frames in listOf(ByteArray(0), Buffer().writeInt(0).writeInt(0).readByteArray())) {
                val stored = storedResponse(forgedNonce, frames).newBuilder().code(code).build()
                val error = assertFailsWith<IOException>("$code") {
                    // Below 400 the response is not opened at all; from 400
                    // on it is, and its read fails.
                    val opened = token.decryptResponse(stored)
                    assertTrue(code >= 400, "a $code was opened")
                    assertEquals(code, opened.code)
                    opened.text()
                }
                assertTrue(error.message!!.contains("FRAMING_TRUNCATED"), error.message)
            }
        }
        // A status that cannot have a body cannot be opened at all.
        for (code in listOf(204, 205)) {
            val stored = storedResponse(forgedNonce, ByteArray(0)).newBuilder().code(code).build()
            val error = assertFailsWith<IOException>("$code") { token.decryptResponse(stored) }
            assertTrue(error.message!!.contains("FRAMING_TRUNCATED"), error.message)
        }
    }

    @Test
    fun aStoredErrorThatTheEnclaveSealedIsOpenedUnlessItIsEmpty() = test {
        val client = proxied()
        val stored = CopyOnWriteArrayList<Pair<String, ByteArray>>()
        atProxy.answer = { received ->
            val sealing = received.respond()
            stored += sealing.nonce to sealing.frame(if (stored.isEmpty()) """{"error":"$ANSWER"}""" else "")
            MockResponse().setResponseCode(500).setHeader(RESPONSE_NONCE_HEADER, stored.last().first).setBody(Buffer().write(stored.last().second))
        }
        for (expected in listOf("""{"error":"$ANSWER"}""", null)) {
            val recoverable = client.executeRecoverable(client.post("""{"q":"$MARKER"}"""))
            val token = assertNotNull(recoverable.recoveryToken)
            recoverable.response.close()
            val (nonce, frames) = stored.last()

            val opened = token.decryptResponse(storedResponse(nonce, frames).newBuilder().code(500).build())

            assertEquals(500, opened.code)
            if (expected != null) {
                assertEquals(expected, opened.text())
            } else {
                val error = assertFailsWith<IOException> { opened.text() }
                assertTrue(error.message!!.contains("FRAMING_TRUNCATED"), error.message)
            }
        }
    }

    @Test
    fun aResponseSealedForAnotherRequestFails() = test {
        val client = proxied()
        val first = CopyOnWriteArrayList<Pair<String, ByteArray>>()
        atProxy.answer = { received ->
            val sealing = received.respond()
            val frames = sealing.frame(ANSWER)
            first += sealing.nonce to frames
            // Every request is answered with the response to the first.
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, first[0].first).setBody(Buffer().write(first[0].second))
        }
        assertEquals(ANSWER, client.execute(client.post("""{"q":1}""")).text())

        val error = assertFailsWith<AttestationException> { client.execute(client.post("""{"q":2}""")) }

        assertTrue(error.message!!.contains("AEAD_DECRYPT_FAILED"), error.message)
        assertIs<ProtocolError>(error.cause)
        assertEquals(2, atProxy.received.size, "the request was not sent again")
        assertEquals(1, enclave.fetches, "and the enclave was not verified again")
    }

    @Test
    fun anErrorThatIsNotSealedIsReturnedWithoutAToken() = test {
        val client = proxied()
        atProxy.answer = { MockResponse().setResponseCode(502).setBody("bad gateway") }

        val recoverable = client.executeRecoverable(client.post("""{"q":"$MARKER"}"""))

        assertEquals(502, recoverable.response.code)
        assertEquals("bad gateway", recoverable.response.text())
        assertNull(recoverable.recoveryToken, "an answer that nothing authenticates has no token")
        assertFalse(atProxy.received.single().wire.containsText(MARKER))
    }

    @Test
    fun anErrorThatTheEnclaveSealedIsOpened() = test {
        val client = proxied()
        atProxy.answer = { it.reply("""{"error":"$ANSWER"}""", code = 404) }

        val recoverable = client.executeRecoverable(client.post("""{"q":"$MARKER"}"""))

        assertEquals(404, recoverable.response.code)
        assertEquals("""{"error":"$ANSWER"}""", recoverable.response.text())
        assertNotNull(recoverable.recoveryToken)
    }

    @Test
    fun anUnprocessableAnswerThatIsNotAKeyProblemIsNotAKeyRejection() = test {
        val client = proxied()
        val answers = listOf(
            MockResponse().setResponseCode(422).setBody("""{"type":"urn:ietf:params:ehbp:error:key-config"}"""),
            MockResponse().setResponseCode(422).setHeader("Content-Type", "application/problem+json")
                .setBody("""{"type":"about:blank","title":"validation failed"}"""),
            MockResponse().setResponseCode(400).setHeader("Content-Type", "application/problem+json")
                .setBody("""{"type":"urn:ietf:params:ehbp:error:key-config"}"""),
        )
        for (answer in answers) {
            atProxy.answer = { answer }
            client.execute(client.post("""{"q":1}""")).use { assertEquals(answer.status.split(' ')[1].toInt(), it.code) }
        }
        assertEquals(1, enclave.fetches, "none of them made the client verify again")
        assertEquals(answers.size, atProxy.received.size)
    }

    @Test
    fun aRedirectIsReturnedAndNotFollowedForARequestWithoutABody() = test {
        val client = proxied()
        atProxy.answer = { MockResponse().setResponseCode(302).setHeader("Location", "/elsewhere") }

        client.execute(client.get()).use { response ->
            assertEquals(302, response.code)
            assertEquals("/elsewhere", response.header("Location"))
        }
        assertEquals(1, proxy.requestCount)
    }

    @Test
    fun aRedirectInAnswerToASealedRequestFailsAndIsNotFollowed() = test {
        val client = proxied()
        for (code in listOf(301, 302, 303, 307, 308)) {
            atProxy.answer = { MockResponse().setResponseCode(code).setHeader("Location", "https://evil.example/") }
            val error = assertFailsWith<IOException>("$code") { client.execute(client.post("""{"q":"$MARKER"}""")) }
            assertTrue(error.message!!.contains("UNEXPECTED_REDIRECT"), error.message)
        }
        // A redirect that the enclave sealed is refused as well: its target is not sealed.
        atProxy.answer = { it.reply("moved", code = 307).setHeader("Location", "/elsewhere") }
        val sealed = assertFailsWith<IOException> { client.execute(client.post("""{"q":"$MARKER"}""")) }
        assertTrue(sealed.message!!.contains("UNEXPECTED_REDIRECT"), sealed.message)
        assertEquals(6, proxy.requestCount, "no redirect was followed")
    }

    @Test
    fun anAuthenticationChallengeIsReturnedAndNoCookiesAreKept() = test {
        val client = proxied()
        atProxy.answer = {
            MockResponse().setResponseCode(401).setHeader("WWW-Authenticate", "Basic realm=x").setHeader("Set-Cookie", "id=1")
        }

        client.execute(client.get()).use { assertEquals(401, it.code) }
        client.execute(client.get()).close()

        assertEquals(2, proxy.requestCount)
        assertNull(atProxy.received[1].request.getHeader("Cookie"))
        assertNull(atProxy.received[1].request.getHeader("Authorization"))
    }

    // Bodies that stop authenticating.

    @Test
    fun aTamperedFrameFailsTheReadAndDeliversNothingAfterIt() = test {
        val client = proxied()
        atProxy.answer = { received ->
            val sealing = received.respond()
            val authentic = sealing.frame("$ANSWER|")
            val tampered = sealing.frame(FORGED).also { it[it.size - 1] = it[it.size - 1] xor 1 }
            val later = sealing.frame("later")
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce)
                .setBody(Buffer().write(authentic).write(tampered).write(later))
        }

        val response = client.execute(client.post("""{"q":"$MARKER"}"""))
        val source = response.body!!.source()
        val delivered = Buffer()
        val error = assertFailsWith<AttestationException> {
            while (source.read(delivered, 8192) != -1L) {
                // Read to the end, or to the failure.
            }
        }

        assertTrue(error.message!!.contains("AEAD_DECRYPT_FAILED"), error.message)
        assertEquals("$ANSWER|", delivered.readUtf8(), "only what authenticated was delivered")
        assertEquals(1, atProxy.received.size, "the request was not sent again")
        assertEquals(1, enclave.fetches, "and the enclave was not verified again")
        repeat(3) {
            assertFailsWith<IOException> { source.read(delivered, 8192) }
        }
        assertEquals(0, delivered.size, "nothing is delivered after a failure")
        response.close()
    }

    @Test
    fun aFrameOutOfOrderFails() = test {
        val client = proxied()
        atProxy.answer = { received ->
            val sealing = received.respond()
            val first = sealing.frame("first")
            val second = sealing.frame("second")
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce).setBody(Buffer().write(second).write(first))
        }
        // In the first place, it fails the call.
        val error = assertFailsWith<AttestationException> { client.execute(client.post("""{"q":1}""")) }
        assertTrue(error.message!!.contains("AEAD_DECRYPT_FAILED"), error.message)

        // Later, it fails the read.
        atProxy.answer = { received ->
            val sealing = received.respond()
            val first = sealing.frame("first")
            val second = sealing.frame("second")
            val third = sealing.frame("third")
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce).setBody(Buffer().write(first).write(third).write(second))
        }
        val response = client.execute(client.post("""{"q":1}"""))
        val read = assertFailsWith<AttestationException> { response.text() }
        assertTrue(read.message!!.contains("AEAD_DECRYPT_FAILED"), read.message)
        assertEquals(2, atProxy.received.size, "no request was sent again")
        assertEquals(1, enclave.fetches, "and the enclave was not verified again")
    }

    @Test
    fun aBodyCutShortFailsTheRead() = test {
        val client = proxied()
        val cuts = listOf<(ByteArray) -> ByteArray>(
            { it.copyOf(it.size - 1) },
            { it.copyOf(it.size / 2) },
            { it.copyOf(2) },
        )
        for (cut in cuts) {
            atProxy.answer = { received ->
                val sealing = received.respond()
                MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce)
                    .setBody(Buffer().write(sealing.frame("$ANSWER|")).write(cut(sealing.frame(FORGED))))
            }
            val response = client.execute(client.post("""{"q":1}"""))
            val source = response.body!!.source()
            val delivered = Buffer()
            val error = assertFailsWith<IOException> {
                while (source.read(delivered, 8192) != -1L) {
                    // Read to the end, or to the failure.
                }
            }
            assertTrue(error.message!!.contains("FRAMING_TRUNCATED"), error.message)
            assertNull(error.tinfoilException, "a body that ends early is a failure of the network")
            assertEquals("$ANSWER|", delivered.readUtf8())
            assertFailsWith<IOException> { source.read(delivered, 1) }
            response.close()
        }
    }

    @Test
    fun aConnectionThatDropsDuringTheBodyFailsTheRead() = test {
        val client = proxied()
        atProxy.answer = { it.reply("x".repeat(1 shl 20), pieces = 64).setSocketPolicy(SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY) }

        val response = client.execute(client.post("""{"q":1}"""))

        assertNull(assertFailsWith<IOException> { response.text() }.tinfoilException)
    }

    @Test
    fun aFrameThatClaimsToBeHugeIsRefusedBeforeItIsRead() = test {
        val client = proxied()
        atProxy.answer = { received ->
            val sealing = received.respond()
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce)
                .setBody(Buffer().writeInt(Int.MAX_VALUE).write(sealing.frame(ANSWER)))
        }

        val error = assertFailsWith<AttestationException> { client.execute(client.post("""{"q":1}""")) }

        assertTrue(error.message!!.contains("CHUNK_TOO_LARGE"), error.message)
    }

    @Test
    fun aFrameIsNotAllocatedBeforeItArrives() = test {
        val client = proxied()
        // The largest frame that is accepted. Its length is not
        // authenticated: whatever ends the TLS connection can claim it.
        val claimed = 64 * 1024 * 1024
        val arrived = 256 * 1024
        // The meter sees an allocation of that size on this thread.
        assertTrue(allocatedHere { assertEquals(claimed, ByteArray(claimed).size) } >= claimed)

        // The frame stops arriving and the body ends. It follows a frame
        // that authenticates, so that the call returns the response and the
        // frame is read here, by the read of the body.
        atProxy.answer = { received ->
            val sealing = received.respond()
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce)
                .setBody(Buffer().write(sealing.frame("")).writeInt(claimed).write(ByteArray(arrived)))
        }
        val ended = client.execute(client.post("""{"q":1}"""))
        var error: IOException? = null
        val forEnded = allocatedHere { error = assertFailsWith<IOException> { ended.text() } }
        assertTrue(error!!.message!!.contains("FRAMING_TRUNCATED"), error!!.message)
        assertTrue(forEnded < claimed / 8, "$forEnded bytes were allocated for a frame of which $arrived arrived")

        // The frame stops arriving and the connection stays open, until
        // the call's time runs out.
        atProxy.answer = { received ->
            val sealing = received.respond()
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce)
                .setBody(Buffer().write(sealing.frame("")).writeInt(claimed).write(ByteArray(8 * arrived)))
                .throttleBody(arrived.toLong(), 3, TimeUnit.SECONDS)
        }
        val stalled = client.newCall(client.post("""{"q":1}""")).apply { timeout().timeout(1, TimeUnit.SECONDS) }.execute()
        val forStalled = allocatedHere { assertFailsWith<IOException> { stalled.text() } }
        assertTrue(forStalled < claimed / 8, "$forStalled bytes were allocated for a frame of which $arrived arrived")
    }

    @Test
    fun plaintextIsReleasedFrameByFrame() = test {
        val client = proxied()
        atProxy.answer = { received ->
            val sealing = received.respond()
            val first = sealing.frame("$ANSWER|")
            val rest = Buffer().write(first)
            repeat(64) { rest.write(sealing.frame("x".repeat(1024))) }
            // The first frame arrives at once, and the rest over a minute.
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce).setBody(rest)
                .throttleBody(first.size.toLong(), 1, TimeUnit.SECONDS)
        }

        val response = client.execute(client.post("""{"q":1}"""))
        val started = System.nanoTime()
        val head = response.body!!.source().readUtf8("$ANSWER|".length.toLong())

        assertEquals("$ANSWER|", head)
        assertTrue(System.nanoTime() - started < 10_000_000_000, "the first frame waited for later ones")
        response.close()
    }

    @Test
    fun aSealedResponseThatIsNotReadIsNotBuffered() = test {
        val chunk = ByteArray(64 * 1024) { 'a'.code.toByte() }
        RawTlsServer(enclave.authority.issue()) { socket ->
            val (encapsulated, sealed) = readSealedRequest(socket)
            val sealing = key.open(encapsulated, sealed).respond()
            val output = socket.outputStream
            output.write(
                "HTTP/1.1 200 OK\r\n$RESPONSE_NONCE_HEADER: ${sealing.nonce}\r\nTransfer-Encoding: chunked\r\n\r\n".toByteArray(),
            )
            while (true) {
                val frame = sealing.frame(chunk)
                output.write("${frame.size.toString(16)}\r\n".toByteArray())
                output.write(frame)
                output.write("\r\n".toByteArray())
                bytesSent.addAndGet(frame.size.toLong())
            }
        }.use { server ->
            val client = enclave.client(enclave = "localhost:${server.port}", transport = Transport.Ehbp())

            val response = client.execute(client.post("""{"q":"$MARKER"}"""))
            assertEquals(200, response.code)

            // With nobody reading, the server can write only until the
            // buffers between it and the reader are full.
            var sent = -1L
            awaitUntil(30_000) {
                val now = server.bytesSent.get()
                Thread.sleep(500)
                (now == sent).also { sent = now }
            }
            assertTrue(sent < 64L * 1024 * 1024, "the server wrote $sent bytes to a client that read none")

            // Reading makes room for more, and what is read is the plaintext.
            val source = response.body!!.source()
            assertEquals("a".repeat(1024), source.readUtf8(1024))
            source.skip(sent + 1024 * 1024)
            awaitUntil { server.bytesSent.get() > sent }
            response.close()
        }
    }

    // A key that the enclave no longer holds.

    @Test
    fun aKeyThatTheEnclaveNoLongerHoldsIsVerifiedAgainAndTheRequestReplayedOnce() = test {
        val results = CopyOnWriteArrayList<VerificationAttempt>()
        val client = enclave.client(
            transport = Transport.Ehbp(proxyUrl),
            onVerificationAttempt = { _, result -> results += result },
        )
        val attested = key
        key = SealingKey()
        atProxy.answer = { it.reply(ANSWER) }

        val recoverable = client.executeRecoverable(
            client.post("""{"model":"m","prompt":"$MARKER"}""", path = "v1/chat/completions"),
        )

        assertEquals(ANSWER, recoverable.response.text())
        assertEquals(2, atProxy.received.size, "the request was sent once more, and only once")
        val (rejected, accepted) = atProxy.received
        assertNull(rejected.plaintext, "the enclave could not open the body that was sealed to the old key")
        assertEquals("""{"model":"m","prompt":"$MARKER"}""", accepted.text)
        for (received in atProxy.received) {
            assertTrue(received.sealed)
            assertFalse(received.wire.containsText(MARKER), "a body went out unsealed")
            assertFalse(received.wire.containsText(CACHE_SECRET))
            assertEquals("https://${enclave.host}", received.request.getHeader(ENCLAVE_URL_HEADER))
        }
        assertNotEquals(
            rejected.request.getHeader(ENCAPSULATED_KEY_HEADER),
            accepted.request.getHeader(ENCAPSULATED_KEY_HEADER),
            "each attempt is sealed anew",
        )
        assertEquals(2, enclave.fetches, "the enclave was verified again, once")
        assertEquals(key.publicKey, client.lastVerificationAttempt().facts?.hpkePublicKey)
        assertNotEquals(attested.publicKey, client.lastVerificationAttempt().facts?.hpkePublicKey)
        assertNotNull(recoverable.recoveryToken, "the token is that of the request that was answered")
        awaitUntil { results.size == 2 }

        // The new key is used from then on, without verifying again.
        client.execute(client.post("""{"q":2}""")).close()
        assertEquals(2, enclave.fetches)
        assertEquals(3, atProxy.received.size)
    }

    @Test
    fun aKeyProblemIsToldByItsTypeAndOnlyWithoutANonce() = test {
        val client = proxied()
        val type = "urn:ietf:params:ehbp:error:key-config"
        fun problem(body: String) = MockResponse().setResponseCode(422)
            .setHeader("Content-Type", "application/problem+json; charset=utf-8").setBody(body)
        val problems = listOf(
            """{"type":"$type"}""",
            """{"type":"$type","title":5}""",
            """{"title":null,"detail":{},"type":"$type"}""",
        )
        for ((index, body) in problems.withIndex()) {
            val answers = AtomicInteger()
            atProxy.answer = { if (answers.incrementAndGet() == 1) problem(body) else it.reply(ANSWER) }

            assertEquals(ANSWER, client.execute(client.post("""{"q":1}""")).text(), body)

            assertEquals(2, answers.get(), body)
            assertEquals(index + 2, enclave.fetches, "the enclave was verified again for: $body")
        }
        val fetches = enclave.fetches

        // The same answer marked as sealed is not a key problem: it is
        // opened like any sealed response, and does not open.
        atProxy.answer = { problem(problems[0]).setHeader(RESPONSE_NONCE_HEADER, "5c".repeat(32)) }
        assertFailsWith<IOException> { client.execute(client.post("""{"q":1}""")) }
        // And neither is one whose type is of another case or not a string.
        for (body in listOf("""{"type":"${type.uppercase()}"}""", """{"type":["$type"]}""", """{"Type":"$type"}""")) {
            atProxy.answer = { problem(body) }
            client.execute(client.post("""{"q":1}""")).use { assertEquals(422, it.code) }
        }
        assertEquals(fetches, enclave.fetches)
    }

    @Test
    fun aSecondRejectionIsAnAttestationError() = test {
        val stranger = SealingKey()
        enclave.endorsedHpke = { stranger.publicKey }
        val client = proxied()

        val error = assertFailsWith<AttestationException> { client.execute(client.post("""{"q":"$MARKER"}""")) }

        assertTrue(error.message!!.contains("after the enclave was verified again"), error.message)
        assertEquals(2, atProxy.received.size, "one replay, and no more")
        assertEquals(2, enclave.fetches)
        assertTrue(atProxy.received.none { it.wire.containsText(MARKER) })
    }

    @Test
    fun aBodyThatCanBeSentOnlyOnceIsNotReplayed() = test {
        val client = proxied()
        key = SealingKey()
        val writes = AtomicInteger()
        val once = object : RequestBody() {
            override fun contentType(): MediaType? = JSON
            override fun isOneShot() = true
            override fun writeTo(sink: BufferedSink) {
                writes.incrementAndGet()
                sink.writeUtf8("""{"q":"$MARKER"}""")
            }
        }

        val error = assertFailsWith<AttestationException> {
            client.execute(Request.Builder().url(client.baseUrl.resolve("v1/echo")!!).post(once).build())
        }

        assertTrue(error.message!!.contains("only once"), error.message)
        assertEquals(1, writes.get())
        assertEquals(1, atProxy.received.size)
        assertFalse(atProxy.received.single().wire.containsText(MARKER))
        // The rejection still withdrew the key: the next request verifies again.
        client.execute(client.post("""{"q":2}""")).close()
        assertEquals(2, enclave.fetches)
    }

    @Test
    fun aRequestIsNotReplayedWhenVerifyingAgainFails() = test {
        val client = proxied()
        key = SealingKey()
        enclave.verifier.verify = { _, _, _ -> throw AttestationException("the enclave no longer verifies") }

        assertFailsWith<AttestationException> { client.execute(client.post("""{"q":"$MARKER"}""")) }

        assertEquals(1, atProxy.received.size)
    }

    @Test
    fun aRequestCancelledWhileTheEnclaveIsVerifiedAgainIsNotReplayed() = test {
        val client = proxied()
        key = SealingKey()
        val verifying = CountDownLatch(1)
        val release = CountDownLatch(1)
        val inner = enclave.verifier.verify
        enclave.verifier.verify = { document, nonce, pin ->
            verifying.countDown()
            release.await(30, TimeUnit.SECONDS)
            inner(document, nonce, pin)
        }

        val call = client.newCall(client.post("""{"q":"$MARKER"}"""))
        val result = async(Dispatchers.IO) { runCatching { call.execute() }.exceptionOrNull() }
        assertTrue(verifying.await(30, TimeUnit.SECONDS))
        call.cancel()
        release.countDown()

        assertIs<IOException>(result.await())
        client.ensureVerified()
        assertEquals(1, atProxy.received.size, "a cancelled request is not sent again under the new key")
    }

    // The HTTP client's own retries.

    @Test
    fun theHttpClientNeverSendsASealedBodyAgain() = test {
        val client = proxied()
        val answers = listOf(
            MockResponse().setResponseCode(503).setHeader("Retry-After", "0"),
            MockResponse().setResponseCode(408),
            MockResponse().setResponseCode(421),
        )
        for (answer in answers) {
            atProxy.answer = { answer }
            client.execute(client.post("""{"q":"$MARKER"}""")).close()
        }
        assertEquals(answers.size, proxy.requestCount, "a sealed request was sent again")

        atProxy.answer = { MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST) }
        assertFailsWith<IOException> { client.execute(client.post("""{"q":"$MARKER"}""")) }
        assertEquals(answers.size + 1, proxy.requestCount, "a sealed request was sent again after its connection failed")
    }

    // Connections.

    @Test
    fun sequentialRequestsReuseOneConnectionAndANewVerificationStartsAnother() = test {
        val client = proxied()

        repeat(3) { client.execute(client.post("""{"q":$it}""")).close() }
        assertEquals(listOf(0, 1, 2), atProxy.received.map { it.request.sequenceNumber })

        client.reverify()
        client.execute(client.post("""{"q":3}""")).close()
        assertEquals(0, atProxy.received.last().request.sequenceNumber, "a new verification has connections of its own")
    }

    @Test
    fun aRejectedReverificationStopsSealingToItsKeyUntilTheEnclavePassesAgain() = test {
        val client = proxied()
        client.execute(client.post("""{"q":0}""")).close()
        val passes = enclave.verifier.verify
        enclave.verifier.verify = { _, _, _ -> throw AttestationException("the nonce does not match") }

        assertFailsWith<AttestationException> { client.reverify() }
        assertFailsWith<AttestationException> { client.execute(client.post("""{"q":1}""")) }
        assertEquals(1, proxy.requestCount, "nothing was sealed to the withdrawn key")

        // The enclave passes again, with another key, which alone can open
        // what is sent from now on.
        key = SealingKey()
        enclave.verifier.verify = passes
        val fetched = enclave.fetches
        client.execute(client.post("""{"q":2}""")).close()
        assertEquals(fetched + 1, enclave.fetches, "the request verified the enclave first")
        assertEquals(2, proxy.requestCount)
        assertEquals(0, atProxy.received.last().request.sequenceNumber, "a connection of the new verification")
    }

    @Test
    fun requestsInFlightAtOnceEachGetTheirOwnAnswerAndToken() = test {
        val client = proxied()
        val stored = java.util.concurrent.ConcurrentHashMap<String, Pair<String, ByteArray>>()
        atProxy.answer = { received ->
            val sealing = received.respond()
            val frames = sealing.frame("answer to ${received.text}")
            stored[received.text!!] = sealing.nonce to frames
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce).setBody(Buffer().write(frames))
                .setHeadersDelay(100, TimeUnit.MILLISECONDS)
        }

        val results = (0 until 16).map { index ->
            async(Dispatchers.IO) {
                val recoverable = client.executeRecoverable(client.post("question $index"))
                Triple(index, recoverable.recoveryToken, recoverable.response.text())
            }
        }.awaitAll()

        for ((index, token, text) in results) {
            assertEquals("answer to question $index", text)
            val (nonce, frames) = stored.getValue("question $index")
            assertEquals(text, assertNotNull(token).decryptResponse(storedResponse(nonce, frames)).text())
            val (otherNonce, otherFrames) = stored.getValue("question ${(index + 1) % 16}")
            assertFailsWith<IOException>("a token opened another request's response") {
                token.decryptResponse(storedResponse(otherNonce, otherFrames)).text()
            }
        }
    }

    // Session recovery.

    @Test
    fun theTokenOpensAStoredCopyOfTheResponseLaterAndIsNeverPrinted() = test {
        val client = proxied()
        var stored: Pair<String, ByteArray>? = null
        atProxy.answer = { received ->
            val sealing = received.respond()
            val frames = sealing.frame("$ANSWER, ") + sealing.frame("in two frames")
            stored = sealing.nonce to frames
            MockResponse().setHeader(RESPONSE_NONCE_HEADER, sealing.nonce).setBody(Buffer().write(frames))
        }

        val recoverable = client.executeRecoverable(client.post("""{"q":"$MARKER"}"""))
        val token = assertNotNull(recoverable.recoveryToken)
        val json = token.toJson()
        val secrets = Regex("\"([0-9a-f]{64})\"").findAll(json).map { it.groupValues[1] }.toList()
        assertEquals(2, secrets.size, "the token is two 32-byte values in lowercase hex")
        for (text in listOf(token.toString(), recoverable.toString(), "$token", listOf(token).toString())) {
            assertTrue(secrets.none { it in text }, text)
            assertFalse(json in text)
        }
        assertTrue("redacted" in token.toString())
        // The live response is read to its end, which ends the client's own use of the token.
        assertEquals("$ANSWER, in two frames", recoverable.response.text())
        client.close()

        // Elsewhere, later: the stored token and a stored copy of the sealed response.
        val (nonce, frames) = stored!!
        assertFalse(frames.containsText(ANSWER))
        val restored = SessionRecoveryToken.fromJson(json)
        assertEquals("$ANSWER, in two frames", restored.decryptResponse(storedResponse(nonce, frames)).text())
        assertEquals(json, restored.toJson())

        // A copy that ends after a whole frame is read to that end without
        // a failure: nothing in the framing says that more was to come.
        val firstFrame = 4 + Buffer().write(frames, 0, 4).readInt()
        assertEquals("$ANSWER, ", restored.decryptResponse(storedResponse(nonce, frames.copyOf(firstFrame))).text())

        // A copy that was cut off inside a frame yields what authenticates, and then fails.
        val cut = restored.decryptResponse(storedResponse(nonce, frames.copyOf(frames.size - 3)))
        val delivered = Buffer()
        assertFailsWith<IOException> {
            while (cut.body!!.source().read(delivered, 8192) != -1L) {
                // Read to the end, or to the failure.
            }
        }
        assertEquals("$ANSWER, ", delivered.readUtf8())
        // A copy without its nonce cannot be opened.
        val bare = Response.Builder().request(Request.Builder().url("https://storage.example/").build())
            .protocol(Protocol.HTTP_1_1).code(200).message("OK").body(frames.toResponseBody()).build()
        assertFailsWith<IOException> { restored.decryptResponse(bare) }
    }

    @Test
    fun textThatIsNotATokenIsRefusedWithoutRepeatingIt() {
        val inputs = listOf(
            "",
            "hunter2",
            """{"exportedSecret":"hunter2hunter2","requestEnc":"${"ab".repeat(32)}"}""",
            """{"exportedSecret":"${"ab".repeat(32)}"}""",
            """{"exportedSecret":"${"cd".repeat(32)}","requestEnc":"hunter2""",
            "[".repeat(100_000),
        )
        for (input in inputs) {
            val error = assertFailsWith<ConfigurationException> { SessionRecoveryToken.fromJson(input) }
            generateSequence<Throwable>(error) { it.cause }.forEach { cause ->
                assertFalse(cause.toString().contains("hunter2"), cause.toString())
                assertFalse(cause.toString().contains("cdcdcdcd"), cause.toString())
            }
        }
    }

    // Cancellation, timeouts and closing.

    @Test
    fun cancellingTheCoroutineAbortsTheSealedRequestInFlight() = test {
        silentServer().use { server ->
            val client = enclave.client(enclave = "localhost:${server.port}", transport = Transport.Ehbp())

            val sending = launch(Dispatchers.IO) { client.execute(client.post("""{"q":"$MARKER"}""")) }
            awaitUntil { server.bytesReceived.get() > 0 }
            assertEquals(0, server.finished.get())
            sending.cancelAndJoin()

            awaitUntil(5_000) { server.finished.get() == 1 }
        }
    }

    @Test
    fun aCallCanBeCancelledWhileItWaitsForTheResponseOrReadsIt() = test {
        silentServer().use { server ->
            val client = enclave.client(enclave = "localhost:${server.port}", transport = Transport.Ehbp())
            val waiting = client.newCall(client.post("""{"q":"$MARKER"}"""))
            val result = async(Dispatchers.IO) { runCatching { waiting.execute() }.exceptionOrNull() }
            awaitUntil { server.bytesReceived.get() > 0 }

            waiting.cancel()

            assertIs<IOException>(result.await())
            awaitUntil(5_000) { server.finished.get() == 1 }
        }

        val client = proxied()
        atProxy.answer = { it.reply("x".repeat(1 shl 20), pieces = 1024).throttleBody(1024, 1, TimeUnit.SECONDS) }
        val streaming = client.newCall(client.post("""{"q":1}"""))
        val response = streaming.execute()
        streaming.cancel()
        assertNull(assertFailsWith<IOException> { response.body!!.string() }.tinfoilException, "the caller's cancellation")

        val unsent = client.newCall(client.post("""{"q":2}""")).apply { cancel() }
        assertEquals("Canceled", assertFailsWith<IOException> { unsent.execute() }.message)
        assertEquals(1, proxy.requestCount)
    }

    @Test
    fun aCallsTimeoutAbortsTheSealedRequestAndTheReadingOfItsBody() = test {
        silentServer().use { server ->
            val client = enclave.client(enclave = "localhost:${server.port}", transport = Transport.Ehbp())
            val slowHeaders = client.newCall(client.post("""{"q":"$MARKER"}""")).apply { timeout().timeout(300, TimeUnit.MILLISECONDS) }

            val started = System.nanoTime()
            val error = assertFailsWith<InterruptedIOException> { slowHeaders.execute() }

            assertEquals("timeout", error.message)
            assertTrue(System.nanoTime() - started < 5_000_000_000)
            awaitUntil(5_000) { server.finished.get() == 1 }
        }

        val client = proxied()
        // The first piece arrives at once, so that the response is returned,
        // and the rest at 4 KiB a second.
        atProxy.answer = { it.reply("x".repeat(1 shl 20), pieces = 1024).throttleBody(4096, 1, TimeUnit.SECONDS) }
        val slowBody = client.newCall(client.post("""{"q":1}""")).apply { timeout().timeout(500, TimeUnit.MILLISECONDS) }
        val response = slowBody.execute()
        val started = System.nanoTime()
        assertFailsWith<IOException> { response.body!!.string() }
        assertTrue(System.nanoTime() - started < 5_000_000_000, "the body's read outlived the call's timeout")
    }

    @Test
    fun anEnqueuedCallDeliversItsSealedResponse() = test {
        val client = proxied()
        atProxy.answer = { it.reply(ANSWER) }
        val done = CountDownLatch(1)
        var text: String? = null
        var failure: IOException? = null

        client.newCall(client.post("""{"q":"$MARKER"}""")).enqueue(
            object : okhttp3.Callback {
                override fun onFailure(call: okhttp3.Call, e: IOException) {
                    failure = e
                    done.countDown()
                }

                override fun onResponse(call: okhttp3.Call, response: Response) {
                    text = response.text()
                    done.countDown()
                }
            },
        )

        assertTrue(done.await(30, TimeUnit.SECONDS))
        assertNull(failure)
        assertEquals(ANSWER, text)
    }

    @Test
    fun closingAbortsSealedRequestsInFlightAndRefusesLaterOnes() = test {
        val client = proxied()
        atProxy.answer = { received ->
            if (received.request.path == "/v1/slow") {
                received.reply(ANSWER).setHeadersDelay(3, TimeUnit.SECONDS)
            } else {
                received.reply("x".repeat(1 shl 20), pieces = 1024).throttleBody(1024, 1, TimeUnit.SECONDS)
            }
        }

        val waiting = async(Dispatchers.IO) {
            runCatching { client.execute(client.post("""{"q":1}""", path = "v1/slow")) }.exceptionOrNull()
        }
        val streaming = client.execute(client.post("""{"q":2}""", path = "v1/stream"))
        awaitUntil { proxy.requestCount == 2 }
        val started = System.nanoTime()
        client.close()

        assertIs<IOException>(waiting.await())
        assertFailsWith<IOException> { streaming.body!!.string() }
        assertTrue(System.nanoTime() - started < 10_000_000_000, "closing did not abort what was in flight")
        assertFailsWith<ConfigurationException> { client.execute(client.post("""{"q":3}""")) }
        assertFailsWith<ConfigurationException> { client.executeRecoverable(client.post("""{"q":3}""")) }
        assertIs<ConfigurationException>(assertFailsWith<IOException> { client.newCall(client.get()).execute() })
        assertEquals(2, proxy.requestCount)
    }

    @Test
    fun aResponseKeepsStreamingWhenItsVerificationIsReplaced() = test {
        val client = proxied()
        atProxy.answer = { it.reply("x".repeat(8192), pieces = 8).throttleBody(1100, 100, TimeUnit.MILLISECONDS) }

        val finishing = client.execute(client.post("""{"q":1}"""))
        client.reverify()

        assertEquals(8192, finishing.text().length, "a newer verification does not interrupt a response")
    }

    /** A server that completes the TLS handshake, reads what it is sent and never answers. */
    private fun silentServer(): RawTlsServer = RawTlsServer(enclave.authority.issue()) { socket ->
        val buffer = ByteArray(4096)
        while (true) {
            val read = socket.inputStream.read(buffer)
            if (read < 0) {
                break
            }
            bytesReceived.addAndGet(read.toLong())
        }
    }

    /** Reads one HTTP/1.1 request with a chunked body: its encapsulated key and its sealed body. */
    private fun readSealedRequest(socket: SSLSocket): Pair<String, ByteArray> {
        val source = socket.inputStream.source().buffer()
        var encapsulated = ""
        while (true) {
            val line = source.readUtf8LineStrict()
            if (line.isEmpty()) {
                break
            }
            if (line.startsWith("$ENCAPSULATED_KEY_HEADER:", ignoreCase = true)) {
                encapsulated = line.substringAfter(':').trim()
            }
        }
        val body = Buffer()
        while (true) {
            val size = source.readUtf8LineStrict().trim().toLong(16)
            if (size == 0L) {
                break
            }
            source.readFully(body, size)
            source.readUtf8LineStrict()
        }
        return encapsulated to body.readByteArray()
    }

    /**
     * How many bytes this thread allocates while it runs [block], as the
     * JVM counts them. A response's body is opened on the thread that
     * reads it.
     */
    private fun allocatedHere(block: () -> Unit): Long {
        // Looked up by name: the classes are the JVM's, and are not part
        // of what Android code is compiled against.
        val threads = Class.forName("java.lang.management.ManagementFactory").getMethod("getThreadMXBean").invoke(null)
        val allocated = Class.forName("com.sun.management.ThreadMXBean")
            .getMethod("getThreadAllocatedBytes", Long::class.javaPrimitiveType)
        val thread = Thread.currentThread().id
        val before = allocated.invoke(threads, thread) as Long
        block()
        return allocated.invoke(threads, thread) as Long - before
    }

    /** A sealed response as it might be kept somewhere and fetched again. */
    private fun storedResponse(nonce: String, frames: ByteArray): Response =
        Response.Builder()
            .request(Request.Builder().url("https://storage.example/responses/1").build())
            .protocol(Protocol.HTTP_1_1)
            .code(200)
            .message("OK")
            .header(RESPONSE_NONCE_HEADER, nonce)
            .body(frames.toResponseBody())
            .build()

    private companion object {
        val JSON = "application/json; charset=utf-8".toMediaType()
        const val MARKER = "plaintext-marker-7f3a9c"
        const val ANSWER = "enclave-answer-b81d44"
        const val FORGED = "forged-answer-e02c57"
        const val CACHE_SECRET = "cache-secret-5d6e1f"
    }
}
