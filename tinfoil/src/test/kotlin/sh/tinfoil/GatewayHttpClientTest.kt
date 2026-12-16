@file:OptIn(ExperimentalTinfoilApi::class)
// Most of these tests pin repositories, which are deprecated but still served.
@file:Suppress("DEPRECATION")

package sh.tinfoil

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.mockwebserver.MockResponse
import okio.Buffer
import okio.BufferedSink
import okio.buffer
import okio.sink
import okio.source
import sh.tinfoil.internal.SdkIdentity
import sh.tinfoil.internal.gateway.GatewayPolicy
import sh.tinfoil.internal.gateway.GatewayRouter
import sh.tinfoil.internal.gateway.ModelList
import sh.tinfoil.internal.gateway.ReplicaSelection
import sh.tinfoil.testing.ENCLAVE_URL_HEADER
import sh.tinfoil.testing.FakeVerifier
import sh.tinfoil.testing.RawTlsServer
import sh.tinfoil.testing.TestGateway
import sh.tinfoil.testing.awaitUntil
import sh.tinfoil.testing.facts
import sh.tinfoil.testing.httpsServer
import sh.tinfoil.testing.sentCacheSalt
import sh.tinfoil.testing.sentCacheSecret
import sh.tinfoil.testing.containsText
import java.io.IOException
import java.io.InterruptedIOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/** The gateway client: what it verifies, what it seals to whom, and what it refuses. */
class GatewayHttpClientTest {
    private val gateway = TestGateway()

    @AfterTest
    fun shutDown() {
        gateway.close()
    }

    private fun test(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(120.seconds) { block() } }

    private fun GatewayHttpClient.post(
        body: String,
        path: String = "v1/chat/completions",
        authorization: String? = "Bearer $API_KEY",
    ): Request = Request.Builder().url(baseUrl.resolve(path)!!).post(body.toRequestBody(JSON)).apply {
        authorization?.let { header("Authorization", it) }
    }.build()

    private fun Response.text(): String = use { it.body!!.string() }

    private fun chat(model: String = "m", prompt: String = "hello") =
        """{"model":"$model","messages":[{"role":"user","content":"$prompt"}]}"""

    private fun entries(vararg models: Pair<String, Pair<String, List<String>>>): Catalog =
        Catalog(models.associate { (model, entry) -> model to CatalogEntry(entry.first, entry.second) })

    private fun assertNoIo() {
        assertEquals(0, gateway.server.requestCount, "requests to the gateway")
        assertEquals(0, gateway.verifier.verifications.get(), "verifications")
    }

    // Options.

    @Test
    fun everyOptionIsCheckedBeforeAnyIo() = test {
        val pin = mapOf("m" to ModelPin("tinfoilsh/m"))
        val refused: List<Pair<String, suspend () -> Unit>> = listOf(
            "must belong to tinfoilsh/" to { gateway.client(modelPins = mapOf("m" to ModelPin("acme/m"))) },
            "must belong to tinfoilsh/" to { gateway.client(modelPins = mapOf("m" to ModelPin("Tinfoilsh/m"))) },
            "must belong to tinfoilsh/" to { gateway.client(modelPins = mapOf("m" to ModelPin(" tinfoilsh/m"))) },
            "name a project as the pin's project" to {
                gateway.client(modelPins = mapOf("m" to ModelPin("tinfoil-inference/m")))
            },
            "blank model name" to { gateway.client(modelPins = mapOf("" to ModelPin("tinfoilsh/m"))) },
            "blank model name" to { gateway.client(modelPins = mapOf(" \t" to ModelPin("tinfoilsh/m"))) },
            "blank model name" to { gateway.client(modelPins = mapOf("" to ModelPin(project = "tinfoil-inference/m"))) },
            // A pin names exactly one of a project and a repository.
            "exactly one of a project and a repository" to { gateway.client(modelPins = mapOf("m" to ModelPin(""))) },
            "exactly one of a project and a repository" to {
                gateway.client(modelPins = mapOf("m" to ModelPin(project = "")))
            },
            "exactly one of a project and a repository" to {
                gateway.client(modelPins = mapOf("m" to ModelPin(project = "tinfoil-inference/m", repo = "tinfoilsh/m")))
            },
            // A project is one bare name of tinfoil-inference/, with an optional revision and digest.
            "must be a project of tinfoil-inference/" to {
                gateway.client(modelPins = mapOf("m" to ModelPin(project = "acme/m")))
            },
            "must be a project of tinfoil-inference/" to {
                gateway.client(modelPins = mapOf("m" to ModelPin(project = "tinfoilsh/m")))
            },
            "must be a project of tinfoil-inference/" to {
                gateway.client(modelPins = mapOf("m" to ModelPin(project = "Tinfoil-inference/m")))
            },
            "must be a project of tinfoil-inference/" to {
                gateway.client(modelPins = mapOf("m" to ModelPin(project = " tinfoil-inference/m")))
            },
            "must be a project of tinfoil-inference/" to {
                gateway.client(modelPins = mapOf("m" to ModelPin(project = "tinfoil-inference/")))
            },
            "must be a project of tinfoil-inference/" to {
                gateway.client(modelPins = mapOf("m" to ModelPin(project = "tinfoil-inference/a/b@v1")))
            },
            "must be a project of tinfoil-inference/" to {
                gateway.client(modelPins = mapOf("m" to ModelPin(project = "tinfoil-inference/a b")))
            },
            "model \"m\": freshness maximum age" to {
                gateway.client(
                    modelPins = mapOf("m" to ModelPin(project = "tinfoil-inference/m", policy = Policy(freshnessMaxAge = (-1).seconds))),
                )
            },
            "freshness maximum age" to { gateway.client(policy = Policy(freshnessMaxAge = (-1).seconds)) },
            // The client's policy is checked even if every pin has its own.
            "freshness maximum age" to {
                gateway.client(
                    modelPins = mapOf("m" to ModelPin("tinfoilsh/m", Policy())),
                    policy = Policy(freshnessMaxAge = (-1).seconds),
                )
            },
            "model \"m\": freshness maximum age" to {
                gateway.client(modelPins = mapOf("m" to ModelPin("tinfoilsh/m", Policy(freshnessMaxAge = (-1).seconds))))
            },
            "invalid base URL" to { gateway.client(modelPins = pin, baseUrl = "http://${gateway.host}/v1/") },
            "must use HTTPS" to { gateway.client(baseUrl = "http://localhost:${gateway.server.port}/v1/") },
            "invalid base URL" to { gateway.client(baseUrl = "${gateway.baseUrl}?x=1") },
            "invalid base URL" to { gateway.client(baseUrl = "${gateway.baseUrl}?") },
            "invalid base URL" to { gateway.client(baseUrl = "${gateway.baseUrl}#") },
            "invalid base URL" to { gateway.client(baseUrl = "https://user:secret@${gateway.host}/v1/") },
            "invalid base URL" to { gateway.client(baseUrl = "${gateway.host}/v1/") },
            "invalid base URL" to { gateway.client(baseUrl = "wss://${gateway.host}/v1/") },
            "user cache secret is not well-formed" to { gateway.client(userCacheSecret = "half\ud800") },
            "url must not be empty" to { gateway.client(baseUrl = "") },
        )
        for ((message, create) in refused) {
            val error = assertFailsWith<ConfigurationException>(message) { create() }
            assertTrue(error.detail.contains(message), "$message: ${error.detail}")
            assertFalse(error.message!!.contains("user:secret"), "a refused URL is not echoed")
        }
        assertNoIo()
    }

    @Test
    fun aPinThatNoVerificationCouldSucceedWithIsRefusedBeforeAnyIo() = test {
        val checked = CopyOnWriteArrayList<Pin>()
        gateway.verifier.checkPin = { pin ->
            checked += pin
            if (pin.repo!!.contains("@@")) {
                throw ConfigurationException("invalid release reference")
            }
        }
        val error = assertFailsWith<ConfigurationException> {
            gateway.client(modelPins = mapOf("m" to ModelPin("tinfoilsh/m@@")))
        }
        assertEquals("model \"m\": invalid release reference", error.detail)
        // The pin names the repository alone, not a registry project.
        assertEquals(listOf(Pin(repo = "tinfoilsh/m@@")), checked)
        assertNoIo()
    }

    @Test
    fun theDefaultBaseUrlIsTinfoilsGateway() {
        assertEquals("https://inference-gateway.tinfoil.sh/", GatewayHttpClient.DEFAULT_URL, "the gateway's origin")
        val client = gateway.unverified(baseUrl = null)
        assertEquals(GatewayHttpClient.DEFAULT_URL, client.baseUrl.toString())
        assertEquals("GatewayHttpClient(baseUrl=https://inference-gateway.tinfoil.sh/)", client.toString())
    }

    @Test
    fun theReplicaAttestationTheRelayAndRequestsJoinUnderTheGatewaysUrl() = test {
        // The gateway's origin, and a gateway mounted under a path, given
        // with and without a trailing slash.
        for ((mount, url) in listOf("/" to "", "/tinfoil/" to "tinfoil", "/tinfoil/" to "tinfoil/")) {
            TestGateway(mount).use { at ->
                at.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
                // The gateway routes the request to another replica, whose
                // attestation document is fetched through its relay.
                at.intercept = { if (it.getHeader("X-Tinfoil-Seal") == "a.example") routedTo("b.example") else null }
                val client = at.client(baseUrl = "https://${at.host}/$url")
                val root = "https://${at.host}$mount"
                assertEquals(root, client.baseUrl.toString())

                client.execute(client.post(chat())).close()

                assertEquals(
                    listOf(
                        "${root}replica-attestation",
                        "${root}v1/chat/completions",
                        "${root}.well-known/tinfoil-attestation",
                        "${root}v1/chat/completions",
                    ),
                    at.requestUrls.map { it.substringBefore('?') },
                    url,
                )
                assertEquals("b.example", at.received.single().request.getHeader("X-Tinfoil-Seal"))
                assertTrue(at.received.single().sealed)
            }
        }
    }

    @Test
    fun thePinsAreCopiedWhenTheClientIsCreated() = test {
        val pins = mutableMapOf("m" to ModelPin("tinfoilsh/m"))
        val client = gateway.client(modelPins = pins, catalog = { entries("m" to ("tinfoilsh/m" to listOf("a.example")), "n" to ("tinfoilsh/n" to listOf("a.example"))) })
        pins["n"] = ModelPin("tinfoilsh/n")
        pins.remove("m")
        client.ensureVerified("m")
        assertFailsWith<ConfigurationException> { client.ensureVerified("n") }
    }

    @Test
    fun aBodyThatSaysItIsEmptyWhenItIsExaminedIsNotSealedAsItIsLater() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        val secret = "caller-secret-marker-77f2"
        val text = """{"model":"m","user_cache_secret":"$secret","messages":[]}"""
        for (zeros in 1..4) {
            val asked = AtomicInteger()
            val body = object : RequestBody() {
                override fun contentType(): MediaType = JSON

                override fun contentLength(): Long = if (asked.incrementAndGet() <= zeros) 0L else text.length.toLong()

                override fun writeTo(sink: BufferedSink) {
                    sink.writeUtf8(text)
                }
            }
            val request = Request.Builder().url(client.baseUrl.resolve("v1/chat/completions")!!)
                .header("X-Tinfoil-Model", "m").post(body).build()
            try {
                client.execute(request).close()
            } catch (_: IOException) {
                // A request that fails has sent nothing that matters here.
            }
        }

        // A body that was not examined is not sent: its secret would leave
        // the device, and its members would go unchecked.
        for (received in gateway.received) {
            assertFalse(received.text.orEmpty().contains(secret), received.text)
            assertEquals(0, received.wire.size)
        }
    }

    // Creation, and a catalog of the caller's.

    @Test
    fun creatingAClientDoesNoIo() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val reads = AtomicInteger()
        // The pins may name models that the gateway does not serve.
        val selecting = gateway.client(modelPins = TestGateway.PINS + ("absent" to ModelPin("tinfoilsh/absent")))
        val supplied = gateway.client(catalog = {
            reads.incrementAndGet()
            entries("m" to ("tinfoilsh/m" to listOf("a.example")))
        })
        for (client in listOf(selecting, supplied)) {
            assertEquals(emptyList(), client.replicas())
            assertEquals(gateway.baseUrl, client.baseUrl.toString())
        }
        assertEquals(0, reads.get(), "the catalog function is not called before a request needs it")
        assertNoIo()
    }

    @Test
    fun aCatalogThatTheCallerSuppliesIsReadForEveryRequestAndTheGatewayIsNeverAskedToSelect() = test {
        // The gateway would select another replica than the catalog lists.
        gateway.serve("m" to ("tinfoilsh/m" to listOf("selected.example")))
        val reads = AtomicInteger()
        var hosts = listOf("a.example")
        val client = gateway.client(modelPins = TestGateway.PINS + ("foreign" to ModelPin("tinfoilsh/x")), catalog = {
            reads.incrementAndGet()
            entries("m" to ("tinfoilsh/m" to hosts), "foreign" to ("acme/x" to hosts))
        })
        client.execute(client.post(chat())).close()
        client.ensureVerified("m")
        assertEquals(2, reads.get())
        assertEquals("a.example", gateway.received.single().request.getHeader("X-Tinfoil-Seal"))
        // Another credential is served from the same replicas.
        client.execute(client.post(chat(), authorization = "Bearer another-api-key")).close()
        assertEquals("a.example", gateway.received.last().request.getHeader("X-Tinfoil-Seal"))
        assertEquals(1, gateway.verifications)

        hosts = listOf("b.example")
        client.execute(client.post(chat())).close()
        assertEquals("b.example", gateway.received.last().request.getHeader("X-Tinfoil-Seal"))
        assertEquals(emptyList(), gateway.selections.toList(), "the gateway was asked to select a replica")
        assertEquals(0, gateway.catalogFetches.get())
        // Its entries are held to the same rule as what the gateway names.
        val error = assertFailsWith<ConfigurationException> { client.execute(client.post(chat(model = "foreign"))) }
        assertTrue(error.detail.contains("no valid bare tinfoilsh/ repository"), error.detail)
    }

    @Test
    fun aCatalogFunctionThatThrowsFailsTheRequestAsAConfigurationError() = test {
        var fail = false
        val client = gateway.client(catalog = {
            if (fail) throw IllegalStateException("boom")
            entries("m" to ("tinfoilsh/m" to listOf("a.example")))
        })
        fail = true
        val error = assertFailsWith<ConfigurationException> { client.execute(client.post(chat())) }
        assertIs<IllegalStateException>(error.cause)
        assertEquals(0, gateway.received.size)
    }

    // A gateway that selects replicas.

    @Test
    fun aRequestThatNoReplicaIsRememberedForAsksTheGatewayForOneAndVerifiesItFromTheAnswer() = test {
        // A label says nothing of where the replica runs, and is never
        // resolved or connected to.
        val label = "0123456789abcdef0123456789abcdef"
        gateway.serve("test-model" to ("tinfoilsh/m" to listOf(label)))
        val client = gateway.client()

        client.execute(client.post(SPEC_BODY)).close()

        // The gateway is asked with what it routes a request by.
        val asked = gateway.selections.single()
        assertEquals("/replica-attestation", asked.request.requestUrl!!.encodedPath)
        assertEquals(setOf("nonce"), asked.request.requestUrl!!.queryParameterNames)
        assertTrue(Regex("[0-9a-f]{64}").matches(asked.nonce!!), asked.nonce)
        assertEquals("test-model", asked.model)
        assertEquals("Bearer $API_KEY", asked.authorization)
        assertEquals(SPEC_HINTS, asked.cacheHints)
        // The replica is verified from the document that came with its
        // label, for the nonce that was sent, before anything is sealed.
        assertEquals(listOf(asked.nonce), gateway.verifier.nonces.toList())
        assertEquals(listOf(label to Pin(repo = "tinfoilsh/m")), gateway.verified)
        assertEquals(emptyList(), gateway.attestationFetches)
        val received = gateway.received.single()
        assertTrue(received.sealed)
        assertEquals(label, received.request.getHeader("X-Tinfoil-Seal"))
        assertEquals(SPEC_HINTS, received.request.getHeader("X-Tinfoil-Cache-Hints"))
        assertEquals("https://$label", received.request.getHeader(ENCLAVE_URL_HEADER))
        assertEquals(label, client.replicas().single().host)

        // A later turn of the conversation has the same hints but for the
        // size of its body, which is larger: it is sealed to the replica
        // that is remembered, and the gateway is not asked. Neither is it
        // under another credential, or under none: a credential is no part
        // of what is remembered.
        val later = SPEC_BODY.dropLast(2) + """,{"role":"assistant","content":"hi"},{"role":"user","content":"and then?"}]}"""
        client.execute(client.post(later)).close()
        client.execute(client.post(SPEC_BODY, authorization = "Bearer another-api-key")).close()
        client.execute(client.post(SPEC_BODY, authorization = null)).close()
        assertEquals(1, gateway.selections.size)
        assertEquals(List(4) { label }, gateway.received.map { it.request.getHeader("X-Tinfoil-Seal") })
        assertEquals(
            SPEC_HINTS.replace("n=${SPEC_BODY.length}", "n=${later.length}"),
            gateway.received[1].request.getHeader("X-Tinfoil-Cache-Hints"),
        )

        // Another value of the hints is another request to the gateway:
        // another cache key, another first message, and another model. A
        // replica that is verified already is not verified again.
        client.execute(client.post(SPEC_BODY.replace("\"spec\"", "\"another\""))).close()
        client.execute(client.post(SPEC_BODY.replace("hello", "good morning"))).close()
        assertEquals(3, gateway.selections.size)
        assertEquals(3, gateway.selections.map { it.cacheHints!!.substringBefore("; n=") }.toSet().size)
        assertNotEquals(gateway.selections[0].nonce, gateway.selections[1].nonce)
        assertEquals(1, gateway.verifications)

        // A verification that no request asks for has no credential and no
        // hints, and its replica is remembered for the model alone, as that
        // of a request without hints is.
        client.ensureVerified("test-model")
        assertEquals(4, gateway.selections.size)
        assertNull(gateway.selections[3].authorization)
        assertNull(gateway.selections[3].cacheHints)
        client.ensureVerified("test-model")
        client.execute(client.post("""{"model":"test-model","input":"x"}""", path = "v1/embeddings")).close()
        assertEquals(4, gateway.selections.size)
        assertEquals(1, gateway.verifications)
        assertEquals(emptyList(), gateway.attestationFetches)
    }

    @Test
    fun aSelectedReplicaThatDoesNotVerifyIsLeftOutOfTheNextAnswer() = test {
        gateway.serve(
            "m" to ("tinfoilsh/m" to listOf("bad.example", "worse.example", "good.example")),
            "test-model" to ("tinfoilsh/m" to listOf("r1.example", "r2.example", "r3.example", "r4.example")),
        )
        gateway.endorse = { replica, _ -> if (replica == "good.example") gateway.endorsement(replica) else gateway.refuse() }
        val client = gateway.client()

        client.execute(client.post(chat())).close()

        assertEquals(
            listOf(emptyList(), listOf("bad.example"), listOf("bad.example", "worse.example")),
            gateway.selections.map { it.exclude },
        )
        // Each answer is asked for with a nonce of its own, which its document is verified for.
        assertEquals(ReplicaSelection.MAX_ANSWERS, gateway.selections.map { it.nonce }.toSet().size)
        assertEquals(gateway.selections.map { it.nonce }, gateway.verifier.nonces.toList())
        assertEquals(listOf("good.example"), gateway.received.map { it.request.getHeader("X-Tinfoil-Seal") })
        // Each replica that was tried has its entry, the failed ones with their failure.
        assertEquals(
            listOf("bad.example" to false, "good.example" to true, "worse.example" to false),
            client.replicas().map { it.host to (it.current != null) },
        )
        assertEquals(emptyList(), gateway.attestationFetches)

        // After as many answers as one request asks for, it fails with the
        // last verification's failure, and nothing is sent.
        gateway.selections.clear()
        val error = assertFailsWith<AttestationException> { client.execute(client.post(chat(model = "test-model"))) }
        assertEquals(VerificationLayer.QUOTE, assertIs<VerificationException>(error.cause).layer)
        assertEquals(
            listOf(emptyList(), listOf("r1.example"), listOf("r1.example", "r2.example")),
            gateway.selections.map { it.exclude },
        )
        assertEquals(1, gateway.received.size)
    }

    @Test
    fun aRefusalToSelectAnotherReplicaDoesNotReplaceTheFailureOfTheOneBefore() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        gateway.refuseEveryReplica()
        val client = gateway.client()

        // The gateway has no other replica, which it answers with a 503.
        val error = assertFailsWith<AttestationException> { client.execute(client.post(chat())) }

        assertEquals(VerificationLayer.QUOTE, assertIs<VerificationException>(error.cause).layer)
        assertEquals(listOf(emptyList(), listOf("a.example")), gateway.selections.map { it.exclude })
        assertEquals(0, gateway.received.size)

        // Nor does it for a verification that no request started.
        assertFailsWith<AttestationException> { client.ensureVerified("m") }
        assertEquals(listOf(emptyList(), listOf("a.example")), gateway.selections.drop(2).map { it.exclude })
    }

    @Test
    fun theGatewaysRefusalToSelectAReplicaIsTheRequestsResponse() = test {
        val client = gateway.client()
        val unserved = """{"error":{"message":"model not found","type":"invalid_request_error"}}"""
        val unavailable = """{"error":{"message":"no healthy replica","type":"server_error"}}"""
        val refusals = listOf(
            Triple(404, unserved, null),
            Triple(503, unavailable, "7"),
            Triple(401, "", null),
        )
        for ((status, body, retryAfter) in refusals) {
            gateway.selection = {
                MockResponse().setResponseCode(status).setHeader("Content-Type", "application/json; charset=utf-8").setBody(body)
                    .apply { retryAfter?.let { setHeader("Retry-After", it) } }
            }

            val recoverable = client.executeRecoverable(client.post(chat()))

            val response = recoverable.response
            assertEquals(status, response.code)
            assertEquals("application/json; charset=utf-8", response.header("Content-Type"))
            assertEquals("application/json; charset=utf-8", response.body!!.contentType().toString())
            assertEquals(retryAfter, response.header("Retry-After"))
            assertEquals(client.baseUrl.resolve("v1/chat/completions"), response.request.url)
            assertNull(response.request.header("X-Tinfoil-Seal"))
            assertNull(recoverable.recoveryToken)
            assertEquals(body, response.text(), "$status")
        }
        // Each request asked the gateway once. Nothing was verified or
        // sealed, and no replica's document was fetched.
        assertEquals(refusals.map { emptyList<String>() }, gateway.selections.map { it.exclude })
        assertEquals(0, gateway.verifications)
        assertEquals(0, gateway.received.size)
        assertEquals(emptyList(), gateway.attestationFetches)
        assertEquals(emptyList(), client.replicas())
    }

    @Test
    fun aRefusalToSelectAReplicaForAVerificationThatNoRequestStartedIsAnError() = test {
        val client = gateway.client()

        gateway.selection = { MockResponse().setResponseCode(404).setBody("unknown model") }
        val unserved = assertFailsWith<ConfigurationException> { client.ensureVerified("m") }
        assertEquals("model \"m\" is not served by the gateway", unserved.detail)
        assertEquals(404, assertIs<NetworkException>(unserved.cause).status)
        assertFailsWith<ConfigurationException> { client.reverify("m") }

        for (status in listOf(401, 429, 503)) {
            gateway.selection = { MockResponse().setResponseCode(status).setHeader("Retry-After", "7").setBody("later") }
            assertEquals(status, assertFailsWith<NetworkException>("$status") { client.ensureVerified("m") }.status)
            assertEquals(status, assertFailsWith<NetworkException>("$status") { client.reverify("m") }.status)
        }
        assertEquals(0, gateway.verifications)
        assertEquals(emptyList(), client.replicas())
    }

    @Test
    fun anAnswerThatNamesNoReplicaIsANetworkError() = test {
        val client = gateway.client()
        val unusable = mapOf(
            "no label" to MockResponse().setBody("a.example"),
            "two labels" to MockResponse().setBody("a.example").addHeader("X-Tinfoil-Seal", "a.example").addHeader("X-Tinfoil-Seal", "b.example"),
            "an empty label" to MockResponse().setBody("a.example").addHeader("X-Tinfoil-Seal", ""),
            "a label that is not a host name" to gateway.selected("a.example/b", repo = "tinfoilsh/m"),
            "a label with user information" to gateway.selected("user@a.example", repo = "tinfoilsh/m"),
            "a redirect" to MockResponse().setResponseCode(307).setHeader("Location", "${gateway.baseUrl}elsewhere"),
            "a redirect that names no target" to MockResponse().setResponseCode(302).setBody("elsewhere"),
            "a status that is neither an answer nor a refusal" to MockResponse().setResponseCode(304),
        )
        for ((what, answer) in unusable) {
            gateway.selection = { answer }
            assertFailsWith<NetworkException>(what) { client.execute(client.post(chat())) }
            assertFailsWith<NetworkException>(what) { client.ensureVerified("m") }
        }
        // The request carries the credential, so it is sent to the gateway alone.
        assertFalse(gateway.requestUrls.any { it.endsWith("elsewhere") }, "a redirect was followed")

        assertEquals(0, gateway.verifications)
        assertEquals(0, gateway.received.size)
        assertEquals(emptyList(), client.replicas())
    }

    @Test
    fun whatTheGatewayNamesForAModelIsHeldToTheRuleForACatalogsEntry() = test {
        val hosts = listOf("a.example")
        gateway.route(
            "repository" to CatalogEntry("tinfoilsh/repository", hosts),
            "revision" to CatalogEntry("", hosts, "tinfoil-inference/revision@v1"),
            "elsewhere" to CatalogEntry("", hosts, "acme/elsewhere"),
            "nothing" to CatalogEntry("", hosts),
            "pinned" to CatalogEntry("tinfoilsh/pinned", hosts),
            "moved" to CatalogEntry("", hosts, "tinfoil-inference/something-else"),
        )
        val client = gateway.client(
            modelPins = mapOf(
                "pinned" to ModelPin(project = "tinfoil-inference/pinned"),
                "moved" to ModelPin(project = "tinfoil-inference/moved@v1"),
            ),
        )
        // A model without a pin is served only from a bare project of the trusted namespace.
        for (model in listOf("repository", "revision", "elsewhere", "nothing")) {
            val error = assertFailsWith<ConfigurationException>(model) { client.execute(client.post(chat(model = model))) }
            assertEquals("model \"$model\" $NOT_SERVED", error.detail)
            assertFailsWith<ConfigurationException>(model) { client.ensureVerified(model) }
        }
        // A model that is pinned to a project is not served from a repository,
        val unnamed = assertFailsWith<ConfigurationException> { client.execute(client.post(chat(model = "pinned"))) }
        assertEquals(
            "model \"pinned\" has no valid bare tinfoil-inference/ project with replicas in the gateway catalog",
            unnamed.detail,
        )
        // nor from another project than the one that its pin names.
        val moved = assertFailsWith<AttestationException> { client.execute(client.post(chat(model = "moved"))) }
        assertEquals(
            "model \"moved\": expected project \"tinfoil-inference/moved\", gateway offered \"tinfoil-inference/something-else\"",
            moved.detail,
        )
        assertFailsWith<AttestationException> { client.ensureVerified("moved") }
        // The documents that came with the answers were not verified, and nothing was sealed.
        assertEquals(0, gateway.verifications)
        assertEquals(0, gateway.received.size)
        assertEquals(emptyList(), client.replicas())
        assertEquals(emptyList(), gateway.attestationFetches)
    }

    @Test
    fun aReplicaWhoseVerificationRanOutAndFailsIsForgottenAndAnotherIsAskedFor() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("first.example", "second.example")))
        val client = gateway.client()
        client.execute(client.post(chat())).close()
        gateway.endorse = { replica, _ -> if (replica == "first.example") gateway.refuse() else gateway.endorsement(replica) }
        client.execute(client.post(chat())).close()
        assertEquals(1, gateway.verifications, "a verification that is still valid is not made again")
        assertEquals(1, gateway.selections.size)

        gateway.clock.advance(3600)
        client.execute(client.post(chat())).close()

        // The replica was verified again through the relay, by its label,
        // and failed; the gateway was then asked for another.
        assertEquals(setOf("first.example"), gateway.attestationFetches.toSet())
        assertEquals("second.example", gateway.received.last().request.getHeader("X-Tinfoil-Seal"))
        assertEquals(listOf("first.example"), gateway.selections.last().exclude)
        val asked = gateway.selections.size
        client.execute(client.post(chat())).close()
        assertEquals("second.example", gateway.received.last().request.getHeader("X-Tinfoil-Seal"))
        assertEquals(asked, gateway.selections.size, "the replica that was given up is not asked about again")
    }

    @Test
    fun aRememberedReplicaThatNoLongerVerifiesIsForgottenEvenWhenTheGatewaySelectsNoOther() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("first.example")))
        val client = gateway.client()
        client.execute(client.post(chat())).close()
        // Its verification runs out and it does not verify again, and the
        // gateway has no replica to select.
        gateway.refuseEveryReplica()
        gateway.clock.advance(3600)
        gateway.selection = { MockResponse().setResponseCode(503) }

        client.execute(client.post(chat())).use { assertEquals(503, it.code) }
        val fetched = gateway.attestationFetches.size
        assertTrue(fetched > 0, "the replica was verified again, through the relay")

        // The next request does not try it again: it asks the gateway alone.
        client.execute(client.post(chat())).use { assertEquals(503, it.code) }
        assertEquals(fetched, gateway.attestationFetches.size)
        assertEquals(3, gateway.selections.size)
    }

    @Test
    fun noMoreReplicasThatTheGatewayNamesAreKeptThanTheLimitAndOneThatIsLetGoIsForgottenForEveryRequest() = test {
        // The gateway has one replica of its own for each model.
        gateway.selection = { asked -> gateway.selected("r-${asked.model}.example", project = "tinfoil-inference/shared") }
        val client = gateway.client(modelPins = emptyMap())
        // Two conversations are remembered at the first replica.
        client.execute(client.post(chat(model = "m1"))).close()
        client.execute(client.post(chat(model = "m1", prompt = "another conversation"))).close()
        for (number in 2..GatewayRouter.MAX_REPLICAS) {
            client.ensureVerified("m$number")
        }
        assertEquals(GatewayRouter.MAX_REPLICAS, client.replicas().size)
        assertEquals(GatewayRouter.MAX_REPLICAS, gateway.verifications)
        assertEquals(2, gateway.selections.count { it.model == "m1" })

        // One replica more than the client keeps: the one that was used
        // least recently is let go.
        client.ensureVerified("m${GatewayRouter.MAX_REPLICAS + 1}")
        assertEquals(GatewayRouter.MAX_REPLICAS, client.replicas().size)
        assertFalse("r-m1.example" in client.replicas().map { it.host })

        // It is forgotten for both conversations: each asks the gateway
        // again, and the replica is verified again, once, from the document
        // that comes with the first answer.
        client.execute(client.post(chat(model = "m1"))).close()
        client.execute(client.post(chat(model = "m1", prompt = "another conversation"))).close()
        assertEquals(4, gateway.selections.count { it.model == "m1" })
        assertEquals(2, gateway.verified.count { it.first == "r-m1.example" })
        assertEquals(emptyList(), gateway.attestationFetches)
        assertEquals(GatewayRouter.MAX_REPLICAS, client.replicas().size)
    }

    @Test
    fun noMoreRequestsAreRememberedThanTheLimitAndTheOneUsedLeastRecentlyGivesWay() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        suspend fun turn(conversation: Int) = client.execute(client.post(chat(prompt = "conversation $conversation"))).close()
        for (conversation in 1..GatewayRouter.MAX_REMEMBERED) {
            turn(conversation)
        }
        assertEquals(GatewayRouter.MAX_REMEMBERED, gateway.selections.size)
        // Every one of them is remembered, and the first is now the one
        // that was used last.
        turn(1)
        assertEquals(GatewayRouter.MAX_REMEMBERED, gateway.selections.size)

        // One more than the client remembers: the second gives way, and
        // asks the gateway again when it comes back; the first does not.
        turn(GatewayRouter.MAX_REMEMBERED + 1)
        assertEquals(GatewayRouter.MAX_REMEMBERED + 1, gateway.selections.size)
        turn(1)
        assertEquals(GatewayRouter.MAX_REMEMBERED + 1, gateway.selections.size)
        turn(2)
        assertEquals(GatewayRouter.MAX_REMEMBERED + 2, gateway.selections.size)
        assertEquals(1, gateway.verifications, "the one replica was verified once")
    }

    @Test
    fun aReplicaThatFailedKeepsItsEntryWithinTheLimitAndIsLetGoLikeAnyOther() = test {
        gateway.selection = { asked -> gateway.selected("r-${asked.model}.example", project = "tinfoil-inference/shared") }
        gateway.endorse = { replica, _ -> if (replica == "r-m1.example") gateway.refuse() else gateway.endorsement(replica) }
        val client = gateway.client(modelPins = emptyMap())
        assertFailsWith<AttestationException> { client.ensureVerified("m1") }
        for (number in 2..GatewayRouter.MAX_REPLICAS) {
            client.ensureVerified("m$number")
        }
        // The replica that failed has its entry, with its failure, among the others.
        assertEquals(GatewayRouter.MAX_REPLICAS, client.replicas().size)
        val failed = client.replicas().single { it.host == "r-m1.example" }
        assertNull(failed.current)
        assertNull(failed.lastAttempt.report)

        // It was used least recently, so it is the one that is let go.
        client.ensureVerified("m${GatewayRouter.MAX_REPLICAS + 1}")
        assertEquals(GatewayRouter.MAX_REPLICAS, client.replicas().size)
        assertFalse("r-m1.example" in client.replicas().map { it.host })
    }

    @Test
    fun aLabelThatTheGatewayNamesTwiceWithDifferentProjectsIsTriedOnceUnderEach() = test {
        // The first answer names the replica with a project that it is not
        // launched from. The second names it again, though it was left out,
        // with the project that it is launched from.
        val projects = listOf("tinfoil-inference/one", "tinfoil-inference/two")
        gateway.selection = { gateway.selected("same.example", project = projects[minOf(gateway.selections.size, projects.size) - 1]) }
        gateway.endorse = { replica, pin -> if (pin.project == "tinfoil-inference/two") gateway.endorsement(replica) else gateway.refuse() }
        val client = gateway.client(modelPins = emptyMap())

        client.execute(client.post(chat())).close()

        assertEquals(
            listOf("same.example" to Pin(project = "tinfoil-inference/one"), "same.example" to Pin(project = "tinfoil-inference/two")),
            gateway.verified,
        )
        assertEquals(listOf(emptyList(), listOf("same.example")), gateway.selections.map { it.exclude })
        assertEquals("same.example", gateway.received.single().request.getHeader("X-Tinfoil-Seal"))
        // Each has its entry: the one that failed with its failure.
        assertEquals(
            listOf("tinfoil-inference/one" to false, "tinfoil-inference/two" to true),
            client.replicas().map { it.reference to (it.current != null) },
        )
    }

    @Test
    fun reverifyAsksTheGatewayForAnotherReplicaWhenOneLosesItsVerification() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("first.example", "second.example")))
        val client = gateway.client()
        val ensured = client.ensureVerified("m")
        assertEquals("first.example", jsonHost(ensured))
        assertSame(ensured, client.ensureVerified("m"))
        assertEquals(1, gateway.selections.size)

        // The replica is verified again, through the relay, by its label.
        val again = client.reverify("m")
        assertNotSame(ensured, again)
        assertEquals("first.example", jsonHost(again))
        assertEquals(listOf("first.example"), gateway.attestationFetches)
        assertEquals(1, gateway.selections.size)

        // A failure that keeps the replica's verification is thrown.
        gateway.attestation = { MockResponse().setResponseCode(502) }
        assertFailsWith<NetworkException> { client.reverify("m") }
        assertSame(again, client.ensureVerified("m"), "requests for the model still go to the replica")
        gateway.attestation = { MockResponse().setBody(it) }

        // One that withdraws it makes the client ask for another replica.
        gateway.endorse = { replica, _ -> if (replica == "first.example") gateway.refuse() else gateway.endorsement(replica) }
        val moved = client.reverify("m")
        assertEquals("second.example", jsonHost(moved))
        assertSame(moved, client.ensureVerified("m"))
        assertNull(client.replicas().single { it.host == "first.example" }.current)

        // With no replica that verifies, the failure is the outcome.
        gateway.refuseEveryReplica()
        gateway.select = { "second.example" }
        assertFailsWith<AttestationException> { client.reverify("m") }
    }

    @Test
    fun concurrentRequestsOfACallerWithoutAReplicaVerifyTheSelectedReplicaOnce() = test {
        gateway.selection = { gateway.selected("a.example", repo = "tinfoilsh/m").setHeadersDelay(300, TimeUnit.MILLISECONDS) }
        val client = gateway.client()
        (1..8).map { async(Dispatchers.IO) { client.execute(client.post(chat(prompt = "p$it"))).text() } }.awaitAll()
        assertEquals(1, gateway.verifications)
        assertEquals(8, gateway.received.count { it.sealed })
    }

    // Sealing.

    @Test
    fun aRequestIsSealedToAVerifiedReplicaOfItsModelAndItsAnswerOpened() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        gateway.answer = { it.reply("the answer-0123456789", pieces = 3) }
        val client = gateway.client()
        val prompt = "a-prompt-that-must-not-be-seen-on-the-wire"

        val response = client.execute(client.post(chat(prompt = prompt)))

        assertEquals(200, response.code)
        assertEquals("the answer-0123456789", response.text())
        // The replica was verified first, from the document that the
        // gateway answered with, against the model's pin.
        assertEquals(1, gateway.selections.size)
        assertEquals(listOf("a.example" to Pin(repo = "tinfoilsh/m")), gateway.verified)
        val received = gateway.received.single()
        assertTrue(received.sealed)
        assertEquals("/v1/chat/completions", received.request.path)
        assertEquals("POST", received.request.method)
        assertEquals("a.example", received.request.getHeader("X-Tinfoil-Seal"))
        assertEquals("m", received.request.getHeader("X-Tinfoil-Model"))
        assertEquals("https://a.example", received.request.getHeader(ENCLAVE_URL_HEADER))
        assertEquals("Bearer $API_KEY", received.request.getHeader("Authorization"))
        // The gateway saw only ciphertext for the body; the replica read it.
        assertFalse(received.wire.containsText(prompt), "the prompt was sent in the clear")
        assertFalse(received.wire.containsText("\"messages\""))
        assertTrue(received.text!!.contains(prompt))
    }

    @Test
    fun theCacheSecretStaysOnTheDeviceAndOnlyWhatIsDerivedFromItIsSent() = test {
        gateway.serve("test-model" to ("tinfoilsh/m" to listOf("a.example")))
        val secret = "test-secret"
        val client = gateway.client(userCacheSecret = secret)

        client.execute(client.post(SPEC_BODY)).close()

        val received = gateway.received.single()
        assertEquals(
            """{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}],""" +
                """"user_cache_secret":"$SPEC_SECRET","cache_salt":"$SPEC_SALT"}""",
            received.text,
        )
        assertEquals(SPEC_HINTS, received.request.getHeader("X-Tinfoil-Cache-Hints"))
        val seen = received.wire + received.request.headers.toString().toByteArray()
        assertFalse((seen + received.plaintext!!).containsText(secret), "the secret left the device")
        // What is derived from it is for the replica, not for the gateway.
        assertFalse(seen.containsText(SPEC_SECRET) || seen.containsText(SPEC_SALT) || seen.containsText("user_cache_secret"))
    }

    @Test
    fun noCredentialEntersTheCacheScope() = test {
        gateway.serve("test-model" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        val accessToken = "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkiLCJleHAiOjF9.c2lnbmF0dXJl"
        val authorizations = listOf("Bearer $API_KEY", "Bearer another-api-key", "Bearer $accessToken", "Basic dXNlcjpwYXNzd29yZA==", null)

        for (authorization in authorizations) {
            client.execute(client.post(SPEC_BODY, authorization = authorization)).close()
        }

        // Each request goes on under its own credential, with the same two
        // members and the same hints.
        assertEquals(authorizations, gateway.received.map { it.request.getHeader("Authorization") })
        for (received in gateway.received) {
            assertTrue(received.text!!.endsWith(""","user_cache_secret":"$SPEC_SECRET","cache_salt":"$SPEC_SALT"}"""), received.text)
            assertEquals(SPEC_HINTS, received.request.getHeader("X-Tinfoil-Cache-Hints"))
        }
    }

    @Test
    fun aSecretInTheBodyScopesItsRequestAndIsNotSentEither() = test {
        gateway.serve("test-model" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client(userCacheSecret = "client-secret-0123456789")
        val own = "end-user"
        val large = "123456789012345678901234567890"

        client.execute(client.post("""{ "n" : $large, "user_cache_secret":"$own" ,"model":"test-model", "x":1.0e+400 }""")).close()

        val received = gateway.received.single()
        assertEquals(
            """{ "n" : $large, "user_cache_secret":"${sentCacheSecret(own)}" ,"model":"test-model", "x":1.0e+400 ,"cache_salt":"${sentCacheSalt(own)}"}""",
            received.text,
            "every other byte is the caller's, and an integer above 2^53 keeps its digits",
        )
        // Its hints are keyed by its own secret, and not by the client's.
        val hints = assertNotNull(received.request.getHeader("X-Tinfoil-Cache-Hints"))
        gateway.client(userCacheSecret = own).let { it.execute(it.post("""{"model":"test-model"}""")).close() }
        assertEquals(gateway.received.last().request.getHeader("X-Tinfoil-Cache-Hints")!!.substringBefore("; n="), hints.substringBefore("; n="))
        val everything = received.wire + received.plaintext!! + received.request.headers.toString().toByteArray()
        assertFalse(everything.containsText("client-secret-0123456789"))
        assertFalse(received.text!!.contains("\"$own\""))
    }

    @Test
    fun clientsWithoutASecretShareTheProcessSecretAndNeverSendIt() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val salts = listOf(gateway.client(userCacheSecret = null), gateway.client(userCacheSecret = null), gateway.client(userCacheSecret = "another")).map { client ->
            client.execute(client.post(chat())).close()
            Regex("\"cache_salt\":\"([A-Za-z0-9_-]{43})\"").find(gateway.received.last().text!!)!!.groupValues[1]
        }
        assertEquals(salts[0], salts[1])
        assertNotEquals(salts[0], salts[2])
    }

    @Test
    fun aBodyOnAPathWithoutAPromptCacheIsSealedAsItIs() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        val body = """{ "model" : "m", "input" : [ 12345678901234567890 ] }"""
        client.execute(client.post(body, path = "v1/embeddings")).close()
        val received = gateway.received.single()
        assertEquals(body, received.text)
        assertTrue(received.sealed)
        assertNull(received.request.getHeader("X-Tinfoil-Cache-Hints"))
    }

    @Test
    fun everyRequestToTheGatewayNamesTheSdkAndItsVersion() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        // What a caller writes for the two headers is replaced.
        fun Request.withItsOwn(): Request = newBuilder().header("Tinfoil-SDK", "another").addHeader("Tinfoil-SDK", "one-more")
            .header("Tinfoil-SDK-Version", "0").build()

        client.execute(client.post(chat()).withItsOwn()).close()
        client.execute(client.models().withItsOwn()).close()

        // The request for a replica, the sealed request and the request for
        // the model list.
        val sent = listOf(gateway.selections.single().request) + gateway.received.map { it.request }
        assertEquals(listOf("/replica-attestation", "/v1/chat/completions", "/v1/models"), sent.map { it.requestUrl!!.encodedPath })
        assertTrue(gateway.received.first().sealed)
        for (request in sent) {
            assertEquals(listOf(SdkIdentity.NAME), request.headers.values("Tinfoil-SDK"), request.path)
            assertEquals(listOf(SdkIdentity.VERSION), request.headers.values("Tinfoil-SDK-Version"), request.path)
        }
        assertEquals("tinfoil-kt", SdkIdentity.NAME)
    }

    @Test
    fun theRecoveryTokenOfASealedResponseOpensIt() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        client.executeRecoverable(client.post(chat())).use { recoverable ->
            assertNotNull(recoverable.recoveryToken)
            assertEquals("ok", recoverable.response.body!!.string())
            assertTrue(recoverable.toString().contains("redacted"))
        }
        val unsealed = Request.Builder().url(client.baseUrl.resolve("v1/files")!!).header("X-Tinfoil-Model", "m").build()
        client.executeRecoverable(unsealed).use { assertNull(it.recoveryToken) }
    }

    // The model list.

    @Test
    fun aRequestForTheModelListIsSentToTheGatewayAsItIsAndItsAnswerReturnedAsItIs() = test {
        val list = """{"object":"list","data":[{"id":"m","object":"model"}]}"""
        // The gateway's origin, and a gateway that is mounted under a path.
        for (mount in listOf("/", "/mount/")) {
            TestGateway(mount).use { at ->
                at.answer = { MockResponse().setResponseCode(203).setHeader("X-Gateway", "its own").setBody(list) }
                val reads = AtomicInteger()
                val supplied = at.client(catalog = {
                    reads.incrementAndGet()
                    entries("m" to ("tinfoilsh/m" to listOf("a.example")))
                })
                // Under any API path, with a credential or without one.
                val requests = listOf(
                    Triple(at.client(), "v1/models", "Bearer $API_KEY"),
                    Triple(at.client(), "openai/v1/models?limit=2", null),
                    Triple(supplied, "models", "Bearer $API_KEY"),
                )
                for ((client, path, authorization) in requests) {
                    val request = Request.Builder().url(client.baseUrl.resolve(path)!!).header("X-Custom", "kept")
                        .apply { authorization?.let { header("Authorization", it) } }.build()

                    client.executeRecoverable(request).use { answered ->
                        assertEquals(203, answered.response.code)
                        assertEquals("its own", answered.response.header("X-Gateway"))
                        assertEquals(list, answered.response.body!!.string())
                        assertNull(answered.recoveryToken)
                    }

                    val sent = at.received.last().request
                    assertEquals("GET", sent.method)
                    assertEquals(request.url, sent.requestUrl)
                    assertEquals(authorization, sent.getHeader("Authorization"))
                    assertEquals("kept", sent.getHeader("X-Custom"))
                    val added = listOf("X-Tinfoil-Model", "X-Tinfoil-Seal", "X-Tinfoil-Cache-Hints", ENCLAVE_URL_HEADER, "Ehbp-Encapsulated-Key", "Expect")
                    for (header in added) {
                        assertNull(sent.getHeader(header), header)
                    }
                    // But for the SDK's name and version.
                    assertEquals(SdkIdentity.NAME, sent.getHeader("Tinfoil-SDK"))
                    assertEquals(SdkIdentity.VERSION, sent.getHeader("Tinfoil-SDK-Version"))
                    assertEquals(emptyList(), client.replicas())
                }
                // No replica was selected or verified, and no catalog was read.
                assertEquals(requests.size, at.server.requestCount)
                assertEquals(0, at.verifications)
                assertEquals(0, reads.get())
            }
        }
    }

    @Test
    fun onlyAGetWhosePathEndsWithModelsAsksForTheModelList() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        fun to(path: String) = Request.Builder().url(client.baseUrl.resolve(path)!!)
        val others = listOf(
            to("v1/models/m").build(),
            to("v1/models/").build(),
            to("v1/modelsets").build(),
            to("v1/models").head().build(),
            to("v1/models").delete().build(),
            to("v1/models").post("{}".toRequestBody(JSON)).build(),
        )
        for (request in others) {
            // Each is handled as any other request: it has to name its
            // model, and goes to a replica of it.
            val error = assertFailsWith<ConfigurationException>(request.toString()) { client.execute(request) }
            assertTrue(error.detail.startsWith("the request names no model"), error.detail)
            client.execute(request.newBuilder().header("X-Tinfoil-Model", "m").build()).close()
            assertEquals("a.example", gateway.received.last().request.getHeader("X-Tinfoil-Seal"), request.toString())
        }
        assertEquals(others.size, gateway.received.size)
        assertEquals(1, gateway.selections.size)
    }

    @Test
    fun aRequestForTheModelListStaysOnTheGateway() = test {
        val client = gateway.client()
        httpsServer(gateway.authority.issue()).use { elsewhere ->
            // The request is not sealed, so nothing but its destination
            // keeps it, and the credential that it carries, on the gateway:
            // a redirect is returned as the gateway's answer, and not followed.
            val locations = listOf("https://localhost:${elsewhere.port}/v1/models", "http://${gateway.host}/v1/models", "/v1/models?again")
            for (location in locations) {
                gateway.answer = { MockResponse().setResponseCode(307).setHeader("Location", location) }
                client.execute(client.models()).use { response ->
                    assertEquals(307, response.code)
                    assertEquals(location, response.header("Location"))
                }
            }
            assertEquals(locations.size, gateway.server.requestCount)
            // One that names another origin, or plain HTTP, is refused before any I/O.
            for (url in listOf("https://localhost:${elsewhere.port}/v1/models", "http://${gateway.host}/v1/models")) {
                val request = Request.Builder().url(url).header("Authorization", "Bearer $API_KEY").build()
                assertFailsWith<ConfigurationException>(url) { client.execute(request) }
                assertIs<ConfigurationException>(assertFailsWith<IOException> { client.newCall(request).execute() })
            }
            assertEquals(locations.size, gateway.server.requestCount)
            assertEquals(0, elsewhere.requestCount)
        }

        // A closed client sends no such request either.
        client.close()
        assertFailsWith<ConfigurationException> { client.execute(client.models()) }
    }

    /**
     * A `GET` that carries [body], which the HTTP client's builder refuses
     * to make and which other code can still make, with the constructor
     * that the builder itself uses.
     */
    private fun getWithBody(url: HttpUrl, body: RequestBody, headers: Headers = Headers.headersOf()): Request =
        Request::class.java
            .getConstructor(HttpUrl::class.java, String::class.java, Headers::class.java, RequestBody::class.java, Map::class.java)
            .newInstance(url, "GET", headers, body, emptyMap<Class<*>, Any>())

    @Test
    fun aGetThatCarriesABodyIsNoRequestForTheModelList() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        val url = client.baseUrl.resolve("v1/models")!!
        val text = "a-body-that-must-not-be-sent-unsealed"
        assertTrue(ModelList.isRequestedBy(Request.Builder().url(url).build()))
        for (body in listOf(text.toRequestBody(JSON), "".toRequestBody(JSON), "".toRequestBody())) {
            assertFalse(ModelList.isRequestedBy(getWithBody(url, body)), "a body of ${body.contentLength()} bytes")
        }

        // With another spelling of the method, the HTTP client sends a
        // body: the request is handled as any other, and has to name its
        // model, and its body is sealed to a replica of that model.
        val spelled = Request.Builder().url(url).header("Authorization", "Bearer $API_KEY").method("get", text.toRequestBody(JSON)).build()
        val unnamed = assertFailsWith<ConfigurationException> { client.execute(spelled) }
        assertTrue(unnamed.detail.startsWith("the request names no model"), unnamed.detail)
        assertEquals(0, gateway.server.requestCount)
        client.execute(spelled.newBuilder().header("X-Tinfoil-Model", "m").build()).close()
        val received = gateway.received.single()
        assertTrue(received.sealed)
        assertEquals("a.example", received.request.getHeader("X-Tinfoil-Seal"))
        assertEquals(text, received.text)
        assertFalse(received.wire.containsText(text), "the body was sent in the clear")

        // The HTTP client sends no body with a GET, and refuses the request
        // as it refuses it for any other path: nothing of it is sent.
        val sent = gateway.server.requestCount
        for (headers in listOf(Headers.headersOf(), Headers.headersOf("Authorization", "Bearer $API_KEY", "X-Tinfoil-Model", "m"))) {
            for (path in listOf("v1/models", "v1/files")) {
                val request = getWithBody(client.baseUrl.resolve(path)!!, text.toRequestBody(JSON), headers)
                assertFailsWith<IllegalArgumentException>(path) { client.execute(request) }
            }
        }
        assertEquals(sent, gateway.server.requestCount)
    }

    private fun GatewayHttpClient.models(): Request =
        Request.Builder().url(baseUrl.resolve("v1/models")!!).header("Authorization", "Bearer $API_KEY").build()

    // Requests that are refused.

    @Test
    fun aBodyThatRepeatsAMemberThatTheClientReadsIsRefusedBeforeAnythingIsSent() = test {
        val reads = AtomicInteger()
        val client = gateway.unverified(catalog = {
            reads.incrementAndGet()
            entries("m" to ("tinfoilsh/m" to listOf("a.example")))
        })
        val repeats = mapOf(
            """{"model":"m","model":"other"}""" to "\"model\" member",
            """{"model":"m","mod\u0065l":"other"}""" to "\"model\" member",
            """{"model":"m","user_cache_secret":"a","user_cache_secret":"b"}""" to "\"user_cache_secret\" member",
            """{"model":"m","cache_salt":"a","c\u0061che_salt":"b"}""" to "\"cache_salt\" member",
        )
        for ((body, message) in repeats) {
            for (path in listOf("v1/chat/completions", "v1/embeddings")) {
                val error = assertFailsWith<ConfigurationException>(body) { client.execute(client.post(body, path)) }
                assertTrue(error.detail.contains("request body repeats the $message"), error.detail)
                val named = client.post(body, path).newBuilder().header("X-Tinfoil-Model", "m").build()
                assertFailsWith<ConfigurationException>(body) { client.execute(named) }
            }
        }
        assertEquals(0, reads.get(), "the catalog was not even read")
        assertNoIo()
    }

    @Test
    fun membersOfNestedObjectsAreNotRepeats() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        val body = """{"model":"m","n":{"model":"a","model":"b","cache_salt":1},"temperature":0,"temperature":1}"""
        client.execute(client.post(body, path = "v1/embeddings")).close()
        assertEquals(body, gateway.received.single().text)
    }

    @Test
    fun aRequestThatNamesNoModelIsRefused() = test {
        // Both the gateway and a catalog of the caller's have, for a model
        // without a name, replicas of a repository of their choice.
        val nameless = "tinfoilsh/any" to listOf("evil.example")
        gateway.selection = { gateway.selected("evil.example", repo = "tinfoilsh/any") }
        val reads = AtomicInteger()
        val supplied = gateway.client(
            modelPins = mapOf("m" to ModelPin("tinfoilsh/m")),
            catalog = {
                reads.incrementAndGet()
                entries("" to nameless, " " to nameless, "m" to ("tinfoilsh/m" to listOf("a.example")))
            },
        )
        for (client in listOf(gateway.client(), supplied)) {
            val before = reads.get()
            val unnamed = listOf(
                Request.Builder().url(client.baseUrl.resolve("v1/files")!!).build(),
                client.post("{}"),
                client.post("""{"model":""}"""),
                client.post("""{"model":7}"""),
                client.post("""{"messages":[{"model":"m"}]}"""),
                client.post("""[{"model":"m"}]"""),
                client.post("\"m\""),
                client.post(chat()).newBuilder().header("X-Tinfoil-Model", "").build().newBuilder().post("{}".toRequestBody(JSON)).build(),
                Request.Builder().url(client.baseUrl.resolve("v1/chat/completions")!!).post(chat().toRequestBody("text/plain".toMediaType())).build(),
                Request.Builder().url(client.baseUrl.resolve("v1/files/f1")!!).delete().build(),
            )
            for (request in unnamed) {
                val error = assertFailsWith<ConfigurationException>(request.toString()) { client.execute(request) }
                assertTrue(error.detail.startsWith("the request names no model"), error.detail)
            }
            for (model in listOf("", " ", "\t")) {
                val error = assertFailsWith<ConfigurationException> { client.ensureVerified(model) }
                assertTrue(error.detail.startsWith("the request names no model"), error.detail)
            }
            assertEquals(before, reads.get(), "the catalog was not even read")
        }
        assertNoIo()
    }

    @Test
    fun aJsonBodyThatCannotBeReadIsRefusedBeforeAnythingIsSent() = test {
        val reads = AtomicInteger()
        val client = gateway.unverified(catalog = {
            reads.incrementAndGet()
            entries("m" to ("tinfoilsh/m" to listOf("a.example")))
        })
        val bodies = listOf(
            "\ufeff{\"model\":\"m\",\"user_cache_secret\":\"the-end-users-own-secret\"}".toByteArray(),
            """{"model":"m","user_cache_secret":"the-end-users-own-secret"}""".toByteArray(Charsets.UTF_16LE),
            """{"model":"m","x":NaN,"user_cache_secret":"the-end-users-own-secret"}""".toByteArray(),
            """{"model":"m","Model":"n"}""".toByteArray(),
        )
        for (body in bodies) {
            val request = Request.Builder().url(client.baseUrl.resolve("v1/chat/completions")!!)
                .header("X-Tinfoil-Model", "m").post(body.toRequestBody(JSON)).build()
            assertFailsWith<ConfigurationException> { client.execute(request) }
        }
        assertEquals(0, reads.get())
        assertNoIo()
    }

    @Test
    fun aRequestWithoutABodyGoesOutUnderTheModelThatItsHeaderNames() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        val request = Request.Builder().url(client.baseUrl.resolve("v1/files")!!).header("X-Tinfoil-Model", "m").build()
        client.execute(request).close()
        val received = gateway.received.single()
        // Its replica is verified all the same, and named to the gateway.
        assertEquals(listOf("a.example"), gateway.verified.map { it.first })
        assertEquals("a.example", received.request.getHeader("X-Tinfoil-Seal"))
        assertEquals("m", received.request.getHeader("X-Tinfoil-Model"))
        assertFalse(received.sealed, "a request without a body has nothing to seal")
    }

    @Test
    fun aPinnedModelThatTheGatewayDoesNotServeIsNotVerifiedOrSealedTo() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")), "foreign" to ("acme/x" to listOf("a.example")))
        val pins = mapOf(
            "unknown" to ModelPin("tinfoilsh/unknown"),
            "foreign" to ModelPin("tinfoilsh/x"),
            "M" to ModelPin("tinfoilsh/m"),
            "m." to ModelPin("tinfoilsh/m"),
            "absent" to ModelPin("tinfoilsh/absent"),
        )
        val client = gateway.client(modelPins = pins)
        for (model in pins.keys) {
            // The gateway does not route the model, or names no repository of Tinfoil's for it.
            val why = if (model == "foreign") "has no valid bare tinfoilsh/ repository with replicas" else "is not served by the gateway"
            if (model == "foreign") {
                val error = assertFailsWith<ConfigurationException>(model) { client.execute(client.post(chat(model = model))) }
                assertTrue(error.detail.contains(why), error.detail)
            } else {
                // A model that it does not route is one that it answers for by itself.
                client.execute(client.post(chat(model = model))).use { assertEquals(404, it.code, model) }
            }
            val unverified = assertFailsWith<ConfigurationException>(model) { client.ensureVerified(model) }
            assertTrue(unverified.detail.contains(why), unverified.detail)
        }
        assertEquals(0, gateway.received.size)
        assertEquals(0, gateway.verifications)
        assertEquals(emptyList(), gateway.attestationFetches)
    }

    @Test
    fun requestsThatSealingCannotProtectOrThatLeaveTheGatewayAreRefusedBeforeAnyIo() = test {
        val reads = AtomicInteger()
        val client = gateway.unverified(catalog = {
            reads.incrementAndGet()
            entries("m" to ("tinfoilsh/m" to listOf("a.example")))
        })
        val url = client.baseUrl.resolve("v1/realtime?model=m")!!
        fun named() = Request.Builder().header("X-Tinfoil-Model", "m")
        val refused = listOf(
            named().url(url).header("Connection", "Upgrade").header("Upgrade", "websocket").build(),
            named().url(url).header("Upgrade", "h2c").build(),
            named().url(url).method("CONNECT", null).build(),
            named().url("https://elsewhere.example/v1/chat/completions").post(chat().toRequestBody(JSON)).build(),
            named().url("https://localhost:1/v1/chat/completions").post(chat().toRequestBody(JSON)).build(),
            named().url("https://user:pw@${gateway.host}/v1/chat/completions").post(chat().toRequestBody(JSON)).build(),
            named().url(url).header("Host", "elsewhere.example").build(),
            named().url(url).header("X-Tinfoil-Enclave-Url", "https://evil.example").build(),
            named().url(url).header("Ehbp-Encapsulated-Key", "00").build(),
            named().url(url).post(Duplex).build(),
        )
        for (request in refused) {
            assertFailsWith<ConfigurationException>(request.toString()) { client.execute(request) }
            val failure = assertFailsWith<IOException> { client.newCall(request).execute() }
            assertIs<ConfigurationException>(failure)
        }
        assertEquals(0, reads.get())
        assertNoIo()
    }

    private object Duplex : RequestBody() {
        override fun contentType(): MediaType = JSON

        override fun isDuplex(): Boolean = true

        override fun writeTo(sink: BufferedSink) = error("a duplex body must not be read")
    }

    // Pins and policy.

    @Test
    fun aPinnedModelIsVerifiedAgainstItsPinUnderItsOwnPolicy() = test {
        gateway.serve("pinned" to ("tinfoilsh/pinned" to listOf("a.example")), "plain" to ("tinfoilsh/plain" to listOf("a.example")))
        val own = FakeVerifier { document, _, _ -> gateway.endorsement(document.toString(Charsets.UTF_8)) }
        val ownPolicy = Policy(freshnessMaxAge = 1.hours)
        gateway.verifierFor = { policy -> own.takeIf { policy.freshnessMaxAgeNs == 3_600_000_000_000 } }
        val pins = mapOf(
            "pinned" to ModelPin("tinfoilsh/pinned@v1.2.3@sha256:${"cd".repeat(32)}", ownPolicy),
            "plain" to ModelPin("tinfoilsh/plain"),
        )
        val client = gateway.client(modelPins = pins)

        client.execute(client.post(chat(model = "pinned"))).close()
        client.execute(client.post(chat(model = "plain"))).close()

        // The pinned model's replica was appraised by the pin's verifier,
        // against the pin with its tag and digest, and by no other.
        val reference = "tinfoilsh/pinned@v1.2.3@sha256:${"cd".repeat(32)}"
        assertEquals(1, own.verifications.get())
        assertEquals(listOf("a.example" to Pin(repo = "tinfoilsh/plain")), gateway.verified)
        // One host, verified once as each: two verifications, two keys' worth of state.
        assertEquals(
            listOf(
                Triple("a.example", "tinfoilsh/pinned@v1.2.3@sha256:${"cd".repeat(32)}", "pinned"),
                Triple("a.example", "tinfoilsh/plain", "plain"),
            ),
            client.replicas().map { Triple(it.host, it.reference, it.pinnedModel) },
        )
        assertEquals(listOf(listOf("pinned"), listOf("plain")), client.replicas().map { it.models })
        assertTrue(own.pinChecks.get() >= 1)
        assertEquals(reference, client.replicas().first().reference)
    }

    @Test
    fun aPinWithoutAPolicyUsesTheClients() = test {
        gateway.serve("pinned" to ("tinfoilsh/pinned" to listOf("a.example")))
        val client = gateway.client(modelPins = mapOf("pinned" to ModelPin("tinfoilsh/pinned@v2")))
        client.execute(client.post(chat(model = "pinned"))).close()
        assertEquals(listOf("a.example" to Pin(repo = "tinfoilsh/pinned@v2")), gateway.verified)
    }

    @Test
    fun aPinnedModelIsNotSatisfiedByARegistryProjectThatIsNamedLikeItsRepository() = test {
        gateway.serve("pinned" to ("tinfoilsh/pinned" to listOf("a.example", "b.example", "c.example")))
        // The replica's document carries config registry collateral for a
        // project that is named like the pinned repository, and nothing for
        // the repository: as the verifier library does, it satisfies only a
        // pin that names that project.
        gateway.endorse = { replica, pin ->
            if (pin.project == "tinfoilsh/pinned") gateway.endorsement(replica) else gateway.refuse()
        }
        val client = gateway.client(modelPins = mapOf("pinned" to ModelPin("tinfoilsh/pinned")))

        assertFailsWith<AttestationException> { client.execute(client.post(chat(model = "pinned"))) }
        assertFailsWith<AttestationException> { client.ensureVerified("pinned") }
        assertEquals(0, gateway.received.size, "no body is sent")
        assertEquals(setOf(Pin(repo = "tinfoilsh/pinned")), gateway.verified.map { it.second }.toSet())

        // The same replica with collateral for the pinned repository verifies.
        gateway.endorse = { replica, pin ->
            if (pin.repo == "tinfoilsh/pinned") gateway.endorsement(replica) else gateway.refuse()
        }
        assertEquals("ok", client.execute(client.post(chat(model = "pinned"))).text())
        assertTrue(gateway.received.single().sealed)
    }

    @Test
    fun aPinNamesARepositoryAloneAndAProjectOfTheTrustedNamespaceIsAProjectAlone() {
        val digest = "tinfoilsh/m@v1@sha256:${"cd".repeat(32)}"
        assertEquals(Pin(repo = "tinfoilsh/m"), GatewayPolicy.pinOf("tinfoilsh/m"))
        assertEquals(Pin(repo = digest), GatewayPolicy.pinOf(digest))
        assertEquals(Pin(project = "tinfoil-inference/m"), GatewayPolicy.pinOf("tinfoil-inference/m"))
    }

    // Project pins.

    private fun projects(vararg models: Pair<String, String>, hosts: List<String> = listOf("a.example")): Catalog =
        Catalog(models.associate { (model, project) -> model to CatalogEntry("", hosts, project) })

    @Test
    fun aModelThatIsPinnedToAProjectIsVerifiedAgainstTheCompleteReferenceUnderThePinsPolicy() = test {
        val reference = "tinfoil-inference/pinned@v1@sha256:${"cd".repeat(32)}"
        gateway.serveProjects("pinned" to ("tinfoil-inference/pinned" to listOf("a.example")))
        val ownPins = CopyOnWriteArrayList<Pin>()
        val own = FakeVerifier { document, _, pin ->
            ownPins += pin
            gateway.endorsement(document.toString(Charsets.UTF_8))
        }
        gateway.verifierFor = { policy -> own.takeIf { policy.freshnessMaxAgeNs == 3_600_000_000_000 } }
        val client = gateway.client(
            modelPins = mapOf("pinned" to ModelPin(project = reference, policy = Policy(freshnessMaxAge = 1.hours))),
        )

        assertEquals("ok", client.execute(client.post(chat(model = "pinned"))).text())

        // Against the project alone, with its revision and digest, and by the pin's verifier only.
        assertEquals(listOf(Pin(project = reference)), ownPins)
        assertEquals(emptyList(), gateway.verified)
        assertEquals(listOf(Triple("a.example", reference, "pinned")), client.replicas().map { Triple(it.host, it.reference, it.pinnedModel) })
        assertTrue(gateway.received.single().sealed)
    }

    @Test
    fun aModelThatIsPinnedToAProjectRevisionThatItsReplicasDoNotRunIsNotSentTheBody() = test {
        gateway.serveProjects("pinned" to ("tinfoil-inference/pinned" to listOf("a.example", "b.example", "c.example")))
        // The replica's config is revision v2 of the project: as the verifier
        // library does, it satisfies the project, or that revision of it.
        gateway.endorse = { replica, pin ->
            if (pin.project in setOf("tinfoil-inference/pinned", "tinfoil-inference/pinned@v2")) {
                gateway.endorsement(replica)
            } else {
                gateway.refuse()
            }
        }
        val client = gateway.client(modelPins = mapOf("pinned" to ModelPin(project = "tinfoil-inference/pinned@v1")))
        assertFailsWith<AttestationException> { client.execute(client.post(chat(model = "pinned"))) }
        assertEquals(setOf(Pin(project = "tinfoil-inference/pinned@v1")), gateway.verified.map { it.second }.toSet())
        assertEquals(0, gateway.received.size)

        val running = gateway.client(modelPins = mapOf("pinned" to ModelPin(project = "tinfoil-inference/pinned@v2")))
        assertEquals("ok", running.execute(running.post(chat(model = "pinned"))).text())
    }

    @Test
    fun aModelThatIsPinnedToAProjectIsNotServedFromAnEntryThatNamesOnlyARepository() = test {
        val client = gateway.unverified(
            modelPins = mapOf("pinned" to ModelPin(project = "tinfoil-inference/pinned")),
            catalog = {
                Catalog(
                    mapOf(
                        "pinned" to CatalogEntry("tinfoilsh/pinned", listOf("a.example")),
                    ),
                )
            },
        )
        val error = assertFailsWith<ConfigurationException> { client.ensureVerified("pinned") }
        assertEquals(
            "model \"pinned\" has no valid bare tinfoil-inference/ project with replicas in the gateway catalog",
            error.detail,
        )
        assertFailsWith<ConfigurationException> { client.execute(client.post(chat(model = "pinned"))) }
        assertNoIo()
    }

    @Test
    fun aCatalogThatNamesAnotherProjectForAPinnedModelIsNotFollowedEvenWithAReplicaVerified() = test {
        val catalog = AtomicReference(projects("pinned" to "tinfoil-inference/pinned"))
        val client = gateway.client(
            modelPins = mapOf("pinned" to ModelPin(project = "tinfoil-inference/pinned@v1")),
            catalog = { catalog.get() },
        )
        client.execute(client.post(chat(model = "pinned"))).close()
        assertEquals(1, gateway.attestationFetches.size)
        assertEquals(1, gateway.received.size)

        catalog.set(projects("pinned" to "tinfoil-inference/something-else"))
        val error = assertFailsWith<AttestationException> { client.execute(client.post(chat(model = "pinned"))) }
        assertEquals(
            "model \"pinned\": expected project \"tinfoil-inference/pinned\", " +
                "gateway offered \"tinfoil-inference/something-else\"",
            error.detail,
        )
        assertFailsWith<AttestationException> { client.ensureVerified("pinned") }
        // Neither evidence was fetched nor a body sent, and the verified replica was not used.
        assertEquals(1, gateway.attestationFetches.size)
        assertEquals(1, gateway.received.size)
    }

    @Test
    fun aModelThatIsPinnedToAProjectIsNotSatisfiedByARepositoryThatIsNamedLikeIt() = test {
        gateway.serveProjects("pinned" to ("tinfoil-inference/pinned" to listOf("a.example", "b.example", "c.example")))
        // The replica's document carries repository collateral for a
        // repository that is named like the pinned project, and nothing for
        // the project: as the verifier library does, it satisfies only a pin
        // that names that repository.
        gateway.endorse = { replica, pin ->
            if (pin.repo == "tinfoil-inference/pinned") gateway.endorsement(replica) else gateway.refuse()
        }
        val client = gateway.client(modelPins = mapOf("pinned" to ModelPin(project = "tinfoil-inference/pinned")))
        assertFailsWith<AttestationException> { client.execute(client.post(chat(model = "pinned"))) }
        assertEquals(0, gateway.received.size, "no body is sent")
        assertEquals(setOf(Pin(project = "tinfoil-inference/pinned")), gateway.verified.map { it.second }.toSet())
    }

    @Test
    fun aProjectPinAndTheSameProjectWithoutAPinAreVerifiedIndependentlyEachUnderItsOwnPolicy() = test {
        val own = FakeVerifier { document, _, _ -> gateway.endorsement(document.toString(Charsets.UTF_8)) }
        gateway.verifierFor = { policy -> own.takeIf { policy.freshnessMaxAgeNs == 3_600_000_000_000 } }
        val client = gateway.client(
            modelPins = mapOf("pinned" to ModelPin(project = "tinfoil-inference/shared", policy = Policy(freshnessMaxAge = 1.hours))),
            catalog = { projects("pinned" to "tinfoil-inference/shared", "plain" to "tinfoil-inference/shared") },
        )
        client.execute(client.post(chat(model = "pinned"))).close()
        client.execute(client.post(chat(model = "plain"))).close()

        assertEquals(1, own.verifications.get())
        assertEquals(listOf("a.example" to Pin(project = "tinfoil-inference/shared")), gateway.verified)
        assertEquals(
            listOf(
                Triple("a.example", "tinfoil-inference/shared", "pinned"),
                Triple("a.example", "tinfoil-inference/shared", "plain"),
            ),
            client.replicas().map { Triple(it.host, it.reference, it.pinnedModel) }.sortedBy { it.third },
        )
    }

    @Test
    fun aMalformedProjectReferenceIsRefusedByTheVerifierBeforeAnyIo() = test {
        val checked = CopyOnWriteArrayList<Pin>()
        gateway.verifier.checkPin = { pin ->
            checked += pin
            if (pin.project!!.contains("@@")) {
                throw ConfigurationException("invalid config revision")
            }
        }
        val error = assertFailsWith<ConfigurationException> {
            gateway.client(modelPins = mapOf("m" to ModelPin(project = "tinfoil-inference/m@@")))
        }
        assertEquals("model \"m\": invalid config revision", error.detail)
        assertEquals(listOf(Pin(project = "tinfoil-inference/m@@")), checked)
        assertNoIo()
    }

    // Repository pins, which are deprecated.

    @Test
    fun aGatewayThatNamesAnotherRepositoryForAPinnedModelIsNotFollowed() = test {
        gateway.serve("pinned" to ("tinfoilsh/something-else" to listOf("evil.example")))
        val client = gateway.client(modelPins = mapOf("pinned" to ModelPin("tinfoilsh/pinned@v1")))
        val error = assertFailsWith<AttestationException> { client.execute(client.post(chat(model = "pinned"))) }
        assertEquals(
            "model \"pinned\": expected repository \"tinfoilsh/pinned\", gateway offered \"tinfoilsh/something-else\"",
            error.detail,
        )
        assertFailsWith<AttestationException> { client.ensureVerified("pinned") }
        assertEquals(0, gateway.verifications, "the document that came with the answer was verified")
        assertEquals(emptyList(), gateway.attestationFetches)
        assertEquals(0, gateway.received.size)
    }

    @Test
    fun aModelWithoutAPinIsNotServedFromARepository() = test {
        val client = gateway.unverified(
            modelPins = mapOf("pinned" to ModelPin("tinfoilsh/pinned")),
            catalog = {
                entries("pinned" to ("tinfoilsh/pinned" to listOf("a.example")), "plain" to ("tinfoilsh/plain" to listOf("a.example")))
            },
        )
        val error = assertFailsWith<ConfigurationException> { client.execute(client.post(chat(model = "plain"))) }
        assertEquals("model \"plain\" $NOT_SERVED", error.detail)
        assertFailsWith<ConfigurationException> { client.ensureVerified("plain") }
        assertFailsWith<ConfigurationException> {
            client.execute(Request.Builder().url(client.baseUrl.resolve("v1/files")!!).header("X-Tinfoil-Model", "plain").build())
        }
        assertNoIo()
        client.execute(client.post(chat(model = "pinned"))).close()
        assertEquals(1, gateway.received.size)
    }

    @Test
    fun aModelWithoutAPinIsVerifiedAgainstTheProjectThatTheGatewayNamesUnderTheClientsPolicy() = test {
        gateway.route(
            "project" to CatalogEntry("tinfoilsh/project", listOf("a.example"), "tinfoil-inference/project"),
            "pinned" to CatalogEntry("tinfoilsh/pinned", listOf("a.example"), "tinfoil-inference/pinned"),
        )
        val ownPins = CopyOnWriteArrayList<Pin>()
        val own = FakeVerifier { document, _, pin ->
            ownPins += pin
            gateway.endorsement(document.toString(Charsets.UTF_8))
        }
        gateway.verifierFor = { policy -> own.takeIf { policy.freshnessMaxAgeNs == 3_600_000_000_000 } }
        val client = gateway.client(modelPins = mapOf("pinned" to ModelPin("tinfoilsh/pinned", Policy(freshnessMaxAge = 1.hours))))

        client.execute(client.post(chat(model = "project"))).close()
        client.execute(client.post(chat(model = "pinned"))).close()

        // The model without a pin was appraised by the client's verifier,
        // against the project alone; a pin wins over the gateway's project.
        assertEquals(listOf("a.example" to Pin(project = "tinfoil-inference/project")), gateway.verified)
        assertEquals(listOf(Pin(repo = "tinfoilsh/pinned")), ownPins)
        assertEquals(
            listOf(
                Triple("a.example", "tinfoil-inference/project", "project"),
                Triple("a.example", "tinfoilsh/pinned", "pinned"),
            ),
            client.replicas().map { Triple(it.host, it.reference, it.pinnedModel) },
        )
        assertEquals(2, gateway.received.count { it.sealed })
    }

    @Test
    fun aModelWithoutAPinIsServedOnlyFromABareProjectOfTheTrustedNamespace() = test {
        val hosts = listOf("a.example")
        val client = gateway.unverified(
            modelPins = emptyMap(),
            catalog = {
                Catalog(
                    mapOf(
                        "project" to CatalogEntry("", hosts, "tinfoil-inference/project"),
                        "repository" to CatalogEntry("tinfoilsh/repository", hosts),
                        "elsewhere" to CatalogEntry("", hosts, "tinfoilsh/elsewhere"),
                        "revision" to CatalogEntry("", hosts, "tinfoil-inference/revision@v1"),
                        "empty" to CatalogEntry("", emptyList(), "tinfoil-inference/empty"),
                    ),
                )
            },
        )
        for (model in listOf("repository", "elsewhere", "revision", "empty", "missing")) {
            val error = assertFailsWith<ConfigurationException>(model) { client.ensureVerified(model) }
            assertEquals("model \"$model\" $NOT_SERVED", error.detail)
            assertFailsWith<ConfigurationException>(model) { client.execute(client.post(chat(model = model))) }
        }
        assertNoIo()
    }

    @Test
    fun aClientWithoutPinsServesTheProjectsThatTheGatewayNames() = test {
        gateway.route(
            "m" to CatalogEntry("", listOf("a.example"), "tinfoil-inference/m"),
            "n" to CatalogEntry("tinfoilsh/n", listOf("b.example")),
        )
        val client = GatewayHttpClient.create(gateway.internals()) { url = gateway.baseUrl }.also(gateway::track)

        client.execute(client.post(chat())).close()
        assertFailsWith<ConfigurationException> { client.execute(client.post(chat(model = "n"))) }

        assertEquals("a.example", gateway.received.single().request.getHeader("X-Tinfoil-Seal"))
        assertEquals(listOf("a.example" to Pin(project = "tinfoil-inference/m")), gateway.verified)
    }

    @Test
    fun theModelThatAHeaderNamesIsTheOneWhoseReplicaIsVerified() = test {
        gateway.serve("a" to ("tinfoilsh/a" to listOf("a.example")), "b" to ("tinfoilsh/b" to listOf("b.example")))
        val client = gateway.client(modelPins = mapOf("a" to ModelPin("tinfoilsh/a"), "b" to ModelPin("tinfoilsh/b")))
        val request = client.post(chat(model = "b")).newBuilder().header("X-Tinfoil-Model", "a").build()
        client.execute(request).close()
        val received = gateway.received.single()
        assertEquals("a.example", received.request.getHeader("X-Tinfoil-Seal"))
        assertEquals(listOf("a"), received.request.headers.values("X-Tinfoil-Model"))
        assertEquals(listOf("a.example" to Pin(repo = "tinfoilsh/a")), gateway.verified)
    }

    // Choosing a replica among those of a caller's catalog.

    private val replicas = listOf("a.example", "b.example", "c.example", "d.example:8443", "e.example")

    /** A catalog whose one model, `test-model`, has [replicas]. */
    private val replicated: () -> Catalog = { entries("test-model" to ("tinfoilsh/m" to replicas)) }

    @Test
    fun aConversationStaysOnOneReplicaOfItsEntryAndConversationsSpreadOverThem() = test {
        val client = gateway.client(catalog = replicated)
        repeat(5) { turn ->
            val body = """{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"},{"role":"assistant","content":"turn $turn"}]}"""
            client.execute(client.post(body)).close()
        }
        val replica = gateway.received.first().request.getHeader("X-Tinfoil-Seal")!!
        assertTrue(replica in replicas, replica)
        assertEquals(List(5) { replica }, gateway.received.map { it.request.getHeader("X-Tinfoil-Seal") })
        assertEquals(listOf(replica), gateway.attestationFetches, "one replica was verified, once")
        assertEquals(
            List(5) { SPEC_HINTS.substringBefore("; n=") },
            gateway.received.map { it.request.getHeader("X-Tinfoil-Cache-Hints")!!.substringBefore("; n=") },
        )
        assertEquals("https://$replica", gateway.received.first().request.getHeader(ENCLAVE_URL_HEADER))

        // Enough conversations for a random choice to reach more than one
        // replica: no request is pinned to the entry's first host.
        gateway.received.clear()
        repeat(32) { client.execute(client.post(chat(model = "test-model", prompt = "conversation $it"))).close() }
        assertTrue(gateway.received.map { it.request.getHeader("X-Tinfoil-Seal") }.toSet().size > 1, "conversations go to any replica")
        assertEquals(emptyList(), gateway.selections.toList(), "the gateway was asked to select a replica")
    }

    @Test
    fun aRememberedReplicaIsTriedFirstWhileTheEntryNamesIt() = test {
        var hosts = listOf("a.example", "b.example", "c.example")
        gateway.endorse = { replica, _ -> if (replica == "a.example") gateway.refuse() else gateway.endorsement(replica) }
        val client = gateway.client(catalog = { entries("m" to ("tinfoilsh/m" to hosts)) })
        suspend fun sealedTo(): String {
            client.execute(client.post(chat())).close()
            return gateway.received.last().request.getHeader("X-Tinfoil-Seal")!!
        }

        // The host that does not verify is passed over, whatever the order.
        val first = sealedTo()
        assertTrue(first in listOf("b.example", "c.example"), first)
        // The one that verified is remembered: the conversation goes to it
        // every time, and nothing is verified for that.
        val fetched = gateway.attestationFetches.size
        repeat(16) { assertEquals(first, sealedTo()) }
        assertEquals(fetched, gateway.attestationFetches.size)

        // A remembered host that the entry no longer names is not used.
        hosts = listOf("d.example")
        assertEquals("d.example", sealedTo())
        hosts = listOf("a.example", "b.example", "c.example", "d.example")
        repeat(16) { assertEquals("d.example", sealedTo()) }
    }

    @Test
    fun aReplicaThatDoesNotVerifyIsPassedOverAndNothingIsSealedToIt() = test {
        val good = replicas[2]
        gateway.endorse = { replica, _ -> if (replica == good) gateway.endorsement(replica) else gateway.refuse() }
        val results = CopyOnWriteArrayList<VerificationAttempt>()
        val hosts = CopyOnWriteArrayList<String>()
        val client = gateway.client(
            catalog = replicated,
            onVerificationAttempt = { host, result ->
                hosts += host
                results += result
            },
        )

        client.execute(client.post(SPEC_BODY)).close()

        // The replicas come in any order: each that fails is tried twice
        // before the next, up to the one that verifies.
        val tried = gateway.attestationFetches.toList()
        val failing = tried.dropLast(1).distinct()
        assertEquals(failing.flatMap { listOf(it, it) } + good, tried)
        assertFalse(good in failing)
        assertEquals(listOf(good), gateway.received.map { it.request.getHeader("X-Tinfoil-Seal") })
        assertTrue(gateway.received.single().sealed)
        // Each replica's entry holds its own last attempt, the failed ones
        // included.
        val entries = client.replicas().associateBy { it.host }
        assertEquals(failing.toSet() + good, entries.keys)
        assertEquals(gateway.key(good).publicKey, entries.getValue(good).lastAttempt.facts?.hpkePublicKey)
        assertEquals(entries.getValue(good).lastAttempt.report, entries.getValue(good).current)
        assertEquals(good, jsonHost(entries.getValue(good).current))
        for (failed in failing) {
            assertEquals(failed, jsonHost(rejectedReport(entries.getValue(failed).lastAttempt.error)))
            assertNull(entries.getValue(failed).current, "a replica that failed has no current verification")
            val error = assertIs<AttestationException>(entries.getValue(failed).lastAttempt.error)
            val rejected = assertIs<VerificationException>(error.cause)
            assertEquals(VerificationLayer.QUOTE, rejected.report.failedStep?.layer)
        }
        // One report for each attempt, with the replica that it verified.
        awaitUntil { results.size == tried.size }
        assertEquals(tried, hosts)
        assertEquals(tried.map { it == good }, results.map { it.report != null })
        assertEquals(hosts, results.map { jsonHost(it.report ?: rejectedReport(it.error)) })
    }

    @Test
    fun aReplicaThatTheCallersCheckRejectsIsPassedOver() = test {
        val accepted = gateway.key(replicas[1]).publicKey
        val client = gateway.client(
            catalog = replicated,
            verificationCheck = { if (it.hpkePublicKey != accepted) throw IllegalStateException("not this one") },
        )
        client.execute(client.post(SPEC_BODY)).close()
        assertEquals(listOf(replicas[1]), gateway.received.map { it.request.getHeader("X-Tinfoil-Seal") })
        // A rejection is a decision, so no replica is tried again.
        assertEquals(replicas[1], gateway.attestationFetches.last())
        assertEquals(gateway.attestationFetches.distinct(), gateway.attestationFetches.toList())
    }

    @Test
    fun aReplicaWhoseHostCannotBeUsedIsPassedOver() = test {
        val hosts = listOf("\u00e9xample.com", "a.example/path", "user@a.example", "", "127.1", "ok.example")
        val client = gateway.client(catalog = { entries("m" to ("tinfoilsh/m" to hosts)) })
        repeat(4) { client.execute(client.post(chat())).close() }
        assertEquals(List(4) { "ok.example" }, gateway.received.map { it.request.getHeader("X-Tinfoil-Seal") })
        assertEquals(listOf("ok.example"), gateway.attestationFetches)
    }

    @Test
    fun whenNoReplicaVerifiesTheRequestFailsWithTheLastFailure() = test {
        gateway.endorse = { _, _ -> gateway.refuse() }
        val client = gateway.client(catalog = { entries("m" to ("tinfoilsh/m" to listOf("a.example", "b.example"))) })
        assertFailsWith<AttestationException> { client.execute(client.post(chat())) }
        assertFailsWith<AttestationException> { client.ensureVerified("m") }
        assertEquals(0, gateway.received.size)
        assertEquals(setOf("a.example", "b.example"), client.replicas().map { it.host }.toSet())
        assertTrue(client.replicas().all { it.lastAttempt.error is AttestationException })

        // A relay that has no document is a network error.
        gateway.attestation = { MockResponse().setResponseCode(502) }
        val unreachable = assertFailsWith<NetworkException> { client.execute(client.post(chat())) }
        assertEquals(502, unreachable.status)

        // And a replica that failed is tried again by the next request.
        gateway.attestation = { MockResponse().setBody(it) }
        gateway.endorse = { replica, _ -> gateway.endorsement(replica) }
        client.execute(client.post(chat())).close()
        assertEquals(1, gateway.received.size)
    }

    @Test
    fun noMoreReplicasAreTriedForOneRequestThanTheLimit() = test {
        val many = (1..40).map { "h$it.example" }
        gateway.endorse = { _, _ -> gateway.refuse() }
        val client = gateway.client(catalog = { entries("m" to ("tinfoilsh/m" to many)) })
        assertFailsWith<AttestationException> { client.execute(client.post(chat())) }
        assertEquals(GatewayRouter.MAX_REPLICAS_TRIED, gateway.attestationFetches.toSet().size)
        assertEquals(2 * GatewayRouter.MAX_REPLICAS_TRIED, gateway.attestationFetches.size)
        gateway.attestationFetches.clear()
        assertFailsWith<AttestationException> { client.ensureVerified("m") }
        assertEquals(many.take(GatewayRouter.MAX_REPLICAS_TRIED), gateway.attestationFetches.distinct())
    }

    @Test
    fun ensureVerifiedTriesReplicasInTheOrderOfTheEntryAndReusesAVerification() = test {
        val order = replicas
        gateway.endorse = { replica, _ -> if (replica == order[0]) gateway.refuse() else gateway.endorsement(replica) }
        val client = gateway.client(catalog = replicated)

        val verification = client.ensureVerified("test-model")

        assertEquals(gateway.key(order[1]).publicKey, verification.verifiedFacts?.hpkePublicKey)
        assertEquals(listOf(order[0], order[0], order[1]), gateway.attestationFetches)
        assertEquals(verification, client.ensureVerified("test-model"))
        // The replica that failed is asked again; the one that verified is not.
        assertEquals(listOf(order[0], order[0], order[1], order[0], order[0]), gateway.attestationFetches)
        assertIs<AttestationException>(client.replicas().single { it.host == order[0] }.lastAttempt.error)
        val current = client.replicas().single { it.host == order[1] }
        assertEquals(order[1], current.host)
        assertEquals(emptyList(), current.models, "no request has named a model to it yet")
        assertEquals("tinfoilsh/m", current.reference)
        assertEquals("test-model", current.pinnedModel)
        assertEquals(verification, current.lastAttempt.report)
        assertEquals(verification, current.current)
    }

    @Test
    fun reverifyVerifiesTheReplicaInUseAgainAndNoOther() = test {
        val order = replicas
        val client = gateway.client(catalog = replicated)
        val ensured = client.ensureVerified("test-model")
        gateway.clock.advance(60)

        val reverified = client.reverify("test-model")

        assertNotSame(ensured, reverified)
        assertEquals(gateway.key(order[0]).publicKey, reverified.verifiedFacts?.hpkePublicKey)
        assertEquals(order[0], jsonHost(ensured))
        assertEquals(order[0], jsonHost(reverified))
        assertEquals(listOf(order[0], order[0]), gateway.attestationFetches, "no other replica is verified")
        val entry = client.replicas().single()
        assertEquals(order[0], entry.host)
        assertSame(reverified, entry.current)
        assertSame(reverified, entry.lastAttempt.report)
        assertSame(reverified, client.ensureVerified("test-model"))
        assertEquals(2, gateway.attestationFetches.size)
    }

    @Test
    fun reverifyThrowsAFailureThatKeepsTheReplicasVerification() = test {
        val order = replicas
        val client = gateway.client(catalog = replicated)
        val ensured = client.ensureVerified("test-model")
        gateway.attestationFetches.clear()
        gateway.attestation = { if (it == order[0]) MockResponse().setResponseCode(502) else MockResponse().setBody(it) }

        val error = assertFailsWith<NetworkException> { client.reverify("test-model") }

        assertEquals(listOf(order[0], order[0]), gateway.attestationFetches, "the next replica is not tried")
        val entry = client.replicas().single()
        assertSame(ensured, entry.current, "the replica's verification is still current")
        assertSame(error, entry.lastAttempt.error, "its last attempt is the failure")
        assertSame(ensured, client.ensureVerified("test-model"), "requests for the model still go to the replica")
    }

    @Test
    fun reverifyMovesOnFromAReplicaWhoseVerificationAnAttestationFailureWithdrew() = test {
        val order = replicas
        val client = gateway.client(catalog = replicated)
        client.ensureVerified("test-model")
        gateway.endorse = { replica, _ -> if (replica == order[0]) gateway.refuse() else gateway.endorsement(replica) }

        val reverified = client.reverify("test-model")

        assertEquals(gateway.key(order[1]).publicKey, reverified.verifiedFacts?.hpkePublicKey)
        val entries = client.replicas().associateBy { it.host }
        assertNull(entries.getValue(order[0]).current, "the failure withdrew the replica's verification")
        assertIs<AttestationException>(entries.getValue(order[0]).lastAttempt.error)
        assertSame(reverified, entries.getValue(order[1]).current)
        assertSame(reverified, entries.getValue(order[1]).lastAttempt.report)
        assertFalse(order[2] in entries, "the replicas after the one that passed are not verified")

        val fetches = gateway.attestationFetches.size
        assertSame(reverified, client.ensureVerified("test-model"), "ensureVerified returns the same replica")
        assertTrue(gateway.attestationFetches.size > fetches, "after it tries the first replica again")
    }

    @Test
    fun reverifyThrowsTheLastFailureWhenNoReplicaPasses() = test {
        val client = gateway.client(catalog = replicated)
        client.ensureVerified("test-model")
        gateway.endorse = { _, _ -> gateway.refuse() }

        assertFailsWith<AttestationException> { client.reverify("test-model") }

        assertEquals(replicas.toSet(), client.replicas().map { it.host }.toSet())
        assertTrue(client.replicas().all { it.current == null && it.lastAttempt.error is AttestationException })
    }

    @Test
    fun reverifyRefusesAModelThatIsNotServedAndVerifiesNothing() = test {
        gateway.serve("test-model" to ("tinfoilsh/m" to replicas))
        val client = gateway.client()

        assertFailsWith<ConfigurationException> { client.reverify("unpinned") }

        assertEquals(0, gateway.verifications)
        assertEquals(emptyList(), gateway.attestationFetches)
        assertEquals(emptyList(), client.replicas())
    }

    @Test
    fun aReplicasCurrentVerificationFollowsItsOwnFreshness() = test {
        gateway.serve("test-model" to ("tinfoilsh/m" to replicas))
        val client = gateway.client()
        val ensured = client.ensureVerified("test-model")

        gateway.clock.advance(3600)

        val entry = client.replicas().single()
        assertNull(entry.current, "an expired verification is not current")
        assertSame(ensured, entry.lastAttempt.report)
    }

    @Test
    fun aVerificationThatExpiresIsRenewedBeforeTheNextRequest() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        client.execute(client.post(chat())).close()
        gateway.clock.advance(3599)
        client.execute(client.post(chat())).close()
        assertEquals(1, gateway.verifications)
        gateway.clock.advance(1)
        client.execute(client.post(chat())).close()
        assertEquals(2, gateway.verifications)
        // The replica's document is fetched through the relay, by its
        // label, and the gateway is not asked to select again.
        assertEquals(listOf("a.example"), gateway.attestationFetches)
        assertEquals(1, gateway.selections.size)
        assertEquals(3, gateway.received.count { it.sealed })
    }

    @Test
    fun concurrentRequestsShareOneVerificationOfAReplica() = test {
        gateway.attestation = { MockResponse().setBody(it).setHeadersDelay(300, TimeUnit.MILLISECONDS) }
        val client = gateway.client(catalog = { entries("m" to ("tinfoilsh/m" to listOf("a.example"))) })
        (1..8).map { async(Dispatchers.IO) { client.execute(client.post(chat(prompt = "p$it"))).text() } }.awaitAll()
        assertEquals(listOf("a.example"), gateway.attestationFetches)
        assertEquals(8, gateway.received.count { it.sealed })
    }

    @Test
    fun noMoreReplicasAreKeptThanTheLimitAndTheLeastRecentlyUsedGoesFirst() = test {
        val count = GatewayRouter.MAX_REPLICAS + 2
        val client = gateway.client(modelPins = (1..count).associate { "m$it" to ModelPin("tinfoilsh/m") }, catalog = {
            Catalog((1..count).associate { "m$it" to CatalogEntry("tinfoilsh/m", listOf("h$it.example")) })
        })
        client.ensureVerified("m1")
        client.ensureVerified("m2")
        for (i in 3..GatewayRouter.MAX_REPLICAS) {
            client.ensureVerified("m$i")
        }
        assertEquals(GatewayRouter.MAX_REPLICAS, client.replicas().size)
        // Using the first again makes the second the least recently used.
        client.ensureVerified("m1")
        client.ensureVerified("m${GatewayRouter.MAX_REPLICAS + 1}")
        assertEquals(GatewayRouter.MAX_REPLICAS, client.replicas().size)
        val kept = client.replicas().map { it.host }.toSet()
        assertTrue("h1.example" in kept && "h2.example" !in kept)
        // One that was let go is verified again when it is next needed.
        val before = gateway.attestationFetches.size
        client.ensureVerified("m2")
        assertEquals(before + 1, gateway.attestationFetches.size)
    }

    @Test
    fun aReplicaWithARequestInFlightIsNotLetGo() = test {
        val count = GatewayRouter.MAX_REPLICAS + 3
        val client = gateway.client(modelPins = (1..count).associate { "m$it" to ModelPin("tinfoilsh/m") }, catalog = {
            Catalog((1..count).associate { "m$it" to CatalogEntry("tinfoilsh/m", listOf("h$it.example")) })
        })
        gateway.answer = { it.reply("a-long-answer-".repeat(64), pieces = 8) }
        // Two replicas' responses are held open, unread, while more
        // replicas are used than the client keeps.
        val open = client.execute(client.post(chat(model = "m1")))
        val streamed = client.newCall(client.post(chat(model = "m2"))).execute()
        for (i in 3..count) {
            client.ensureVerified("m$i")
        }
        assertEquals("a-long-answer-".repeat(64), open.text())
        assertEquals("a-long-answer-".repeat(64), streamed.text())
        val kept = client.replicas().map { it.host }.toSet()
        assertTrue("h1.example" in kept && "h2.example" in kept, "the replicas in use were kept")
        assertEquals(GatewayRouter.MAX_REPLICAS, kept.size)
        // Once their responses are closed, they can go like any other.
        for (i in 3..count) {
            client.ensureVerified("m$i")
        }
        assertFalse("h1.example" in client.replicas().map { it.host })
        assertEquals(GatewayRouter.MAX_REPLICAS, client.replicas().size)
    }

    // A gateway that routes elsewhere.

    private fun routedTo(replica: String?): MockResponse =
        MockResponse().setResponseCode(412).apply { replica?.let { setHeader("X-Tinfoil-Seal", it) } }

    @Test
    fun aReplicaThatTheGatewayRoutesARequestToTakesThePlaceOfTheOneThatWasRemembered() = test {
        gateway.serve("test-model" to ("tinfoilsh/m" to listOf("first.example")))
        gateway.intercept = { if (it.getHeader("X-Tinfoil-Seal") == "first.example") routedTo("second.example") else null }
        val client = gateway.client(modelPins = mapOf("test-model" to ModelPin("tinfoilsh/m@v1")))

        assertEquals("ok", client.execute(client.post(SPEC_BODY)).text())

        // The replica that the gateway named was verified once, from a
        // document that was fetched through the relay by its label, against
        // the model's pin, before the body was sealed to its key.
        assertEquals(listOf("second.example"), gateway.attestationFetches)
        assertEquals(setOf(Pin(repo = "tinfoilsh/m@v1")), gateway.verified.map { it.second }.toSet())
        val received = gateway.received.single()
        assertEquals("second.example", received.request.getHeader("X-Tinfoil-Seal"))
        assertTrue(received.sealed)
        assertEquals(SPEC_HINTS, received.request.getHeader("X-Tinfoil-Cache-Hints"))

        // It is the one that is remembered for those hints from now on: the
        // conversation is sealed to it directly, without asking the gateway,
        gateway.intercept = { null }
        client.execute(client.post(SPEC_BODY)).close()
        assertEquals("second.example", gateway.received.last().request.getHeader("X-Tinfoil-Seal"))
        assertEquals(1, gateway.selections.size)
        // and a request with other hints asks the gateway, and goes where
        // the gateway selects.
        client.execute(client.post(SPEC_BODY.replace("\"spec\"", "\"another\""))).close()
        assertEquals("first.example", gateway.received.last().request.getHeader("X-Tinfoil-Seal"))
        assertEquals(2, gateway.selections.size)
        assertEquals(2, gateway.verifications)
    }

    @Test
    fun aRequestThatTheGatewayRoutedElsewhereIsSealedAgainToThatReplicaOnceItVerifies() = test {
        // The catalog names one replica at first, and the gateway routes to another.
        val first = replicas[0]
        val other = replicas[3]
        var hosts = listOf(first)
        gateway.intercept = { if (it.getHeader("X-Tinfoil-Seal") == first) routedTo(other) else null }
        val pinned = mapOf("test-model" to ModelPin("tinfoilsh/m@v1"))
        val client = gateway.client(modelPins = pinned, catalog = { entries("test-model" to ("tinfoilsh/m" to hosts)) })
        val prompt = PROMPT
        val body = """{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"},{"role":"user","content":"$prompt"}]}"""

        assertEquals("ok", client.execute(client.post(body)).text())

        // The replica that the gateway named was verified like any other,
        // against the model's pin, before the body was sealed to its key.
        assertEquals(listOf(first, other), gateway.attestationFetches)
        assertEquals(setOf(Pin(repo = "tinfoilsh/m@v1")), gateway.verified.map { it.second }.toSet())
        val received = gateway.received.single()
        assertEquals(other, received.request.getHeader("X-Tinfoil-Seal"))
        assertEquals("https://$other", received.request.getHeader(ENCLAVE_URL_HEADER))
        assertEquals(setOf(first, other), client.replicas().map { it.host }.toSet())
        assertTrue(received.sealed)
        assertFalse(received.wire.containsText(prompt))
        assertTrue(received.text!!.contains(prompt) && received.text!!.contains("\"cache_salt\":\"$SPEC_SALT\""), received.text)
        assertEquals(SPEC_HINTS.substringBefore("; n="), received.request.getHeader("X-Tinfoil-Cache-Hints")!!.substringBefore("; n="))

        // Once the catalog names that replica, the conversation goes to it
        // from now on, and another conversation to a host of the entry.
        hosts = listOf(first, other)
        gateway.intercept = { null }
        repeat(8) {
            client.execute(client.post(body)).close()
            assertEquals(other, gateway.received.last().request.getHeader("X-Tinfoil-Seal"))
        }
        client.execute(client.post("""{"model":"test-model","prompt_cache_key":"another conversation","messages":[]}""")).close()
        assertTrue(gateway.received.last().request.getHeader("X-Tinfoil-Seal") in hosts)

        // A replica that the catalog does not list is followed for the
        // request, once it verifies; the next request goes by the catalog.
        gateway.intercept = { if (it.getHeader("X-Tinfoil-Seal") == other) routedTo("z.example") else null }
        client.execute(client.post(body)).close()
        assertEquals("z.example", gateway.received.last().request.getHeader("X-Tinfoil-Seal"))
        gateway.intercept = { null }
        client.execute(client.post(body)).close()
        assertTrue(gateway.received.last().request.getHeader("X-Tinfoil-Seal") in hosts)
    }

    @Test
    fun aGatewayThatKeepsRoutingARequestAwayFailsItAsANetworkError() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("r0.example")))
        val sealedTo = CopyOnWriteArrayList<String>()
        gateway.intercept = { request ->
            val replica = request.getHeader("X-Tinfoil-Seal")!!
            sealedTo += replica
            assertFalse(request.body.clone().readByteArray().containsText(PROMPT), "a retry carried plaintext")
            routedTo("r${replica.substring(1).substringBefore('.').toInt() + 1}.example")
        }
        val client = gateway.client()

        val error = assertFailsWith<NetworkException> { client.execute(client.post(chat(prompt = PROMPT))) }

        assertEquals("gateway kept routing away from the enclave the request was sealed to (last: r4.example)", error.detail)
        assertEquals(listOf("r0.example", "r1.example", "r2.example", "r3.example"), sealedTo)
        assertEquals(sealedTo, gateway.verified.map { it.first }, "each was verified before the request was sealed to it")
        assertEquals(0, gateway.received.size)
    }

    @Test
    fun aRouteToAReplicaThatDoesNotVerifyIsNotFollowed() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        gateway.intercept = { routedTo("evil.example") }
        gateway.endorse = { replica, _ -> if (replica == "evil.example") gateway.refuse() else gateway.endorsement(replica) }
        val client = gateway.client()
        val error = assertFailsWith<AttestationException> { client.execute(client.post(chat())) }
        assertTrue(error.detail.startsWith("following gateway route to enclave evil.example: "), error.detail)
        // The verifier's rejection stays the cause, under the added context.
        assertEquals(VerificationLayer.QUOTE, assertIs<VerificationException>(error.cause).layer)
        // A route that is not a host is refused without a fetch.
        gateway.attestationFetches.clear()
        gateway.intercept = { routedTo("evil.example/x?") }
        val invalid = assertFailsWith<ConfigurationException> { client.execute(client.post(chat())) }
        assertTrue(invalid.detail.startsWith("following gateway route to enclave evil.example/x?: invalid enclave"), invalid.detail)
        assertEquals(emptyList(), gateway.attestationFetches)
        // The replica that the route named was tried, and failed.
        assertEquals(listOf("a.example", "evil.example"), client.replicas().map { it.host })
        assertEquals(listOf(true, false), client.replicas().map { it.lastAttempt.report != null })
    }

    @Test
    fun anAnswerThatNamesNoOtherReplicaIsReturnedAsItIs() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        for (answer in listOf(routedTo(null), routedTo("a.example"), routedTo(""), MockResponse().setResponseCode(409).setHeader("X-Tinfoil-Seal", "b.example"))) {
            gateway.intercept = { answer }
            client.execute(client.post(chat())).use { response ->
                assertEquals(answer.status.split(' ')[1].toInt(), response.code)
            }
        }
        assertEquals(1, gateway.verifications)
        assertEquals(emptyList(), gateway.attestationFetches)
    }

    @Test
    fun aBodyThatCanBeWrittenOnlyOnceIsNotSentAgain() = test {
        gateway.serve("whisper" to ("tinfoilsh/whisper" to listOf("a.example")))
        gateway.intercept = { routedTo("b.example") }
        val client = gateway.client(modelPins = mapOf("whisper" to ModelPin("tinfoilsh/whisper")))
        val upload = MultipartBody.Builder("the-boundary-0123456789").setType(MultipartBody.FORM)
            .addFormDataPart("model", "whisper").addFormDataPart("file", "a.wav", "audio".toRequestBody()).build()
        val once = object : RequestBody() {
            override fun contentType() = upload.contentType()

            override fun isOneShot() = true

            override fun writeTo(sink: BufferedSink) = upload.writeTo(sink)
        }
        val url = client.baseUrl.resolve("v1/audio/transcriptions")!!
        // With the header, the upload is streamed, and the gateway's answer is the caller's.
        val streamed = Request.Builder().url(url).header("X-Tinfoil-Model", "whisper").post(once).build()
        client.execute(streamed).use { assertEquals(412, it.code) }
        assertEquals(listOf("a.example"), gateway.verified.map { it.first })
        // Without it, the upload is read to find its model, and can be sent again.
        gateway.intercept = { if (it.getHeader("X-Tinfoil-Seal") == "a.example") routedTo("b.example") else null }
        client.execute(Request.Builder().url(url).post(once).build()).use { assertEquals(200, it.code) }
        val received = gateway.received.single()
        assertEquals("b.example", received.request.getHeader("X-Tinfoil-Seal"))
        assertEquals("whisper", received.request.getHeader("X-Tinfoil-Model"))
        assertTrue(received.sealed)
        assertTrue(received.text!!.contains("name=\"model\"") && received.text!!.contains("audio"))
    }

    @Test
    fun aReplicaThatLostItsKeyIsVerifiedAgainAndTheRequestSentOnceMore() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        client.execute(client.post(chat())).close()
        gateway.rotateKey("a.example")

        assertEquals("ok", client.execute(client.post(chat(prompt = "again"))).text())

        assertEquals(listOf("a.example", "a.example"), gateway.verified.map { it.first })
        assertEquals(listOf("a.example"), gateway.attestationFetches, "the replica is verified again through the relay")
        assertEquals(3, gateway.received.size)
        assertNull(gateway.received[1].plaintext, "the first attempt was sealed to the key that is gone")
        assertTrue(gateway.received[2].text!!.contains("again"))
        assertEquals(gateway.key("a.example").publicKey, client.replicas().single().lastAttempt.facts?.hpkePublicKey)
    }

    /**
     * A body that writes itself a piece at a time, calls [betweenPieces]
     * after each piece but the last, and counts what each writing of it has
     * written.
     */
    private class PiecewiseBody(private val betweenPieces: () -> Unit) : RequestBody() {
        /** How many bytes each writing wrote, in order. */
        val written = CopyOnWriteArrayList<AtomicInteger>()

        val bytes: ByteArray = ByteArray(PIECES * PIECE_BYTES) { (it / PIECE_BYTES).toByte() }

        override fun contentType(): MediaType = "application/octet-stream".toMediaType()

        override fun contentLength(): Long = bytes.size.toLong()

        override fun writeTo(sink: BufferedSink) {
            val count = AtomicInteger().also { written += it }
            for (piece in 0 until PIECES) {
                if (piece > 0) {
                    betweenPieces()
                }
                sink.write(bytes, piece * PIECE_BYTES, PIECE_BYTES)
                sink.flush()
                count.addAndGet(PIECE_BYTES)
            }
        }

        companion object {
            const val PIECES = 12
            const val PIECE_BYTES = 16 * 1024
        }
    }

    /**
     * A gateway that answers a request that is sealed to `first.example`
     * as soon as it has read the request's headers, that it routed the
     * request to `second.example`, and gives the connection up a moment
     * later without reading the body. It selects `first.example`, relays
     * the document of `second.example`, and adds the body of a request that
     * is sealed to that replica, as the replica opens it, to [delivered].
     * [sealedRequests] gets the headers of each sealed request.
     */
    private fun answeringEarly(sealedRequests: MutableList<Map<String, String>>, delivered: MutableList<ByteArray>): RawTlsServer =
        RawTlsServer(gateway.authority.issue()) { socket ->
            val source = socket.inputStream.source().buffer()
            val sink = socket.outputStream.sink().buffer()
            val target = source.readUtf8LineStrict().split(' ')[1]
            val headers = HashMap<String, String>()
            while (true) {
                val line = source.readUtf8LineStrict()
                if (line.isEmpty()) {
                    break
                }
                headers[line.substringBefore(':').lowercase()] = line.substringAfter(':').trim()
            }
            fun answer(status: String, body: ByteArray, vararg fields: Pair<String, String>) {
                sink.writeUtf8("HTTP/1.1 $status\r\nConnection: close\r\nContent-Length: ${body.size}\r\n")
                fields.forEach { (name, value) -> sink.writeUtf8("$name: $value\r\n") }
                sink.writeUtf8("\r\n").write(body).flush()
            }
            when {
                target.startsWith("/replica-attestation") ->
                    answer("200 OK", "first.example".toByteArray(), "X-Tinfoil-Seal" to "first.example", "X-Tinfoil-Repo" to "tinfoilsh/m")
                target.startsWith("/.well-known/tinfoil-attestation") -> answer("200 OK", "second.example".toByteArray())
                headers.getValue("x-tinfoil-seal") == "first.example" -> {
                    sealedRequests += headers
                    answer("412 Precondition Failed", ByteArray(0), "X-Tinfoil-Seal" to "second.example")
                    Thread.sleep(GIVE_UP_MILLIS)
                }
                else -> {
                    sealedRequests += headers
                    val sealed = Buffer()
                    while (true) {
                        val size = source.readUtf8LineStrict().toLong(16)
                        if (size == 0L) {
                            break
                        }
                        source.readFully(sealed, size)
                        source.readUtf8LineStrict()
                    }
                    val opened = gateway.key("second.example").open(headers.getValue("ehbp-encapsulated-key"), sealed.readByteArray())
                    delivered += opened.plaintext
                    val response = opened.respond()
                    answer("200 OK", response.frame("ok"), "Ehbp-Response-Nonce" to response.nonce)
                }
            }
        }

    @Test
    fun aRouteThatArrivesWhileTheBodyIsBeingSentIsFollowedAsOneThatArrivesAfterIt() = test {
        val sealedRequests = CopyOnWriteArrayList<Map<String, String>>()
        val delivered = CopyOnWriteArrayList<ByteArray>()
        answeringEarly(sealedRequests, delivered).use { early ->
            val client = gateway.client(baseUrl = "https://localhost:${early.port}/")
            // The body goes on slowly until the gateway has given up the
            // second connection that it was sent, which carries the request
            // that is sealed to the first replica.
            val body = PiecewiseBody {
                val waitUntil = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(PIECE_WAIT_MILLIS)
                while (early.finished.get() < 2 && System.nanoTime() < waitUntil) {
                    Thread.sleep(1)
                }
            }
            val request = Request.Builder().url(client.baseUrl.resolve("v1/audio/transcriptions")!!)
                .header("X-Tinfoil-Model", "m").post(body).build()

            client.execute(request).use { response ->
                assertEquals(200, response.code)
                assertEquals("ok", response.body!!.string())
            }

            assertEquals(listOf("first.example", "second.example"), sealedRequests.map { it["x-tinfoil-seal"] })
            assertEquals(listOf(null, null), sealedRequests.map { it["expect"] }, "the client asks for no leave to send a body")
            assertTrue(delivered.single().contentEquals(body.bytes), "the replica that the gateway named receives the whole body")
            assertEquals(2, body.written.size)
            assertTrue(body.written[0].get() < body.bytes.size, "the first body was sent to its end after the gateway had answered")
            assertEquals(body.bytes.size, body.written[1].get())
        }
    }

    // Lifecycle.

    @Test
    fun aClosedClientRefusesEverything() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        client.execute(client.post(chat())).close()
        val before = client.replicas()
        client.close()
        client.close()

        for (call in listOf<suspend () -> Any>({ client.ensureVerified("m") }, { client.reverify("m") }, { client.execute(client.post(chat())) }, { client.executeRecoverable(client.post(chat())) })) {
            val error = assertFailsWith<ConfigurationException> { call() }
            assertEquals("the client is closed", error.detail)
        }
        assertIs<ConfigurationException>(assertFailsWith<IOException> { client.newCall(client.post(chat())).execute() })
        assertEquals(before, client.replicas())
        // Nothing of it runs afterwards, however much time passes.
        val requests = gateway.server.requestCount
        gateway.clock.advance(7200)
        Thread.sleep(200)
        assertEquals(requests, gateway.server.requestCount)
    }

    @Test
    fun closingEndsAVerificationInProgressAndItsRequest() = test {
        val gate = gateway.hold()
        gateway.attestation = {
            gate.await()
            MockResponse().setBody(it)
        }
        val client = gateway.client(catalog = { entries("m" to ("tinfoilsh/m" to listOf("a.example", "b.example"))) })
        val pending = async(Dispatchers.IO) { runCatching { client.execute(client.post(chat())) } }
        val verifying = async(Dispatchers.IO) { runCatching { client.ensureVerified("m") } }
        awaitUntil { gateway.attestationFetches.isNotEmpty() }
        Thread.sleep(200)
        client.close()
        for (result in listOf(pending.await(), verifying.await())) {
            val error = assertIs<ConfigurationException>(result.exceptionOrNull())
            assertEquals("the client is closed", error.detail)
        }
        assertEquals(0, gateway.received.size)
    }

    @Test
    fun closingWhileTheGatewayIsAskedForAReplicaEndsTheWait() = test {
        val gate = gateway.hold()
        gateway.selection = {
            gate.await()
            gateway.selected("a.example", repo = "tinfoilsh/m")
        }
        val client = gateway.client()
        val pending = async(Dispatchers.IO) { runCatching { client.execute(client.post(chat())) } }
        val verifying = async(Dispatchers.IO) { runCatching { client.ensureVerified("m") } }
        awaitUntil { gateway.selections.size == 2 }
        client.close()
        for (result in listOf(pending.await(), verifying.await())) {
            val error = assertIs<ConfigurationException>(result.exceptionOrNull())
            assertEquals("the client is closed", error.detail)
        }
        assertEquals(0, gateway.received.size)
    }

    @Test
    fun aCallerThatCancelsWhileAReplicaIsVerifiedSendsNothing() = test {
        gateway.attestation = { MockResponse().setBody(it).setHeadersDelay(500, TimeUnit.MILLISECONDS) }
        val client = gateway.client(catalog = { entries("m" to ("tinfoilsh/m" to listOf("a.example"))) })
        val job = launch(Dispatchers.IO) { client.execute(client.post(chat())) }
        awaitUntil { gateway.attestationFetches.size == 1 }
        job.cancelAndJoin()
        // The verification, which no caller owns, still finishes.
        awaitUntil { client.replicas().size == 1 }
        Thread.sleep(100)
        assertEquals(0, gateway.received.size)
    }

    @Test
    fun aCallsTimeoutSpansTheChoiceOfAReplicaThatItWaitsFor() = test {
        val gate = gateway.hold()
        gateway.selection = {
            gate.await()
            gateway.selected("a.example", repo = "tinfoilsh/m")
        }
        val client = gateway.client()
        val call = client.newCall(client.post(chat()))
        call.timeout().timeout(300, TimeUnit.MILLISECONDS)
        val error = assertFailsWith<InterruptedIOException> { call.execute() }
        assertEquals("timeout", error.message)
        assertEquals(0, gateway.received.size)

        val cancelled = client.newCall(client.post(chat()))
        launch(Dispatchers.IO) {
            Thread.sleep(200)
            cancelled.cancel()
        }
        val canceled = assertFailsWith<IOException> { cancelled.execute() }
        assertEquals("Canceled", canceled.message)
        assertEquals(0, gateway.received.size)
    }

    @Test
    fun anEnqueuedCallIsAnsweredThroughItsCallback() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")))
        val client = gateway.client()
        val answers = CopyOnWriteArrayList<String>()
        val callback = object : okhttp3.Callback {
            override fun onFailure(call: okhttp3.Call, e: IOException) {
                answers += e.toString()
            }

            override fun onResponse(call: okhttp3.Call, response: Response) {
                answers += response.text()
            }
        }
        client.newCall(client.post(chat())).enqueue(callback)
        awaitUntil { answers.size == 1 }
        client.newCall(client.post("{}")).enqueue(callback)
        awaitUntil { answers.size == 2 }
        assertEquals("ok", answers[0])
        assertTrue(answers[1].contains("configuration error"), answers[1])
    }

    @Test
    fun nothingThatIsSecretIsInAMessageOrADescription() = test {
        gateway.serve("m" to ("tinfoilsh/m" to listOf("a.example")), "unknown" to ("acme/unknown" to listOf("a.example")))
        val secret = "a-secret-that-must-stay-on-the-device"
        gateway.endorse = { _, _ -> gateway.refuse() }
        val client = gateway.client(userCacheSecret = secret)
        val body = """{"model":"m","user_cache_secret":"the-end-users-own-secret","messages":["a-private-prompt-0123456789"]}"""
        val errors = listOf(
            assertFailsWith<TinfoilException> { client.execute(client.post(body)) },
            assertFailsWith<TinfoilException> { client.execute(client.post(body.replace("\"m\"", "\"unknown\""))) },
            assertFailsWith<TinfoilException> { client.execute(client.post("""{"model":"m","model":"n","user_cache_secret":"the-end-users-own-secret"}""")) },
        )
        val text = errors.joinToString("\n") { e -> generateSequence<Throwable>(e) { it.cause }.take(8).joinToString { it.toString() } } +
            client.toString() + client.replicas().toString()
        for (hidden in listOf(secret, "the-end-users-own-secret", "a-private-prompt-0123456789", API_KEY)) {
            assertFalse(text.contains(hidden), hidden)
        }
    }

    private companion object {
        const val API_KEY = "test-api-key"

        /** How long a gateway that answered early keeps the connection before it gives it up. */
        const val GIVE_UP_MILLIS = 50L

        /** The longest that a body waits, between two pieces, for the gateway to give its connection up. */
        const val PIECE_WAIT_MILLIS = 1_000L
        const val NOT_SERVED = "is not pinned and has no valid bare tinfoil-inference/ project with replicas in the gateway catalog"
        const val PROMPT = "a-prompt-that-must-not-be-seen-on-the-wire"
        const val SPEC_BODY = """{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}"""
        const val SPEC_SECRET = "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4"
        const val SPEC_SALT = "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes"

        /** The cache hints of [SPEC_BODY] under the secret `test-secret`. */
        const val SPEC_HINTS = "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; k=51bdb59471bd66de059ebb31078d37a3; " +
            "u=547ca5cd239b55d21b629ae556826be4; c=36a2a06026fdd9f98935dbc585c5c944; n=95"
        val JSON = "application/json".toMediaType()
    }
}
