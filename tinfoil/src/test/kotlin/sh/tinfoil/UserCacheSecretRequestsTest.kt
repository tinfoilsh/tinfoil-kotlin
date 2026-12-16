package sh.tinfoil

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.MockResponse
import okio.BufferedSink
import sh.tinfoil.internal.transport.UserCacheSecret
import sh.tinfoil.testing.TestEnclave
import sh.tinfoil.testing.fingerprint
import sh.tinfoil.testing.sentCacheMembers
import sh.tinfoil.testing.sentCacheSalt
import sh.tinfoil.testing.sentCacheSecret
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class UserCacheSecretRequestsTest {
    private val enclave = TestEnclave()
    private val json = "application/json".toMediaType()
    private val secret = "hunter2-cache-scope"

    @AfterTest
    fun shutDown() {
        enclave.close()
    }

    private fun test(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(60.seconds) { block() } }

    private fun chat(body: RequestBody, path: String = "/v1/chat/completions"): Request =
        Request.Builder().url(enclave.url(path)).post(body).build()

    private fun chat(text: String): Request = chat(text.toRequestBody(json))

    @Test
    fun whatIsDerivedFromTheSecretArrivesInTheBodyAndNothingElseChanges() = test {
        val client = enclave.router(userCacheSecret = secret)
        val text = """{"model":"m", "seed":18446744073709551617,"messages":[{"role":"user","content":"hi"}] }"""
        enclave.server.enqueue(MockResponse().setBody("ok"))
        enclave.server.enqueue(MockResponse().setBody("ok"))

        client.execute(chat(text).newBuilder().header("Content-Length", "5").build()).close()
        client.newCall(chat(text)).execute().close()

        val expected = text.dropLast(1) + """,${sentCacheMembers(secret)}}"""
        assertFalse(expected.contains(secret), "the secret itself is not sent")
        repeat(2) {
            val received = enclave.server.takeRequest()
            assertEquals(expected, received.body.readUtf8())
            assertEquals(expected.length.toString(), received.getHeader("Content-Length"))
            assertEquals("application/json; charset=utf-8", received.getHeader("Content-Type"))
            assertEquals(null, received.getHeader("Transfer-Encoding"))
        }
    }

    @Test
    fun anEnclaveClientSendsBodiesAsTheyAre() = test {
        val client = enclave.client()
        val bodies = listOf(
            """{"model":"m"}""", """{"model":"m","user_cache_secret":""}""", """{"user_cache_secret":"its-own"}""",
            """{"model":"m","cache_salt":"its-own"}""",
        )
        for (body in bodies) {
            enclave.server.enqueue(MockResponse())
            client.execute(chat(body)).close()
            assertEquals(body, enclave.server.takeRequest().body.readUtf8())
        }
    }

    @Test
    fun withoutASecretOrWithAnEmptyOneTheProcesssSecretIsUsedAndShared() = test {
        val process = UserCacheSecret.ProcessSecret { it.fill(0xab.toByte()) }
        val generated = "ab".repeat(32)
        val clients = listOf(
            enclave.router(internals = enclave.routerInternals(processSecret = process)),
            enclave.router(userCacheSecret = "", internals = enclave.routerInternals(processSecret = process)),
        )
        for (client in clients) {
            enclave.server.enqueue(MockResponse())
            client.execute(chat("""{"model":"m","user_cache_secret":""}""")).close()
            assertEquals(
                """{"model":"m","user_cache_secret":"${sentCacheSecret(generated)}","cache_salt":"${sentCacheSalt(generated)}"}""",
                enclave.server.takeRequest().body.readUtf8(),
            )
        }
    }

    @Test
    fun theProcesssSecretIsRandomAndGeneratedOnce() {
        val process = UserCacheSecret.ProcessSecret()
        val first = process.get()
        assertSame(first, process.get())
        assertTrue(Regex("[0-9a-f]{64}").matches(first.value), "64 lowercase hex characters")
        assertNotEquals(first.value, UserCacheSecret.ProcessSecret().get().value)
    }

    @Test
    fun aFailureOfTheRandomNumberGeneratorFailsTheClientUnchangedAndIsNotKept() = test {
        val failure = java.security.ProviderException("no entropy")
        var fail = true
        val process = UserCacheSecret.ProcessSecret { bytes ->
            if (fail) throw failure
            bytes.fill(1)
        }
        val error = assertFailsWith<java.security.ProviderException> {
            enclave.router(internals = enclave.routerInternals(processSecret = process))
        }
        // The platform's error, unchanged. Under a JVM with assertions on, as
        // in tests, coroutines may rethrow a copy that carries the stack of
        // where it was rethrown, with the original as its cause.
        assertTrue(error === failure || error.cause === failure, "the platform's error, unchanged: $error")
        assertEquals(0, enclave.fetches, "nothing was contacted")

        fail = false
        val client = enclave.router(internals = enclave.routerInternals(processSecret = process))
        enclave.server.enqueue(MockResponse())
        client.execute(chat("""{"model":"m"}""")).close()
        assertEquals("""{"model":"m",${sentCacheMembers("01".repeat(32))}}""", enclave.server.takeRequest().body.readUtf8())
    }

    @Test
    fun aSecretOfTheRequestsOwnAndASaltOfTheCallersAreReplaced() = test {
        val client = enclave.router(userCacheSecret = secret)
        val replaced = mapOf(
            // A secret in the body is the one that both values are derived from.
            """{"model":"m","user_cache_secret":"per-user"}""" to
                """{"model":"m","user_cache_secret":"${sentCacheSecret("per-user")}","cache_salt":"${sentCacheSalt("per-user")}"}""",
            """{"cache_salt":"the-callers","model":"m"}""" to
                """{"cache_salt":"${sentCacheSalt(secret)}","model":"m","user_cache_secret":"${sentCacheSecret(secret)}"}""",
            """{"user_cache_secret":7,"cache_salt":null}""" to
                """{"user_cache_secret":"${sentCacheSecret(secret)}","cache_salt":"${sentCacheSalt(secret)}"}""",
        )
        for ((body, expected) in replaced) {
            enclave.server.enqueue(MockResponse())
            client.execute(chat(body)).close()

            val received = enclave.server.takeRequest().body.readUtf8()
            assertEquals(expected, received)
            assertFalse(received.contains("per-user") || received.contains("the-callers") || received.contains(secret), received)
        }
    }

    @Test
    fun aBodyThatRepeatsAMemberAndOtherEndpointsAreLeftAlone() = test {
        val client = enclave.router(userCacheSecret = secret)
        val untouched = listOf(
            chat("""{"user_cache_secret":"","user_cache_secret":""}"""),
            chat("""{"cache_salt":"a","cache_salt":"a"}"""),
            chat("""{"model":"m"} trailing"""),
            chat("""{"input":"x"}""".toRequestBody(json), "/v1/embeddings"),
            chat("--boundary\r\n\r\n{}\r\n--boundary--".toRequestBody("multipart/form-data; boundary=boundary".toMediaType())),
        )
        for (request in untouched) {
            enclave.server.enqueue(MockResponse())
            client.execute(request).close()

            val sent = okio.Buffer().also { request.body!!.writeTo(it) }.readUtf8()
            val received = enclave.server.takeRequest().body.readUtf8()
            assertEquals(sent, received)
            assertFalse(received.contains(secret))
        }
    }

    @Test
    fun aRequestThatIsSentAgainAfterAKeyRotationCarriesTheSameBody() = test {
        val stale = enclave.authority.issue().fingerprint
        val endorsements = ArrayDeque(listOf(stale, enclave.certificate.fingerprint))
        enclave.endorsed = { endorsements.removeFirst() }
        val client = enclave.router(userCacheSecret = secret)
        enclave.server.enqueue(MockResponse().setBody("after rotation"))
        val writes = AtomicInteger()
        val body = object : RequestBody() {
            override fun contentType() = json

            override fun writeTo(sink: BufferedSink) {
                writes.incrementAndGet()
                sink.writeUtf8("""{"model":"m"}""")
            }
        }

        client.execute(chat(body)).close()

        assertEquals(2, enclave.fetches, "the enclave was verified again")
        assertEquals(1, enclave.server.requestCount)
        assertEquals("""{"model":"m",${sentCacheMembers(secret)}}""", enclave.server.takeRequest().body.readUtf8())
        assertEquals(1, writes.get(), "the caller's body was read once, and both attempts used what was read")
    }

    @Test
    fun aBodyThatCanBeSentOnlyOnceIsScopedButNeverSentTwice() = test {
        val stale = enclave.authority.issue().fingerprint
        val endorsements = ArrayDeque(listOf(enclave.certificate.fingerprint, stale, enclave.certificate.fingerprint))
        enclave.endorsed = { endorsements.removeFirst() }
        val client = enclave.router(userCacheSecret = secret)
        val writes = AtomicInteger()
        fun oneShot() = object : RequestBody() {
            override fun contentType() = json

            override fun contentLength() = 13L

            override fun isOneShot() = true

            override fun writeTo(sink: BufferedSink) {
                writes.incrementAndGet()
                sink.writeUtf8("""{"model":"m"}""")
            }
        }

        enclave.server.enqueue(MockResponse())
        client.execute(chat(oneShot())).close()
        assertEquals("""{"model":"m",${sentCacheMembers(secret)}}""", enclave.server.takeRequest().body.readUtf8())
        assertEquals(1, writes.get())

        // Under a verification whose key the enclave does not hold, the
        // request is refused rather than sent a second time.
        client.reverify()
        val error = assertFailsWith<AttestationException> { client.execute(chat(oneShot())) }
        assertTrue(error.detail.contains("can be sent only once"), error.detail)
        assertEquals(2, writes.get())
        assertEquals(1, enclave.server.requestCount)
        assertFalse(error.toString().contains(secret))
    }

    @Test
    fun aRequestThatTheHttpClientSendsAgainCarriesItsScopeBothTimes() = test {
        val client = enclave.router(userCacheSecret = secret)
        enclave.server.enqueue(MockResponse().setResponseCode(503).setHeader("Retry-After", "0"))
        enclave.server.enqueue(MockResponse().setBody("ok"))

        client.execute(chat("""{"model":"m"}""")).use { assertEquals(200, it.code) }

        repeat(2) {
            assertEquals("""{"model":"m",${sentCacheMembers(secret)}}""", enclave.server.takeRequest().body.readUtf8())
        }
    }

    @Test
    fun aStreamOfUnknownLengthIsScopedAndSentOnce() = test {
        val client = enclave.router(userCacheSecret = secret)
        val writes = AtomicInteger()
        val stream = object : RequestBody() {
            override fun contentType() = json

            override fun isOneShot() = true

            override fun writeTo(sink: BufferedSink) {
                writes.incrementAndGet()
                sink.writeUtf8("""{"model":"m","stream":true}""")
            }
        }
        enclave.server.enqueue(MockResponse())

        client.execute(chat(stream)).close()

        val received = enclave.server.takeRequest()
        assertEquals("""{"model":"m","stream":true,${sentCacheMembers(secret)}}""", received.body.readUtf8())
        assertEquals(1, writes.get())
        assertEquals(1, enclave.server.requestCount)
    }

    @Test
    fun aBodyThatCannotBeExaminedIsRefusedBeforeAnythingIsSentOrVerified() = test {
        val client = enclave.router(userCacheSecret = secret)
        // An expired verification, so that a request that got as far as
        // being sent would be seen to verify first.
        enclave.clock.advance(enclave.lifetimeSeconds)
        val tooLong = object : RequestBody() {
            override fun contentType() = json

            override fun isOneShot() = true

            override fun writeTo(sink: BufferedSink) {
                val chunk = "x".repeat(1 shl 20)
                sink.writeUtf8("{\"a\":\"")
                repeat(65) { sink.writeUtf8(chunk) }
                sink.writeUtf8("\"}")
            }
        }
        val duplex = object : RequestBody() {
            override fun contentType() = json

            override fun isDuplex() = true

            override fun writeTo(sink: BufferedSink) {
                sink.writeUtf8("{}")
            }
        }
        for (body in listOf(tooLong, duplex)) {
            val errors = mutableListOf<Throwable>()
            errors += assertFailsWith<ConfigurationException> { client.execute(chat(body)) }
            errors += assertFailsWith<ConfigurationException> { client.newCall(chat(body)).execute() }
            val enqueued = java.util.concurrent.LinkedBlockingQueue<Any>()
            client.newCall(chat(body)).enqueue(
                object : okhttp3.Callback {
                    override fun onFailure(call: okhttp3.Call, e: IOException) {
                        enqueued += e
                    }

                    override fun onResponse(call: okhttp3.Call, response: okhttp3.Response) {
                        response.close()
                        enqueued += response
                    }
                },
            )
            errors += assertIs<ConfigurationException>(enqueued.poll(30, java.util.concurrent.TimeUnit.SECONDS))
            for (error in errors) {
                assertFalse(error.toString().contains(secret), error.toString())
            }
        }
        assertEquals(0, enclave.server.requestCount, "nothing reached the enclave")
        assertEquals(1, enclave.fetches, "nothing was verified for a request that is refused")
    }

    @Test
    fun theSecretIsInNoErrorAndNoDescription() = test {
        val client = enclave.router(userCacheSecret = secret)
        val failures = mutableListOf<Throwable>()
        fun Throwable.all(): List<Throwable> = listOf(this) + suppressed.flatMap { it.all() } + listOfNotNull(cause).flatMap { it.all() }

        // A body that lies about its length, a refused origin, a server that
        // hangs up, and a closed client.
        val lying = object : RequestBody() {
            override fun contentType() = json

            override fun contentLength() = 3L

            override fun isOneShot() = true

            override fun writeTo(sink: BufferedSink) {
                sink.writeUtf8("""{"model":"m"}""")
            }
        }
        failures += assertFailsWith<IOException> { client.execute(chat(lying)) }
        failures += assertFailsWith<ConfigurationException> {
            client.execute(Request.Builder().url("https://other.example/v1/chat/completions").post("{}".toRequestBody()).build())
        }
        enclave.server.enqueue(MockResponse().setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.DISCONNECT_AFTER_REQUEST))
        failures += assertFailsWith<IOException> { client.execute(chat("{}".toRequestBody(json)).newBuilder().post(oneShotOf("{}")).build()) }
        enclave.server.enqueue(MockResponse())
        val response = client.execute(chat("""{"model":"m"}"""))
        val described = listOf(client.toString(), response.toString(), response.request.toString(), response.request.body.toString())
        response.close()
        client.close()
        failures += assertFailsWith<ConfigurationException> { client.execute(chat("{}")) }

        for (text in failures.flatMap { it.all() }.map { it.toString() } + described) {
            assertFalse(text.contains(secret), text)
        }
        failures += assertFailsWith<ConfigurationException> { enclave.router(userCacheSecret = "$secret\ud800") }
        assertFalse(failures.last().toString().contains(secret))
        assertEquals(0, enclave.server.requestCount - 2, "only the two requests that were meant to arrive did")
    }

    private fun oneShotOf(text: String) = object : RequestBody() {
        override fun contentType() = json

        override fun contentLength() = text.length.toLong()

        override fun isOneShot() = true

        override fun writeTo(sink: BufferedSink) {
            sink.writeUtf8(text)
        }
    }
}
