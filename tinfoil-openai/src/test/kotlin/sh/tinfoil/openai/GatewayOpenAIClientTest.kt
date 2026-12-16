@file:OptIn(ExperimentalTinfoilApi::class)
// Most of these tests pin repositories, which are deprecated but still served.
@file:Suppress("DEPRECATION")

package sh.tinfoil.openai

import com.openai.core.ClientOptions
import com.openai.core.JsonValue
import com.openai.errors.NotFoundException
import com.openai.errors.OpenAIException
import com.openai.models.chat.completions.ChatCompletionChunk
import com.openai.models.audio.transcriptions.TranscriptionCreateParams
import com.openai.models.chat.completions.ChatCompletionCreateParams
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.future.await
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.mockwebserver.MockResponse
import sh.tinfoil.AttestationException
import sh.tinfoil.ConfigurationException
import sh.tinfoil.ExperimentalTinfoilApi
import sh.tinfoil.GatewayHttpClient
import sh.tinfoil.ModelPin
import sh.tinfoil.testing.TestGateway
import sh.tinfoil.testing.containsText
import sh.tinfoil.testing.sentCacheMembers
import sh.tinfoil.testing.sentCacheSecret
import sh.tinfoil.tinfoilException
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The OpenAI client over the gateway: what the OpenAI SDK sends goes sealed to a verified replica, and nowhere else. */
class GatewayOpenAIClientTest {
    private val gateway = TestGateway()

    @AfterTest
    fun shutDown() {
        gateway.close()
    }

    private fun test(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(60.seconds) { block() } }

    private suspend fun client(
        modelPins: Map<String, ModelPin> = mapOf("a-model" to ModelPin("tinfoilsh/a-model")),
        baseUrl: String? = gateway.baseUrl,
        userCacheSecret: String? = "test-secret",
        apiKey: String = KEY,
        tinfoilEvents: Set<TinfoilEvent> = emptySet(),
        configure: (ClientOptions.Builder.() -> Unit)? = null,
    ): Client {
        val http = gateway.connections().gateway {
            this.modelPins = modelPins
            this.url = baseUrl
            this.userCacheSecret = userCacheSecret
        }.also(gateway::track)
        return Client.create(http, apiKey) {
            this.tinfoilEvents = tinfoilEvents
            configure?.let { openAI(it) }
        }.also(gateway::track)
    }

    private val Client.gatewayHttp: GatewayHttpClient get() = httpClient as GatewayHttpClient

    private fun params(prompt: String = "hello", model: String = "a-model"): ChatCompletionCreateParams =
        ChatCompletionCreateParams.builder().model(model).addUserMessage(prompt).build()

    private fun chunk(text: String): String =
        """data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"a-model","choices":[{"index":0,""" +
            """"delta":{"content":"$text"},"finish_reason":null}]}""" + "\n\n"

    private fun texts(chunks: List<ChatCompletionChunk>): List<String> =
        chunks.flatMap { it.choices() }.mapNotNull { it.delta().content().orElse(null) }

    @Test
    fun aGatewayThatIsMountedUnderAPathIsReachedUnderItWithOrWithoutATrailingSlash() = test {
        for (url in listOf("tinfoil", "tinfoil/")) {
            TestGateway(mount = "/tinfoil/").use { mounted ->
                mounted.serve("a-model" to ("tinfoilsh/a-model" to listOf("a.example")))
                mounted.answer = { it.reply(completionJson("mounted")) }
                val http = mounted.connections().gateway {
                    modelPins = mapOf("a-model" to ModelPin("tinfoilsh/a-model"))
                    this.url = "https://${mounted.host}/$url"
                }.also(mounted::track)
                val client = Client.create(http, KEY).also(mounted::track)

                assertEquals("https://${mounted.host}/tinfoil/", http.baseUrl.toString())
                assertEquals("https://${mounted.host}/tinfoil/v1/", client.baseUrl.toString())
                client.openAI.chat().completions().create(params())

                assertEquals(
                    listOf(
                        "https://${mounted.host}/tinfoil/replica-attestation",
                        "https://${mounted.host}/tinfoil/v1/chat/completions",
                    ),
                    mounted.requestUrls.map { it.substringBefore('?') },
                    url,
                )
                assertTrue(mounted.received.single().sealed)
            }
        }
    }

    @Test
    fun aChatCompletionIsSealedToAVerifiedReplicaOfItsModel() = test {
        gateway.serve("a-model" to ("tinfoilsh/a-model" to listOf("a.example")))
        gateway.answer = { it.reply(completionJson("sealed answer")) }
        val client = client(tinfoilEvents = setOf(TinfoilEvent.WEB_SEARCH))
        // Longer than what one token of the cache hints covers of it.
        val prompt = "a-prompt-that-must-not-be-seen-on-the-wire".repeat(100)

        val answer = client.openAI.chat().completions().create(params(prompt))

        assertEquals("sealed answer", answer.choices().single().message().content().get())
        assertEquals(listOf("a.example" to "tinfoilsh/a-model"), gateway.verifiedRepos)
        val received = gateway.received.single()
        assertTrue(received.sealed)
        // The API path joins under the gateway's URL, its origin here.
        assertEquals("/v1/chat/completions", received.request.path)
        assertEquals("a-model", received.request.getHeader("X-Tinfoil-Model"))
        assertEquals("a.example", received.request.getHeader("X-Tinfoil-Seal"))
        assertEquals("Bearer $KEY", received.request.getHeader("Authorization"))
        assertEquals("web_search", received.request.getHeader("X-Tinfoil-Events"))
        assertFalse(received.wire.containsText(prompt), "the prompt was sent in the clear")
        val text = received.text!!
        assertTrue(text.contains(prompt) && text.endsWith(""",${sentCacheMembers("test-secret")}}"""), text)
        // The partition, the first user message within its budget, and the whole of it.
        val hints = received.request.getHeader("X-Tinfoil-Cache-Hints")!!
        assertTrue(Regex("v=1; p=[0-9a-f]{32}; u=[0-9a-f]{32}; c=[0-9a-f]{32}; n=[0-9]+").matches(hints), hints)
        assertEquals("Client(baseUrl=${gateway.baseUrl}v1/)", client.toString())
    }

    @Test
    fun anAsyncCompletionAndAStreamedOneAreOpenedAsTheyArrive() = test {
        gateway.serve("a-model" to ("tinfoilsh/a-model" to listOf("a.example", "b.example")))
        val client = client()
        // One conversation, which its cache hints keep on one replica.
        val conversation = params("a long prompt ".repeat(400))
        gateway.answer = { it.reply(completionJson("async")) }
        assertEquals("async", client.openAIAsync.chat().completions().create(conversation).await().choices().single().message().content().get())

        val events = chunk("one") + chunk("two") + chunk("three") + "data: [DONE]\n\n"
        gateway.answer = { it.reply(events, pieces = 7).setHeader("Content-Type", "text/event-stream") }
        val chunks = client.openAIAsync.chat().completions().createStreaming(conversation).asFlow().toList()
        assertEquals(listOf("one", "two", "three"), texts(chunks))
        client.openAI.chat().completions().createStreaming(conversation).use { stream ->
            assertEquals(listOf("one", "two", "three"), texts(stream.stream().toList()))
        }
        assertEquals(3, gateway.received.count { it.sealed })
        // One conversation, one replica.
        assertEquals(1, gateway.received.map { it.request.getHeader("X-Tinfoil-Seal") }.toSet().size)
    }

    @Test
    fun anUploadIsRoutedByItsModelFieldAndSealed() = test {
        gateway.serve("whisper" to ("tinfoilsh/whisper" to listOf("a.example")))
        gateway.answer = { it.reply("""{"text":"transcribed"}""") }
        val client = client(modelPins = mapOf("whisper" to ModelPin("tinfoilsh/whisper")))
        val audio = "audio-bytes-that-must-not-be-seen-on-the-wire"
        val params = TranscriptionCreateParams.builder().model("whisper").file(audio.toByteArray()).build()

        val answer = client.openAI.audio().transcriptions().create(params)

        assertEquals("transcribed", answer.asTranscription().text())
        val received = gateway.received.single()
        assertEquals("whisper", received.request.getHeader("X-Tinfoil-Model"))
        assertTrue(received.sealed)
        assertFalse(received.wire.containsText(audio))
        assertTrue(received.text!!.contains(audio))
    }

    @Test
    fun aRequestsOwnCacheSecretScopesItAndIsNotSent() = test {
        gateway.serve("a-model" to ("tinfoilsh/a-model" to listOf("a.example")))
        gateway.answer = { it.reply(completionJson("ok")) }
        val client = client(userCacheSecret = "the-clients-secret-0123456789")
        val own = "the-end-users-own-secret-0123456789"
        val scoped = params().toBuilder().putAdditionalBodyProperty("user_cache_secret", JsonValue.from(own)).build()

        client.openAI.chat().completions().create(scoped)
        client.openAI.chat().completions().create(params())

        val secrets = gateway.received.map { Regex("\"user_cache_secret\":\"([A-Za-z0-9_-]{43})\"").find(it.text!!)!!.groupValues[1] }
        assertEquals(listOf(sentCacheSecret(own), sentCacheSecret("the-clients-secret-0123456789")), secrets)
        for (received in gateway.received) {
            val everything = received.wire + received.plaintext!! + received.request.headers.toString().toByteArray()
            assertFalse(everything.containsText(own))
            assertFalse(everything.containsText("the-clients-secret-0123456789"))
        }
    }

    @Test
    fun failuresOfTheGatewayClientReachTheCallerWithTheirCategoryAndAreNotSentAgain() = test {
        gateway.serve(
            "a-model" to ("tinfoilsh/a-model" to listOf("a.example", "b.example", "c.example", "d.example")),
            "pinned" to ("tinfoilsh/other" to listOf("a.example")),
            "unknown" to ("acme/unknown" to listOf("a.example")),
        )
        val client = client(
            modelPins = mapOf("a-model" to ModelPin("tinfoilsh/a-model"), "pinned" to ModelPin("tinfoilsh/pinned")),
        )

        val unknown = assertFailsWith<OpenAIException> { client.openAI.chat().completions().create(params(model = "unknown")) }
        assertIs<ConfigurationException>(unknown.tinfoilException)
        val moved = assertFailsWith<OpenAIException> { client.openAI.chat().completions().create(params(model = "pinned")) }
        assertIs<AttestationException>(moved.tinfoilException)
        assertEquals(0, gateway.received.size)
        assertEquals(0, gateway.verifications)

        gateway.refuseEveryReplica()
        val untrusted = assertFailsWith<OpenAIException> { client.openAI.chat().completions().create(params()) }
        assertIs<AttestationException>(untrusted.tinfoilException)
        // One request asks the gateway for three replicas, and no more.
        assertEquals(3, gateway.selections.count { it.model == "a-model" }, "the OpenAI SDK sent the request again")
    }

    @Test
    fun theGatewaysRefusalToSelectAReplicaIsAnApiErrorAndNotAFailureOfThisSdk() = test {
        // The gateway does not serve the model, and says so by itself.
        gateway.selection = {
            MockResponse().setResponseCode(404).setHeader("Content-Type", "application/json")
                .setBody("""{"error":{"message":"model not found","type":"invalid_request_error","code":"model_not_found"}}""")
        }
        val client = client()

        val error = assertFailsWith<NotFoundException> { client.openAI.chat().completions().create(params()) }

        assertEquals(404, error.statusCode())
        assertNull(error.tinfoilException)
        assertEquals(1, gateway.selections.size, "the OpenAI SDK sent the request again")
        assertEquals(0, gateway.verifications)
        assertEquals(0, gateway.received.size)
    }

    @Test
    fun theModelListIsTheGatewaysOwnAnswer() = test {
        gateway.answer = {
            MockResponse().setHeader("Content-Type", "application/json")
                .setBody("""{"object":"list","data":[{"id":"a-model","object":"model","created":1,"owned_by":"tinfoil"}]}""")
        }
        val client = client()

        assertEquals(listOf("a-model"), client.openAI.models().list().data().map { it.id() })

        // The request names no model, so it goes to the gateway as it is:
        // nothing is sealed, and no replica is selected or verified.
        val sent = gateway.received.single().request
        assertEquals("/v1/models", sent.path)
        assertEquals("Bearer $KEY", sent.getHeader("Authorization"))
        assertEquals(null, sent.getHeader("X-Tinfoil-Seal"))
        assertEquals(1, gateway.server.requestCount)
        assertEquals(0, gateway.verifications)
    }

    @Test
    fun optionsAreCheckedAndAClientIsCreatedWithoutAnyIo() = test {
        assertFailsWith<ConfigurationException> { client(modelPins = mapOf("a-model" to ModelPin("acme/a-model"))) }
        assertFailsWith<ConfigurationException> { client(baseUrl = "http://${gateway.host}/v1/") }
        assertFailsWith<ConfigurationException> { client(baseUrl = "") }
        client()
        assertEquals(0, gateway.server.requestCount)
    }

    @Test
    fun anEmptyApiKeyIsRefusedWithoutAnyIo() = test {
        gateway.serve("a-model" to ("tinfoilsh/a-model" to listOf("a.example")))
        val http = gateway.connections().gateway {
            modelPins = mapOf("a-model" to ModelPin("tinfoilsh/a-model"))
            url = gateway.baseUrl
        }.also(gateway::track)
        val requests = gateway.server.requestCount
        assertFailsWith<ConfigurationException> { Client.create(http, "") }
        assertEquals(requests, gateway.server.requestCount)
    }

    @Test
    fun aClosedClientRefusesRequestsAndLeavesTheHttpClientOpen() = test {
        gateway.serve("a-model" to ("tinfoilsh/a-model" to listOf("a.example")))
        val client = client()
        client.close()
        client.close()
        val error = assertFailsWith<OpenAIException> { client.openAI.chat().completions().create(params()) }
        assertIs<ConfigurationException>(error.tinfoilException)
        assertNotNull(client.gatewayHttp.ensureVerified("a-model").verifiedFacts)
    }

    private companion object {
        const val KEY = "an-api-key-0123456789abcdef"

        fun completionJson(text: String): String =
            """{"id":"c1","object":"chat.completion","created":1,"model":"a-model","choices":[{"index":0,""" +
                """"finish_reason":"stop","logprobs":null,"message":{"role":"assistant","content":"$text","refusal":null}}]}"""
    }
}
