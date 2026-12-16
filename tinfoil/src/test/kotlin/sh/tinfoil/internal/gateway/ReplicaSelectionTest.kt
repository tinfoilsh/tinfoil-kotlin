@file:OptIn(ExperimentalTinfoilApi::class)

package sh.tinfoil.internal.gateway

import kotlinx.coroutines.runBlocking
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.RecordedRequest
import sh.tinfoil.CatalogEntry
import sh.tinfoil.ConfigurationException
import sh.tinfoil.ExperimentalTinfoilApi
import sh.tinfoil.NetworkException
import sh.tinfoil.internal.RouterDiscovery
import sh.tinfoil.internal.SdkIdentity
import sh.tinfoil.internal.transport.HttpSettings
import sh.tinfoil.testing.TestAuthority
import sh.tinfoil.testing.httpsServer
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Asking a gateway to select a replica: what it is asked, how its answer is read, and what a request is remembered by. */
class ReplicaSelectionTest {
    private val authority = TestAuthority()
    private val server = httpsServer(authority.issue())
    private val fetcher = ReplicaSelection.fetcher(HttpSettings(authority.trust))
    private val nonce = ByteArray(32) { it.toByte() }
    private val hex = nonce.joinToString("") { "%02x".format(it) }

    @AfterTest
    fun shutDown() {
        fetcher.close()
        server.shutdown()
    }

    private fun gateway(mount: String = "/"): HttpUrl = "https://localhost:${server.port}$mount".toHttpUrl()

    private fun answer(label: String = LABEL): MockResponse = MockResponse().setBody("document").setHeader("X-Tinfoil-Seal", label)

    private fun select(
        caller: Caller = Caller("m", "Bearer key", HINTS),
        exclude: List<String> = emptyList(),
        mount: String = "/",
        nonce: ByteArray = this.nonce,
    ): SelectedReplica = runBlocking { ReplicaSelection.fetch(fetcher, gateway(mount), caller, nonce, exclude) }

    @Test
    fun theGatewayIsAskedUnderItsUrlWithWhatItRoutesARequestBy() {
        server.enqueue(answer().setHeader("X-Tinfoil-Project", "tinfoil-inference/m"))

        val selected = select(exclude = listOf("a", "b.example:8443"), mount = "/mount/")

        val asked = server.takeRequest()
        assertEquals("GET", asked.method)
        assertEquals("/mount/replica-attestation?nonce=$hex&exclude=a,b.example%3A8443", asked.path)
        assertEquals("m", asked.getHeader("X-Tinfoil-Model"))
        assertEquals("Bearer key", asked.getHeader("Authorization"))
        assertEquals(HINTS, asked.getHeader("X-Tinfoil-Cache-Hints"))
        assertEquals(SdkIdentity.NAME, asked.getHeader("Tinfoil-SDK"))
        assertEquals(SdkIdentity.VERSION, asked.getHeader("Tinfoil-SDK-Version"))
        assertEquals(LABEL, selected.label)
        assertEquals(CatalogEntry("", listOf(LABEL), "tinfoil-inference/m"), selected.entry)
        assertEquals("document", selected.document.decodeToString())

        // No credential is made up for a request without one, and no hints.
        server.enqueue(answer())
        select(Caller("m"))
        val bare = server.takeRequest()
        assertEquals("/replica-attestation?nonce=$hex", bare.path)
        assertNull(bare.getHeader("Authorization"))
        assertNull(bare.getHeader("X-Tinfoil-Cache-Hints"))
    }

    @Test
    fun tinfoilsGatewayIsAskedAtItsOrigin() {
        assertEquals(
            "https://inference-gateway.tinfoil.sh/replica-attestation?nonce=$hex",
            RouterDiscovery.url(GatewayRouter.DEFAULT_URL.toHttpUrl(), nonce, emptyList(), ReplicaSelection.PATH).toString(),
        )
    }

    @Test
    fun whatTheAnswerSaysToVerifyTheReplicaAgainstIsReadAsItIsGiven() {
        server.enqueue(answer().setHeader("X-Tinfoil-Repo", "tinfoilsh/m").setHeader("X-Tinfoil-Project", "tinfoil-inference/m"))
        assertEquals(CatalogEntry("tinfoilsh/m", listOf(LABEL), "tinfoil-inference/m"), select().entry)
        // Either may be absent, and what is not a reference of Tinfoil's is for the policy to refuse.
        server.enqueue(answer())
        assertEquals(CatalogEntry("", listOf(LABEL)), select().entry)
        server.enqueue(answer("replica.example:8443").setHeader("X-Tinfoil-Project", "acme/m@v1"))
        assertEquals(CatalogEntry("", listOf("replica.example:8443"), "acme/m@v1"), select().entry)
    }

    @Test
    fun anAnswerThatDoesNotNameOneReplicaIsANetworkError() {
        val unusable = mapOf(
            "no label" to MockResponse().setBody("document"),
            "two labels" to answer().addHeader("X-Tinfoil-Seal", "another"),
            "an empty label" to MockResponse().setBody("document").addHeader("X-Tinfoil-Seal", ""),
            "a label with a path" to answer("a/b"),
            "a label with user information" to answer("user@replica.example"),
            "a label that is a URL" to answer("https://replica.example"),
            "a redirect" to MockResponse().setResponseCode(302).setHeader("Location", "/elsewhere"),
        )
        for ((what, response) in unusable) {
            server.enqueue(response)
            val error = assertFailsWith<NetworkException>(what) { select() }
            assertFalse(error.message!!.contains("Bearer key"), what)
        }
        assertEquals(unusable.size, server.requestCount, "a redirect is not followed")
    }

    @Test
    fun aRedirectOfTheRequestIsANetworkErrorAndNothingIsSentToItsTarget() {
        httpsServer(authority.issue()).use { elsewhere ->
            // Whatever is asked of the other origin, or of the gateway at
            // another path, would be answered with a replica.
            elsewhere.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse = answer()
            }
            val redirect = AtomicReference(MockResponse())
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse =
                    if (request.requestUrl!!.encodedPath == "/replica-attestation") redirect.get() else answer()
            }
            val targets = listOf(
                "https://localhost:${elsewhere.port}/replica-attestation?nonce=$hex",
                "https://localhost:${elsewhere.port}/",
                "/elsewhere",
                gateway("/elsewhere").toString(),
                "/replica-attestation?nonce=$hex&again",
            )
            for (status in listOf(301, 302, 303, 307, 308)) {
                for (target in targets) {
                    redirect.set(MockResponse().setResponseCode(status).setHeader("Location", target))
                    val before = server.requestCount
                    assertFailsWith<NetworkException>("$status to $target") { select() }
                    assertEquals(1, server.requestCount - before, "$status to $target")
                }
            }
            assertEquals(0, elsewhere.requestCount)

            // A redirect that names no target is no answer either.
            for (status in listOf(300, 302, 304)) {
                redirect.set(MockResponse().setResponseCode(status))
                assertFailsWith<NetworkException>("$status") { select() }
            }
        }
    }

    @Test
    fun aRefusalIsKeptAsTheGatewayAnsweredItAndAsTheErrorThatItAmountsTo() {
        val request = Request.Builder().url(gateway()).build()

        // The gateway does not serve the model.
        server.enqueue(MockResponse().setResponseCode(404).setHeader("Content-Type", "text/plain; charset=utf-8").setBody("unknown model"))
        val unserved = assertFailsWith<RefusedSelection> { select(Caller("a \"model\"", "Bearer key")) }
        assertEquals("model \"a \\\"model\\\"\" is not served by the gateway", assertIs<ConfigurationException>(unserved.error).detail)
        unserved.responseTo(request).use { response ->
            assertSame(request, response.request)
            assertEquals(404, response.code)
            assertEquals("text/plain; charset=utf-8", response.header("Content-Type"))
            assertEquals("text/plain; charset=utf-8", response.body!!.contentType().toString())
            assertEquals("unknown model", response.body!!.string())
        }

        // Any other client or server error status, with or without a body.
        for (status in listOf(400, 401, 429, 500, 503, 599)) {
            server.enqueue(MockResponse().setResponseCode(status).setHeader("Retry-After", "7"))
            val refused = assertFailsWith<RefusedSelection>("$status") { select() }
            val error = assertIs<NetworkException>(refused.error)
            assertEquals(status, error.status)
            assertFalse(error.message!!.contains("Bearer key"), "$status")
            refused.responseTo(request).use { response ->
                assertEquals(status, response.code)
                assertEquals("7", response.header("Retry-After"))
                assertNull(response.body!!.contentType())
                assertEquals("", response.body!!.string())
            }
        }
        val asked = server.requestCount

        // What cannot be asked is refused before anything is sent.
        assertFailsWith<ConfigurationException> { select(Caller("modèle", "")) }
        assertFailsWith<ConfigurationException> { select(nonce = ByteArray(16)) }
        assertEquals(asked, server.requestCount)
    }

    @Test
    fun aRequestIsRememberedByItsModelAndItsHintsWithoutTheSizeOfItsBody() {
        val caller = Caller("m", "Bearer a-secret-key", "v=1; p=aa; u=bb; c=cc; n=120")
        assertEquals(MemoryKey("m", "v=1; p=aa; u=bb; c=cc"), caller.key)
        // A later turn of the conversation, under any credential, has the same key.
        assertEquals(caller.key, Caller("m", "Bearer another-key", "v=1; p=aa; u=bb; c=cc; n=4096").key)
        assertEquals(caller.key, Caller("m", "", "v=1; p=aa; u=bb; c=cc; n=7").key)
        val others = listOf(
            Caller("n", "Bearer a-secret-key", "v=1; p=aa; u=bb; c=cc; n=120"),
            Caller("m", "Bearer a-secret-key", "v=1; p=aa; u=bb; c=dd; n=120"),
            Caller("m", "Bearer a-secret-key", "v=1; p=ab; u=bb; c=cc; n=120"),
            Caller("m", "Bearer a-secret-key"),
        )
        assertEquals(others.size + 1, (others.map { it.key } + caller.key).toSet().size, "each has a key of its own")
        // A request without hints is remembered by its model alone, and
        // hints are cut before their last member alone.
        assertEquals(MemoryKey("m", ""), Caller("m", "Bearer a-secret-key").key)
        assertEquals(MemoryKey("m", "v=1; n=1; p=aa"), Caller("m", "", "v=1; n=1; p=aa; n=2").key)
        assertEquals(MemoryKey("m", "the-callers-own"), Caller("m", "", "the-callers-own").key)
        assertFalse((caller.toString() + caller.key).contains("a-secret-key"))
    }

    private companion object {
        /** A label says nothing of where a replica runs. */
        const val LABEL = "0123456789abcdef0123456789abcdef"

        /** Cache hints as a request carries them. */
        const val HINTS = "v=1; p=00112233445566778899aabbccddeeff; n=42"
    }
}
