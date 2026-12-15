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
import java.security.MessageDigest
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

/** Asking a gateway to select a replica: what it is asked, how its answer is read, and which replicas are kept for a caller. */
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
        caller: Caller = Caller("m", "Bearer key"),
        prefix: String = "prefix",
        exclude: List<String> = emptyList(),
        mount: String = "/",
        nonce: ByteArray = this.nonce,
    ): SelectedReplica = runBlocking { ReplicaSelection.fetch(fetcher, gateway(mount), caller, prefix, nonce, exclude) }

    @Test
    fun theGatewayIsAskedUnderItsUrlWithWhatItRoutesARequestBy() {
        server.enqueue(answer().setHeader("X-Tinfoil-Project", "tinfoil-inference/m"))

        val selected = select(exclude = listOf("a", "b.example:8443"), mount = "/mount/")

        val asked = server.takeRequest()
        assertEquals("GET", asked.method)
        assertEquals("/mount/replica-attestation?nonce=$hex&exclude=a,b.example%3A8443", asked.path)
        assertEquals("m", asked.getHeader("X-Tinfoil-Model"))
        assertEquals("Bearer key", asked.getHeader("Authorization"))
        assertEquals("prefix", asked.getHeader("X-Tinfoil-Cache-Prefix"))
        assertEquals(SdkIdentity.NAME, asked.getHeader("Tinfoil-SDK"))
        assertEquals(SdkIdentity.VERSION, asked.getHeader("Tinfoil-SDK-Version"))
        assertEquals(LABEL, selected.label)
        assertEquals(CatalogEntry("", listOf(LABEL), "tinfoil-inference/m"), selected.entry)
        assertEquals("document", selected.document.decodeToString())

        // No credential is made up for a caller without one, and no prefix.
        server.enqueue(answer())
        select(Caller("m", ""), prefix = "")
        val bare = server.takeRequest()
        assertEquals("/replica-attestation?nonce=$hex", bare.path)
        assertNull(bare.getHeader("Authorization"))
        assertNull(bare.getHeader("X-Tinfoil-Cache-Prefix"))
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

    private fun replica(number: Int) = ReplicaKey("r$number.example", "tinfoilsh/m", "m")

    @Test
    fun aCallerIsKeptUnderADigestOfItsModelAndItsCredential() {
        val caller = Caller("m", "Bearer a-secret-key")
        // The SHA-256 of the model, behind its length, and the header.
        val digested = byteArrayOf(0, 0, 0, 1) + "m".toByteArray() + "Bearer a-secret-key".toByteArray()
        assertEquals(MessageDigest.getInstance("SHA-256").digest(digested).joinToString("") { "%02x".format(it) }, caller.key)
        assertEquals(caller.key, Caller("m", "Bearer a-secret-key").key)
        val others = listOf(
            Caller("m", "Bearer another-key"),
            Caller("n", "Bearer a-secret-key"),
            Caller("m", ""),
            Caller("", "mBearer a-secret-key"),
            Caller("mBearer", " a-secret-key"),
        )
        assertEquals(others.size + 1, (others.map { it.key } + caller.key).toSet().size, "each caller has a key of its own")
        assertFalse(caller.toString().contains("a-secret-key"))
    }

    @Test
    fun noCredentialIsKeptWithACallersReplicas() {
        val replicas = CallerReplicas()
        val caller = Caller("m", "Bearer a-secret-key")
        replicas.learn(caller, replica(0))
        // Another request of the caller finds them, under the same key.
        assertEquals(listOf(replica(0)), replicas.of(Caller("m", "Bearer a-secret-key")))

        // What the table holds is the callers' keys, and nothing of a header.
        val known = CallerReplicas::class.java.getDeclaredField("known").apply { isAccessible = true }.get(replicas) as Map<*, *>
        assertEquals(setOf<Any?>(caller.key), known.keys)
        assertFalse(known.toString().contains("a-secret-key"))
    }

    @Test
    fun aCallersReplicasAreKeptInTheOrderInWhichTheyWereLearntUpToALimit() {
        val replicas = CallerReplicas()
        val caller = Caller("m", "")
        assertEquals(emptyList(), replicas.of(caller))
        for (number in 0..CallerReplicas.MAX_REPLICAS) {
            replicas.learn(caller, replica(number))
        }
        // One that is known already changes nothing.
        replicas.learn(caller, replica(1))
        assertEquals((1..CallerReplicas.MAX_REPLICAS).map(::replica), replicas.of(caller), "a full list gives up its oldest replica")
        assertEquals(emptyList(), replicas.of(Caller("m", "Bearer key")), "each credential has replicas of its own")

        replicas.forget(caller, replica(1))
        replicas.forget(caller, replica(0))
        assertEquals((2..CallerReplicas.MAX_REPLICAS).map(::replica), replicas.of(caller))
    }

    @Test
    fun aReplicaThatIsGivenUpIsForgottenForEveryCaller() {
        val replicas = CallerReplicas()
        val first = Caller("m", "Bearer one")
        val second = Caller("m", "Bearer two")
        val third = Caller("n", "Bearer one")
        replicas.learn(first, replica(0))
        replicas.learn(first, replica(1))
        replicas.learn(second, replica(1))
        replicas.learn(second, replica(2))
        replicas.learn(third, replica(1))

        replicas.forget(replica(1))

        assertEquals(listOf(replica(0)), replicas.of(first))
        assertEquals(listOf(replica(2)), replicas.of(second))
        assertEquals(emptyList(), replicas.of(third))
        // The caller that is left without a replica takes no place: with
        // as many others as fill the table, the first is still kept.
        (3..CallerReplicas.MAX_CALLERS).forEach { replicas.learn(Caller("m", "Bearer key-$it"), replica(0)) }
        assertEquals(listOf(replica(0)), replicas.of(first))
    }

    @Test
    fun noMoreCallersAreKeptThanTheLimitAndANewOneTakesThePlaceOfTheOneKeptLongest() {
        val replicas = CallerReplicas()
        val first = Caller("m", "")
        replicas.learn(first, replica(0))
        // A caller without a replica left takes no place.
        val gone = Caller("gone", "")
        replicas.learn(gone, replica(0))
        replicas.forget(gone, replica(0))
        val others = (1 until CallerReplicas.MAX_CALLERS).map { Caller("m", "Bearer key-$it") }
        others.forEach { replicas.learn(it, replica(0)) }
        assertEquals(listOf(replica(0)), replicas.of(first))

        replicas.learn(Caller("m", "Bearer one-more"), replica(0))

        assertEquals(emptyList(), replicas.of(first), "the caller that was kept longest is given up")
        assertTrue(others.all { replicas.of(it) == listOf(replica(0)) }, "and no other")
        assertEquals(listOf(replica(0)), replicas.of(Caller("m", "Bearer one-more")))
    }

    private companion object {
        /** A label says nothing of where a replica runs. */
        const val LABEL = "0123456789abcdef0123456789abcdef"
    }
}
