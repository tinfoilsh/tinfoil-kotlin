@file:OptIn(ExperimentalTinfoilApi::class)

package sh.tinfoil

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.runner.RunWith
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Reads the catalog of Tinfoil's production gateway, verifies a replica of
 * one of its models through the gateway with the native verifier library,
 * and sends requests that are sealed to that replica. Each client is given
 * the catalog that was read, and chooses its replicas among those that it
 * lists.
 *
 * These tests reach the network, so they run only when the instrumentation
 * argument `tinfoilIntegration` is `true`. Those that complete a chat need an
 * API key, in the instrumentation argument `tinfoilApiKey`, and are skipped
 * without one. The others send no key, or one that is none, and record what
 * the gateway and the replica answer.
 */
@RunWith(AndroidJUnit4::class)
class GatewayLiveTest {
    private val gateway = java.net.URI(GatewayHttpClient.DEFAULT_URL).host

    @Before
    fun requireOptIn() {
        val enabled = InstrumentationRegistry.getArguments().getString("tinfoilIntegration")
        assumeTrue("live tests run only with the instrumentation argument tinfoilIntegration=true", enabled == "true")
    }

    /** The API key that the test run was given. It is never logged. */
    private fun apiKey(): String {
        val key = InstrumentationRegistry.getArguments().getString("tinfoilApiKey").orEmpty()
        assumeTrue("this test needs an API key in the instrumentation argument tinfoilApiKey", key.isNotEmpty())
        return key
    }

    private fun live(block: suspend () -> Unit) = runBlocking { withTimeout(240.seconds) { block() } }

    // The cache key gives the request a cache prefix, which a prompt this short does not have by itself.
    private fun chat(client: GatewayHttpClient, model: String): Request = Request.Builder()
        .url(client.baseUrl.resolve("v1/chat/completions")!!)
        .post(
            """{"model":"$model","prompt_cache_key":"live-test","messages":[{"role":"user","content":"hello"}],"max_tokens":8}"""
                .toRequestBody("application/json".toMediaType()),
        )
        .build()

    @Test
    fun theGatewaysCatalogListsModelsWithReplicas() = live {
        val catalog = GatewayHttpClient.fetchCatalog(gateway)
        Log.i(TAG, "catalog: ${catalog.entries.map { (model, entry) -> "$model=${entry.repo} x${entry.hosts.size}" }}")
        assertTrue(catalog.entries.isNotEmpty(), "the catalog lists no model that can be routed to")
        for ((model, entry) in catalog.entries) {
            assertTrue(
                Regex("tinfoilsh/[A-Za-z0-9_.-]+").matches(entry.repo) || Regex("tinfoil-inference/[A-Za-z0-9_.-]+").matches(entry.project),
                "$model: ${entry.repo} ${entry.project}",
            )
            assertTrue(entry.hosts.isNotEmpty(), model)
        }
        assertFailsWith<ConfigurationException> { GatewayHttpClient.fetchCatalog("https://$gateway/") }
    }

    // A model that the catalog serves from a repository alone takes a deprecated repository pin.
    @Suppress("DEPRECATION")
    @Test
    fun aReplicaIsVerifiedThroughTheGatewayAndAnswersASealedRequest() = live {
        val results = java.util.concurrent.CopyOnWriteArrayList<VerificationAttempt>()
        val catalog = GatewayHttpClient.fetchCatalog(gateway)
        val model = catalog.entries.keys.first()
        GatewayHttpClient.create {
            this.catalog = { catalog }
            // A model that the catalog names a project for is served without a pin.
            if (catalog[model]!!.project.isEmpty()) {
                modelPins = mapOf(model to ModelPin(catalog[model]!!.repo))
            }
            onVerificationAttempt = { _, attempt -> results += attempt }
        }.use { client ->
            assertEquals(GatewayHttpClient.DEFAULT_URL, client.baseUrl.toString())
            assertEquals(emptyList(), client.replicas(), "creating a client verifies nothing")

            val report = client.ensureVerified(model)
            val verification = assertNotNull(report.verifiedFacts)

            Log.i(
                TAG,
                "verified a replica of $model: repo ${verification.configRepo}, code ${verification.codeDigest}, " +
                    "fresh until ${verification.freshnessExpiresAt}",
            )
            assertAttestedHpkeKey(verification)
            val replica = client.replicas().single()
            assertEquals(report, replica.lastAttempt.report)
            assertEquals(catalog[model]!!.run { project.ifEmpty { repo } }, replica.reference)
            assertTrue(replica.host in catalog[model]!!.hosts, replica.host)
            assertEquals(model, replica.pinnedModel)
            assertEquals(report, client.ensureVerified(model), "a valid verification is reused")

            // A sealed chat request without an API key.
            client.executeRecoverable(chat(client, model)).use { recoverable ->
                val response = recoverable.response
                val body = response.body!!.string()
                Log.i(
                    TAG,
                    "a sealed chat request for $model without an API key was answered with ${response.code}, " +
                        "nonce ${if (response.header(NONCE) == null) "absent" else "present"}, " +
                        "token ${if (recoverable.recoveryToken == null) "absent" else "present"}, " +
                        "sealed to ${response.request.header("X-Tinfoil-Seal")}, body: ${body.take(200)}",
                )
                assertNotNull(response.request.header("Ehbp-Encapsulated-Key"), "the request was not sealed")
                assertEquals(model, response.request.header("X-Tinfoil-Model"))
                assertNotNull(response.request.header("X-Tinfoil-Cache-Prefix"))
                assertTrue(response.code in 400..499, "HTTP ${response.code}: ${body.take(200)}")
            }
            assertTrue(model in client.replicas().flatMap { it.models })

            // A request that names no model, and a model that is not served.
            assertFailsWith<ConfigurationException> {
                client.execute(Request.Builder().url(client.baseUrl.resolve("v1/files")!!).build())
            }
            assertFailsWith<ConfigurationException> { client.ensureVerified("no-such-model") }
        }
        assertTrue(results.isNotEmpty() && results.all { it.report != null }, "$results")
    }

    @Test
    fun aModelThatIsPinnedToItsProjectIsVerifiedAgainstThePin() = live {
        val catalog = GatewayHttpClient.fetchCatalog(gateway)
        val pinnable = catalog.entries.filterValues { it.project.isNotEmpty() }
        assumeTrue("the catalog serves no model from a project", pinnable.isNotEmpty())
        val (model, entry) = pinnable.entries.first()
        GatewayHttpClient.create {
            this.catalog = { catalog }
            modelPins = mapOf(model to ModelPin(project = entry.project))
        }.use { client ->
            assertNotNull(client.ensureVerified(model).verifiedFacts)
            val replica = client.replicas().single()
            assertEquals(entry.project, replica.reference)
            assertEquals(model, replica.pinnedModel)
        }
        // A pin to another project than the one that serves the model: no replica is tried.
        GatewayHttpClient.create {
            this.catalog = { catalog }
            modelPins = mapOf(model to ModelPin(project = "${entry.project}-other"))
        }.use { client ->
            val error = assertFailsWith<AttestationException> { client.ensureVerified(model) }
            Log.i(TAG, "a pin to another project: ${error.detail}")
            assertEquals(emptyList(), client.replicas())
        }
        // A pin to a revision that the replicas do not run.
        GatewayHttpClient.create {
            this.catalog = { catalog }
            modelPins = mapOf(model to ModelPin(project = "${entry.project}@v0.0.0-no-such-revision"))
        }.use { client ->
            val error = assertFailsWith<TinfoilException> { client.ensureVerified(model) }
            Log.i(TAG, "a pin to a revision that is not running: ${error.message}")
            assertTrue(error is AttestationException, "$error")
            assertTrue(client.replicas().all { it.lastAttempt.error != null }, "every replica that was tried failed")
        }
    }

    @Suppress("DEPRECATION")
    @Test
    fun aModelThatIsPinnedToARepositoryIsVerifiedAgainstThePinAndNoOtherModelIsServed() = live {
        val catalog = GatewayHttpClient.fetchCatalog(gateway)
        // Only a model that the catalog serves from a repository alone takes a repository pin.
        val pinnable = catalog.entries.filterValues { it.project.isEmpty() }
        assumeTrue("the catalog serves no model from a repository alone", pinnable.isNotEmpty())
        val (model, entry) = pinnable.entries.first()
        val other = pinnable.keys.firstOrNull { it != model }
        GatewayHttpClient.create {
            this.catalog = { catalog }
            modelPins = mapOf(model to ModelPin(entry.repo))
        }.use { client ->
            val verification = client.ensureVerified(model).verifiedFacts
            assertEquals(entry.repo, verification?.configRepo ?: entry.repo)
            assertEquals(model, client.replicas().single().pinnedModel)
            if (other != null) {
                assertFailsWith<ConfigurationException> { client.ensureVerified(other) }
            }
        }
        // A pin to another repository than the one that serves the model.
        GatewayHttpClient.create {
            this.catalog = { catalog }
            modelPins = mapOf(model to ModelPin("${entry.repo}-other"))
        }.use { client ->
            val error = assertFailsWith<AttestationException> { client.ensureVerified(model) }
            Log.i(TAG, "a pin to another repository: ${error.detail}")
            assertTrue(client.replicas().all { it.lastAttempt.error != null }, "every replica that was tried failed")
        }
        // A pin to a release that the replicas do not run.
        GatewayHttpClient.create {
            this.catalog = { catalog }
            modelPins = mapOf(model to ModelPin("${entry.repo}@v0.0.0-no-such-release"))
        }.use { client ->
            val error = assertFailsWith<TinfoilException> { client.ensureVerified(model) }
            Log.i(TAG, "a pin to a release that is not running: ${error.message}")
            assertTrue(error is AttestationException, "$error")
            assertTrue(client.replicas().all { it.lastAttempt.error != null }, "every replica that was tried failed")
        }
    }

    @Test
    fun aPinThatIsNotAReferenceIsRefusedByTheVerifier() = live {
        for (project in listOf("tinfoil-inference/bad@@", "tinfoil-inference/a@sha256:zz")) {
            val error = assertFailsWith<ConfigurationException>(project) {
                GatewayHttpClient.create { modelPins = mapOf("m" to ModelPin(project = project)) }
            }
            Log.i(TAG, "pin $project: ${error.detail}")
        }
        for (repo in listOf("tinfoilsh/bad@@", "tinfoilsh/a b", "tinfoilsh/a@sha256:zz", "tinfoilsh/")) {
            val error = assertFailsWith<ConfigurationException>(repo) {
                @Suppress("DEPRECATION")
                GatewayHttpClient.create { modelPins = mapOf("m" to ModelPin(repo)) }
            }
            Log.i(TAG, "pin $repo: ${error.detail}")
        }
    }

    private companion object {
        const val TAG = "TinfoilLive"
        const val NONCE = "Ehbp-Response-Nonce"

        /** Has the shape of a credential, and is none. */
        const val NOT_A_KEY = "not-an-api-key"
    }
}
