@file:OptIn(ExperimentalTinfoilApi::class)

package sh.tinfoil.testing

import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import sh.tinfoil.Catalog
import sh.tinfoil.CatalogEntry
import sh.tinfoil.ExperimentalTinfoilApi
import sh.tinfoil.GatewayHttpClient
import sh.tinfoil.ModelPin
import sh.tinfoil.Pin
import sh.tinfoil.Policy
import sh.tinfoil.VerificationAttempt
import sh.tinfoil.VerifiedFacts
import sh.tinfoil.VerificationCheck
import sh.tinfoil.internal.GatewaySettings
import sh.tinfoil.internal.Internals
import sh.tinfoil.internal.transport.HttpSettings
import sh.tinfoil.internal.verification.AttestationVerifier
import sh.tinfoil.internal.verification.VerifierOptions
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.milliseconds

/**
 * A gateway for tests: one HTTPS server that selects a replica for a caller
 * that asks for one, serves a catalog, relays the attestation documents of
 * replicas, and forwards sealed requests to them. The replicas are not
 * servers: each is an HPKE key that the gateway opens requests with, by the
 * replica that a request says it is sealed to, as a real replica would. A
 * verifier endorses whatever the test says.
 */
public class TestGateway(
    /**
     * Where the gateway is mounted on its server: `/` for its root, or a
     * path that ends with `/`. Its replica attestation, its catalog and its
     * attestation relay are served under it, and nothing is served outside
     * it.
     */
    public val mount: String = "/",
) : AutoCloseable {
    public val authority: TestAuthority = TestAuthority()
    public val clock: TestClock = TestClock()
    public val server: MockWebServer = httpsServer(authority.issue())
    public val host: String = "localhost:${server.port}"
    public val baseUrl: String = "https://$host$mount"

    /** The URL of every request that reached the server, in order. */
    public val requestUrls: CopyOnWriteArrayList<String> = CopyOnWriteArrayList<String>()

    /** The catalog that the gateway serves. */
    @Volatile
    public var catalog: () -> MockResponse = { MockResponse().setBody("{}") }

    /** How many times the catalog was fetched. */
    public val catalogFetches: AtomicInteger = AtomicInteger()

    /** What the gateway says of each model that it routes: what [route] was last given. */
    @Volatile
    private var routed: Map<String, CatalogEntry> = emptyMap()

    /** A request for the gateway to select a replica, as it arrived. */
    public class Selection(public val request: RecordedRequest) {
        public val model: String? get() = request.getHeader("X-Tinfoil-Model")
        public val authorization: String? get() = request.getHeader("Authorization")
        public val cachePrefix: String? get() = request.getHeader("X-Tinfoil-Cache-Prefix")
        public val nonce: String? get() = request.requestUrl!!.queryParameter("nonce")

        /** The replicas that the request leaves out. */
        public val exclude: List<String> get() = request.requestUrl!!.queryParameter("exclude")?.split(',').orEmpty()
    }

    /** Every request for the gateway to select a replica, in order. */
    public val selections: CopyOnWriteArrayList<Selection> = CopyOnWriteArrayList<Selection>()

    /**
     * The replica that the gateway selects for a request, or null if it
     * has none: the first of the model's replicas that the request does not
     * leave out, unless a test says otherwise.
     */
    @Volatile
    public var select: (Selection) -> String? = { asked -> routed[asked.model]?.hosts?.firstOrNull { it !in asked.exclude } }

    /**
     * What the gateway answers a request to select a replica: the replica
     * that [select] names, by its label, with what the gateway says of the
     * model and the replica's attestation document, which names the
     * replica; a `404` for a model that it does not route.
     */
    @Volatile
    public var selection: (Selection) -> MockResponse = { asked ->
        val entry = routed[asked.model]
        val label = select(asked)
        when {
            entry == null -> MockResponse().setResponseCode(404)
            label == null -> MockResponse().setResponseCode(503)
            else -> selected(label, entry.project, entry.repo)
        }
    }

    /** The answer that selects the replica [label] of a model with [project] and [repo], each left out when it is empty. */
    public fun selected(label: String, project: String = "", repo: String = ""): MockResponse =
        MockResponse().setHeader("X-Tinfoil-Seal", label).setBody(label).apply {
            if (project.isNotEmpty()) setHeader("X-Tinfoil-Project", project)
            if (repo.isNotEmpty()) setHeader("X-Tinfoil-Repo", repo)
        }

    /** The replicas whose attestation documents were fetched, in order. */
    public val attestationFetches: CopyOnWriteArrayList<String> = CopyOnWriteArrayList<String>()

    /** What the relay answers for a replica's attestation document; the document names the replica. */
    @Volatile
    public var attestation: (replica: String) -> MockResponse = { MockResponse().setBody(it) }

    /** Every request that was not for a replica, the catalog or an attestation document, in order. */
    public val received: CopyOnWriteArrayList<Received> = CopyOnWriteArrayList<Received>()

    /** What a request that the gateway forwarded is answered. */
    @Volatile
    public var answer: (Received) -> MockResponse = { it.reply("ok") }

    /** What the gateway does with a request before it forwards it; a response here is the gateway's own. */
    @Volatile
    public var intercept: (RecordedRequest) -> MockResponse? = { null }

    /** The key that each replica holds. */
    private val keys = ConcurrentHashMap<String, SealingKey>()

    /** Every pin that a replica's document was verified against, with the replica. */
    internal val verified: CopyOnWriteArrayList<Pair<String, Pin>> = CopyOnWriteArrayList<Pair<String, Pin>>()

    /** Every repository that a replica's document was verified against, with the replica. */
    public val verifiedRepos: List<Pair<String, String?>> get() = verified.map { (host, pin) -> host to pin.repo }

    /** What a replica's verification says; throw to fail it. */
    @Volatile
    internal var endorse: (replica: String, pin: Pin) -> VerifiedFacts = { replica, _ -> endorsement(replica) }

    internal val verifier = FakeVerifier { document, _, pin ->
        val replica = document.toString(Charsets.UTF_8)
        verified += replica to pin
        endorse(replica, pin)
    }
    private val clients = CopyOnWriteArrayList<AutoCloseable>()
    private val gates = CopyOnWriteArrayList<CountDownLatch>()

    /**
     * A response that the gateway does not send until the test opens the
     * gate that this returns, or ends.
     */
    public fun hold(): CountDownLatch = CountDownLatch(1).also { gates += it }

    init {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val url = request.requestUrl!!
                requestUrls += url.toString()
                return when {
                    !url.encodedPath.startsWith(mount) -> MockResponse().setResponseCode(404)
                    url.encodedPath == "${mount}replica-attestation" -> Selection(request).also { selections += it }.let(selection)
                    url.encodedPath == "${mount}catalog" -> {
                        catalogFetches.incrementAndGet()
                        catalog()
                    }
                    url.encodedPath == "${mount}.well-known/tinfoil-attestation" -> {
                        val replica = url.queryParameter("enclave").orEmpty()
                        attestationFetches += replica
                        attestation(replica)
                    }
                    else -> intercept(request) ?: forward(request)
                }
            }
        }
    }

    /** The key of [replica], made when it is first asked for. */
    public fun key(replica: String): SealingKey = keys.computeIfAbsent(replica) { SealingKey() }

    /** Gives [replica] a new key, as a replica that restarted has. */
    public fun rotateKey(replica: String) {
        keys[replica] = SealingKey()
    }

    /** Verified facts that endorse [replica]'s key for an hour. */
    public fun endorsement(replica: String): VerifiedFacts =
        verification("ab".repeat(32), clock().plusSeconds(3600), hpkePublicKey = key(replica).publicKey)

    /** Routes [models], and serves them as the catalog: each model's config registry project and replicas. */
    public fun serveProjects(vararg models: Pair<String, Pair<String, List<String>>>) {
        route(*models.map { (model, entry) -> model to CatalogEntry("", entry.second, entry.first) }.toTypedArray())
    }

    /** Routes [models], and serves them as the catalog: each model's repository and replicas. */
    public fun serve(vararg models: Pair<String, Pair<String, List<String>>>) {
        route(*models.map { (model, entry) -> model to CatalogEntry(entry.first, entry.second) }.toTypedArray())
    }

    /** Routes [models], and serves them as the catalog: what the gateway says of each. */
    public fun route(vararg models: Pair<String, CatalogEntry>) {
        val body = models.joinToString(",", "{", "}") { (model, entry) ->
            val named = listOf("repo" to entry.repo, "project" to entry.project).filter { it.second.isNotEmpty() }
                .joinToString("") { (name, value) -> """"$name":"$value",""" }
            """"$model":{$named"hosts":[${entry.hosts.joinToString(",") { "\"$it\"" }}],"context":1048576}"""
        }
        catalog = { MockResponse().setHeader("Content-Type", "application/json").setBody(body) }
        routed = models.toMap()
    }

    private fun forward(request: RecordedRequest): MockResponse {
        val wire = request.body.clone().readByteArray()
        val encapsulated = request.getHeader(ENCAPSULATED_KEY_HEADER)
        if (encapsulated == null) {
            return Received(request, wire, wire, null).also { received += it }.let(answer)
        }
        val replica = request.getHeader("X-Tinfoil-Seal").orEmpty()
        val opened = try {
            keys[replica]!!.open(encapsulated, wire)
        } catch (_: Exception) {
            received += Received(request, wire, null, null)
            return SealingDispatcher.keyConfigProblem()
        }
        if (opened.plaintext.isEmpty()) {
            received += Received(request, wire, null, null)
            return SealingDispatcher.nothingSealed()
        }
        return Received(request, wire, opened.plaintext, opened).also { received += it }.let(answer)
    }

    /** What each client asked of the verifier library's constructor. */
    internal val verifierRequests = CopyOnWriteArrayList<VerifierRequest>()

    /** A verifier of its own for a policy, in place of [verifier]; null for [verifier]. */
    @Volatile
    internal var verifierFor: (VerifierOptions.Policy) -> AttestationVerifier? = { null }

    /** How many documents [verifier] was asked to verify. */
    public val verifications: Int get() = verifier.verifications.get()

    /** What makes clients as [internals] has them made. */
    public fun connections(): TestConnections = TestConnections(internals())

    /** Internals that appraise with [verifier], and tell [note], when it is set, the name of each call into it. */
    internal fun internals(note: ((String) -> Unit)? = null): Internals = Internals(
        http = HttpSettings(trust = authority.trust),
        clock = clock,
        retryDelay = 1.milliseconds,
        newVerifier = standInVerifiers(if (note == null) verifier else NotingVerifier(verifier, note), verifierRequests)
            .let { standIn -> { config, policy -> verifierFor(policy) ?: standIn(config, policy) } },
    )

    public suspend fun client(
        modelPins: Map<String, ModelPin> = PINS,
        baseUrl: String? = this.baseUrl,
        policy: Policy = Policy(),
        userCacheSecret: String? = "test-secret",
        verificationCheck: VerificationCheck? = null,
        onVerificationAttempt: ((host: String, attempt: VerificationAttempt) -> Unit)? = null,
        catalog: (() -> Catalog)? = null,
        note: ((String) -> Unit)? = null,
    ): GatewayHttpClient = GatewayHttpClient.create(internals(note)) {
        this.modelPins = modelPins
        this.url = baseUrl
        this.policy = policy
        this.userCacheSecret = userCacheSecret
        this.verificationCheck = verificationCheck
        this.onVerificationAttempt = onVerificationAttempt
        this.catalog = catalog
    }.also { clients += it }

    /** A client that is made on the calling thread, without a coroutine. */
    public fun unverified(
        modelPins: Map<String, ModelPin> = PINS,
        baseUrl: String? = this.baseUrl,
        policy: Policy = Policy(),
        userCacheSecret: String? = "test-secret",
        catalog: (() -> Catalog)? = null,
    ): GatewayHttpClient = GatewayHttpClient.unverified(
        GatewaySettings(modelPins, baseUrl, policy, userCacheSecret, null, null, catalog), internals(),
    ).also { clients += it }

    public fun track(client: AutoCloseable) {
        clients += client
    }

    /** Makes every replica's verification fail from now on. */
    public fun refuseEveryReplica() {
        endorse = { _, _ -> refuse() }
    }

    /** A document that does not verify. */
    public fun refuse(): Nothing = throw rejection(detail = "the document does not verify")

    override fun close() {
        clients.forEach { it.close() }
        gates.forEach { it.countDown() }
        server.shutdown()
    }

    public companion object {
        /**
         * The pins of a client that is given none: the models `m` and
         * `test-model`, which both run `tinfoilsh/m`. They are repository
         * pins, which are deprecated but still served; the tests of project
         * pins name their own.
         */
        @Suppress("DEPRECATION")
        public val PINS: Map<String, ModelPin> =
            mapOf("m" to ModelPin("tinfoilsh/m"), "test-model" to ModelPin("tinfoilsh/m"))
    }
}
