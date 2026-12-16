@file:OptIn(ExperimentalTinfoilApi::class)

package sh.tinfoil.internal.gateway

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.HttpUrl
import okhttp3.Request
import okhttp3.MediaType
import okhttp3.Response
import okhttp3.ResponseBody
import okio.Buffer
import okio.BufferedSource
import okio.ForwardingSource
import okio.buffer
import sh.tinfoil.AttestationException
import sh.tinfoil.AttestationRelay
import sh.tinfoil.Catalog
import sh.tinfoil.ConfigurationException
import sh.tinfoil.ExperimentalTinfoilApi
import sh.tinfoil.ModelPin
import sh.tinfoil.Policy
import sh.tinfoil.NetworkException
import sh.tinfoil.Pin
import sh.tinfoil.RecoverableResponse
import sh.tinfoil.ReplicaVerification
import sh.tinfoil.TinfoilException
import sh.tinfoil.Transport
import sh.tinfoil.VerificationException
import sh.tinfoil.VerificationReport
import sh.tinfoil.VerificationCheck
import sh.tinfoil.internal.Background
import sh.tinfoil.internal.EnclaveConnection
import sh.tinfoil.internal.Internals
import sh.tinfoil.internal.SdkIdentity
import sh.tinfoil.internal.VerificationObserver
import sh.tinfoil.internal.requireNotEmpty
import sh.tinfoil.internal.transport.AttestedSender
import sh.tinfoil.internal.transport.EhbpSealing
import sh.tinfoil.internal.transport.Origin
import sh.tinfoil.internal.transport.RecoverableCall
import sh.tinfoil.internal.transport.SettledBody
import sh.tinfoil.internal.transport.Urls
import sh.tinfoil.internal.transport.UserCacheSecret
import sh.tinfoil.internal.transport.await
import sh.tinfoil.internal.transport.closeQuietly
import sh.tinfoil.internal.verification.DocumentFetcher
import sh.tinfoil.internal.verification.AttestationVerifier
import sh.tinfoil.internal.verification.VerifierInputs
import sh.tinfoil.internal.verification.VerifierOptions
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.coroutineContext

/**
 * Which models a gateway client serves, which are the models that it has
 * pins for and those that the gateway, or a caller's catalog, names a
 * trusted project for, and what the replicas of each are verified against.
 *
 * The constructor checks the pins, and throws a [ConfigurationException]
 * for any that no verification could succeed with. It performs no I/O.
 */
internal class GatewayPolicy(
    pins: Map<String, ModelPin>,
    /** The policy for the models without a pin, and for the pins that have none of their own. */
    policy: Policy,
    /** What builds a verifier from a config trust and a policy. */
    newVerifier: (VerifierOptions.ConfigTrust?, VerifierOptions.Policy) -> AttestationVerifier,
) {
    /** A pin as it was checked: the complete reference that it names, and its trust policy. */
    private class Pinned(val reference: String, val verifier: AttestationVerifier) {
        /** Whether [reference] names a project of the trusted namespace, not a repository. */
        val isProject: Boolean get() = reference.startsWith(GatewayCatalog.TRUSTED_NAMESPACE)

        /** [reference] without its tag, revision or digest: the name that the catalog must give. */
        val name: String get() = reference.substringBefore('@')
    }

    private val pins: Map<String, Pinned>

    /** The trust policy for the models without a pin. */
    private val verifier: AttestationVerifier

    init {
        // Built, and so checked, even if every pin has a policy of its own.
        val verifier = newVerifier(null, VerifierInputs.policy(policy))
        val checked = HashMap<String, Pinned>()
        for ((model, pin) in pins) {
            val reference = referenceOf(model, pin)
            val verifier = try {
                val own = pin.policy?.let { newVerifier(null, VerifierInputs.policy(it)) } ?: verifier
                own.checkPinVerifiability(pinOf(reference))
                own
            } catch (e: TinfoilException) {
                throw ConfigurationException("model ${quote(model)}: ${e.detail}")
            }
            checked[model] = Pinned(reference, verifier)
        }
        this.pins = checked
        this.verifier = verifier
    }

    /** Where a model's replicas are, and what they are verified as. */
    class Route(val hosts: List<String>, private val reference: String, private val pinnedModel: String) {
        fun on(host: String): ReplicaKey = ReplicaKey(host, reference, pinnedModel)
    }

    /**
     * The replicas of [model] in [catalog], and what they are to be verified
     * against. What a gateway answers when it selects a replica is read as
     * a catalog with that one entry.
     *
     * A pinned model is verified against its pin, and the catalog must name
     * the pin's project, or its repository for a repository pin, for it. A
     * model without a pin is verified against the trusted project that the
     * catalog names for it, and that alone.
     *
     * @throws ConfigurationException if the client does not serve [model]:
     *   it names no model, or the catalog has no usable entry for it.
     * @throws AttestationException if the catalog names another project or
     *   repository for the model than its pin does.
     */
    @Throws(TinfoilException::class)
    fun resolve(model: String, catalog: Catalog): Route {
        requireNamed(model)
        val entry = catalog[model]
        val pin = pins[model]
        if (pin == null) {
            if (entry == null || !GatewayCatalog.hasTrustedProject(entry)) {
                throw ConfigurationException(
                    "model ${quote(model)} is not pinned and has no valid bare ${GatewayCatalog.TRUSTED_NAMESPACE} project " +
                        "with replicas in the gateway catalog",
                )
            }
            return Route(entry.hosts, entry.project, pinnedModel = model)
        }
        if (pin.isProject) {
            if (entry == null || !GatewayCatalog.hasTrustedProject(entry)) {
                throw ConfigurationException(
                    "model ${quote(model)} has no valid bare ${GatewayCatalog.TRUSTED_NAMESPACE} project with replicas " +
                        "in the gateway catalog",
                )
            }
            if (entry.project != pin.name) {
                throw AttestationException(
                    "model ${quote(model)}: expected project ${quote(pin.name)}, gateway offered ${quote(entry.project)}",
                )
            }
            return Route(entry.hosts, pin.reference, pinnedModel = model)
        }
        if (entry == null || !GatewayCatalog.hasTrustedRepo(entry)) {
            throw ConfigurationException(
                "model ${quote(model)} has no valid bare ${GatewayCatalog.TRUSTED_OWNER} repository with replicas " +
                    "in the gateway catalog",
            )
        }
        if (entry.repo != pin.name) {
            throw AttestationException(
                "model ${quote(model)}: expected repository ${quote(pin.name)}, gateway offered ${quote(entry.repo)}",
            )
        }
        return Route(entry.hosts, pin.reference, pinnedModel = model)
    }

    /** The trust policy that [replica] is verified under: that of its pin, or the client's without one. */
    fun verifierFor(replica: ReplicaKey): AttestationVerifier = pins[replica.pinnedModel]?.verifier ?: verifier

    /** A fresh nonce, for an attestation document that the gateway is asked for. It calls into the verifier library. */
    fun newNonce(): ByteArray = verifier.newNonce()

    internal companion object {
        /**
         * Throws for a request that names no model. Nothing is looked up
         * for one: a gateway or a catalog, which is not trusted, must not
         * get to say which replicas serve the requests whose model the
         * client could not read.
         */
        @Throws(ConfigurationException::class)
        fun requireNamed(model: String) {
            if (model.isBlank()) {
                throw ConfigurationException(
                    "the request names no model: name one in the \"model\" member of a JSON object body, " +
                        "in the model field of an upload, or in the ${GatewayRequest.MODEL_HEADER} header",
                )
            }
        }

        /**
         * The reference that [pin] names: its project, or its deprecated
         * repository. Throws for a pin of a blank model, one that names both
         * or neither, a project that is not one bare name of the trusted
         * namespace with an optional revision and digest, and a repository
         * that is not Tinfoil's. The verifier library checks the rest of
         * the reference.
         */
        @Suppress("DEPRECATION")
        @Throws(ConfigurationException::class)
        private fun referenceOf(model: String, pin: ModelPin): String {
            if (model.isBlank()) {
                throw ConfigurationException("a model pin has a blank model name")
            }
            if (pin.project.isNotEmpty() == pin.repo.isNotEmpty()) {
                throw ConfigurationException(
                    "model pin ${quote(model)} must name exactly one of a project and a repository; " +
                        "name its ${GatewayCatalog.TRUSTED_NAMESPACE} project",
                )
            }
            if (pin.project.isNotEmpty()) {
                if (!GatewayCatalog.isBareUnder(pin.project.substringBefore('@'), GatewayCatalog.TRUSTED_NAMESPACE)) {
                    throw ConfigurationException(
                        "model pin ${quote(model)} project ${quote(pin.project)} must be a project of " +
                            GatewayCatalog.TRUSTED_NAMESPACE,
                    )
                }
                return pin.project
            }
            if (!pin.repo.startsWith(GatewayCatalog.TRUSTED_OWNER)) {
                throw ConfigurationException(
                    "model pin ${quote(model)} repository ${quote(pin.repo)} must belong to ${GatewayCatalog.TRUSTED_OWNER}" +
                        if (pin.repo.startsWith(GatewayCatalog.TRUSTED_NAMESPACE)) "; name a project as the pin's project" else "",
                )
            }
            return pin.repo
        }

        /**
         * What a replica is verified against: for a [reference] to a
         * project of the trusted namespace, that project alone; for a
         * caller's pin, which names one of Tinfoil's repositories, that
         * repository alone. A registry project that is named like the
         * repository does not satisfy the pin: the two namespaces have
         * unrelated owners.
         */
        fun pinOf(reference: String): Pin = if (reference.startsWith(GatewayCatalog.TRUSTED_NAMESPACE)) {
            Pin(project = reference)
        } else {
            Pin(repo = reference)
        }
    }
}

/**
 * A replica as it is verified: its host in a caller's catalog, or the label
 * that the gateway names it by, what it is verified against, and the model
 * whose policy applies. One host can be verified as several, so that two
 * pins that share a host and a reference are verified independently, each
 * under its own pin's policy.
 */
internal data class ReplicaKey(val host: String, val reference: String, val pinnedModel: String)

/**
 * Sends each request through the gateway, sealed to a verified replica of
 * the model that the request names.
 *
 * The gateway is not trusted, and neither is a catalog. They say which
 * replicas serve a model, by a host or a label that is never resolved or
 * connected to; each replica is then verified against the model's project
 * or repository, from a document that comes through the gateway, before
 * anything is sealed to it, and a body is sealed only to the key of the
 * verification that its replica passed. The gateway forwards the sealed
 * body, and can read the request's method, URL and headers and nothing of
 * its body.
 *
 * The client remembers one replica for each model and each value of the
 * cache hints, whatever the size of the body. For a request that it
 * remembers none for, the gateway selects the replica; with a catalog of
 * the caller's, the replica is one of the hosts of the model's entry, the
 * first that verifies of them in a random order.
 *
 * Creating one performs no I/O.
 */
internal class GatewayRouter private constructor(
    val baseUrl: HttpUrl,
    private val policy: GatewayPolicy,
    private val secret: UserCacheSecret,
    private val suppliedCatalog: (() -> Catalog)?,
    /**
     * What fetches the gateway's answers when it selects a replica; null
     * with a catalog of the caller's, which the gateway is never asked
     * about. It holds no thread or connection until it fetches.
     */
    private val selections: DocumentFetcher?,
    private val modelList: ModelList,
    private val open: (ReplicaKey) -> EnclaveConnection,
) : AttestedSender {
    // Never cancelled, so that every call that is enqueued is answered.
    override val scope: CoroutineScope =
        CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(CALL_PARALLELISM) + CoroutineName("tinfoil-gateway-calls"))

    private val origin = Origin.of(baseUrl)
    private val lock = Any()

    // Guarded by lock. In the order of use, the least recent first.
    private val replicas = LinkedHashMap<ReplicaKey, Replica>(16, 0.75f, true)

    // Guarded by lock. The replica that is remembered for each key, in the
    // order of use, the least recent first.
    private val memory = LinkedHashMap<MemoryKey, ReplicaKey>(16, 0.75f, true)
    private var closed = false

    /** One replica's verification state and sealed transport. */
    private class Replica(val connection: EnclaveConnection) {
        /** The models that requests sent to it named. It is safe to change from several threads. */
        val models: MutableSet<String> = ConcurrentHashMap.newKeySet()

        /**
         * How many callers are using the replica now: verifying it, or
         * exchanging a request whose response is not yet closed. Guarded by
         * the router's lock.
         */
        var users = 0
    }

    /**
     * The report of a verification, valid now, of a replica that serves
     * [model]. With a catalog, replicas are tried in the order of the
     * model's entry, so calling again verifies the same replica while it
     * stays valid. Without one, the replica is the one that is remembered
     * for the model alone, which the gateway selects without a credential
     * or cache hints, as no request asks for it.
     */
    @Throws(TinfoilException::class, CancellationException::class)
    suspend fun ensureVerified(model: String): VerificationReport {
        checkOpen()
        GatewayPolicy.requireNamed(model)
        val (leased, report) = if (selections != null) {
            unrequested(Caller(model))
        } else {
            val route = policy.resolve(model, catalogNow())
            firstVerified(route, route.hosts, model)
        }
        release(leased.second)
        return report
    }

    /**
     * Verifies again the replica that [ensureVerified] would return for
     * [model], and returns its new report. Replicas are tried in
     * [ensureVerified]'s order, each verified again even if its
     * verification is still valid, and the first that passes ends the
     * search. So does one that fails but keeps a verification that is
     * valid, which requests for the model are still sent under: its failure
     * is thrown. One whose verification the failure withdrew, or that had
     * none, is passed over, as [ensureVerified] passes it over. If no
     * replica passes or keeps a valid verification, the last failure is
     * thrown.
     */
    @Throws(TinfoilException::class, CancellationException::class)
    suspend fun reverify(model: String): VerificationReport {
        checkOpen()
        GatewayPolicy.requireNamed(model)
        if (selections != null) {
            return reverifyRemembered(Caller(model))
        }
        val route = policy.resolve(model, catalogNow())
        var failure: TinfoilException? = null
        for (host in route.hosts.take(MAX_REPLICAS_TRIED)) {
            coroutineContext.ensureActive()
            val key = route.on(host)
            val replica = try {
                Background.making(::release) { replica(key) }
            } catch (e: TinfoilException) {
                // A closed client is not a replica's failure.
                checkOpen()
                failure = e
                continue
            }
            try {
                val report = replica.connection.reverify()
                checkOpen()
                return report
            } catch (e: TinfoilException) {
                checkOpen()
                // Requests for the model still go to a replica whose
                // verification the failure left valid.
                if (replica.connection.currentVerification != null) {
                    throw e
                }
                failure = e
            } finally {
                release(replica)
            }
        }
        throw failure ?: ConfigurationException("model ${quote(model)} has no replicas")
    }

    /**
     * [reverify] for [caller], whose replica is the one that is remembered
     * for it: a replica that loses its verification is forgotten, and the
     * gateway is asked for another, for at most
     * [ReplicaSelection.MAX_ANSWERS] replicas.
     */
    private suspend fun reverifyRemembered(caller: Caller): VerificationReport {
        var failure: TinfoilException? = null
        repeat(ReplicaSelection.MAX_ANSWERS) {
            val (key, replica) = unrequested(caller).first
            try {
                val report = replica.connection.reverify()
                checkOpen()
                return report
            } catch (e: TinfoilException) {
                checkOpen()
                if (replica.connection.currentVerification != null) {
                    throw e
                }
                failure = e
            } finally {
                release(replica)
            }
            forget(caller.key, key)
        }
        throw checkNotNull(failure)
    }

    /**
     * Each replica that is kept and has had an attempt to verify it, failed
     * ones included: its current verification and its last attempt.
     */
    val replicaVerifications: List<ReplicaVerification>
        get() = synchronized(lock) { replicas.entries.map { it.key to it.value } }
            .mapNotNull { (key, replica) ->
                // Current first: an attempt that completes in between then
                // shows as the last attempt, which can only be newer.
                val current = replica.connection.currentVerification
                replica.connection.lastVerificationAttempt?.let {
                    ReplicaVerification(key.host, replica.models.sorted(), key.reference, key.pinnedModel, current, it)
                }
            }
            .sortedWith(compareBy({ it.host }, { it.reference }, { it.pinnedModel }))

    /**
     * Sends [request] sealed to a verified replica of the model that it
     * names, and returns the response with its body still to be read.
     *
     * A request for the model list is the exception: it is sent to the
     * gateway as it is, and the gateway's answer is returned as it is; see
     * [ModelList]. Like every request to the gateway, it carries the SDK's
     * name and version, in place of what the caller wrote for either.
     *
     * The request is checked and prepared before any network I/O; see
     * [GatewayRequest.prepare]. Then a replica is chosen, as [candidate]
     * describes: the one that is remembered for the request's model and
     * cache hints, so that the requests of one conversation go to one
     * replica, and otherwise the one that the gateway selects.
     *
     * The gateway may answer that it sent the request to another replica,
     * which cannot open it. That replica is then verified in the same way,
     * and the request is sealed to it and sent again, if its body can be
     * written again, at most [MAX_REROUTES] times. A replica that the
     * gateway names so takes the place of the one that was remembered.
     *
     * The gateway may instead refuse to select a replica for the request,
     * with a client or server error status. Its answer is then returned as
     * the request's response, as its refusal of a sealed request is:
     * nothing is verified or sealed, and the answer is not authenticated.
     *
     * @throws ConfigurationException for a request that is refused, a model
     *   that the client does not serve, and a closed client.
     * @throws NetworkException if the gateway cannot be asked for a
     *   replica, no replica's attestation can be fetched, or the gateway
     *   keeps routing the request away from the replica that it was sealed
     *   to.
     * @throws AttestationException if no replica is to be trusted.
     */
    @Throws(IOException::class)
    override suspend fun send(request: Request, onCall: (Call) -> Unit): Response {
        checkOpen()
        // What the body says about itself is taken once, so that the body
        // that is examined here is the body that is sealed.
        val settled = SettledBody.settle(request).newBuilder()
            .header(DocumentFetcher.SDK_NAME_HEADER, SdkIdentity.NAME)
            .header(DocumentFetcher.SDK_VERSION_HEADER, SdkIdentity.VERSION)
            .build()
        // Each replica makes these checks too; here they refuse a request
        // before its body is read or a replica is looked for.
        origin.requireDestinationOf(settled, "the gateway")
        EhbpSealing.checkRequest(settled, cleartext = false)
        if (ModelList.isRequestedBy(settled)) {
            val call = modelList.newCall(settled)
            onCall(call)
            return call.await()
        }
        // Reading and scanning a body is work for a background thread.
        val prepared = withContext(Background.dispatcher) { GatewayRequest.prepare(settled, secret.value) }
        checkOpen()
        val model = prepared.model
        // Before a replica is looked for, which a gateway or a catalog
        // could otherwise name for it.
        GatewayPolicy.requireNamed(model)
        val caller = Caller(model, prepared.request.headers("Authorization").firstOrNull().orEmpty(), prepared.cacheHints)
        val first = try {
            candidate(caller).first
        } catch (refused: RefusedSelection) {
            // The gateway's refusal to select a replica for the request is
            // its answer to the request, as its refusal of a sealed one is.
            return refused.responseTo(prepared.request)
        }
        var key = first.first
        var replica: Replica? = first.second

        val body = prepared.request.body
        val replayable = body == null || (!body.isOneShot() && !body.isDuplex())
        var reroutes = 0
        // The replica is held from here until the response is closed, so
        // that it is not let go while the request is in flight.
        try {
            while (true) {
                // A caller that cancelled while a replica was verified must
                // not have its request, credentials included, sent.
                coroutineContext.ensureActive()
                val sealed = prepared.request.newBuilder().header(GatewayRequest.SEAL_HEADER, key.host).build()
                val sending = checkNotNull(replica)
                sending.models += model
                val response = sending.connection.send(sealed, onCall)
                val routed = response.header(GatewayRequest.SEAL_HEADER)
                if (response.code != PRECONDITION_FAILED || routed.isNullOrEmpty() || routed == key.host || !replayable) {
                    replica = null
                    return holding(response) { release(sending) }
                }
                response.closeQuietly()
                if (reroutes == MAX_REROUTES) {
                    throw NetworkException(
                        "gateway kept routing away from the enclave the request was sealed to (last: ${printable(routed)})",
                    )
                }
                reroutes++
                // What the replica is verified against holds for the request.
                key = key.copy(host = routed)
                replica?.let(::release)
                replica = null
                replica = try {
                    verified(key).first
                } catch (e: TinfoilException) {
                    throw e.prefixed("following gateway route to enclave ${printable(routed)}")
                }
                remember(caller.key, key)
            }
        } finally {
            replica?.let(::release)
        }
    }

    /**
     * [response], with a body that calls [released] once, when it is closed
     * or read to its end. A response without a body is released now.
     */
    private fun holding(response: Response, released: () -> Unit): Response {
        val body = response.body
        if (body == null) {
            released()
            return response
        }
        val once = AtomicBoolean()
        val release = {
            if (once.compareAndSet(false, true)) {
                released()
            }
        }
        val source = object : ForwardingSource(body.source()) {
            override fun read(sink: Buffer, byteCount: Long): Long {
                val read = try {
                    super.read(sink, byteCount)
                } catch (e: IOException) {
                    release()
                    throw e
                }
                if (read == -1L) {
                    release()
                }
                return read
            }

            override fun close() {
                try {
                    super.close()
                } finally {
                    release()
                }
            }
        }.buffer()
        val held = object : ResponseBody() {
            override fun contentType(): MediaType? = body.contentType()

            override fun contentLength(): Long = body.contentLength()

            override fun source(): BufferedSource = source
        }
        return response.newBuilder().body(held).build()
    }

    /** Sends [request] as [send] does, and returns the response with the recovery token of the request that it answers. */
    @Throws(IOException::class)
    suspend fun sendRecoverable(request: Request): RecoverableResponse {
        // A request that is sent again is sealed again, and the token is
        // that of the request that was answered: the last.
        var answered: Call? = null
        val response = send(request) { answered = it }
        return RecoverableResponse(response, (answered as? RecoverableCall)?.recoveryToken)
    }

    /**
     * Refuses later requests and verifications, ends the requests in flight
     * and a fetch of the gateway's answer in progress, and closes every
     * connection.
     */
    fun close() {
        val open = synchronized(lock) {
            if (closed) {
                return
            }
            closed = true
            replicas.values.toList()
        }
        // Each refuses its requests now, and closes its connections on a
        // background thread; so does what fetches the gateway's answers,
        // since any thread may call this.
        open.forEach { it.connection.close() }
        Background.run {
            selections?.close()
            modelList.close()
        }
    }

    val isClosed: Boolean get() = synchronized(lock) { closed }

    private fun checkOpen() {
        if (isClosed) {
            throw closedError()
        }
    }

    /** What the caller's catalog function returns now. */
    private fun catalogNow(): Catalog {
        checkOpen()
        return try {
            checkNotNull(suppliedCatalog).invoke()
        } catch (e: Exception) {
            throw ConfigurationException("the catalog function failed: ${e.message ?: e.javaClass.simpleName}", cause = e)
        }
    }

    /**
     * A verified replica for [caller]'s request, held for the one that
     * calls this, who has to [release] it, with the report of its
     * verification. It is the one that is remembered for the request from
     * then on.
     *
     * It is the replica that is remembered for the request, if that still
     * verifies. Otherwise that one is forgotten, and it is the replica that
     * the gateway selects or, with a catalog of the caller's, the first
     * that verifies of the hosts of the model's entry, in a random order,
     * so that requests spread over them; a remembered replica is tried
     * first, and only while the entry names it.
     *
     * @throws RefusedSelection if the gateway refuses to select one.
     */
    private suspend fun candidate(caller: Caller): Pair<Pair<ReplicaKey, Replica>, VerificationReport> {
        val remembered = synchronized(lock) { memory[caller.key] }
        val found = if (selections == null) {
            val route = policy.resolve(caller.model, catalogNow())
            firstVerified(route, route.hosts.shuffled().sortedByDescending { it == remembered?.host }, caller.model)
        } else {
            if (remembered != null) {
                try {
                    val (replica, report) = verified(remembered)
                    return Pair(Pair(remembered, replica), report)
                } catch (_: TinfoilException) {
                    // A closed client is not a replica's failure.
                    checkOpen()
                    forget(caller.key, remembered)
                }
            }
            selected(caller, selections)
        }
        remember(caller.key, found.first.first)
        return found
    }

    /**
     * [candidate] for a verification that no request started, and so for a
     * [caller] without a credential or cache hints. The gateway's
     * refusal to select a replica is then no answer to a request, and is
     * thrown as the error that it amounts to.
     */
    private suspend fun unrequested(caller: Caller): Pair<Pair<ReplicaKey, Replica>, VerificationReport> =
        try {
            candidate(caller)
        } catch (refused: RefusedSelection) {
            throw refused.error
        }

    /**
     * The replica that the gateway selects for [caller]'s request, once its
     * attestation document, which comes with the gateway's answer, verifies
     * under the policy that is resolved for the model from that answer. A
     * replica that fails is left out of the next answer, for at most
     * [ReplicaSelection.MAX_ANSWERS] answers; then the last failure is
     * thrown. A replica that already has a verification that is valid, from
     * the requests of another key, is not verified again.
     * A failure to get an answer ends the search, and is thrown; so does
     * the gateway's refusal to select a replica, which is thrown unless a
     * replica has failed before: that failure is then thrown instead.
     */
    private suspend fun selected(caller: Caller, selections: DocumentFetcher): Pair<Pair<ReplicaKey, Replica>, VerificationReport> {
        val exclude = ArrayList<String>()
        var failure: TinfoilException? = null
        repeat(ReplicaSelection.MAX_ANSWERS) {
            coroutineContext.ensureActive()
            // The verifier library makes the nonce, off the caller's thread.
            val nonce = withContext(Background.dispatcher) { policy.newNonce() }
            val answer = try {
                ReplicaSelection.fetch(selections, baseUrl, caller, nonce, exclude.toList())
            } catch (e: TinfoilException) {
                // A closed client is not the gateway's failure.
                checkOpen()
                failure?.let(e::addSuppressed)
                throw e
            } catch (refused: RefusedSelection) {
                checkOpen()
                // The gateway's refusal to select another replica does not
                // replace the failure of the one that it selected before.
                throw failure ?: refused
            }
            // Before the document is verified or anything is sealed.
            val route = policy.resolve(caller.model, Catalog(mapOf(caller.model to answer.entry)))
            val key = route.on(answer.label)
            val replica = Background.making(::release) { replica(key) }
            try {
                val report = replica.connection.ensureVerified(answer.document, nonce)
                checkOpen()
                return Pair(Pair(key, replica), report)
            } catch (e: Throwable) {
                release(replica)
                if (e !is TinfoilException) {
                    throw e
                }
                checkOpen()
                failure = e
                exclude += answer.label
            }
        }
        throw checkNotNull(failure)
    }

    /**
     * The first of [hosts], in order, that verifies as a replica of
     * [route], with its verification. At most [MAX_REPLICAS_TRIED] are
     * tried; if none verifies, the last failure is thrown.
     */
    private suspend fun firstVerified(
        route: GatewayPolicy.Route,
        hosts: List<String>,
        model: String,
    ): Pair<Pair<ReplicaKey, Replica>, VerificationReport> {
        var failure: TinfoilException? = null
        for (host in hosts.take(MAX_REPLICAS_TRIED)) {
            coroutineContext.ensureActive()
            val key = route.on(host)
            try {
                val (replica, report) = verified(key)
                return Pair(Pair(key, replica), report)
            } catch (e: TinfoilException) {
                // A closed client is not a replica's failure.
                checkOpen()
                failure = e
            }
        }
        throw failure ?: ConfigurationException("model ${quote(model)} has no replicas")
    }

    /**
     * The replica [key] with the report of a verification that is valid
     * now, verifying it first if there is none. A replica that fails is
     * kept, with its last attempt, like any other: the next request that
     * needs it verifies it again. The caller holds the replica that is
     * returned, and has to [release] it.
     */
    private suspend fun verified(key: ReplicaKey): Pair<Replica, VerificationReport> {
        // A new replica's options are checked by the verifier library,
        // which is not called on the caller's thread.
        val replica = Background.making(::release) { replica(key) }
        try {
            val report = replica.connection.ensureVerified()
            checkOpen()
            return Pair(replica, report)
        } catch (e: Throwable) {
            release(replica)
            if (e is TinfoilException) {
                checkOpen()
            }
            throw e
        }
    }

    /**
     * The replica that is kept for [key], or a new one, which has verified
     * nothing yet, held for the caller.
     *
     * No more than [MAX_REPLICAS] are kept, whether they verified or
     * failed: when there are more, those that no one is using are let go,
     * the least recently used first, with everything that is remembered
     * of them. One that is in use is never let go, so the client can
     * keep more for as long as that many are in use at once, which its
     * callers bound.
     */
    private fun replica(key: ReplicaKey): Replica {
        val evicted = ArrayList<Replica>()
        val replica = synchronized(lock) {
            if (closed) {
                throw closedError()
            }
            val held = replicas[key] ?: Replica(open(key)).also { replicas[key] = it }
            held.users++
            val eldest = replicas.entries.iterator()
            while (replicas.size > MAX_REPLICAS && eldest.hasNext()) {
                val candidate = eldest.next()
                if (candidate.value.users == 0) {
                    eldest.remove()
                    memory.values.removeAll { it == candidate.key }
                    evicted += candidate.value
                }
            }
            held
        }
        evicted.forEach { it.connection.close() }
        return replica
    }

    private fun release(replica: Replica) {
        synchronized(lock) { replica.users-- }
    }

    /**
     * Remembers [replica] for [key], in place of the one that was
     * remembered. No more than [MAX_REMEMBERED] are remembered: the one
     * that was used least recently then gives way.
     */
    private fun remember(key: MemoryKey, replica: ReplicaKey) {
        synchronized(lock) {
            memory[key] = replica
            if (memory.size > MAX_REMEMBERED) {
                memory.remove(memory.keys.first())
            }
        }
    }

    /** Forgets what is remembered for [key], if that is [replica]. */
    private fun forget(key: MemoryKey, replica: ReplicaKey) {
        synchronized(lock) { memory.remove(key, replica) }
    }

    private fun closedError() = ConfigurationException("the client is closed")

    internal companion object {
        /** Tinfoil's gateway: its origin. */
        const val DEFAULT_URL: String = "https://inference-gateway.tinfoil.sh/"

        /** How often one request follows the gateway to another replica. */
        const val MAX_REROUTES: Int = 3

        /** How many of a model's replicas are tried for one request, or one verification, before it fails. */
        const val MAX_REPLICAS_TRIED: Int = 16

        /**
         * How many replicas a client keeps connections and verifications
         * for, beyond those that are in use; the least recently used goes
         * first.
         */
        const val MAX_REPLICAS: Int = 256

        /** How many requests a client remembers the replica of, each by its model and its cache hints. */
        const val MAX_REMEMBERED: Int = 1024

        private const val PRECONDITION_FAILED = 412
        private const val CALL_PARALLELISM = 64
        private const val MAX_PRINTED = 255

        /**
         * A router for the gateway at [url], with every option checked
         * and nothing fetched or verified.
         */
        @Throws(TinfoilException::class)
        fun create(
            modelPins: Map<String, ModelPin>,
            url: String?,
            policy: Policy,
            userCacheSecret: String?,
            verificationCheck: VerificationCheck?,
            onVerificationAttempt: VerificationObserver?,
            catalog: (() -> Catalog)?,
            internals: Internals,
        ): GatewayRouter {
            val given = Urls.baseUrl(requireNotEmpty(url, "url") ?: DEFAULT_URL)
            if (!given.isHttps) {
                throw ConfigurationException("invalid base URL: the gateway base URL must use HTTPS")
            }
            // The URL is the gateway's origin or the URL that it is mounted
            // under, and its path is the mount's, not the API path:
            // requests, the replica attestation and the attestation relay
            // all join under it, whether or not it ends with a slash.
            val base = if (given.encodedPath.endsWith("/")) {
                given
            } else {
                given.newBuilder().encodedPath(given.encodedPath + "/").build()
            }
            val relay = AttestationRelay(base.toString())
            // The caller's map is read once, here.
            val gatewayPolicy = GatewayPolicy(HashMap(modelPins), policy, internals.newVerifier)
            val secret = UserCacheSecret.resolve(userCacheSecret, internals.processSecret)
            val open = { replica: ReplicaKey ->
                EnclaveConnection.create(
                    enclave = replica.host,
                    pin = GatewayPolicy.pinOf(replica.reference),
                    transport = Transport.Ehbp(proxyUrl = base.toString()),
                    // The gateway relays attestation documents under its URL.
                    fetchAttestation = relay,
                    verifier = gatewayPolicy.verifierFor(replica),
                    // The router scopes the cache itself.
                    cacheSecret = null,
                    verificationCheck = verificationCheck,
                    onVerificationAttempt = onVerificationAttempt,
                    internals = internals,
                )
            }
            // Made here, so that closing the client always finds it.
            val selections = if (catalog == null) ReplicaSelection.fetcher(internals.http) else null
            return GatewayRouter(base, gatewayPolicy, secret, catalog, selections, ModelList(internals.http, Urls.isLoopback(base)), open)
        }

        /** [text], which someone else chose, as it can be shown in a message. */
        private fun printable(text: String): String =
            text.take(MAX_PRINTED).map { if (it in ' '..'~') it else '?' }.joinToString("")
    }
}

/** [text] in quotes, with what could not be read in a message escaped. */
internal fun quote(text: String): String = buildString(text.length + 2) {
    append('"')
    for (c in text) {
        when {
            c == '"' || c == '\\' -> append('\\').append(c)
            c.isISOControl() -> append("\\u%04x".format(c.code))
            else -> append(c)
        }
    }
    append('"')
}

/**
 * The same error, in the same category, with [context] ahead of its detail.
 * An attestation error that the verifier's rejection caused keeps that
 * [VerificationException] as its cause, so that a caller finds the layer and
 * the report where an unprefixed one has them.
 */
private fun TinfoilException.prefixed(context: String): TinfoilException = when (this) {
    is ConfigurationException -> ConfigurationException("$context: $detail", cause = this)
    is NetworkException -> NetworkException("$context: $detail", status = status, cause = this)
    is AttestationException -> AttestationException("$context: $detail", cause = cause as? VerificationException ?: this)
}
