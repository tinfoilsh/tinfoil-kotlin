package sh.tinfoil

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.HttpUrl
import okhttp3.Request
import okhttp3.Response
import sh.tinfoil.internal.Background
import sh.tinfoil.internal.GatewaySettings
import sh.tinfoil.internal.Internals
import sh.tinfoil.internal.gateway.GatewayCatalog
import sh.tinfoil.internal.gateway.GatewayRouter
import sh.tinfoil.internal.transport.AttestedCall
import java.io.IOException

/**
 * An HTTP client for Tinfoil inference through Tinfoil's gateway, which
 * routes each request to an enclave that serves the model that the request
 * names: a replica of that model.
 *
 * **Experimental: the gateway route is new, and this API may change or be
 * removed in a later release.**
 *
 * The gateway is not trusted with what a request says. Before a request is
 * sent, the client verifies the attestation of a replica of its model, and
 * seals the request's body to the HPKE key that the verification endorses,
 * as [Transport.Ehbp] does; the response's body is sealed in turn. The
 * gateway forwards what it cannot read.
 *
 * The gateway selects the replica. A request that the client remembers no
 * replica for asks the gateway for one, and the gateway answers with the
 * replica's attestation document and the label that it names the replica
 * by. The client verifies that document under its own policy before it
 * seals anything, and remembers the replica for the request's model and
 * its cache hints, which a later turn of the same conversation shares. No
 * credential is part of what it remembers.
 * A label is never resolved or connected to. With [GatewayOptions.catalog],
 * the client chooses among the replicas that the catalog lists instead,
 * and the gateway is not asked.
 *
 * What the gateway does see is everything that is not a body: the method,
 * the URL and the headers of every request, the API key among them, the
 * model that each request names, and the whole of a request that has no
 * body and of the response to it. Do not put in a URL or a header what only
 * the model may read. Protocol upgrades, such as WebSockets, and `CONNECT`
 * are refused, because sealing cannot protect them.
 *
 * The client serves the models that it has a [ModelPin] for: a model's
 * replicas are verified against its pin, under the pin's trust policy, and
 * the gateway, or the catalog, must name the pin's project, or the
 * repository of a deprecated repository pin, for the model. A model without
 * a pin is served only from the `tinfoil-inference` config registry project
 * that the gateway, or the catalog, names for it, which its replicas are
 * verified against. A request for any other model fails with a
 * [ConfigurationException] before anything is sealed. A model that the
 * gateway refuses to select a replica for, such as one that it does not
 * serve, is another matter: the gateway's answer is then the request's
 * response, as [execute] describes.
 *
 * Send requests with [execute], or hand the client, which is an OkHttp
 * [Call.Factory], to a library that is built on OkHttp.
 *
 * A client holds threads and connections until it is [closed][close]. It is
 * safe to use from several threads and coroutines at once.
 */
@ExperimentalTinfoilApi
public class GatewayHttpClient private constructor(
    private val router: GatewayRouter,
) : AttestedHttpClient {
    /**
     * The gateway's URL, which requests are sent under: [GatewayOptions.url]
     * or Tinfoil's gateway, [DEFAULT_URL], ending with `/`. It is the
     * gateway's origin or the URL that it is mounted under, never the API
     * path, as the proxy URL of [Transport.Ehbp] is for an
     * [EnclaveHttpClient]: an OpenAI client joins its API path under it.
     * Resolve request paths against it, as in
     * `baseUrl.resolve("v1/chat/completions")`.
     */
    override val baseUrl: HttpUrl get() = router.baseUrl

    /**
     * Returns one entry for each replica that the client has tried to
     * verify and still keeps, failed replicas included, sorted by host or
     * label, without any I/O. An entry's [current][ReplicaVerification.current]
     * follows the rule of [EnclaveHttpClient.currentVerification] for that
     * replica: the report of the verification that its requests are sent
     * under now, while it is fresh and has not been withdrawn, and null
     * otherwise. Its [lastAttempt][ReplicaVerification.lastAttempt] is the
     * replica's most recent attempt, as
     * [EnclaveHttpClient.lastVerificationAttempt] describes: a failed
     * attempt replaces an earlier success there, though `current` keeps
     * that success while the failure leaves it valid.
     */
    public fun replicas(): List<ReplicaVerification> = router.replicaVerifications

    /**
     * Returns the report of a verification, valid now, of a replica that
     * serves [model], verifying a replica first only if that is needed.
     * The replica is one that the gateway selects without a credential or
     * cache hints, since no request asks for it: the gateway is asked the
     * first time, and that replica's report is returned while it stays
     * valid. With [GatewayOptions.catalog], replicas are tried in the order
     * of the model's entry. A request for the model may still go to
     * another replica, which is verified in the same way before anything
     * is sealed to it. It is safe to call from the main thread.
     *
     * @throws ConfigurationException if the client is closed or does not
     *   serve [model]: the gateway does not serve it, or names no usable
     *   project or repository for it.
     * @throws NetworkException if the gateway cannot be asked for a
     *   replica, or no replica's attestation document can be fetched.
     * @throws AttestationException if no replica of the model is to be
     *   trusted, or the gateway names another project or repository for
     *   the model than its pin does.
     */
    @Throws(IOException::class, CancellationException::class)
    public suspend fun ensureVerified(model: String): VerificationReport = router.ensureVerified(model)

    /**
     * Verifies again the replica that [ensureVerified] would return for
     * [model], even if its verification is still valid, and returns the new
     * report. It tries the model's replicas as [ensureVerified] tries them,
     * verifying each again, and stops at the first that passes. Each
     * failure follows the rule that
     * [EnclaveHttpClient.reverify] describes, for its replica: an
     * [AttestationException] withdraws the replica's verification, so this
     * moves on to the next replica, which the gateway is asked for, at most
     * 3 times, unless a catalog lists it, as [ensureVerified] then does,
     * and passes over a replica that had no verification in the same way. A
     * failure of any other kind, such as a [NetworkException], keeps the
     * replica's verification while it is valid, and requests for [model]
     * still go to that replica, so this stops there and throws that
     * failure. When no replica passes or keeps a valid verification, it
     * throws the last failure. The replicas after the one that it stops at
     * are not verified. It is safe to call from the main thread.
     *
     * @throws ConfigurationException if the client is closed or does not
     *   serve [model]: the gateway does not serve it, or names no usable
     *   project or repository for it, which is checked before any replica
     *   is verified.
     * @throws NetworkException as described above, or if the gateway
     *   cannot be asked for a replica.
     * @throws AttestationException if no replica of the model is to be
     *   trusted, or the gateway names another project or repository for
     *   the model than its pin does.
     */
    @Throws(IOException::class, CancellationException::class)
    public suspend fun reverify(model: String): VerificationReport = router.reverify(model)

    /**
     * Sends [request] through the gateway, sealed to a verified replica of
     * the model that it names, and returns the response as soon as its
     * headers arrive. The body streams as it is read, and the caller closes
     * the response. It is safe to call from the main thread: the request's
     * body is read, examined and sealed on background threads. Reading the
     * response's body, or closing it unread, is network I/O, and is not.
     *
     * The request must be on [baseUrl]'s origin, without credentials in its
     * URL and without a `Host` header, an `Ehbp-` header or
     * `X-Tinfoil-Enclave-Url`. Redirects are not followed. Every request
     * that the client sends to the gateway carries the SDK's name and its
     * version, in `Tinfoil-SDK` and `Tinfoil-SDK-Version`, in place of what
     * the caller wrote for either.
     *
     * **The model.** A request names its model in one of three ways: the
     * `model` member of a JSON object body, when it is a `POST` with the
     * content type `application/json`; the one `model` field of a
     * `multipart/form-data` upload; or the header `X-Tinfoil-Model`, which
     * wins over both and which every other request needs. The client copies
     * the name into that header for the gateway. A request that names no
     * model is refused before anything is looked up for it, but for the
     * one below.
     *
     * **The model list.** A `GET` without a body whose path ends with
     * `/models` asks for the model list, which the gateway answers itself.
     * It names no model and has nothing to seal, so it is sent to the gateway as it is: no
     * header is added to it but those two, nothing is sealed, and no replica is selected
     * or verified. The gateway's response is returned as it is. The list
     * is not attested, and nothing depends on it: a model that it lists is
     * verified like any other when a request names it.
     *
     * To find the model, a JSON body is read into memory here, before
     * anything is sent, and so is an upload that has no `X-Tinfoil-Model`
     * header; at most 64 MiB are read, and a larger body is refused. An
     * upload with the header is streamed as it is.
     *
     * **Bodies that could be read in two ways.** The client routes a
     * request by the model that it reads, and the server reads the body
     * for itself, so a body in which the two could find different things
     * is refused before anything is sent, with or without the header:
     * - a JSON body that is not exactly one JSON value in UTF-8, by the
     *   strict grammar: no byte order mark, no other encoding, no `NaN`,
     *   comments or trailing commas;
     * - a JSON object that names `model`, `user_cache_secret` or
     *   `cache_salt` more than once at its top level, in any spelling;
     * - a JSON object with a top-level member whose name differs from one
     *   of those three only by case, such as `Model`, which a server that
     *   ignores case would take for it; and
     * - an upload that does not have exactly one `model` field, that is
     *   not written strictly, or whose `model` field carries a header that
     *   says how it is encoded.
     *
     * A JSON body that is valid and is not an object, such as an array,
     * names no model; with the header, it is sealed and sent as it is. With
     * the header, the client verifies a replica of the model that the
     * header names, and does not compare it with the body.
     *
     * **The prompt cache.** On a `POST` with the content type
     * `application/json` whose path ends in `/chat/completions`,
     * `/completions` or `/responses` and whose body is a JSON object, the
     * members `user_cache_secret` and `cache_salt` are set to two values
     * that are derived on this device from the client's cache secret, or
     * from the body's own `user_cache_secret` when that is a non-empty
     * string, in place of what the caller wrote for either. On those
     * requests no secret leaves the device, and no credential enters what
     * does. The header `X-Tinfoil-Cache-Hints`, which the gateway reads to
     * keep a conversation on one replica, is set to keyed tokens, under a
     * key that is derived from the same secret, of the body's
     * `prompt_cache_key`, of the start of its tools, of its system message
     * and of its first user message, and of that whole message, with the
     * size of the body. A token is left out when the body has nothing for
     * it. These edits rewrite only those two members in the body's text:
     * every other byte is sent as it was given, so a number keeps all its
     * digits.
     *
     * Every other request is sealed and sent as it was given, without a
     * cache scope: any other path, method or content type, and a JSON body
     * that is not an object. Nothing that is derived from the client's
     * secret is added to such a request. A `user_cache_secret` member that
     * the caller put in such a body is not changed: it is sent as written,
     * inside the sealed body, to the verified replica and to no one else.
     *
     * **Replicas.** The client remembers one replica for each model and
     * each value of the cache hints without the size of the body, for the
     * 1024 that it used last, and for the model alone for a request without
     * hints. The remembered replica is used while it verifies, and is
     * forgotten when it no longer does. A request that none is remembered
     * for asks the gateway for one: the request for
     * it carries the model, the `Authorization` header and the cache
     * hints, and a replica that cannot be verified, or that the client's
     * verification check rejects, is left out of the next answer, for at
     * most 3 answers. With [GatewayOptions.catalog], the hosts of the
     * model's entry are tried instead, in a random order, and at most
     * 16 of them. If the gateway answers that it routed the request
     * to another replica, which cannot open it, that replica is verified in
     * the same way, is remembered in place of the first, and the request is
     * sealed to it and sent again, up to 3
     * times; and a request is sent once more after a replica turns out not
     * to hold its attested key and has been verified again. So one call can
     * send a request up to 8 times, each time sealed to a replica that
     * verified, and only if its body can be written again; a JSON body
     * always can, since it is read into memory. Cancel the coroutine to
     * stop that.
     *
     * The client keeps the verifications and the connections of the 256
     * replicas that it used last, and of any other that is in use: a
     * replica is in use until the response of every request to it is
     * closed, so close each response. A replica that it lets go is
     * forgotten for every request, and is verified again before it is used
     * again.
     *
     * A response without a body of its own to seal is not authenticated:
     * an error status that the gateway answers by itself is returned as it
     * is. So is the gateway's refusal to select a replica for the request,
     * such as a `404` for a model that it does not serve or a `503` for one
     * without a healthy replica: its answer is the request's response, with
     * its status, headers and body, and nothing is verified or sealed. If a
     * replica that it selected for the request failed verification before,
     * the request fails with that failure instead.
     *
     * @throws ConfigurationException for a request that is refused, a
     *   model that the client does not serve, and a closed client.
     * @throws NetworkException if the gateway cannot be asked for a
     *   replica, no replica's attestation document can be fetched, or the
     *   gateway keeps routing the request away from the replica that it
     *   was sealed to.
     * @throws AttestationException if no replica of the model is to be
     *   trusted, the gateway names another project or repository for the
     *   model than its pin does, or the replica does not hold the verified
     *   key.
     * @throws IOException for any other failure to exchange the request,
     *   as the HTTP client reports it.
     */
    @Throws(IOException::class, CancellationException::class)
    public suspend fun execute(request: Request): Response = router.send(request)

    /**
     * Sends [request] as [execute] does, and returns the response together
     * with its session recovery token: the key material that can open this
     * one response again later, without this client. The token is that of
     * the request that was answered, if the request was sent more than
     * once, and is null for a response that is not sealed; see
     * [RecoverableResponse].
     */
    @Throws(IOException::class, CancellationException::class)
    public suspend fun executeRecoverable(request: Request): RecoverableResponse = router.sendRecoverable(request)

    /**
     * Prepares [request] as a call that follows the rules of [execute], for
     * code that is written against OkHttp. Nothing is checked or sent until
     * the call is executed or enqueued; the call's failures are
     * [IOException]s, and its timeout spans everything from the choice of
     * a replica to the last byte of the response body. A blocking
     * [Call.execute] blocks its thread for all of that, so it is never for
     * the main thread.
     */
    override fun newCall(request: Request): Call = AttestedCall(router, request)

    /**
     * Closes the client. Later requests and verifications fail with a
     * [ConfigurationException], verifications in progress and the requests
     * in flight are cancelled, and every connection is closed. Nothing of
     * the client runs afterwards. Closing again does nothing.
     *
     * It is safe to call from any thread, the main thread included, and
     * returns at once: the client refuses requests from then on, and the
     * cancelling and the closing of connections follow on a background
     * thread.
     */
    override fun close() {
        router.close()
    }

    /** Names the gateway, and nothing that is secret. */
    override fun toString(): String = "GatewayHttpClient(baseUrl=$baseUrl)"

    public companion object {
        /** The URL of Tinfoil's gateway, its origin, which a client uses unless it is given another. */
        // Not a `const`: the compiler would copy a constant's value into
        // the code that reads it, which would then keep the URL that it was
        // compiled against.
        public val DEFAULT_URL: String = GatewayRouter.DEFAULT_URL

        /**
         * Creates a client for the gateway, without any network I/O: a
         * model's replica is selected and verified when a request first
         * needs it, so a gateway that cannot be reached fails there.
         *
         * Everything is an option, set in the block that [options] is and
         * described by [GatewayOptions]:
         *
         * ```
         * val client = GatewayHttpClient.create {
         *     modelPins = mapOf("a-model" to ModelPin(project = "tinfoil-inference/a-model"))
         * }
         * ```
         *
         * Every option is checked here. The pins may name models that the
         * gateway does not serve, and a request for such a model fails.
         *
         * It is safe to call from the main thread. [options] runs once, on
         * the calling thread, before anything else, and what it set is
         * copied as it returns; what it throws is thrown from here as it
         * is. The options are then checked, which loads the native
         * verifier library the first time, on a background thread. A
         * caller that is cancelled just as the client is made does not
         * receive it, and the client is closed.
         *
         * @param options Sets the options; see [GatewayOptions]. Without
         *   it, every option has its default.
         * @throws ConfigurationException if an option is invalid.
         */
        @Throws(IOException::class, CancellationException::class)
        public suspend fun create(options: GatewayOptions.() -> Unit = {}): GatewayHttpClient =
            create(Internals(), options)

        /** [create] with the parts that tests replace. */
        @JvmSynthetic
        internal suspend fun create(internals: Internals, options: GatewayOptions.() -> Unit): GatewayHttpClient =
            create(gatewaySettings(options), internals)

        /** [create] with options that were read already. */
        @JvmSynthetic
        internal suspend fun create(settings: GatewaySettings, internals: Internals): GatewayHttpClient = Background.creating {
            // Checking the options calls into the verifier library, so it
            // runs on a background thread, so that any thread may call
            // this.
            unverified(settings, internals)
        }

        /**
         * A client with every option checked, on the calling thread.
         * Nothing here performs I/O.
         */
        @JvmSynthetic
        internal fun unverified(settings: GatewaySettings, internals: Internals): GatewayHttpClient = GatewayHttpClient(
            GatewayRouter.create(
                settings.modelPins, settings.url, settings.policy,
                settings.userCacheSecret, settings.verificationCheck, settings.onVerificationAttempt, settings.catalog,
                internals,
            ),
        )

        /**
         * Fetches the catalog of the gateway at the root of [host], a host
         * with an optional port, from `https://<host>/catalog`, and
         * returns the models in it that a client can be
         * routed to: those whose replicas run a repository of Tinfoil's,
         * `tinfoilsh/<name>`, or a config registry project of Tinfoil's
         * model enclaves, `tinfoil-inference/<name>`, named without a tag,
         * a revision or a digest, and that have at least one replica. A
         * client fetches no catalog by itself: this is for a caller that
         * chooses replicas with [GatewayOptions.catalog].
         *
         * The catalog is fetched over HTTPS only, redirects included,
         * within 10 seconds and 2 MiB, and it is not trusted: it says where
         * replicas are, and proves nothing about them. It is safe to call
         * from the main thread.
         *
         * @throws ConfigurationException if [host] is not a host.
         * @throws NetworkException if the catalog cannot be fetched or
         *   read.
         */
        @Throws(IOException::class, CancellationException::class)
        public suspend fun fetchCatalog(host: String): Catalog = fetchCatalog(host, Internals())

        /** [fetchCatalog] with the parts that tests replace. */
        @JvmSynthetic
        internal suspend fun fetchCatalog(host: String, internals: Internals): Catalog {
            val url = GatewayCatalog.url(host)
            // The fetch, the reading of what it returns and the closing of
            // its connections run on a background thread.
            return withContext(Background.dispatcher) {
                val fetcher = GatewayCatalog.fetcher(internals.http)
                try {
                    GatewayCatalog.fetch(url, fetcher)
                } finally {
                    fetcher.close()
                }
            }
        }
    }
}
