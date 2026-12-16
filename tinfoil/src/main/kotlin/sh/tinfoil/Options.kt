package sh.tinfoil

import sh.tinfoil.internal.GatewaySettings
import sh.tinfoil.internal.RouteSettings

/**
 * Marks the receivers of the options blocks that the clients' `create`
 * functions take, so that a block that is nested in another, such as the
 * `openAI { }` of the OpenAI clients, sets only its own options: inside it,
 * an option of the outer block is a compile error unless it is named with
 * its receiver.
 */
@DslMarker
@Target(AnnotationTarget.CLASS, AnnotationTarget.TYPE)
public annotation class TinfoilOptionsDsl

/**
 * The options of [EnclaveHttpClient.create], which are set in the block that
 * it takes:
 *
 * ```
 * val client = EnclaveHttpClient.create("enclave.example.com", Trust.RepoPin("org/repo")) {
 *     transport = Transport.Ehbp(proxyUrl = "https://proxy.example.com/")
 * }
 * ```
 *
 * An option that the block does not set keeps its default. The block runs
 * once, on the thread that called `create`, before anything is checked or
 * contacted, and what it set is copied as it returns: the client is made
 * from those copies, so a change to this object after the block has returned
 * changes nothing. The object is for the block alone and is not safe to
 * share between threads.
 *
 * For the string options, only null means that the option is not set: an
 * empty string is refused by `create`, with a [ConfigurationException],
 * before anything is contacted.
 */
@TinfoilOptionsDsl
public class EnclaveOptions internal constructor() {
    /**
     * How requests are protected: [Transport.Tls], the default, protects
     * the whole exchange on a direct connection; [Transport.Ehbp] protects
     * only bodies, and works through a proxy, its
     * [proxyUrl][Transport.Ehbp.proxyUrl], which must not be on the
     * enclave's own origin.
     */
    public var transport: Transport = Transport.Tls

    /**
     * How the client obtains the enclave's attestation documents: null, the
     * default, fetches them directly from the enclave; an
     * [AttestationRelay] fetches them through a relay, such as one on the
     * application's own origin; and a function of the caller's can obtain
     * them any other way. It is used for every verification, the first and
     * every later one. A document is verified however it was obtained; see
     * [AttestationFetcher].
     */
    public var fetchAttestation: AttestationFetcher? = null

    /**
     * The checks that apply on top of the trust argument of
     * [EnclaveHttpClient.create]: register pins, the freshness bound and
     * who vouches for the runtime and platform artifacts. The default keeps
     * every default; see [Policy].
     */
    public var policy: Policy = Policy()

    /**
     * Called with the verified facts of each verification that passes the
     * trust argument and [policy], before the enclave's keys are used; it
     * throws to reject the enclave. It is not called for a verification
     * that fails. It must not call back into the client.
     */
    public var verificationCheck: VerificationCheck? = null

    /**
     * Called once for every attempt to verify the enclave, in `create` and
     * later, whether it passes or fails: with the enclave's host, and that
     * attempt's own outcome, its [VerificationReport] or the
     * [TinfoilException] that it failed with, in the form that
     * [EnclaveHttpClient.lastVerificationAttempt] returns it, though by the
     * time that an attempt that was tried again is reported,
     * [EnclaveHttpClient.lastVerificationAttempt] may describe a later
     * one. An attempt that is tried again is reported too, and so
     * is each verification that a refused key, a freshness deadline or
     * [EnclaveHttpClient.reverify] starts; a verification that concurrent
     * callers share is one attempt. An attempt that
     * [EnclaveHttpClient.close] ends is not reported.
     *
     * It only observes: it cannot change the outcome, and anything that it
     * throws is ignored. It is called once the verification is over, on a
     * thread of the client's and outside the client's locks, so it may call
     * back into the client; requests that waited for the verification, and
     * `create` itself, may already have gone on by then. It may be called
     * from several threads. Keep it fast: it holds a thread of the client's
     * verifications while it runs.
     */
    public var onVerificationAttempt: ((host: String, attempt: VerificationAttempt) -> Unit)? = null

    /** The options as they are now, copied. */
    @JvmSynthetic
    internal fun snapshot(): RouteSettings = RouteSettings(
        transport, fetchAttestation, null, policy, null, verificationCheck, onVerificationAttempt,
    )
}

/**
 * The options of [RouterHttpClient.create], which are set in the block that
 * it takes:
 *
 * ```
 * val client = RouterHttpClient.create { userCacheSecret = secret }
 * ```
 *
 * An option that the block does not set keeps its default. The block runs
 * once, on the thread that called `create`, before anything is checked or
 * contacted, and what it set is copied as it returns: the client is made
 * from those copies, so a change to this object after the block has returned
 * changes nothing. The object is for the block alone and is not safe to
 * share between threads.
 *
 * For the string options, only null means that the option is not set: an
 * empty string is refused by `create`, with a [ConfigurationException],
 * before anything is contacted.
 */
@TinfoilOptionsDsl
public class RouterOptions internal constructor() {
    /**
     * How requests are protected: [Transport.Tls], the default, protects
     * the whole exchange on a direct connection; [Transport.Ehbp] protects
     * only bodies, and works through a proxy, its
     * [proxyUrl][Transport.Ehbp.proxyUrl], which forwards each request to
     * the router that the request's `X-Tinfoil-Enclave-Url` header names.
     * Discovery runs as without one, and the router that it chooses is
     * verified again through [fetchAttestation], or directly, and not
     * through the proxy. The proxy opens the connection to the host that the
     * header names, and this SDK cannot hold that connection to the attested
     * key: the router source is then trusted not to pair a host with another
     * router's attestation document, since such a host would receive every
     * header, the API key included, though not the sealed bodies. See
     * [RouterAttestationFetcher].
     */
    public var transport: Transport = Transport.Tls

    /**
     * How the client obtains attestation documents: null, the default,
     * fetches them directly from each router; an [AttestationRelay]
     * fetches them through a relay, such as one on the application's own
     * origin; and a function of the caller's can obtain them any other way.
     * It is used for the fallback, and whenever the chosen router is
     * verified again. The documents of the candidates that discovery tries
     * come from [fetchRouterAttestation] instead. A document is verified
     * however it was obtained; see [AttestationFetcher].
     */
    public var fetchAttestation: AttestationFetcher? = null

    /**
     * How the client obtains each candidate router together with its
     * attestation document: null, the default, fetches them from
     * `https://atc.tinfoil.sh/router-attestation`; a [RouterAttestationRelay]
     * fetches them through a relay, such as one on the application's own
     * origin; and a function of the caller's can obtain them any other way.
     * Discovery runs on its candidates as on Tinfoil's: it verifies each
     * one, excludes the ones that fail from the next fetch, and falls back
     * to `inference.tinfoil.sh` when a fetch fails. See
     * [RouterAttestationFetcher] for what the router source is trusted with.
     */
    public var fetchRouterAttestation: RouterAttestationFetcher? = null

    /**
     * The checks that apply on top of the router's fixed trust, its
     * repository `tinfoilsh/confidential-model-router`: register pins, the
     * freshness bound and who vouches for the runtime and platform
     * artifacts. The default keeps every default; see [Policy].
     */
    public var policy: Policy = Policy()

    /**
     * The prompt-cache scope of the client's requests. Two values that are
     * derived from it are set in the
     * JSON body of a `POST` to a chat, completions or responses path, and
     * such a request is refused if its body cannot be examined; see
     * [RouterHttpClient.execute]. The secret itself is never sent. Requests
     * with the same secret, under the
     * same API key, share cached prompt prefixes. Null or empty selects a
     * random secret that is generated once in each process, kept only in
     * memory, and shared by every client in the process that is given none;
     * no environment variable or file is read, and nothing is written. Set
     * one to keep the scope across processes or devices, and a non-empty
     * `user_cache_secret` in a request's body to give each of a server's
     * users a scope of their own. Use an opaque random value, not a user ID
     * or an API key.
     */
    public var userCacheSecret: String? = null

    /**
     * Called with the verified facts of each verification that passes
     * [policy], before the router's keys are used: for each router that is
     * tried in `create`, and whenever the client verifies again. It throws
     * to reject the router; in `create`, that router is then excluded, and
     * another candidate is obtained. It
     * is not called for a verification that fails. It must not call back
     * into the client.
     */
    public var verificationCheck: VerificationCheck? = null

    /**
     * Called once for every attempt to verify a router, whether it passes
     * or fails: with the router's host, and the attempt's outcome: its
     * [VerificationReport], or the [TinfoilException] that it failed with.
     * In `create` it is called for each router that is tried, the ones
     * that are passed over and the fallback included, each with its own
     * host; afterwards, for each attempt to verify the router that the
     * client chose, as [EnclaveOptions.onVerificationAttempt] describes.
     * [RouterHttpClient.lastVerificationAttempt] describes the chosen router.
     *
     * It only observes: it cannot change the outcome, and anything that it
     * throws is ignored. It is called once the verification is over, on a
     * thread of the client's and outside the client's locks, so it may call
     * back into the client. It may be called from several threads. Keep it
     * fast: it holds a thread of the client's verifications while it runs.
     */
    public var onVerificationAttempt: ((host: String, attempt: VerificationAttempt) -> Unit)? = null

    /** The options as they are now, copied. */
    @JvmSynthetic
    internal fun snapshot(): RouteSettings = RouteSettings(
        transport, fetchAttestation, fetchRouterAttestation, policy, userCacheSecret, verificationCheck, onVerificationAttempt,
    )
}

/**
 * The options of [GatewayHttpClient.create], which are set in the block
 * that it takes:
 *
 * ```
 * val client = GatewayHttpClient.create {
 *     modelPins = mapOf("a-model" to ModelPin(project = "tinfoil-inference/a-model"))
 * }
 * ```
 *
 * **Experimental: the gateway route is new, and this API may change or be
 * removed in a later release.**
 *
 * An option that the block does not set keeps its default. The block runs
 * once, on the thread that called `create`, before anything is checked or
 * contacted, and what it set is copied as it returns: the client is made
 * from those copies, so a change to this object, or to a map that it was
 * given, after the block has returned changes nothing. The object is for
 * the block alone and is not safe to share between threads.
 *
 * For the string options, only null means that the option is not set: an
 * empty string is refused by `create`, with a [ConfigurationException],
 * before anything is contacted.
 */
@ExperimentalTinfoilApi
@TinfoilOptionsDsl
public class GatewayOptions internal constructor() {
    /**
     * The `tinfoil-inference` config registry project that each of these
     * models must be launched from, or the repository that it must run for
     * a deprecated repository pin, by the model's name as requests give it,
     * and optionally a trust policy for the model. A model that it does not
     * name is served only from the `tinfoil-inference` config registry
     * project that the gateway, or the [catalog], names for it, which its
     * replicas are verified against; a request for any other model fails
     * with a [ConfigurationException] before anything is sealed. It is
     * empty by default. The map is copied when the block returns.
     */
    public var modelPins: Map<String, ModelPin> = emptyMap()

    /**
     * The gateway's URL: its origin, or the URL that it is mounted under.
     * Null selects Tinfoil's gateway, [GatewayHttpClient.DEFAULT_URL],
     * `https://inference-gateway.tinfoil.sh/`. It must be an absolute
     * `https` URL without user information, a query or a fragment. Its path,
     * if any, is where the gateway is mounted, not the API path, as for the
     * proxy URL of [Transport.Ehbp]: requests, the replica attestation, the
     * attestation relay and an OpenAI client's API path, `/v1/` by default,
     * all join under it, whether or not it ends with `/`. So with
     * `https://gateway.example/tinfoil`, a replica is asked for at
     * `https://gateway.example/tinfoil/replica-attestation`, attestation documents are
     * fetched through `https://gateway.example/tinfoil/.well-known/tinfoil-attestation`,
     * and chat completions go to
     * `https://gateway.example/tinfoil/v1/chat/completions`.
     */
    public var url: String? = null

    /**
     * The checks that apply to the replicas of the models without a pin and
     * of the pins without a policy of their own, on top of the repository or
     * the project that each is verified against. A pin's own policy replaces
     * this one entirely. It is checked by `create` even if every pin has a
     * policy of its own. The default keeps every default; see [Policy].
     */
    public var policy: Policy = Policy()

    /**
     * The prompt-cache scope of the client's requests; see
     * [GatewayHttpClient.execute]. Requests with the same secret, under the
     * same API identity, share cached prompt prefixes: nothing but the
     * secret enters what the client sends for it, so give no two callers
     * whose caches are to be kept apart the same one. A non-empty
     * `user_cache_secret` string in a request's body is used in its place,
     * so a server can give each of its users a cache of their own. Null
     * selects a random secret that is generated once in each process,
     * kept only in memory, and shared by every client in the process that
     * is given none, and an empty one selects it too; no environment
     * variable or file is read, and nothing is written. Set one to keep the
     * scope across processes or devices. Use an opaque random value, not a user ID or an API key: the gateway
     * sees cache hints that are keyed on it, and could test guesses of a
     * secret that can be guessed, and then of the prompt.
     */
    public var userCacheSecret: String? = null

    /**
     * Called with the verified facts of each replica's verification that
     * passes its trust policy, before the replica's key is used, and
     * whenever a replica is verified again. It throws to reject the
     * replica, and another replica of the model is then tried. It is not called for a verification that fails. It must
     * not call back into the client.
     */
    public var verificationCheck: VerificationCheck? = null

    /**
     * Called once for every attempt to verify a replica, whether it passes
     * or fails: with the replica's host or label, and the attempt's outcome: its
     * [VerificationReport], or the [TinfoilException] that it failed with,
     * as [EnclaveOptions.onVerificationAttempt] describes for one
     * enclave.
     *
     * It only observes: it cannot change the outcome, and anything that it
     * throws is ignored. It is called once the verification is over, on a
     * thread of the client's and outside the client's locks, so it may call
     * back into the client. It may be called from several threads. Keep it
     * fast: it holds a thread of the client's verifications while it runs.
     */
    public var onVerificationAttempt: ((host: String, attempt: VerificationAttempt) -> Unit)? = null

    /**
     * Called for every request, and by [GatewayHttpClient.ensureVerified]
     * and [GatewayHttpClient.reverify], to say which replicas serve each
     * model: the client then chooses each request's replica among the
     * hosts of the model's entry, for every credential, and never asks the
     * gateway to select one. It is called on the thread that makes the
     * request, so it must be fast, and safe to call from several threads.
     * Its entries are held to the same rule as what the gateway names: a
     * model with neither a `tinfoilsh/<name>` repository nor a
     * `tinfoil-inference/<name>` project, or that has no replicas, is not
     * served. With null, the gateway selects: the client asks it for a
     * replica, which comes with its attestation document, when it knows
     * none for a request, and then uses the replicas that the gateway
     * names. [GatewayHttpClient.fetchCatalog] reads a gateway's catalog.
     */
    public var catalog: (() -> Catalog)? = null

    /** The options as they are now, copied. */
    @JvmSynthetic
    internal fun snapshot(): GatewaySettings = GatewaySettings(
        LinkedHashMap(modelPins), url, policy, userCacheSecret, verificationCheck,
        onVerificationAttempt, catalog,
    )
}

// Each of these runs the caller's block once, on the calling thread, and
// returns copies of what it set. Whatever the block throws is the caller's
// own failure, and passes through.

@JvmSynthetic
internal fun enclaveSettings(options: EnclaveOptions.() -> Unit): RouteSettings =
    EnclaveOptions().apply(options).snapshot()

@JvmSynthetic
internal fun routerSettings(options: RouterOptions.() -> Unit): RouteSettings =
    RouterOptions().apply(options).snapshot()

@ExperimentalTinfoilApi
@JvmSynthetic
internal fun gatewaySettings(options: GatewayOptions.() -> Unit): GatewaySettings =
    GatewayOptions().apply(options).snapshot()
