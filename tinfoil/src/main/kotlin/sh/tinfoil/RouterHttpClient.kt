package sh.tinfoil

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ensureActive
import okhttp3.Call
import okhttp3.HttpUrl
import okhttp3.Request
import okhttp3.Response
import sh.tinfoil.internal.EnclaveConnection
import sh.tinfoil.internal.Background
import sh.tinfoil.internal.Internals
import sh.tinfoil.internal.RouteSettings
import sh.tinfoil.internal.RouterDiscovery
import sh.tinfoil.internal.RouterSource
import sh.tinfoil.internal.requireNotEmpty
import sh.tinfoil.internal.transport.AttestedCall
import sh.tinfoil.internal.transport.Urls
import sh.tinfoil.internal.transport.UserCacheSecret
import sh.tinfoil.internal.verification.AttestationVerifier
import sh.tinfoil.internal.verification.DocumentFetcher
import sh.tinfoil.internal.verification.VerifierInputs
import java.io.IOException
import kotlin.coroutines.coroutineContext

/**
 * An HTTP client whose requests reach only the attested Tinfoil router that
 * it chose when it was created.
 *
 * Tinfoil's routers are enclaves that forward inference requests to the
 * models. [create] picks one, verifies it and returns a client that is bound
 * to it. From then on the client behaves as an [EnclaveHttpClient] for that
 * router: every request waits for a verification that is valid at that
 * moment, goes out under the keys that the verification endorses, and the
 * client verifies the same router again by itself when a verification
 * reaches its freshness deadline or the router stops holding the verified
 * key. A client never moves to another router; to choose again, create
 * another client.
 *
 * Send requests with [execute], or hand the client, which is an OkHttp
 * [Call.Factory], to a library that is built on OkHttp.
 *
 * A client holds threads and connections until it is [closed][close]. It is
 * safe to use from several threads and coroutines at once.
 */
public class RouterHttpClient private constructor(
    private val connection: EnclaveConnection,
) : AttestedHttpClient {
    /**
     * The router that the client chose and verifies: its host, with a port
     * when discovery was given one.
     */
    public val enclave: String get() = connection.enclave

    /**
     * The URL that requests are sent under: the router's own origin,
     * `https://<enclave>/`, or the proxy that the client was created with.
     * Resolve request paths against it, as in `baseUrl.resolve("v1/models")`.
     */
    override val baseUrl: HttpUrl get() = connection.baseUrl

    /** How the client protects its requests, as it was created with. */
    public val transport: Transport get() = connection.transport

    /**
     * Returns the report of the chosen router's verification that the
     * client's requests are sent under now, without any I/O, as
     * [EnclaveHttpClient.currentVerification] does: null before the first
     * verification passes, once it has reached its freshness deadline, and
     * after the router refused its key or a verification that was to
     * replace it failed with an [AttestationException]. The client does
     * not verify again in the background, so after the deadline it is null
     * until the next request or [ensureVerified].
     */
    public fun currentVerification(): VerificationReport? = connection.currentVerification

    /**
     * Returns the outcome of the most recent attempt to verify the router
     * that the client chose, without any I/O, as
     * [EnclaveHttpClient.lastVerificationAttempt] does: its report, or the
     * [TinfoilException] that it failed with. The routers that
     * `create` tried and passed over are not described here; see
     * [RouterOptions.onVerificationAttempt]. A report that it returns may
     * have reached its freshness deadline or been withdrawn since;
     * [currentVerification] returns the verification that requests are
     * sent under now.
     */
    public fun lastVerificationAttempt(): VerificationAttempt? = connection.lastVerificationAttempt

    /**
     * Returns the report of a verification of the router that is valid
     * now, verifying first only if the last one has reached its freshness
     * deadline, the router has rejected its key, or a verification that was
     * to replace it has failed with an [AttestationException]. It behaves as
     * [EnclaveHttpClient.ensureVerified] does, and is safe to call from the
     * main thread.
     *
     * @throws ConfigurationException if the client is closed.
     * @throws NetworkException if the attestation document cannot be fetched.
     * @throws AttestationException if the router is not to be trusted. When
     *   the verifier rejected the document, its cause is a
     *   [VerificationException] with the report.
     */
    @Throws(IOException::class, CancellationException::class)
    public suspend fun ensureVerified(): VerificationReport = connection.ensureVerified()

    /**
     * Verifies the same router again, even if the last verification is still
     * valid, and returns the new verification's report. It behaves as
     * [EnclaveHttpClient.reverify] does: an [AttestationException]
     * withdraws the last verification, so that the next request verifies
     * the router again, and any other failure leaves a verification that is
     * still valid in use. Either way the client keeps its router: it never
     * chooses another one. It is safe to call from the main thread.
     */
    @Throws(IOException::class, CancellationException::class)
    public suspend fun reverify(): VerificationReport = connection.reverify()

    /**
     * Sends [request] to the router and returns the response as soon as its
     * headers arrive. The body streams as it is read, and the caller closes
     * the response. It is safe to call from the main thread; reading the
     * response's body, or closing it unread, is not.
     *
     * The rules are those of [EnclaveHttpClient.execute]: the request must be
     * on [baseUrl]'s origin, without credentials in its URL or a `Host`
     * header; it waits for a valid verification; redirects are not followed;
     * and the HTTP client may send a request again by itself unless its body
     * can be written only once or is sealed. With [Transport.Tls] it is
     * written only to a connection that carries the attested key. With
     * [Transport.Ehbp] only its body is sealed, to the attested HPKE
     * key: its method, URL and headers are not, nor is a request without a
     * body or the response to it; see [EnclaveHttpClient.execute] for all
     * that this mode changes. One thing is stricter here than there: the
     * caller did not choose the router's host, so a connection that goes
     * to the router itself, and not to a proxy, must present the attested
     * TLS key in this mode too, and a router that presents another key is
     * verified again and then refused, exactly as with [Transport.Tls].
     * Through a proxy, the connection is the proxy's, and is validated as
     * any HTTPS connection is.
     *
     * The body of a `POST` whose path ends in `/chat/completions`,
     * `/completions` or `/responses` is scoped before it is sealed, if it
     * is one JSON object: its members `user_cache_secret` and `cache_salt`
     * are set to two values that are derived from the client's user cache
     * secret, in place of what the caller wrote for either. A non-empty
     * `user_cache_secret` string in the body is the secret that they are
     * derived from instead, so a server can give each of its users a cache
     * of their own. Neither secret is sent, and no credential enters the
     * two values. The rest of the body is sent byte for byte as it was
     * given, and the request's `Content-Length` is that of the new body.
     * Only a member with exactly one of the two names counts: one whose
     * name differs only by case, such as `User_Cache_Secret`, is left as it
     * was written, and the client's member is added beside it.
     * Any other body is sent unchanged: one that is not a JSON object in
     * UTF-8, one that names either member more than once, and a body of
     * more than 64 MiB that declares its
     * length or can be written again, which a router refuses for its size.
     * To decide, the body is read into memory before the request is sent:
     * it is written once, then, and what it wrote is what is sent. A
     * request to one of those paths whose body cannot be examined is
     * refused with a [ConfigurationException] before anything is sent, so
     * that it does not land in the cache that the API key's other clients
     * share: a duplex body, and a body that declares no length, can be
     * written only once and is longer than 64 MiB.
     *
     * @throws ConfigurationException for a request that is refused.
     * @throws NetworkException if the router has to be verified again and
     *   its attestation document cannot be fetched, or if the TLS handshake
     *   of a pinned connection fails, such as with a server that does not
     *   accept TLS 1.3.
     * @throws AttestationException if the router is not to be trusted, or
     *   does not hold the verified key.
     * @throws IOException for any other failure to exchange the request,
     *   as the HTTP client reports it.
     */
    @Throws(IOException::class, CancellationException::class)
    public suspend fun execute(request: Request): Response = connection.send(request)

    /**
     * Sends [request] as [execute] does, and returns the response together
     * with its session recovery token: the key material that can open this
     * one response again later, without this client. It behaves as
     * [EnclaveHttpClient.executeRecoverable] does: it requires
     * [Transport.Ehbp], and the token, which is secret key material, is
     * null for a response that is not sealed.
     */
    @Throws(IOException::class, CancellationException::class)
    public suspend fun executeRecoverable(request: Request): RecoverableResponse = connection.sendRecoverable(request)

    /**
     * Prepares [request] as a call that follows the rules of [execute], for
     * code that is written against OkHttp. Nothing is checked or sent until
     * the call is executed or enqueued. It behaves as
     * [EnclaveHttpClient.newCall] does: a blocking [Call.execute] is never
     * for the main thread.
     */
    override fun newCall(request: Request): Call = AttestedCall(connection, request)

    /**
     * Closes the client. Later requests and verifications fail with a
     * [ConfigurationException], a verification in progress and the requests
     * in flight are cancelled, and every connection is closed. Closing again
     * does nothing.
     *
     * It is safe to call from any thread, the main thread included, and
     * returns at once: the client refuses requests from then on, and the
     * cancelling and the closing of connections follow on a background
     * thread.
     */
    override fun close() {
        connection.close()
    }

    public companion object {
        /**
         * Creates a client for one of Tinfoil's routers, verified before
         * this returns.
         *
         * The router is the first candidate that verifies and holds its
         * attested TLS key. Each candidate comes from Tinfoil's endpoint,
         * `https://atc.tinfoil.sh/router-attestation`, or from
         * [fetchRouterAttestation][RouterOptions.fetchRouterAttestation],
         * together with its attestation document for a fresh nonce. A
         * candidate is only a proposal, and is not trusted. Its document is
         * verified against that nonce and against Tinfoil's router by name,
         * exactly as the document of an enclave that the caller names would
         * be. A host could pass that by handing on a genuine router's
         * attestation document, so it must also present the TLS key that
         * the document endorses, on a connection that is opened to check
         * that and carries no request. The client's later connections to
         * the router are pinned to that key in both transport modes. So
         * whatever the router source says, no request, header or body is
         * written directly to a host that does not hold a verified router's
         * TLS key; a forged source can only cost time, or decide which
         * genuine router is chosen. Through a
         * [proxy][Transport.Ehbp.proxyUrl], the proxy opens the connection
         * to the chosen host, and the router source is trusted not to name
         * an impostor; see [RouterAttestationFetcher].
         *
         * Candidates are tried one at a time, for at most 30 seconds in
         * all, every fetch included. A candidate whose document does not
         * verify, that cannot be reached, that does not present its
         * attested key or that the
         * [verification check][RouterOptions.verificationCheck] rejects is
         * excluded from the next fetch, and never tried again. If no
         * router is chosen, because a fetch failed, as when no router is
         * left to propose, or the time ran out, the client uses
         * `inference.tinfoil.sh`, which is verified through
         * [fetchAttestation][RouterOptions.fetchAttestation], or directly,
         * with one more attempt if the first fails; if that fails too, this
         * fails with its error. Its connections are pinned to its attested
         * key like any router's.
         *
         * Discovery always runs, whatever the transport and the fetchers.
         * The caller's cancellation ends it, and does not fall back.
         *
         * Everything is an option, set in the block that [options] is and
         * described by [RouterOptions]:
         *
         * ```
         * val client = RouterHttpClient.create { userCacheSecret = secret }
         * ```
         *
         * Every option is checked before any network I/O. Each call
         * chooses anew.
         *
         * It is safe to call from the main thread. [options] runs once, on
         * the calling thread, before anything else, and what it set is
         * copied as it returns; what it throws is thrown from here as it
         * is, and nothing is contacted. The options are then checked, which
         * loads the native verifier library the first time, and everything
         * is fetched and verified on background threads. A caller that is
         * cancelled just as the client is made does not receive it, and
         * the client is closed.
         *
         * @param options Sets the options; see [RouterOptions]. Without it,
         *   every option has its default.
         * @throws ConfigurationException if an option is invalid.
         * @throws NetworkException if no candidate was chosen and the
         *   attestation document of `inference.tinfoil.sh` cannot be
         *   fetched.
         * @throws AttestationException if no candidate was chosen and
         *   `inference.tinfoil.sh` is not to be trusted.
         */
        @Throws(IOException::class, CancellationException::class)
        public suspend fun create(options: RouterOptions.() -> Unit = {}): RouterHttpClient =
            create(Internals(), options)

        /** [create] with the parts that tests replace. */
        @JvmSynthetic
        internal suspend fun create(internals: Internals, options: RouterOptions.() -> Unit): RouterHttpClient =
            create(routerSettings(options), internals)

        /** [create] with options that were read already. */
        @JvmSynthetic
        internal suspend fun create(settings: RouteSettings, internals: Internals): RouterHttpClient = Background.creating {
            // Checking the options, which calls into the verifier library,
            // and everything after it run on a background thread, so that
            // any thread may call this.
            val transport = settings.transport
            val verificationCheck = settings.verificationCheck
            val onVerificationAttempt = settings.onVerificationAttempt
            // Everything down to the fallback's connection is checked
            // before any I/O.
            val proxy = (transport as? Transport.Ehbp)?.proxyUrl?.also { Urls.routeUrl(it, "proxy URL") }
            // The router's config trust is Tinfoil's public registry.
            val verifier = internals.newVerifier(null, VerifierInputs.policy(settings.policy))
            val secret = UserCacheSecret.resolve(settings.userCacheSecret, internals.processSecret)
            val open = { host: String ->
                EnclaveConnection.create(
                    host, RouterDiscovery.ROUTER_PIN, transport, settings.fetchAttestation, verifier, secret, verificationCheck,
                    onVerificationAttempt, internals,
                    // The caller named no host, so a direct connection to
                    // the router is pinned in both transport modes.
                    proposed = true,
                )
            }
            val fallback = open(internals.discovery.fallback)

            // Discovery always runs, whatever the transport and the fetchers.
            val discovered = try {
                discover(open, settings.fetchRouterAttestation, verifier, internals)
            } catch (e: Throwable) {
                fallback.close()
                throw e
            }
            val connection = if (discovered == null) {
                fallback
            } else {
                fallback.close()
                discovered
            }
            try {
                // A caller that gave up while routers were tried gets no
                // client. A discovered router is verified already, and the
                // fallback is verified here.
                coroutineContext.ensureActive()
                connection.ensureVerified()
            } catch (e: Throwable) {
                connection.close()
                throw e
            }
            return@creating RouterHttpClient(connection)
        }

        private suspend fun discover(
            open: (String) -> EnclaveConnection,
            option: RouterAttestationFetcher?,
            verifier: AttestationVerifier,
            internals: Internals,
        ): EnclaveConnection? {
            // A candidate is fetched as an attestation document is: over
            // HTTPS, or HTTP to a relay on this machine, within a time and a
            // size, on connections of its own.
            val fetcher = lazy { DocumentFetcher(internals.http) }
            val source: RouterSource = when (option) {
                null -> { nonce, exclude -> RouterDiscovery.fetch(fetcher.value, internals.discovery.endpoint, nonce, exclude) }
                is RouterAttestationRelay -> { nonce, exclude ->
                    RouterDiscovery.fetch(fetcher.value, option.url, nonce, exclude, allowLoopbackHttp = true)
                }
                else -> option::fetchRouterAttestation
            }
            try {
                return RouterDiscovery(internals.discovery, verifier::newNonce, source).discover(open)
            } finally {
                if (fetcher.isInitialized()) {
                    fetcher.value.close()
                }
            }
        }
    }
}
