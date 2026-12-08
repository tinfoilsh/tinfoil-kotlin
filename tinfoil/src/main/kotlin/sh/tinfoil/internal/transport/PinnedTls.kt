package sh.tinfoil.internal.transport

import okhttp3.Authenticator
import okhttp3.Call
import okhttp3.ConnectionSpec
import okhttp3.CookieJar
import okhttp3.Dispatcher
import okhttp3.EventListener
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.TlsVersion
import okhttp3.internal.tls.OkHostnameVerifier
import sh.tinfoil.AttestationException
import sh.tinfoil.ConfigurationException
import sh.tinfoil.TransportMode
import sh.tinfoil.VerifiedFacts
import java.io.IOException
import java.net.ProtocolException
import java.net.Proxy
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.cert.Certificate
import java.security.cert.CertificateException
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

/**
 * What tests replace in the HTTP clients that this SDK builds. Production
 * code passes none of it, which leaves the platform's trust and proxy
 * selection in place.
 */
internal class HttpSettings(
    /** The roots to validate server chains against, with their socket factory. */
    val trust: TlsTrust? = null,
    /** The proxy for attested requests. */
    val proxy: Proxy? = null,
)

/** A trust manager and a socket factory that validates with it. */
internal class TlsTrust(
    val socketFactory: SSLSocketFactory,
    val trustManager: X509TrustManager,
)

/**
 * The key that a server's leaf certificate must carry: the SHA-256 of the
 * certificate's DER `SubjectPublicKeyInfo`, as an attestation endorses it.
 */
internal class LeafKeyPin private constructor(private val expected: ByteArray) {
    /** Whether [leaf] carries the pinned key. No certificate matches nothing. */
    fun matches(leaf: Certificate?): Boolean {
        val key = leaf?.publicKey?.encoded ?: return false
        // Constant time, so that a failed comparison says nothing about how
        // much of the fingerprint matched.
        return MessageDigest.isEqual(expected, sha256(key))
    }

    companion object {
        private const val FINGERPRINT_LENGTH = 64

        /**
         * The pin for an attested [fingerprint], lowercase hex. A missing or
         * malformed fingerprint is refused: there is then no key to bind a
         * connection to.
         */
        @Throws(AttestationException::class)
        fun of(fingerprint: String?): LeafKeyPin {
            if (fingerprint.isNullOrEmpty()) {
                throw AttestationException("the attestation endorses no TLS key, so no connection can be bound to it")
            }
            if (fingerprint.length != FINGERPRINT_LENGTH || !fingerprint.all { it in '0'..'9' || it in 'a'..'f' }) {
                throw AttestationException("the attested TLS key fingerprint is not a SHA-256 digest in lowercase hex")
            }
            return LeafKeyPin(ByteArray(FINGERPRINT_LENGTH / 2) { fingerprint.substring(2 * it, 2 * it + 2).toInt(16).toByte() })
        }

        /** The fingerprint of [certificate]'s key, in the form that an attestation endorses. */
        fun fingerprint(certificate: Certificate): String =
            sha256(certificate.publicKey.encoded).joinToString("") { "%02x".format(it) }

        private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}

/**
 * Pins every connection to the TLS key that a verification endorses. Its
 * transports each have connections of their own and share the threads that
 * calls run on.
 */
internal class PinnedTls(private val settings: HttpSettings = HttpSettings()) : TransportProtocol {
    override val mode: TransportMode = TransportMode.TLS

    private val calls = ActiveCalls()

    // Every request is to one host, so the per-host limit is the limit.
    private val dispatcher = Dispatcher().apply {
        maxRequests = MAX_CONCURRENT_REQUESTS
        maxRequestsPerHost = MAX_CONCURRENT_REQUESTS
    }

    override fun checkRequest(request: Request) {
        if (!request.isHttps) {
            throw ConfigurationException("TransportMode.TLS requires an HTTPS request")
        }
    }

    override fun bind(verification: VerifiedFacts): PinnedTlsTransport =
        PinnedTlsTransport(LeafKeyPin.of(verification.tlsPublicKeyFingerprint), dispatcher, calls, settings)

    override fun refuse() = calls.refuse()

    override fun close() {
        calls.close()
        // Calls that are running end as cancelled; nothing new is accepted.
        dispatcher.executorService.shutdown()
    }

    private companion object {
        const val MAX_CONCURRENT_REQUESTS = 64
    }
}

/**
 * The calls in flight on every transport of one client, so that closing the
 * client ends them all, whichever verification they were sent under.
 */
internal class ActiveCalls {
    private val lock = Any()

    // Calls are held weakly, so that the HTTP client can still find a
    // response that was dropped without being closed.
    private val calls: MutableSet<Call> = Collections.newSetFromMap(WeakHashMap())
    private var closed = false

    val isClosed: Boolean get() = synchronized(lock) { closed }

    /** Admits [call], or refuses it once the client is closed. */
    @Throws(ConfigurationException::class)
    fun add(call: Call) {
        synchronized(lock) {
            if (closed) {
                throw ConfigurationException("the client is closed")
            }
            calls.add(call)
        }
    }

    fun remove(call: Call) {
        synchronized(lock) { calls.remove(call) }
    }

    /** Admits no call from now on. It touches no connection. */
    fun refuse() {
        synchronized(lock) { closed = true }
    }

    /** Admits no call from now on, and cancels those in flight, which closes their sockets. */
    fun close() {
        val cancelled = synchronized(lock) {
            closed = true
            calls.toList().also { calls.clear() }
        }
        cancelled.forEach(Call::cancel)
    }
}

/**
 * An HTTP client, with a connection pool of its own, whose every connection
 * must present one attested key.
 *
 * The key is checked twice. When a connection is set up, after the platform
 * has validated the certificate chain and the default hostname check has
 * passed, the leaf certificate must carry the key, or the connection is
 * closed before it is used; this holds for a resumed TLS session too, whose
 * certificates are those of its first handshake. Then, before each request
 * is written, the connection that will carry it is checked again. The pin
 * adds to the platform's validation and replaces none of it.
 *
 * A certificate pinner that accepts a match anywhere in the chain would not
 * do: the attested key is the enclave's own, so only the leaf may carry it.
 */
internal class PinnedTlsTransport(
    private val pin: LeafKeyPin,
    dispatcher: Dispatcher,
    private val calls: ActiveCalls,
    settings: HttpSettings,
) : BoundTransport {
    private val connections = RetiringPool(calls)

    private val client: OkHttpClient = OkHttpClient.Builder()
        .dispatcher(dispatcher)
        .connectionPool(connections.pool)
        // TLS 1.3 and no cleartext, whatever the request's scheme.
        .pinnedTo(pin)
        .eventListener(CallTracker())
        .addInterceptor { chain -> connections.endingWithBody(chain.proceed(chain.request()), chain.call()) }
        // A response is the enclave's or nothing: a redirect or an
        // authentication challenge is handed to the caller, never acted on.
        .followRedirects(false)
        .followSslRedirects(false)
        .authenticator(Authenticator.NONE)
        .proxyAuthenticator(Authenticator.NONE)
        .cookieJar(CookieJar.NO_COOKIES)
        .cache(null)
        // A retry goes to the same URL over a connection that passes the
        // same checks.
        .retryOnConnectionFailure(true)
        .readTimeout(READ_TIMEOUT_MINUTES, TimeUnit.MINUTES)
        .apply {
            settings.trust?.let { sslSocketFactory(it.socketFactory, it.trustManager) }
            settings.proxy?.let { proxy(it) }
        }
        .build()

    /** How many connections are open, in use or kept for later. */
    val connectionCount: Int get() = connections.connectionCount

    override fun newCall(request: Request): Call {
        val call = client.newCall(request)
        calls.add(call)
        return call
    }

    override fun keyRejection(failure: IOException): String? = pinRejection(failure)

    override fun handshakeFailure(failure: IOException): String? = pinnedHandshakeFailure(failure)

    // The call is tracked like any other, so closing the client ends it.
    override suspend fun probe(url: HttpUrl) = client.probePin(url, calls::add)

    override fun retire() = connections.retire()

    /**
     * Forgets finished calls. A call that fails has ended; one that
     * succeeds ends when its response body does, which can be after the
     * HTTP client has finished with it.
     */
    private inner class CallTracker : EventListener() {
        override fun callStart(call: Call) = connections.opened(call)

        override fun callEnd(call: Call) = calls.remove(call)

        override fun callFailed(call: Call, ioe: IOException) {
            calls.remove(call)
            connections.ended(call)
        }
    }

    private companion object {
        // How long a response may go without sending a byte. Generous,
        // because an inference request can work for minutes before it
        // answers; a call's own timeout bounds the whole exchange.
        const val READ_TIMEOUT_MINUTES = 10L
    }
}

/**
 * Holds every connection of the client that is being built to [pin]: a
 * connection is accepted only if its leaf certificate carries the pinned
 * key, and each request is written only to a connection that does. See
 * [PinnedTlsTransport] for when the key is checked. Every connection is
 * also TLS 1.3, and nothing else: see [PinnedTlsSupport].
 */
internal fun OkHttpClient.Builder.pinnedTo(pin: LeafKeyPin): OkHttpClient.Builder =
    connectionSpecs(listOf(PinnedTlsSupport.CONNECTION_SPEC))
        .hostnameVerifier(PinningHostnameVerifier(pin))
        .addInterceptor(MismatchReporter)
        .addNetworkInterceptor(RequestPinCheck(pin))

/**
 * The TLS of a connection that is pinned to an attested key: TLS 1.3 only.
 *
 * The HTTP client offers TLS 1.3 alone on such a connection, so a server
 * that does not accept it fails the handshake, before any of a request is
 * written. The request then fails with a `NetworkException`, whose cause
 * is the HTTP client's failure ([pinnedHandshakeFailure]). It is not a
 * [pinRejection], so the enclave is not verified again for it. Nothing that
 * the process sets for every connection, such as the protocols that its
 * TLS stack enables by default, can add an earlier version: it can only
 * leave no version to offer, and then no connection is made.
 *
 * The key exchange groups that the connection offers are the TLS stack's
 * own. Android's TLS stack has no setting for them, so they are neither
 * restricted to hybrid post-quantum groups nor stripped of the hybrid
 * groups that the stack offers by default: a server that accepts only a
 * classical group, such as X25519, is accepted.
 *
 * Every other connection that the SDK opens, such as the fetch of an
 * attestation document or a connection to a proxy, keeps the HTTP client's
 * default TLS settings, which also accept TLS 1.2.
 */
internal object PinnedTlsSupport {
    private const val TLS_1_3 = "TLSv1.3"

    /** The only connection spec of a client that is [pinnedTo] a key. */
    val CONNECTION_SPEC: ConnectionSpec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
        .tlsVersions(TlsVersion.TLS_1_3)
        .build()

    /**
     * Refuses to make a client whose connections would be pinned on a TLS
     * stack that does not enable TLS 1.3, where every such connection would
     * fail. Android's own stack has it on every version that the SDK
     * supports, but an app can install a security provider without it ahead
     * of the platform's. It reads the protocols
     * that a new socket enables, which is what the HTTP client checks
     * before each handshake, and opens no connection.
     *
     * @throws ConfigurationException if TLS 1.3 is not enabled.
     */
    @Throws(ConfigurationException::class)
    fun check(settings: HttpSettings) {
        val enabled = try {
            val factory = settings.trust?.socketFactory ?: SSLContext.getDefault().socketFactory
            val socket = factory.createSocket() as? SSLSocket ?: return
            socket.use { it.enabledProtocols.toList() }
        } catch (_: IOException) {
            // The stack cannot say. The connection spec still refuses
            // anything but TLS 1.3 when a connection is made.
            return
        } catch (_: GeneralSecurityException) {
            return
        }
        if (TLS_1_3 !in enabled) {
            throw ConfigurationException(
                "Transport.Tls, and a router client's direct connections with Transport.Ehbp, need TLS 1.3, " +
                    "which the default TLS stack does not enable; check the security providers that the app installs",
            )
        }
    }
}

/**
 * Why [failure], of a call on a client that is [pinnedTo] a key, means that
 * the server did not present that key or a certificate that the platform
 * accepts, which shows before any of the request is written; or null for
 * any other failure.
 */
internal fun pinRejection(failure: IOException): String? {
    var cause: Throwable? = failure
    repeat(MAX_CAUSE_DEPTH) {
        when (val e = cause ?: return null) {
            is PinMismatchException -> return "the enclave's certificate does not carry the attested TLS key"
            is SSLPeerUnverifiedException -> return "the enclave's certificate was refused: ${e.message}"
            is SSLHandshakeException ->
                if (e.hasCause<CertificateException>()) {
                    return "the enclave's certificate was refused: ${e.message}"
                }
            else -> Unit
        }
        cause = cause?.cause
    }
    return null
}

/**
 * Why [failure], of a call on a client that is [pinnedTo] a key, means that
 * a TLS handshake failed for another reason than the certificate, which
 * [pinRejection] covers: such as a server that accepts neither TLS 1.3 nor
 * a key exchange group that the client offers. It is found among the
 * failure's causes, or among the failures of the other addresses of the
 * host that the HTTP client tried, which it keeps as suppressed exceptions
 * of the one that it reports, itself possibly the cause of a copy that
 * coroutines made of it. Null for any other failure, a connection that
 * was closed or reset during the handshake included: that is the network's
 * failure, not the handshake's.
 */
internal fun pinnedHandshakeFailure(failure: IOException): String? {
    if (pinRejection(failure) != null) {
        return null
    }
    fun causes(e: Throwable) = generateSequence(e) { it.cause }.take(MAX_CAUSE_DEPTH)
    val handshake = causes(failure)
        .flatMap { sequenceOf(it) + it.suppressed.asSequence().flatMap(::causes) }
        .firstOrNull { it is SSLHandshakeException && !it.hasCause<CertificateException>() && !it.endedByTheNetwork() }
        ?: return null
    return "the TLS handshake with the enclave failed (a pinned connection offers TLS 1.3 alone): " +
        (handshake.message ?: handshake.javaClass.simpleName)
}

/**
 * Opens a connection to [url]'s host with this client, which is [pinnedTo]
 * a key, and gives it up once the connection has passed every check that a
 * request's connection passes and before any of a request is written to it.
 * [admit] is handed the call before it starts.
 *
 * @throws IOException if no such connection can be opened; [pinRejection]
 *   says whether the key is why.
 */
@Throws(IOException::class)
internal suspend fun OkHttpClient.probePin(url: HttpUrl, admit: (Call) -> Unit) {
    // Network interceptors run in the order in which they were added, so
    // this one runs after the check of the connection's key.
    val call = newBuilder().addNetworkInterceptor(ProbeEnd).build().newCall(Request.Builder().url(url).build())
    admit(call)
    try {
        call.await().closeQuietly()
    } catch (_: ProbeComplete) {
        return
    }
    throw ProtocolException("a connection that was only to be opened carried a request")
}

/**
 * Ends a probe where its request would be written. It is a protocol error
 * for the HTTP client, which therefore does not try the request again.
 */
private class ProbeComplete : ProtocolException("the connection was opened only to check its key")

private object ProbeEnd : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response = throw ProbeComplete()
}

private const val MAX_CAUSE_DEPTH = 8

private inline fun <reified T : Throwable> Throwable.hasCause(): Boolean {
    var cause = this.cause
    repeat(MAX_CAUSE_DEPTH) {
        when (cause) {
            null -> return false
            is T -> return true
            else -> cause = cause?.cause
        }
    }
    return false
}

/** Whether this failed because the connection under it did, such as when the peer closed it. */
private fun Throwable.endedByTheNetwork(): Boolean =
    generateSequence(cause) { it.cause }.take(MAX_CAUSE_DEPTH).any { it is IOException && it !is SSLException }

/** A connection whose leaf certificate does not carry the pinned key. */
private class PinMismatchException(cause: Throwable? = null) :
    SSLPeerUnverifiedException("the server's certificate does not carry the attested TLS key") {
    init {
        if (cause != null) {
            initCause(cause)
        }
    }
}

/**
 * Accepts a new connection only if the default hostname check passes and the
 * leaf certificate carries the pinned key. The HTTP client calls it for every
 * TLS connection once the handshake, with the platform's chain validation,
 * has succeeded, and closes a connection that it refuses before using it.
 */
private class PinningHostnameVerifier(private val pin: LeafKeyPin) : HostnameVerifier {
    override fun verify(hostname: String, session: SSLSession): Boolean {
        if (!OkHostnameVerifier.verify(hostname, session)) {
            return false
        }
        val leaf = try {
            session.peerCertificates.firstOrNull()
        } catch (_: SSLException) {
            null
        }
        if (pin.matches(leaf)) {
            return true
        }
        MismatchReporter.note()
        return false
    }
}

/**
 * Names a pin mismatch as such. A refused connection reaches the caller as a
 * failed hostname check, whatever was refused; the connection is set up on
 * the thread that runs the call's interceptors, so the verifier's note of a
 * mismatch is still there when the failure passes through here. Should that
 * ever not hold, the failure keeps its original, less specific, type: what
 * is refused does not depend on this.
 */
private object MismatchReporter : Interceptor {
    private val mismatch = ThreadLocal<Boolean>()

    fun note() {
        mismatch.set(true)
    }

    override fun intercept(chain: Interceptor.Chain): Response {
        mismatch.remove()
        try {
            return chain.proceed(chain.request())
        } catch (e: SSLPeerUnverifiedException) {
            throw if (mismatch.get() == true && e !is PinMismatchException) PinMismatchException(e) else e
        } finally {
            mismatch.remove()
        }
    }
}

/**
 * Checks the connection that is about to carry a request, before any of the
 * request is written to it. Every connection was checked when it was set up;
 * this repeats the check where the request meets its connection, so that no
 * route to a connection, such as a pooled one or a tunnel through a proxy,
 * can carry a request without it.
 */
private class RequestPinCheck(private val pin: LeafKeyPin) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val connection = chain.connection()
        // A connection without a handshake is not TLS, and matches nothing.
        if (!pin.matches(connection?.handshake()?.peerCertificates?.firstOrNull())) {
            try {
                connection?.socket()?.close()
            } catch (_: IOException) {
                // The connection is unusable either way.
            }
            throw PinMismatchException()
        }
        return chain.proceed(chain.request())
    }
}
