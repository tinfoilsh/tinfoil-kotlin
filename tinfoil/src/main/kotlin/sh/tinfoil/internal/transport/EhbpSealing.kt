package sh.tinfoil.internal.transport

import okhttp3.Authenticator
import okhttp3.Call
import okhttp3.Callback
import okhttp3.ConnectionSpec
import okhttp3.CookieJar
import okhttp3.Dispatcher
import okhttp3.EventListener
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.MediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody
import okio.Buffer
import okio.BufferedSource
import okio.ForwardingSource
import okio.Sink
import okio.Timeout
import okio.buffer
import sh.tinfoil.AttestationException
import sh.tinfoil.ConfigurationException
import sh.tinfoil.CryptoMaterial
import sh.tinfoil.SessionRecoveryToken
import sh.tinfoil.TinfoilException
import sh.tinfoil.TransportMode
import sh.tinfoil.VerifiedFacts
import sh.tinfoil.ehbp.client.Transport
import sh.tinfoil.ehbp.client.newTransportWithIdentity
import sh.tinfoil.ehbp.identity.Identity
import sh.tinfoil.ehbp.identity.fromPublicKeyHex
import sh.tinfoil.ehbp.identity.isKeyConfigError
import sh.tinfoil.ehbp.protocol.Code
import sh.tinfoil.ehbp.protocol.EncapsulatedKeyHeader
import sh.tinfoil.ehbp.protocol.ResponseNonceHeader
import sh.tinfoil.ehbp.protocol.codeOf
import sh.tinfoil.internal.verification.Attestor
import sh.tinfoil.internal.verification.HpkeKeyFormat
import java.io.IOException
import java.io.InterruptedIOException
import java.net.ProtocolException
import java.net.Proxy
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Seals request and response bodies to the HPKE key that a verification
 * endorses, with the EHBP client library, which owns the cryptography and
 * the framing. The connections that carry the sealed bodies are validated as
 * the platform validates any HTTPS connection. Whatever they end at sees the
 * method, the URL and the headers of every request, and the whole of a
 * request that has no body, so where they end matters:
 * - Unpinned, they end at the base URL's host, whoever holds a certificate
 *   for it: a proxy, or an enclave that the caller named. That host is the
 *   caller's choice, and is trusted with the headers.
 * - Pinned, they must also present the TLS key that the verification
 *   endorses, as with [PinnedTls]. That is for a direct connection to an
 *   enclave whose host the caller did not choose: an attestation document
 *   is not tied to the host that served it, so without the pin a host with
 *   a certificate of its own could pass on a genuine enclave's document and
 *   then be sent the headers.
 *
 * Its transports each have connections of their own and share the threads
 * that calls run on.
 */
internal class EhbpSealing(
    /**
     * Whether requests go out over cleartext HTTP, which is so only for a
     * base URL on a loopback host. Otherwise every connection is TLS.
     */
    private val cleartext: Boolean,
    /**
     * What tells a proxy where to forward a request: the verified enclave's
     * origin, when the base URL is on another origin; otherwise null.
     */
    private val enclaveUrl: String?,
    /**
     * Whether connections must present the attested TLS key as well. It is
     * for connections that go to the enclave itself, never to a proxy.
     */
    private val pinned: Boolean,
    /**
     * Whether requests go to this machine: to a base URL on `localhost` or
     * a loopback IP address. They are then sent there directly, whatever
     * proxy the system is set to use: a proxy would be handed the request
     * to forward, and with cleartext HTTP that is all of it, the API key
     * included, when the point of such a base URL is that nothing leaves
     * the machine.
     */
    private val local: Boolean = false,
    private val settings: HttpSettings = HttpSettings(),
) : TransportProtocol {
    override val mode: TransportMode = TransportMode.EHBP

    private val calls = ActiveCalls()
    private val dispatcher = Dispatcher()

    // The sealing client blocks a thread for each exchange until the
    // response's headers arrive, and for a sealed response until the first
    // piece of its body has authenticated. Calls beyond the limit wait
    // their turn.
    private val threads = AtomicInteger()
    private val executor = ThreadPoolExecutor(
        MAX_CONCURRENT_REQUESTS,
        MAX_CONCURRENT_REQUESTS,
        IDLE_THREAD_SECONDS,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(),
    ) { task -> Thread(task, "tinfoil-ehbp-${threads.incrementAndGet()}").apply { isDaemon = true } }
        .apply { allowCoreThreadTimeOut(true) }

    override fun checkRequest(request: Request) = checkRequest(request, cleartext)

    override fun bind(verification: VerifiedFacts): EhbpTransport =
        EhbpTransport(
            sealingKeyOf(verification),
            if (pinned) LeafKeyPin.of(verification.tlsPublicKeyFingerprint) else null,
            enclaveUrl, cleartext, local, dispatcher, executor, calls, settings,
        )

    override fun refuse() = calls.refuse()

    override fun close() {
        calls.close()
        // Calls that are waiting for a thread still run, and end as cancelled.
        executor.shutdown()
    }

    internal companion object {
        /** The header that tells a proxy which enclave a sealed request is for. */
        const val ENCLAVE_URL_HEADER = "X-Tinfoil-Enclave-Url"

        /**
         * Throws for a request that sealing cannot protect, for a transport
         * that sends over cleartext HTTP or does not, as [cleartext] says.
         */
        @Throws(ConfigurationException::class)
        fun checkRequest(request: Request, cleartext: Boolean) {
            if (request.method.equals("CONNECT", ignoreCase = true) || request.header("Upgrade") != null ||
                request.headers("Connection").any { value -> value.split(',').any { it.trim().equals("upgrade", ignoreCase = true) } }
            ) {
                throw ConfigurationException(
                    "TransportMode.EHBP seals only request and response bodies, so it cannot protect a protocol " +
                        "upgrade, such as a WebSocket, or a CONNECT tunnel; use TransportMode.TLS on a direct connection",
                )
            }
            for (name in request.headers.names()) {
                if (name.startsWith(PROTOCOL_HEADER_PREFIX, ignoreCase = true)) {
                    throw ConfigurationException("requests must not set an Ehbp- header: the sealing protocol owns them")
                }
                if (name.equals(ENCLAVE_URL_HEADER, ignoreCase = true)) {
                    throw ConfigurationException(
                        "requests must not set the $ENCLAVE_URL_HEADER header, which names the verified enclave",
                    )
                }
            }
            if (request.body?.isDuplex() == true) {
                throw ConfigurationException("TransportMode.EHBP cannot seal a duplex request body")
            }
            if (request.isHttps == cleartext) {
                throw ConfigurationException(
                    if (cleartext) {
                        "the client's base URL is HTTP, and so must its requests be"
                    } else {
                        "TransportMode.EHBP requires an HTTPS request, unless the client's base URL is HTTP on this machine"
                    },
                )
            }
        }

        private const val PROTOCOL_HEADER_PREFIX = "Ehbp-"
        private const val MAX_CONCURRENT_REQUESTS = 64
        private const val IDLE_THREAD_SECONDS = 60L

        /**
         * The key that [verification] has bodies sealed to: its `hpke-pq`
         * key when it endorses one, since Bouncy Castle implements
         * MLKEM768-X25519 on every platform that this SDK runs on, and its
         * `hpke` key otherwise. A verification without an `hpke` key is
         * refused, with an `hpke-pq` key or without, and an `hpke-pq` key
         * that is refused is never a reason to seal to the `hpke` key
         * instead.
         */
        @Throws(AttestationException::class)
        fun sealingKeyOf(verification: VerifiedFacts): Identity {
            val hpke = verification.cryptoMaterial.firstOrNull { it.id == Attestor.HPKE_KEY_ID }
            if (hpke == null || hpke.data.isEmpty()) {
                return identityOf(null)
            }
            val pq = verification.cryptoMaterial.firstOrNull { it.id == Attestor.HPKE_PQ_KEY_ID }
            if (pq != null) {
                if (pq.format != HpkeKeyFormat.MLKEM768_X25519.uri) {
                    throw AttestationException(
                        "the attested HPKE key \"${pq.id}\" has the format \"${pq.format}\", " +
                            "not \"${HpkeKeyFormat.MLKEM768_X25519.uri}\"",
                    )
                }
                return identityOf(pq)
            }
            return identityOf(hpke)
        }

        /**
         * The key to seal to, from an attested HPKE key [item]: a raw public
         * key in lowercase hex, sealed to with the KEM that the item's format
         * names. A missing key, one in a format that this SDK does not know,
         * and a malformed one are refused: there is then nothing to seal a
         * body to. For an MLKEM768-X25519 key, the EHBP client checks the
         * ML-KEM-768 encapsulation key as FIPS 203 Section 7.2 requires, so
         * a key that fails that check is refused here, before any body is
         * sealed to it.
         */
        @Throws(AttestationException::class)
        fun identityOf(item: CryptoMaterial?): Identity {
            if (item == null || item.data.isEmpty()) {
                throw AttestationException(
                    "the attestation endorses no HPKE key, so no request body can be sealed to it; " +
                        "TransportMode.EHBP cannot be used with this enclave",
                )
            }
            val format = HpkeKeyFormat.of(item.format)
                ?: throw AttestationException("the attested HPKE key \"${item.id}\" has the format \"${item.format}\", which this SDK does not know")
            val key = item.data
            val malformed = "the attested HPKE key \"${item.id}\" is not a well-formed ${format.description} public key in lowercase hex"
            if (key.length != format.hexLength || !key.all { it in '0'..'9' || it in 'a'..'f' }) {
                throw AttestationException(malformed)
            }
            val identity = try {
                fromPublicKeyHex(key)
            } catch (e: IOException) {
                throw AttestationException(malformed, cause = e)
            }
            // The EHBP client infers the KEM from the key's length, which
            // the format fixes; that it is the format's KEM is checked all
            // the same, since the format, and nothing else, decides it.
            if (identity.kem() != format.kemId) {
                throw AttestationException(malformed)
            }
            return identity
        }
    }
}

/**
 * An HTTP client, with a connection pool of its own, whose requests have
 * their bodies sealed to one attested HPKE key.
 *
 * Each request is sealed by a sealing client of its own, made for that key
 * and for no other, so that one request's session recovery token is never
 * another's and each request can be cancelled and timed by itself. A request
 * with a body leaves sealed or not at all. A request without a body, and its
 * response, are not sealed: the protocol cannot protect them.
 *
 * With a [pin], every connection must also present that TLS key, checked as
 * [PinnedTlsTransport] checks it, so that nothing of a request, its headers
 * included, is written to a host that does not hold the key.
 */
internal class EhbpTransport(
    private val identity: Identity,
    private val pin: LeafKeyPin?,
    private val enclaveUrl: String?,
    private val cleartext: Boolean,
    local: Boolean,
    dispatcher: Dispatcher,
    private val executor: ThreadPoolExecutor,
    private val calls: ActiveCalls,
    settings: HttpSettings,
) : BoundTransport {
    private val connections = RetiringPool(calls)

    private val client: OkHttpClient = OkHttpClient.Builder()
        .dispatcher(dispatcher)
        .connectionPool(connections.pool)
        // One or the other, never a choice: cleartext only for a base URL
        // on a loopback host, and then nothing else. A client with a pin
        // offers TLS 1.3 alone instead (pinnedTo).
        .connectionSpecs(listOf(if (cleartext) ConnectionSpec.CLEARTEXT else ConnectionSpec.MODERN_TLS))
        // A redirect or an authentication challenge is never acted on.
        // The sealing client turns redirects off as well, and fails a
        // redirect that answers a sealed request.
        .followRedirects(false)
        .followSslRedirects(false)
        .authenticator(Authenticator.NONE)
        .proxyAuthenticator(Authenticator.NONE)
        .cookieJar(CookieJar.NO_COOKIES)
        .cache(null)
        // A sealed body can be written only once, so the HTTP client never
        // sends one again: a retry happens only before any of it is written.
        .retryOnConnectionFailure(true)
        .readTimeout(READ_TIMEOUT_MINUTES, TimeUnit.MINUTES)
        .apply {
            pin?.let { pinnedTo(it) }
            settings.trust?.let { sslSocketFactory(it.socketFactory, it.trustManager) }
            // A destination on this machine is reached directly, never
            // through a proxy, whichever is configured.
            if (local) proxy(Proxy.NO_PROXY) else settings.proxy?.let { proxy(it) }
        }
        .build()

    /** How many connections are open, in use or kept for later. */
    val connectionCount: Int get() = connections.connectionCount

    override fun newCall(request: Request): Call {
        val call = EhbpCall(request)
        calls.add(call)
        return call
    }

    override fun keyRejection(failure: IOException): String? = when {
        isKeyConfigError(failure) -> "the enclave does not hold the attested HPKE key"
        // Without a pin, a certificate that is refused says nothing about
        // the enclave's keys: the connection may be a proxy's.
        pin != null -> pinRejection(failure)
        else -> null
    }

    override fun handshakeFailure(failure: IOException): String? = pin?.let { pinnedHandshakeFailure(failure) }

    override suspend fun probe(url: HttpUrl) {
        if (pin == null) {
            return
        }
        var probing: Call? = null
        try {
            client.probePin(url) { call ->
                calls.add(call)
                connections.opened(call)
                probing = call
            }
        } finally {
            probing?.let(::finished)
        }
    }

    override fun retire() = connections.retire()

    private fun finished(call: Call) {
        calls.remove(call)
        connections.ended(call)
    }

    /**
     * One request and its response, as a call. The sealing client blocks
     * until the response's headers arrive, and for a sealed response until
     * the first piece of its body has authenticated, so the call runs on a
     * thread of the protocol's when it is enqueued. Cancelling it, at any
     * point, cancels the HTTP call that carries the sealed request, which
     * also ends a read of the response body; its [timeout] spans the wait
     * for a thread, the exchange and the reading of the response body.
     */
    private inner class EhbpCall(private val original: Request) : Call, RecoverableCall {
        private val executed = AtomicBoolean()
        private val timeout = Timeout()
        private val lock = Any()

        // Guarded by lock.
        private var canceled = false
        private var carrier: Call? = null

        // Written by the thread that runs the exchange, while it runs.
        private var sealed = false

        // The sealing client of an exchange that was answered. It holds the
        // exchange's token, and drops it once the response has been read or
        // has failed, so no copy of the token is kept here.
        @Volatile
        private var answered: Transport? = null

        override val recoveryToken: SessionRecoveryToken?
            get() = answered?.getSessionRecoveryToken()?.let(SessionRecoveryToken::of)

        override fun request(): Request = original

        override fun timeout(): Timeout = timeout

        override fun isExecuted(): Boolean = executed.get()

        override fun isCanceled(): Boolean = synchronized(lock) { canceled }

        override fun clone(): Call = newCall(original)

        override fun cancel() {
            val call = synchronized(lock) {
                canceled = true
                carrier
            }
            call?.cancel()
        }

        override fun execute(): Response {
            start()
            return exchange(endNanos())
        }

        override fun enqueue(responseCallback: Callback) {
            start()
            val end = endNanos()
            try {
                executor.execute { deliver(end, responseCallback) }
            } catch (e: RejectedExecutionException) {
                // The client closed after it admitted the call.
                finished(this)
                responseCallback.onFailure(this, IOException(CANCELED, e))
            }
        }

        private fun start() {
            check(executed.compareAndSet(false, true)) { "Already Executed" }
            connections.opened(this)
        }

        /** When the call's time runs out, from its timeout and its deadline as they are when it starts. */
        private fun endNanos(): Long? {
            val now = System.nanoTime()
            val byTimeout = timeout.timeoutNanos().takeIf { it > 0 }?.let { now + it }
            val byDeadline = if (timeout.hasDeadline()) timeout.deadlineNanoTime() else null
            return listOfNotNull(byTimeout, byDeadline).minByOrNull { it - now }
        }

        private fun deliver(endNanos: Long?, callback: Callback) {
            val response = try {
                exchange(endNanos)
            } catch (e: IOException) {
                callback.onFailure(this, e)
                return
            } catch (e: Throwable) {
                callback.onFailure(this, IOException("canceled due to $e", e))
                throw e
            }
            try {
                callback.onResponse(this, response)
            } catch (_: IOException) {
                // The callback's own failure to read the response is its to
                // handle; the call itself succeeded.
                response.closeQuietly()
            } catch (e: Throwable) {
                cancel()
                throw e
            }
        }

        /**
         * Seals and sends the request, and returns the response with its
         * body still to be read, past the first piece for a sealed response.
         */
        private fun exchange(endNanos: Long?): Response {
            var response: Response? = null
            try {
                if (isCanceled()) {
                    throw IOException(CANCELED)
                }
                if (original.isHttps == cleartext) {
                    throw ProtocolException("the request's scheme is not the one that this transport sends")
                }
                val carrying = client.newBuilder()
                    .apply {
                        if (endNanos != null) {
                            val left = endNanos - System.nanoTime()
                            if (left <= 0) {
                                throw InterruptedIOException("timeout")
                            }
                            // The HTTP call that carries the request enforces
                            // what is left, through the reading of the body.
                            callTimeout(
                                TimeUnit.NANOSECONDS.toMillis(left).coerceIn(1L, Int.MAX_VALUE.toLong()),
                                TimeUnit.MILLISECONDS,
                            )
                        }
                    }
                    .eventListenerFactory { call ->
                        adopt(call)
                        Tracker()
                    }
                    .addInterceptor(Interceptor { chain -> guard(chain) })
                    .build()
                val sealing = newTransportWithIdentity(identity, carrying)
                val outgoing = if (enclaveUrl == null) {
                    original
                } else {
                    original.newBuilder().header(EhbpSealing.ENCLAVE_URL_HEADER, enclaveUrl).build()
                }
                // A body that says that it is empty is not sealed, and
                // the sealing client sends it as an empty one without
                // asking it to write. It gets its turn here.
                outgoing.body?.let { body -> if (body.contentLength() == 0L) requireNoBytes(body) }
                var returned = sealing.roundTrip(outgoing)
                response = returned
                // The sealing client has opened the response to a sealed
                // request if and only if it carries the header, whatever
                // its status.
                if (sealed && returned.header(ResponseNonceHeader) != null) {
                    returned = returned.proven().authenticatedAsRead()
                    response = returned
                }
                // The sealing client is this request's alone, so its token
                // is this request's. It has none for a response that is not
                // sealed.
                answered = sealing
                return connections.endingWithBody(returned, this)
            } catch (e: Throwable) {
                response?.closeQuietly()
                finished(this)
                throw if (e is IOException) classifyEhbp(e) else e
            }
        }

        /**
         * Sees the request as it is about to be sent. One whose body was
         * not sealed by now is one whose body is empty: it said so, or it
         * did not say how long it is and wrote nothing, which is when the
         * sealing client leaves a request unsealed, and sends an empty
         * body of its own making in place of the caller's. That is not
         * taken on trust here, where a body's bytes would leave: whatever
         * body an unsealed request has is replaced with an empty one, so
         * that nothing of a body is ever written unsealed.
         */
        private fun guard(chain: Interceptor.Chain): Response {
            val outgoing = chain.request()
            sealed = outgoing.header(EncapsulatedKeyHeader) != null
            val body = outgoing.body
            if (sealed || body == null) {
                return chain.proceed(outgoing)
            }
            return chain.proceed(outgoing.newBuilder().method(outgoing.method, ByteArray(0).toRequestBody(body.contentType())).build())
        }

        private fun adopt(call: Call) {
            val alreadyCanceled = synchronized(lock) {
                carrier = call
                canceled
            }
            if (alreadyCanceled) {
                call.cancel()
            }
        }

        /**
         * Forgets the call once the HTTP call that carries it is over. It
         * has ended if that failed; otherwise it ends when its response
         * body does, which can be after the HTTP call is over.
         */
        private inner class Tracker : EventListener() {
            override fun callEnd(call: Call) = calls.remove(this@EhbpCall)

            override fun callFailed(call: Call, ioe: IOException) = finished(this@EhbpCall)
        }
    }

    /**
     * Gives a [body] that said that it was empty its turn to write, to a
     * sink that keeps nothing and is not the connection, so that one that
     * does write after all fails its request and is not taken for an
     * empty one.
     */
    private fun requireNoBytes(body: RequestBody) {
        val nothing = object : Sink {
            override fun write(source: Buffer, byteCount: Long) {
                if (byteCount > 0) {
                    throw ProtocolException("the request body declared no bytes and wrote some, which are not sent")
                }
            }

            override fun flush() = Unit

            override fun timeout(): Timeout = Timeout.NONE

            override fun close() = Unit
        }.buffer()
        body.writeTo(nothing)
        nothing.emit()
    }

    private companion object {
        const val CANCELED = "Canceled"

        // How long a response may go without sending a byte. Generous,
        // because an inference request can work for minutes before it
        // answers; a call's own timeout bounds the whole exchange.
        const val READ_TIMEOUT_MINUTES = 10L
    }
}

/**
 * [failure] as an [AttestationException], with [failure] as its cause, when
 * it reports that a sealed response failed EHBP's authentication: a response
 * nonce that is missing, repeated or invalid, or a piece of the body that
 * does not decrypt or that breaks the framing's bounds. Such a response may
 * not come from the attested key, so it fails closed, and is not sent again.
 *
 * Any other failure is returned as it is: a body that ends early, which the
 * network can cause, a cancellation, which is the caller's, and a key that
 * the enclave no longer holds, which [EhbpTransport.keyRejection] finds.
 */
internal fun classifyEhbp(failure: IOException): IOException {
    if (failure is TinfoilException) {
        return failure
    }
    return when (codeOf(failure)) {
        Code.MissingResponseNonce, Code.InvalidResponseNonce, Code.DuplicateResponseNonce,
        Code.AEADDecryptFailed, Code.ChunkTooLarge, Code.SequenceOverflow ->
            AttestationException("the sealed response failed authentication: ${failure.message}", cause = failure)
        else -> failure
    }
}

/** This response, whose body fails a read as [classifyEhbp] classifies the failure. */
private fun Response.authenticatedAsRead(): Response {
    val opened = body ?: return this
    return newBuilder().body(AuthenticatedBody(opened)).build()
}

private class AuthenticatedBody(private val opened: ResponseBody) : ResponseBody() {
    private val source: BufferedSource = object : ForwardingSource(opened.source()) {
        override fun read(sink: Buffer, byteCount: Long): Long =
            try {
                super.read(sink, byteCount)
            } catch (e: IOException) {
                throw classifyEhbp(e)
            }
    }.buffer()

    override fun contentType(): MediaType? = opened.contentType()

    override fun contentLength(): Long = opened.contentLength()

    override fun source(): BufferedSource = source
}

/** A call that can say which session recovery token its response has. */
internal interface RecoverableCall {
    /**
     * The token of the sealed response that the call returned, while that
     * response is still being read; null before then, afterwards, and for a
     * response that is not sealed.
     */
    val recoveryToken: SessionRecoveryToken?
}
