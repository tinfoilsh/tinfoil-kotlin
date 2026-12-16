package sh.tinfoil.internal.verification

import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.ConnectionPool
import okhttp3.ConnectionSpec
import okhttp3.Headers
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okio.Buffer
import sh.tinfoil.ConfigurationException
import sh.tinfoil.NetworkException
import sh.tinfoil.TinfoilException
import sh.tinfoil.internal.Background
import sh.tinfoil.internal.SdkIdentity
import sh.tinfoil.internal.transport.HttpSettings
import sh.tinfoil.internal.transport.Urls
import sh.tinfoil.internal.transport.awaitAndRead
import java.io.IOException
import java.net.Proxy
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Fetches attestation documents, router attestations, the replicas that a
 * gateway selects and catalogs. A document
 * proves itself, so the fetch trusts nothing that it reads; its limits keep a
 * hostile server from costing more than a bounded wait and a bounded amount
 * of memory: HTTPS only, every redirect included, except for a relay on this
 * machine, which may be reached over HTTP; a bounded number of redirects;
 * one timeout for the whole fetch; and a cap on the body that is enforced
 * while it streams, whatever length the server declares.
 *
 * Each fetch has a connection pool of its own, which is emptied afterwards:
 * a fetch never shares a connection with attested traffic, and never reuses
 * one that may still reach an instance that has since been replaced.
 */
internal class DocumentFetcher(
    settings: HttpSettings = HttpSettings(),
    private val timeout: Duration = TIMEOUT,
    private val maxBodyBytes: Long = MAX_BODY_BYTES,
    /** The statuses whose bodies are returned; any other fails the fetch. */
    private val accepted: IntRange = SUCCESS,
    /**
     * The statuses of an error whose answers are returned as well, for the
     * one that fetches to tell from the others by their status.
     */
    private val returned: IntRange = IntRange.EMPTY,
) {
    private val client: OkHttpClient = OkHttpClient.Builder()
        // Cleartext only for a start URL that [fetch] lets through: a relay
        // on this machine. Every redirect must be HTTPS.
        .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS, ConnectionSpec.CLEARTEXT))
        // Redirects are followed here, one checked step at a time.
        .followRedirects(false)
        .followSslRedirects(false)
        .cookieJar(CookieJar.NO_COOKIES)
        .cache(null)
        .apply { settings.trust?.let { sslSocketFactory(it.socketFactory, it.trustManager) } }
        .build()

    /**
     * The body of a GET of [url], which must be HTTPS, or HTTP to
     * `localhost` or a loopback IP address when [allowLoopbackHttp] is set,
     * for a relay on this machine, which is then reached directly, whatever
     * HTTP proxy the system is configured with. A failure to get it
     * is a [NetworkException] that keeps its cause, with the status when a
     * server answered with one that is not accepted. Cancelling the coroutine cancels
     * the fetch. Any thread may call it: the fetch, and the closing of its
     * connections, run on background threads.
     */
    @Throws(TinfoilException::class)
    suspend fun fetch(url: HttpUrl, allowLoopbackHttp: Boolean = false): ByteArray =
        fetchWithHeaders(url, allowLoopbackHttp).body

    /**
     * The body of a GET of [url], as [fetch] returns it, together with the
     * headers and the status line of the response that it came from, the
     * last of any redirects.
     *
     * [requestHeaders] are sent with the request, besides those that
     * identify the SDK. They may name the caller, so a fetch with them goes
     * to [url] alone: a redirect is then a failure, and is not followed.
     */
    @Throws(TinfoilException::class)
    suspend fun fetchWithHeaders(url: HttpUrl, allowLoopbackHttp: Boolean = false, requestHeaders: Headers? = null): Fetched {
        val local = Urls.isLoopback(url)
        if (!url.isHttps && !(allowLoopbackHttp && local)) {
            throw ConfigurationException("attestation must be fetched over HTTPS")
        }
        return withContext(Background.dispatcher) {
            val pool = ConnectionPool()
            val fetching = client.newBuilder().connectionPool(pool)
                .apply { if (local) proxy(Proxy.NO_PROXY) }
                .build()
            try {
                withTimeoutOrNull(timeout) { follow(fetching, url, requestHeaders) }
                    ?: throw NetworkException("GET ${describe(url)} timed out after $timeout")
            } finally {
                pool.evictAll()
            }
        }
    }

    /**
     * Stops the threads that fetches ran on. Fetches in flight fail. It
     * closes their sockets, so it is for a background thread.
     */
    fun close() {
        client.dispatcher.cancelAll()
        client.dispatcher.executorService.shutdown()
    }

    /** A response's body, its headers and its status line. */
    class Fetched(val body: ByteArray, val headers: Headers, val status: Int, val message: String, val protocol: Protocol)

    /** The failure of a GET of [url] that a server answered with [status]. */
    fun failed(url: HttpUrl, status: Int): NetworkException =
        NetworkException("GET ${describe(url)}: HTTP $status", status = status)

    private suspend fun follow(client: OkHttpClient, start: HttpUrl, requestHeaders: Headers?): Fetched {
        var url = start
        var redirects = 0
        while (true) {
            val request = Request.Builder()
                .url(url)
                .apply { requestHeaders?.let { headers(it) } }
                .header(SDK_NAME_HEADER, SdkIdentity.NAME)
                .header(SDK_VERSION_HEADER, SdkIdentity.VERSION)
                .build()
            val step = try {
                client.newCall(request).awaitAndRead { response -> read(response, url) }
            } catch (e: TinfoilException) {
                throw e
            } catch (e: IOException) {
                throw NetworkException("GET ${describe(url)}: ${e.message ?: e.javaClass.simpleName}", cause = e)
            }
            when (step) {
                is Step.Body -> return step.fetched
                is Step.Redirect -> {
                    if (requestHeaders != null) {
                        throw NetworkException("GET ${describe(start)}: refusing a redirect of a request that carries the caller's headers")
                    }
                    if (redirects >= MAX_REDIRECTS) {
                        throw NetworkException("GET ${describe(start)} stopped after $MAX_REDIRECTS redirects")
                    }
                    redirects++
                    url = step.target
                }
            }
        }
    }

    private fun read(response: Response, url: HttpUrl): Step {
        val location = response.header("Location")
        if (response.code in REDIRECT_STATUSES && location != null) {
            // A target that is not an http or https URL does not resolve.
            val target = url.resolve(location)
            if (target == null || !target.isHttps) {
                throw NetworkException("GET ${describe(url)}: refusing a redirect to a URL that is not HTTPS")
            }
            return Step.Redirect(target)
        }
        if (response.code !in accepted && response.code !in returned) {
            throw failed(url, response.code)
        }
        val source = response.body?.source()
            ?: throw NetworkException("GET ${describe(url)}: the response has no body")
        val body = Buffer()
        // Reading one byte past the cap tells a body of exactly the cap
        // from one that is too large.
        while (body.size <= maxBodyBytes) {
            if (source.read(body, minOf(READ_SIZE, maxBodyBytes + 1 - body.size)) == -1L) {
                return Step.Body(Fetched(body.readByteArray(), response.headers, response.code, response.message, response.protocol))
            }
        }
        throw NetworkException("GET ${describe(url)}: the response exceeds $maxBodyBytes bytes")
    }

    /** Where a fetch went, without the query. */
    private fun describe(url: HttpUrl): String = "${url.scheme}://${url.host}:${url.port}${url.encodedPath}"

    private sealed interface Step {
        class Body(val fetched: Fetched) : Step

        class Redirect(val target: HttpUrl) : Step
    }

    internal companion object {
        const val SDK_NAME_HEADER: String = "Tinfoil-SDK"
        const val SDK_VERSION_HEADER: String = "Tinfoil-SDK-Version"
        const val MAX_REDIRECTS: Int = 10
        const val MAX_BODY_BYTES: Long = 32L shl 20
        val TIMEOUT: Duration = 30.seconds
        val SUCCESS: IntRange = 200..299

        private const val READ_SIZE = 64L * 1024
        private val REDIRECT_STATUSES = setOf(301, 302, 303, 307, 308)
    }
}
