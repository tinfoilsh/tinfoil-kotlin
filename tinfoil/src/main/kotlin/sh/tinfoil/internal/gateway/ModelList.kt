package sh.tinfoil.internal.gateway

import okhttp3.Authenticator
import okhttp3.Call
import okhttp3.ConnectionSpec
import okhttp3.CookieJar
import okhttp3.OkHttpClient
import okhttp3.Request
import sh.tinfoil.internal.transport.HttpSettings
import sh.tinfoil.internal.transport.UserCacheSecret
import java.net.Proxy

/**
 * Sends a request for the model list to the gateway as it is.
 *
 * Such a request is a `GET` without a body: it names no model and has
 * nothing to seal, and the gateway answers it itself, as a router answers
 * it on the router route. So no replica is selected or verified for it,
 * nothing of it is sealed, and no header is added to it but those that
 * name the SDK; its answer is the gateway's own, and is not attested.
 *
 * Its connections are validated as the platform validates any HTTPS
 * connection, and a redirect or an authentication challenge is never acted
 * on, so that the request, and the credential that it carries, go to the
 * gateway alone.
 */
internal class ModelList(
    settings: HttpSettings,
    /**
     * Whether the gateway is on this machine. It is then reached directly,
     * whatever proxy is configured.
     */
    local: Boolean,
) {
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
        .followRedirects(false)
        .followSslRedirects(false)
        .authenticator(Authenticator.NONE)
        .proxyAuthenticator(Authenticator.NONE)
        .cookieJar(CookieJar.NO_COOKIES)
        .cache(null)
        .apply {
            settings.trust?.let { sslSocketFactory(it.socketFactory, it.trustManager) }
            if (local) proxy(Proxy.NO_PROXY) else settings.proxy?.let { proxy(it) }
        }
        .build()

    /** A call that sends [request] as it is. */
    fun newCall(request: Request): Call = client.newCall(request)

    /**
     * Ends the requests in flight and closes the connections. It closes
     * sockets, so it is for a background thread.
     */
    fun close() {
        client.dispatcher.cancelAll()
        client.dispatcher.executorService.shutdown()
        client.connectionPool.evictAll()
    }

    internal companion object {
        private const val METHOD = "GET"
        private const val PATH_END = "/models"

        /**
         * Whether [request] asks for the model list: a `GET` without a body
         * whose path, as the server reads it, ends with `/models`. One that
         * carries a body, even an empty one, is a request like any other.
         */
        fun isRequestedBy(request: Request): Boolean =
            request.method == METHOD && request.body == null && UserCacheSecret.pathOf(request.url).endsWith(PATH_END)
    }
}
