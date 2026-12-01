package sh.tinfoil

import kotlinx.coroutines.CancellationException
import okhttp3.HttpUrl
import sh.tinfoil.internal.RouterDiscovery
import sh.tinfoil.internal.transport.HttpSettings
import sh.tinfoil.internal.transport.Urls
import sh.tinfoil.internal.verification.DocumentFetcher
import java.io.IOException
import java.util.Objects

/**
 * Obtains the attestation document of an enclave for a challenge nonce, in
 * place of the client's direct fetch from the enclave: the
 * [fetchAttestation][EnclaveOptions.fetchAttestation] option of the enclave
 * and router clients. [AttestationRelay] fetches through a relay; a
 * function of the caller's can do anything else.
 *
 * A fetcher is not trusted. The client verifies whatever it returns as it
 * verifies a document that it fetched itself: the document must answer the
 * nonce, and pass the trust and the policy. So a fetcher can make
 * verification fail, but it cannot make an enclave pass that would not pass
 * otherwise. An attestation document is not tied to the host that serves
 * it: a fetcher that returns another enclave's valid document passes
 * verification, and the first request then fails, because the host does
 * not hold the verified key.
 *
 * A client calls it for every verification that fetches a document: when
 * it is created, whenever it verifies again after an expiry or a key
 * rotation, and, on the router route, for the fallback. On the router
 * route, the documents of the candidates that discovery tries come with
 * the candidates instead; see [RouterAttestationFetcher].
 *
 * It runs in a coroutine that ends after 30 seconds. That coroutine is not
 * any one caller's, since one verification can serve many requests: a
 * caller's cancellation ends only that caller's wait. What it throws is
 * reported as a [NetworkException] that keeps it as its cause, unless it is
 * a [TinfoilException], which keeps its category. The end of its coroutine
 * after 30 seconds is a [NetworkException] too, since that timeout is the
 * client's and not the caller's cancellation, and so is a
 * `CancellationException` that it throws while its coroutine is active. A
 * [ConfigurationException] that it throws is not tried again. It may be
 * called from several threads at once, and must not call back into the
 * client.
 */
public fun interface AttestationFetcher {
    /**
     * The attestation document of [host], an enclave's host with an
     * optional port, for [nonce], the challenge that it must answer.
     */
    @Throws(Exception::class)
    public suspend fun fetchAttestation(host: String, nonce: ByteArray): ByteArray
}

/**
 * An [AttestationFetcher] that fetches documents through a relay, such as
 * an endpoint on the application's own origin that forwards each request to
 * the enclave that it names, so that a client reaches only that origin.
 *
 * It sends `GET <url>/.well-known/tinfoil-attestation?nonce=<nonce>&enclave=<host>`,
 * where `nonce` is the challenge in lowercase hex and `host` is the
 * enclave's host, with its port, encoded as a query value, with the SDK
 * identity headers (`Tinfoil-SDK`, `Tinfoil-SDK-Version`) that a direct
 * fetch sends, and nothing that identifies the caller. A `2xx` response's
 * body is the document. It applies the bounds of a direct fetch: 30
 * seconds, 32 MiB, and no redirect to a URL that is not HTTPS. A failure to
 * fetch, an error status or an oversized response is a [NetworkException].
 * The relay is not trusted; see [AttestationFetcher].
 *
 * A relay forwards the request to
 * `https://<host>/.well-known/tinfoil-attestation?nonce=<nonce>` and returns
 * the body unchanged. It should forward only to the enclave hosts that the
 * application expects, so that it is not an open proxy.
 *
 * @param url The relay's URL. Its path, if any, is where the relay is
 *   mounted: the request path joins under it, whether or not it ends with
 *   `/`. It must use HTTPS; `http://` is accepted only when its host is
 *   `localhost` or a loopback IP address, and on Android cleartext HTTP also
 *   has to be permitted by the app's network security configuration.
 * @throws ConfigurationException for a URL that is empty, not absolute, of
 *   another scheme, or that has user information, a query or a fragment,
 *   even an empty one.
 */
public class AttestationRelay(url: String) : AttestationFetcher {
    /** The relay's URL, ending with `/`. */
    public val url: HttpUrl = Urls.routeUrl(url, "attestation relay URL")

    /**
     * Fetches the document through the relay, on connections of its own; a
     * client that is given this relay fetches through it on the client's
     * connections instead.
     */
    @Throws(IOException::class, CancellationException::class)
    override suspend fun fetchAttestation(host: String, nonce: ByteArray): ByteArray {
        val fetcher = DocumentFetcher(HttpSettings())
        try {
            return fetcher.fetch(documentUrl(host, nonce), allowLoopbackHttp = true)
        } finally {
            fetcher.close()
        }
    }

    /** Where the document of [host] for [nonce] is fetched from. */
    @JvmSynthetic
    internal fun documentUrl(host: String, nonce: ByteArray): HttpUrl {
        Urls.enclaveUrl(host)
        return url.newBuilder()
            .encodedPath(url.encodedPath + ".well-known/tinfoil-attestation")
            .addQueryParameter("nonce", nonce.joinToString("") { "%02x".format(it) })
            .addQueryParameter("enclave", host)
            .build()
    }

    override fun equals(other: Any?): Boolean = this === other || (other is AttestationRelay && url == other.url)

    override fun hashCode(): Int = url.hashCode()

    override fun toString(): String = "AttestationRelay(url=$url)"
}

/**
 * Obtains a candidate router for router discovery together with that
 * router's attestation document, in place of the client's fetch from
 * `https://atc.tinfoil.sh/router-attestation`: the
 * [fetchRouterAttestation][RouterOptions.fetchRouterAttestation] option of
 * the router client. [RouterAttestationRelay] fetches through a relay; a
 * function of the caller's can do anything else.
 *
 * Discovery calls it with a fresh challenge nonce for each candidate, and
 * with the hosts that it has rejected so far in `exclude`, in the order that
 * it rejected them. It returns the host of a router that `exclude` does not
 * name, a router host as described below, and that router's document for
 * the nonce.
 * Discovery verifies the document against the nonce as the document of that
 * host, so the fetcher only proposes a candidate: it can make verification
 * fail, but it cannot make a router pass that would not pass otherwise. A
 * router that fails verification, or that does not present the TLS key that
 * its document endorses, is excluded from the next call. Anything that it
 * throws, a host that is not a router host, a host that was excluded and a
 * document over 32 MiB end discovery with the fallback,
 * `inference.tinfoil.sh`, and are not reported. The fallback, and the chosen
 * router whenever the client verifies it again, are verified through the
 * client's [fetchAttestation][RouterOptions.fetchAttestation], or directly,
 * never through this.
 *
 * A router host has one accepted spelling, so that an excluded router
 * cannot come back under an alias: a DNS name or IPv4 address, made of
 * labels of ASCII letters, digits and `-` that are separated by single dots,
 * with no empty label and no trailing dot, each label at most 63 characters
 * and the name at most 253, where a name whose last label is all digits or
 * begins with `0x` or `0X` must be an IPv4 address in dotted-decimal form,
 * four labels from 0 to 255 with no leading zero; or an IPv6 address in
 * brackets, in its canonical RFC 5952 form, with no zone, that is not
 * IPv4-mapped. Either may be followed by `:` and a port from 1 to 65535 in
 * decimal digits with no leading zero, other than the default 443, which is
 * left out. Nothing else is accepted, `%` and `,` included. Hosts are compared without regard to case.
 *
 * An attestation document does not name the host that serves it, so the
 * fetcher is trusted not to pair a host with another router's document:
 * with [Transport.Ehbp] through a proxy, such a host would receive the
 * request headers, the API key included, although not the sealed bodies.
 * Without a proxy, the client's connections to the router are pinned to the
 * TLS key that its document endorses, so such a host is passed over.
 *
 * It runs in the coroutine of the caller of `create`, so it ends when that
 * caller is cancelled, after 30 seconds, or once discovery's 30 seconds are
 * over. The caller's cancellation ends discovery without the fallback; any
 * other `CancellationException` that it throws is a failure like any
 * other. It must not call back into the client.
 */
public fun interface RouterAttestationFetcher {
    /**
     * A candidate router that [exclude] does not name, and its attestation
     * document for [nonce], the challenge that the document must answer.
     */
    @Throws(Exception::class)
    public suspend fun fetchRouterAttestation(nonce: ByteArray, exclude: List<String>): RouterAttestation
}

/**
 * A candidate router and its attestation document, as a
 * [RouterAttestationFetcher] returns them. Neither is trusted.
 *
 * @param host The router's host, with an optional port, not a URL, in the
 *   one spelling that [RouterAttestationFetcher] describes.
 * @param document The bytes of the router's attestation document, which are
 *   copied.
 */
public class RouterAttestation(
    /** The router's host, with an optional port. */
    public val host: String,
    document: ByteArray,
) {
    private val content: ByteArray = document.copyOf()

    /** The bytes of the router's attestation document, as a copy. */
    public val document: ByteArray get() = content.copyOf()

    /** The document's bytes themselves, which nothing outside this object holds. */
    @get:JvmSynthetic
    internal val documentBytes: ByteArray get() = content

    override fun equals(other: Any?): Boolean =
        this === other || (other is RouterAttestation && host == other.host && content.contentEquals(other.content))

    override fun hashCode(): Int = Objects.hash(host, content.contentHashCode())

    override fun toString(): String = "RouterAttestation(host=$host, document=${content.size} bytes)"
}

/**
 * A [RouterAttestationFetcher] that fetches candidate routers through a
 * relay, such as an endpoint on the application's own origin that forwards
 * each request to `https://atc.tinfoil.sh/router-attestation` with the same
 * query, and returns the status, the body and the `Tinfoil-Router-Host`
 * header unchanged.
 *
 * It sends `GET <url>/router-attestation?nonce=<nonce>&exclude=<hosts>`,
 * where `nonce` is the challenge in lowercase hex and `hosts` are the
 * excluded hosts, each encoded as a query value, joined by commas, with
 * `exclude` left out when there are none. It sends the SDK identity headers
 * (`Tinfoil-SDK`, `Tinfoil-SDK-Version`) that a direct fetch sends, and
 * nothing that identifies the caller. A `2xx` response's body is the
 * document, and its `Tinfoil-Router-Host` header the router's host. It
 * applies the bounds of a direct fetch: 30 seconds, 32 MiB, and no redirect
 * to a URL that is not HTTPS. A failure to fetch, an error status, an
 * oversized response, or a `Tinfoil-Router-Host` header that is missing,
 * repeated or not a router host as [RouterAttestationFetcher] describes it
 * is a [NetworkException]. The
 * relay only proposes candidates; see [RouterAttestationFetcher] for what
 * it is trusted with.
 *
 * @param url The relay's URL, under the rules of [AttestationRelay]'s.
 * @throws ConfigurationException for a URL that [AttestationRelay] would
 *   refuse.
 */
public class RouterAttestationRelay(url: String) : RouterAttestationFetcher {
    /** The relay's URL, ending with `/`. */
    public val url: HttpUrl = Urls.routeUrl(url, "router attestation relay URL")

    /**
     * Fetches a candidate and its document through the relay, on
     * connections of its own; a client that is given this relay fetches
     * through it on the client's connections instead.
     */
    @Throws(IOException::class, CancellationException::class)
    override suspend fun fetchRouterAttestation(nonce: ByteArray, exclude: List<String>): RouterAttestation {
        val fetcher = DocumentFetcher(HttpSettings())
        try {
            return RouterDiscovery.fetch(fetcher, url, nonce, exclude, allowLoopbackHttp = true)
        } finally {
            fetcher.close()
        }
    }

    override fun equals(other: Any?): Boolean = this === other || (other is RouterAttestationRelay && url == other.url)

    override fun hashCode(): Int = url.hashCode()

    override fun toString(): String = "RouterAttestationRelay(url=$url)"
}
