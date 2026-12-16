package sh.tinfoil.internal

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import sh.tinfoil.ConfigurationException
import sh.tinfoil.NetworkException
import sh.tinfoil.Pin
import sh.tinfoil.RouterAttestation
import sh.tinfoil.TinfoilException
import sh.tinfoil.internal.transport.Urls
import sh.tinfoil.internal.verification.DocumentFetcher
import sh.tinfoil.internal.verification.GoAttestationVerifier
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * Obtains a candidate router, other than the hosts in `exclude`, together
 * with its attestation document for `nonce`.
 */
internal typealias RouterSource = suspend (nonce: ByteArray, exclude: List<String>) -> RouterAttestation

/**
 * Chooses one of Tinfoil's routers: the first candidate that verifies and
 * that holds the TLS key that its attestation endorses.
 *
 * Each candidate comes from a router source, Tinfoil's endpoint by default,
 * together with its attestation document for a fresh nonce that discovery
 * chose. The source is not trusted. It only proposes a host, and a host has
 * to pass two checks before it is chosen. Its document is verified against
 * the nonce and the router's pin, like any enclave's. That alone does not
 * show that the host is the router: a document is not tied to the host that
 * serves it, so a host with a certificate of its own could pass on a
 * genuine router's document. So the host must then present the attested TLS
 * key, on a connection that is opened for that and carries no request.
 * Every connection that the chosen router's client opens afterwards is
 * pinned to the same key, in either transport mode; see
 * [EnclaveConnection.create].
 *
 * What a forged source can do is therefore this: waste the time that
 * discovery is allowed; learn that a client is starting, and from which
 * address; and steer the client to any genuine router, or to the fallback.
 * It cannot have a request, a header or a body written to a host that does
 * not hold a verified router's TLS key. That holds only for connections
 * that this SDK opens itself. A proxy opens its own, to the host that a
 * request names, and cannot be held to the attested key: through a proxy,
 * the source is trusted not to pair a host with another router's document,
 * since that host would receive the request headers, though not the sealed
 * bodies. That risk is accepted; see [sh.tinfoil.RouterAttestationFetcher].
 *
 * The time is bounded as a whole: every fetch, every verification and every
 * such connection share one budget, however many candidates fail.
 */
internal class RouterDiscovery(
    private val settings: Settings,
    /** A fresh nonce for each candidate. */
    private val newNonce: () -> ByteArray,
    /**
     * Obtains each candidate. Whatever it throws, but the cancellation of
     * the caller, is a failed fetch.
     */
    private val source: RouterSource,
) {
    /** Where discovery looks, and for how long. */
    internal class Settings(
        /** Where Tinfoil's endpoint is mounted, ending with `/`. */
        val endpoint: HttpUrl = ENDPOINT.toHttpUrl(),
        val fallback: String = FALLBACK_ROUTER,
        val budget: Duration = BUDGET,
        /** The time for each fetch of a candidate. */
        val fetchTimeout: Duration = DocumentFetcher.TIMEOUT,
        val timeSource: TimeSource = TimeSource.Monotonic,
    )

    /**
     * The connection that [open] makes for the first candidate that
     * verifies and presents its attested TLS key within the budget, already
     * verified; or null if there is none, which leaves the caller its
     * fallback.
     *
     * Candidates are obtained one at a time, each with a fresh nonce and the
     * hosts that discovery rejected so far, in the order that it rejected
     * them. A candidate's document is verified against the nonce that was
     * sent for it, as the document of the host that came with it, in a
     * single attempt. A candidate that fails, whatever the reason, is
     * excluded from the next fetch and never tried again: its document
     * does not verify, the caller's check rejects it, or its host cannot be
     * connected to or presents another TLS key than the attested one.
     *
     * A fetch that fails ends discovery: an error from the source, a host
     * that is missing, is not a router host ([isRouterHost]) or was excluded,
     * and a document over [MAX_DOCUMENT_BYTES]. So does the end of the
     * budget. The caller's cancellation is thrown, and leaves no fallback.
     *
     * Every connection that [open] made and that is not returned is closed,
     * which ends whatever it was doing: one that failed, one that the
     * budget cut off, and one that was in progress when the caller's
     * coroutine was cancelled.
     */
    suspend fun discover(open: (host: String) -> EnclaveConnection): EnclaveConnection? {
        val start = settings.timeSource.markNow()
        val excluded = ArrayList<String>()
        var candidate: EnclaveConnection? = null
        // The candidate, once it has passed both checks.
        var ready: EnclaveConnection? = null
        try {
            val chosen = withTimeoutOrNull(settings.budget) {
                // The budget's timer can fire late, as when a fetch's own
                // timeout ends at the same instant.
                while (start.elapsedNow() < settings.budget) {
                    val nonce = newNonce()
                    val fetched = fetch(nonce, excluded) ?: break
                    val connection = try {
                        open(fetched.host)
                    } catch (_: TinfoilException) {
                        // A host that no connection can be made for is not a
                        // valid host.
                        break
                    }
                    candidate = connection
                    try {
                        connection.verifyDocument(fetched.documentBytes, nonce)
                        connection.probe()
                        ready = connection
                        return@withTimeoutOrNull connection
                    } catch (_: TinfoilException) {
                        candidate = null
                        connection.close()
                        excluded += fetched.host
                    }
                }
                null
            }
            // A router that passed its checks just as the budget ran out
            // has passed them all the same.
            val verified = chosen ?: ready
            if (verified != null) {
                candidate = null
            }
            return verified
        } finally {
            candidate?.close()
        }
    }

    /**
     * The candidate that [source] gives for [nonce] and [exclude], each of
     * which it is given a copy of, within the fetch's time; or null for a
     * failed fetch. The caller's cancellation, and the end of the budget,
     * are thrown.
     */
    private suspend fun fetch(nonce: ByteArray, exclude: List<String>): RouterAttestation? {
        val fetched = try {
            withTimeout(settings.fetchTimeout) { source(nonce.copyOf(), exclude.toList()) }
        } catch (e: CancellationException) {
            // The caller's cancellation, or the budget's end, ends
            // discovery. A cancellation that the source threw while neither
            // has happened, its own timeout included, is a failed fetch.
            currentCoroutineContext().ensureActive()
            return null
        } catch (_: Exception) {
            return null
        }
        // A function that Java calls can return null whatever its type says.
        @Suppress("SENSELESS_COMPARISON")
        if (fetched == null) {
            return null
        }
        val host = fetched.host
        if (!isRouterHost(host) || exclude.any { it.equals(host, ignoreCase = true) }) {
            return null
        }
        if (fetched.documentBytes.size > MAX_DOCUMENT_BYTES) {
            return null
        }
        return fetched
    }

    internal companion object {
        /** Where Tinfoil's router endpoint is mounted. */
        const val ENDPOINT: String = "https://atc.tinfoil.sh/"

        /** The path of the router endpoint, under where it is mounted. */
        const val PATH: String = "router-attestation"

        /** The response header that names the router whose document a response carries. */
        const val HOST_HEADER: String = "Tinfoil-Router-Host"

        /** The router that is used when no candidate verifies. */
        const val FALLBACK_ROUTER: String = "inference.tinfoil.sh"

        private const val ROUTER_NAME = "tinfoilsh/confidential-model-router"

        /**
         * What every router is verified against. Tinfoil owns the router's
         * name both as a source repository and as a registry project.
         */
        val ROUTER_PIN: Pin = Pin(repo = ROUTER_NAME, project = ROUTER_NAME)

        /** The time for every fetch and verification together. */
        val BUDGET: Duration = 30.seconds

        /** The largest document that a candidate may come with. */
        const val MAX_DOCUMENT_BYTES: Long = DocumentFetcher.MAX_BODY_BYTES

        /**
         * Where a candidate is fetched from the router endpoint that is
         * mounted at [base], which ends with `/`: `router-attestation`
         * under it, with [nonce] in lowercase hex and, when [exclude] is not
         * empty, the excluded hosts, each encoded as a query value, joined
         * by commas. A nonce of another size than the verifier's is a
         * [ConfigurationException]. [path] is the endpoint's path, for
         * another endpoint that takes the same query.
         */
        @Throws(ConfigurationException::class)
        fun url(base: HttpUrl, nonce: ByteArray, exclude: List<String>, path: String = PATH): HttpUrl {
            if (nonce.size != GoAttestationVerifier.NONCE_SIZE) {
                throw ConfigurationException("nonce must be ${GoAttestationVerifier.NONCE_SIZE} bytes, got ${nonce.size}")
            }
            val query = buildString {
                append("nonce=").append(nonce.joinToString("") { "%02x".format(it) })
                if (exclude.isNotEmpty()) {
                    append("&exclude=").append(exclude.joinToString(",", transform = ::queryValue))
                }
            }
            return base.newBuilder()
                .encodedPath(base.encodedPath + path)
                .encodedQuery(query)
                .build()
        }

        /**
         * Fetches a candidate and its document for [nonce] from the router
         * endpoint that is mounted at [base], with [fetcher], over HTTPS, or
         * over HTTP to a relay on this machine when [allowLoopbackHttp] is
         * set. A response whose [HOST_HEADER] is missing, repeated or not a
         * router host ([isRouterHost]) is a [NetworkException], as is any
         * other failure to fetch it.
         */
        @Throws(TinfoilException::class)
        suspend fun fetch(
            fetcher: DocumentFetcher,
            base: HttpUrl,
            nonce: ByteArray,
            exclude: List<String>,
            allowLoopbackHttp: Boolean = false,
        ): RouterAttestation {
            val response = fetcher.fetchWithHeaders(url(base, nonce, exclude), allowLoopbackHttp)
            val hosts = response.headers.values(HOST_HEADER)
            val host = hosts.singleOrNull()
                ?: throw NetworkException(
                    if (hosts.isEmpty()) "the router fetch named no router: no $HOST_HEADER header" else "the router fetch named more than one router",
                )
            if (!isRouterHost(host)) {
                throw NetworkException("the router fetch named a router host that is not in its one accepted form")
            }
            return RouterAttestation(host, response.body)
        }

        /**
         * Whether [host] is a router host in its one accepted spelling, so
         * that an excluded router cannot come back under an alias: a DNS
         * name or IPv4 address, made of labels of ASCII letters, digits and
         * `-` that are separated by single dots, with no empty label and no
         * trailing dot, each label at most 63 characters and the name at
         * most 253, where a name whose last label is all digits or begins
         * with `0x` or `0X` must be an IPv4 address in dotted-decimal form,
         * four labels from 0 to 255 with no leading zero; or an IPv6 address
         * in brackets, that is not IPv4-mapped, in its canonical RFC 5952
         * form, compared without regard to case, with no zone. Either may be
         * followed by `:` and a port from 1 to 65535 in decimal digits with no
         * leading zero, other than the default 443. Nothing else is
         * accepted, `%` and `,` included. The host must also name an HTTPS
         * origin as an enclave's host does.
         */
        fun isRouterHost(host: String?): Boolean {
            if (host.isNullOrEmpty() || !isStrictRouterHost(host)) {
                return false
            }
            return try {
                Urls.enclaveUrl(host)
                true
            } catch (_: ConfigurationException) {
                false
            }
        }

        private fun isStrictRouterHost(host: String): Boolean {
            if (host.startsWith("[")) {
                val end = host.indexOf(']')
                if (end < 0) {
                    return false
                }
                val literal = host.substring(1, end)
                val rest = host.substring(end + 1)
                if (!isCanonicalIpv6(literal)) {
                    return false
                }
                return rest.isEmpty() || (rest.startsWith(":") && isPort(rest.substring(1)))
            }
            var name = host
            val colon = host.lastIndexOf(':')
            if (colon >= 0) {
                if (!isPort(host.substring(colon + 1))) {
                    return false
                }
                name = host.substring(0, colon)
            }
            if (name.length > MAX_NAME_LENGTH) {
                return false
            }
            val labels = name.split('.')
            // URL parsers read a name that ends in a number as an IPv4
            // address, in any of several spellings (127.1, 0x7f.0.0.1,
            // 127.000.0.1), so such a name must be the one dotted-decimal
            // spelling.
            val last = labels.last()
            if (isDigits(last) || last.startsWith("0x", ignoreCase = true)) {
                return isDottedDecimal(labels)
            }
            return labels.all { label ->
                label.isNotEmpty() && label.length <= MAX_LABEL_LENGTH &&
                    label.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' }
            }
        }

        /**
         * Whether [literal] is an IPv6 address, without a zone, written as
         * RFC 5952 writes it, compared without regard to case. The URL
         * parser writes an IPv6 host in that form.
         */
        private fun isCanonicalIpv6(literal: String): Boolean {
            if (literal.isEmpty() || !literal.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) {
                return false
            }
            val parsed = "https://[$literal]/".toHttpUrlOrNull() ?: return false
            // A host that the parser reads as an IPv4 address was not
            // written as an IPv6 address.
            if (!parsed.host.contains(':') || isIpv4Mapped(parsed.host)) {
                return false
            }
            return parsed.host.equals(literal, ignoreCase = true)
        }

        /**
         * Whether [canonical], an IPv6 address in the form that the URL
         * parser writes, RFC 5952's, is IPv4-mapped, in `::ffff:0:0/96`. URL
         * parsers write such an address in different forms, so it would give
         * a router more than one spelling. In RFC 5952's form, such an
         * address is `::ffff:` and then either two groups or a dotted IPv4
         * address.
         */
        private fun isIpv4Mapped(canonical: String): Boolean {
            val lower = canonical.lowercase()
            if (!lower.startsWith(IPV4_MAPPED_PREFIX)) {
                return false
            }
            val rest = lower.substring(IPV4_MAPPED_PREFIX.length)
            return rest.contains('.') || rest.count { it == ':' } == 1
        }

        private const val IPV4_MAPPED_PREFIX = "::ffff:"

        /** Whether [labels] are the four octets of an IPv4 address, each from 0 to 255 with no leading zero. */
        private fun isDottedDecimal(labels: List<String>): Boolean =
            labels.size == 4 && labels.all { label ->
                isDigits(label) && label.length <= 3 && (label.length == 1 || label[0] != '0') && label.toInt() <= 255
            }

        private fun isDigits(text: String): Boolean = text.isNotEmpty() && text.all { it in '0'..'9' }

        /**
         * Whether [text] is a port from 1 to 65535 in decimal digits with no
         * leading zero, other than 443, the default, which a router host
         * leaves out so that it has one spelling.
         */
        private fun isPort(text: String): Boolean {
            if (text.isEmpty() || text.length > 5 || text[0] == '0' || text == "443" || !text.all { it in '0'..'9' }) {
                return false
            }
            return text.toInt() <= MAX_PORT
        }

        private const val MAX_NAME_LENGTH = 253
        private const val MAX_LABEL_LENGTH = 63
        private const val MAX_PORT = 65535

        /**
         * [text] encoded as a query value: every byte of its UTF-8 but the
         * unreserved characters of RFC 3986 as `%XX`, so that `:` and `,`
         * are encoded.
         */
        private fun queryValue(text: String): String = buildString {
            for (byte in text.toByteArray(Charsets.UTF_8)) {
                val c = byte.toInt() and 0xff
                if (c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code || c in '0'.code..'9'.code || c.toChar() in "-._~") {
                    append(c.toChar())
                } else {
                    append('%').append("%02X".format(c))
                }
            }
        }
    }
}
