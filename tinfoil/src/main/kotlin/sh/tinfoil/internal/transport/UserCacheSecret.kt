package sh.tinfoil.internal.transport

import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl
import okhttp3.Request
import okhttp3.RequestBody
import sh.tinfoil.ConfigurationException
import sh.tinfoil.internal.Background
import java.io.IOException
import java.net.ProtocolException
import java.security.SecureRandom

/**
 * A client's prompt-cache secret, and the rule that adds it to requests.
 *
 * Tinfoil's router keeps a separate prompt cache for each value of the
 * `user_cache_secret` member of a request's JSON body: requests with the
 * same secret, under the same API key, share cached prompt prefixes, and
 * requests with different secrets cannot observe each other's cache timing.
 * [provision] adds the client's secret to the requests that take one and
 * that do not already carry their own.
 *
 * The secret is added below the rule that keeps requests on the enclave's
 * origin and above the transport, so it is written only to a connection that
 * holds the attested key. It is never part of a message or of [toString].
 */
internal class UserCacheSecret private constructor(
    /** The secret itself, for a client that derives from it what it sends. */
    val value: String,
    /** The largest body that [provision] reads. */
    private val maxBodyBytes: Long,
) {
    /** The secret as a JSON string, quotes included. */
    private val json: ByteArray = quote(value)

    /** The member to add to an object that has none. */
    private val member: ByteArray = "\"$FIELD\":".toByteArray(Charsets.US_ASCII) + json

    override fun toString(): String = "UserCacheSecret(hidden)"

    /**
     * [request], with this secret in its body if it takes one; otherwise
     * [request] itself, or a request whose body is the bytes that were read
     * from [request]'s.
     *
     * A request takes the secret when it is a `POST` to a path that ends in
     * one of [ELIGIBLE_PATHS], and its body is the text of one JSON object
     * in which `user_cache_secret` is absent or is the empty string. The
     * secret is spliced into that text: every other byte stays as the caller
     * wrote it, so a number keeps all its digits. The body's content type
     * and whether it can be sent only once stay the same; its length is the
     * new text's.
     *
     * Everything else is sent as it is: a body that is not such an object,
     * including one with data after the object or with text that is not
     * UTF-8; one that names `user_cache_secret` more than once at its top
     * level, in any spelling; and one whose `user_cache_secret` is a
     * non-empty string, which is the caller's own scope for the request, or
     * is not a string.
     *
     * To decide, the body is read into memory here, before the request is
     * sent and before anything is verified for it, and at most once. What
     * was read is what is sent, with or without the secret: the body is not
     * written a second time, when it could write something else than what
     * was examined. No more than [maxBodyBytes] are held, which is the
     * largest body that the router accepts. So a body that declares more than that, or that can
     * be written again and turns out to be longer, is sent as it is: the
     * router refuses it for its size, and nothing of it is cached.
     *
     * A request to one of those paths whose body cannot be examined is
     * refused, because sending it would put it in the cache that every
     * client of the API key shares, which is what the secret is there to
     * prevent:
     * - a duplex body, which is written while the response is read; and
     * - a body that declares no length, can be written only once and turns
     *   out to be longer than [maxBodyBytes]: it is spent by then, and
     *   cannot be sent whole.
     *
     * @throws ConfigurationException for a body that cannot be examined.
     * @throws IOException if the body fails to write itself, or can be
     *   written only once and does not write the length that it declares.
     */
    @Throws(IOException::class)
    suspend fun provision(request: Request): Request {
        val body = request.body ?: return request
        if (request.method != "POST" || !isEligible(request.url)) {
            return request
        }
        if (body.isDuplex()) {
            throw ConfigurationException(
                "a duplex request body cannot be given the user cache secret, so it is not sent to this endpoint",
            )
        }
        // The body may read a file to say how long it is and to write
        // itself, and scanning a long text takes time: none of it is done
        // on the caller's thread.
        return withContext(Background.dispatcher) { examined(request, body) }
    }

    private suspend fun examined(request: Request, body: RequestBody): Request {
        val declared = body.contentLength()
        val oneShot = body.isOneShot()
        if (declared > maxBodyBytes) {
            return request
        }
        val text = runInterruptible { HeldBody.read(body, declared, maxBodyBytes) }
        if (text == null || (declared >= 0 && text.size.toLong() != declared)) {
            if (oneShot && declared < 0) {
                throw ConfigurationException(
                    "the request body is larger than the $maxBodyBytes bytes that the client can give " +
                        "the user cache secret, and it can be written only once, so it is not sent",
                )
            }
            if (oneShot) {
                // It is spent, and what it wrote is not what it declared.
                throw ProtocolException("the request body did not write the length that it declared")
            }
            // The body can be written again, so the HTTP client deals with it.
            return request
        }
        // Sent from what was read, whether or not it takes the secret: a
        // second write of the caller's body need not match the first.
        val held = HeldBody(text, listOfNotNull(splice(text)), body.contentType(), oneShot)
        return request.newBuilder().method(request.method, held).build()
    }

    /**
     * Where this secret goes in [text], or null if [text] is to be sent as
     * it is.
     */
    internal fun splice(text: ByteArray): Splice? {
        val layout = JsonObjectText.scan(text, FIELD) ?: return null
        return when (layout.occurrences) {
            0 -> Splice(
                layout.closingBrace,
                layout.closingBrace,
                if (layout.memberCount == 0) member else COMMA + member,
            )
            // Only the empty string asks for the client's secret; `""` is
            // its one spelling.
            1 -> if (layout.valueEnd - layout.valueStart == 2 && text[layout.valueStart] == QUOTE) {
                Splice(layout.valueStart, layout.valueEnd, json)
            } else {
                null
            }
            // A parser may keep the first or the last of repeated members,
            // so no edit here would mean the same to all of them.
            else -> null
        }
    }

    internal companion object {
        /** The member of a request's body that scopes the prompt cache. */
        const val FIELD: String = "user_cache_secret"

        /**
         * The ends of the paths whose bodies take the member: the endpoints
         * that cache prompt prefixes. They are matched as endings, so that
         * a base URL with a path of its own still qualifies.
         */
        val ELIGIBLE_PATHS: List<String> = listOf("/chat/completions", "/completions", "/responses")

        /**
         * The largest body that is read to add the secret: the largest that
         * the router accepts, so nothing that it would answer is left out.
         */
        const val MAX_BODY_BYTES: Long = 64L shl 20

        private const val SECRET_BYTES = 32
        private const val QUOTE = '"'.code.toByte()
        private val COMMA = byteArrayOf(','.code.toByte())

        /** The secret of this process, which every client that is given none shares. */
        val PROCESS: ProcessSecret = ProcessSecret()

        /**
         * The secret that a client was given, or null if it was given none
         * or an empty one.
         *
         * @throws ConfigurationException for text that is not well-formed
         *   Unicode, which could not reach the server as it was given.
         */
        @Throws(ConfigurationException::class)
        fun of(explicit: String?, maxBodyBytes: Long = MAX_BODY_BYTES): UserCacheSecret? {
            if (explicit.isNullOrEmpty()) {
                return null
            }
            val secret: String = explicit
            if (!isWellFormed(secret)) {
                // Two such secrets could arrive as one, and share a cache.
                throw ConfigurationException("the user cache secret is not well-formed Unicode text")
            }
            return UserCacheSecret(secret, maxBodyBytes)
        }

        /**
         * The secret that a client was given or, when it was given none or
         * an empty one, [process]'s own.
         *
         * @throws ConfigurationException for a secret that [of] refuses.
         * @throws RuntimeException as the platform's secure random number
         *   generator throws it, unchanged, if it fails.
         */
        @Throws(ConfigurationException::class)
        fun resolve(explicit: String?, process: ProcessSecret = PROCESS): UserCacheSecret = of(explicit) ?: process.get()

        /** Whether [url]'s path is one whose bodies take the member. */
        fun isEligible(url: HttpUrl): Boolean = ELIGIBLE_PATHS.any(pathOf(url)::endsWith)

        /** [url]'s path as the server reads it, with its escapes decoded. */
        fun pathOf(url: HttpUrl): String = url.pathSegments.joinToString("/", prefix = "/")

        private fun isWellFormed(text: String): Boolean {
            var i = 0
            while (i < text.length) {
                val c = text[i]
                if (c.isHighSurrogate()) {
                    if (i + 1 >= text.length || !text[i + 1].isLowSurrogate()) {
                        return false
                    }
                    i++
                } else if (c.isLowSurrogate()) {
                    return false
                }
                i++
            }
            return true
        }

        /** [text] as a JSON string in UTF-8. */
        private fun quote(text: String): ByteArray {
            val quoted = StringBuilder(text.length + 2).append('"')
            for (c in text) {
                when {
                    c == '"' || c == '\\' -> quoted.append('\\').append(c)
                    c.code < 0x20 -> quoted.append("\\u%04x".format(c.code))
                    else -> quoted.append(c)
                }
            }
            return quoted.append('"').toString().toByteArray(Charsets.UTF_8)
        }
    }

    /**
     * A secret that is generated once in a process and shared by every
     * client in it that is given none: 256 bits from [fill], a secure random
     * number generator, in lowercase hex. It is kept in memory only, and
     * lasts as long as the process.
     *
     * If [fill] fails, its exception is thrown unchanged from [get], so that
     * the client that needed the secret fails, and nothing is kept: a later
     * call tries again. No predictable value is ever used in its place.
     */
    internal class ProcessSecret(
        private val fill: (ByteArray) -> Unit = { SecureRandom().nextBytes(it) },
    ) {
        @Volatile
        private var secret: UserCacheSecret? = null

        fun get(): UserCacheSecret {
            secret?.let { return it }
            synchronized(this) {
                secret?.let { return it }
                val bytes = ByteArray(SECRET_BYTES)
                fill(bytes)
                return UserCacheSecret(bytes.joinToString("") { "%02x".format(it) }, MAX_BODY_BYTES).also { secret = it }
            }
        }
    }
}
