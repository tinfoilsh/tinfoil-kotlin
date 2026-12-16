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
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * A client's prompt-cache secret, and the rule that scopes requests by it.
 *
 * Tinfoil keeps a separate prompt cache for each secret: requests with the
 * same secret, under the same API identity, share cached prompt prefixes,
 * and requests with different secrets cannot observe each other's cache
 * timing. The secret itself never leaves the client. [provision] sets two
 * members of a request's JSON body to values that are derived from it:
 * `user_cache_secret`, and `cache_salt` for a replica that does not read
 * the first. Nothing but the secret enters either: no credential and no
 * model.
 *
 * The members are set below the rule that keeps requests on the enclave's
 * origin and above the transport, so they are written only to a connection
 * that holds the attested key. The secret is never part of a message or of
 * [toString].
 */
internal class UserCacheSecret private constructor(
    /** The secret itself, which is never sent: what a client sends is derived from it. */
    val value: String,
    /** The largest body that [provision] reads. */
    private val maxBodyBytes: Long,
) {
    override fun toString(): String = "UserCacheSecret(hidden)"

    /**
     * [request], with its body scoped if it takes a scope; otherwise
     * [request] itself, or a request whose body is the bytes that were read
     * from [request]'s.
     *
     * A request takes a scope when it is a `POST` to a path that ends in
     * one of [ELIGIBLE_PATHS], and its body is the text of one JSON object.
     * Its root secret is the body's own `user_cache_secret` when that is a
     * non-empty string, and this secret otherwise; `user_cache_secret` and
     * `cache_salt` are set to the values that are derived from it, in place
     * of what the caller wrote for either. They are spliced into the text:
     * every other byte stays as the caller wrote it, so a number keeps all
     * its digits. The body's content type and whether it can be sent only
     * once stay the same; its length is the new text's.
     *
     * Everything else is sent as it is: a body that is not such an object,
     * including one with data after the object or with text that is not
     * UTF-8; and one that names `user_cache_secret` or `cache_salt` more
     * than once at its top level, in any spelling.
     *
     * To decide, the body is read into memory here, before the request is
     * sent and before anything is verified for it, and at most once. What
     * was read is what is sent, with or without the scope: the body is not
     * written a second time, when it could write something else than what
     * was examined. No more than [maxBodyBytes] are held, which is the
     * largest body that the router accepts. So a body that declares more than that, or that can
     * be written again and turns out to be longer, is sent as it is: the
     * router refuses it for its size, and nothing of it is cached.
     *
     * A request to one of those paths whose body cannot be examined is
     * refused, because sending it would put it in the cache that every
     * client of the API identity shares, which is what the secret is there
     * to prevent:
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
        // Sent from what was read, whether or not it takes the scope: a
        // second write of the caller's body need not match the first.
        val held = HeldBody(text, splices(text), body.contentType(), oneShot)
        return request.newBuilder().method(request.method, held).build()
    }

    /**
     * The changes that scope [text], in the order of the text, or none if
     * [text] is to be sent as it is.
     */
    internal fun splices(text: ByteArray): List<Splice> {
        var members = 0
        var secrets = 0
        var salts = 0
        var secret: Span? = null
        var salt: Span? = null
        val closingBrace = JsonObjectText.members(text) { nameStart, nameEnd, valueStart, valueEnd ->
            members++
            if (JsonObjectText.isName(text, nameStart, nameEnd, FIELD)) {
                secrets++
                secret = Span(valueStart, valueEnd)
            } else if (JsonObjectText.isName(text, nameStart, nameEnd, SALT_FIELD)) {
                salts++
                salt = Span(valueStart, valueEnd)
            }
        }
        // A parser may keep the first or the last of repeated members, so
        // no edit here would mean the same to all of them.
        if (closingBrace < 0 || secrets > 1 || salts > 1) {
            return emptyList()
        }
        return scoped(root(text, secret, value), secret, salt, closingBrace, members > 0)
    }

    internal companion object {
        /** The member of a request's body that scopes the prompt cache. */
        const val FIELD: String = "user_cache_secret"

        /** The member that scopes the prompt cache for a replica that does not read [FIELD]. */
        const val SALT_FIELD: String = "cache_salt"

        private const val SECRET_DOMAIN = "tinfoil/client-cache-secret/v1"
        private const val SALT_DOMAIN = "tinfoil/client-cache-salt/v2"
        private const val HMAC = "HmacSHA256"
        private const val HASH_BYTES = 32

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

        /**
         * The root secret of a request whose body is [text]: the body's own
         * `user_cache_secret`, whose value is at [secret], when that is a
         * non-empty string, and [client] otherwise.
         */
        fun root(text: ByteArray, secret: Span?, client: String): String =
            secret?.let { JsonObjectText.string(text, it.start, it.end) }.orEmpty().ifEmpty { client }

        /**
         * The changes that set [FIELD] and [SALT_FIELD], in the text of a
         * JSON object, to the values that are derived from [root], in the
         * order of the text. [secret] and [salt] are where the values of
         * the two members are, each null for a member that the object does
         * not have: such a member is added before [closingBrace], behind a
         * comma if the object [hasMembers].
         */
        fun scoped(root: String, secret: Span?, salt: Span?, closingBrace: Int, hasMembers: Boolean): List<Splice> {
            val splices = ArrayList<Splice>()
            val added = StringBuilder()
            for ((name, domain, span) in listOf(Triple(FIELD, SECRET_DOMAIN, secret), Triple(SALT_FIELD, SALT_DOMAIN, salt))) {
                val value = "\"${Base64.getUrlEncoder().withoutPadding().encodeToString(derive(root, domain))}\""
                if (span != null) {
                    splices += Splice(span.start, span.end, value.toByteArray(Charsets.US_ASCII))
                } else {
                    added.append(if (hasMembers || added.isNotEmpty()) "," else "").append("\"$name\":").append(value)
                }
            }
            if (added.isNotEmpty()) {
                splices += Splice(closingBrace, closingBrace, added.toString().toByteArray(Charsets.US_ASCII))
            }
            return splices.sortedBy { it.start }
        }

        /** One block of HKDF with SHA-256 (RFC 5869) of [root], without a salt, for [info]. */
        fun derive(root: String, info: String): ByteArray {
            // No salt is a block of zeros, by the RFC.
            val pseudorandomKey = hmac(ByteArray(HASH_BYTES), root.toByteArray(Charsets.UTF_8))
            return hmac(pseudorandomKey, info.toByteArray(Charsets.US_ASCII) + 1.toByte())
        }

        private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
            Mac.getInstance(HMAC).apply { init(SecretKeySpec(key, HMAC)) }.doFinal(data)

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
