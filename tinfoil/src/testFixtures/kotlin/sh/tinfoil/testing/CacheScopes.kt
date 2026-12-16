package sh.tinfoil.testing

import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/*
 * What a client sends for a cache secret, worked out here from the client
 * specification's formulas and not with the SDK's own code, so that a test
 * can say what a body or a header has to carry.
 */

private const val HMAC = "HmacSHA256"
private const val HASH_BYTES = 32

public fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray =
    Mac.getInstance(HMAC).apply { init(SecretKeySpec(key, HMAC)) }.doFinal(data)

/** One block of HKDF with SHA-256 of [secret], without a salt, for [info]. */
public fun hkdfSha256(secret: String, info: String): ByteArray =
    hmacSha256(hmacSha256(ByteArray(HASH_BYTES), secret.toByteArray()), info.toByteArray() + 1.toByte())

private fun sent(secret: String, info: String): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(hkdfSha256(secret, info))

/** The `user_cache_secret` that a body carries for the cache secret [secret]. */
public fun sentCacheSecret(secret: String): String = sent(secret, "tinfoil/client-cache-secret/v1")

/** The `cache_salt` that a body carries for the cache secret [secret]. */
public fun sentCacheSalt(secret: String): String = sent(secret, "tinfoil/client-cache-salt/v2")

/** The two members that a client adds to a body that has neither, for the cache secret [secret]. */
public fun sentCacheMembers(secret: String): String =
    "\"user_cache_secret\":\"${sentCacheSecret(secret)}\",\"cache_salt\":\"${sentCacheSalt(secret)}\""
