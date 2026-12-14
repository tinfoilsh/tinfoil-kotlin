@file:OptIn(ExperimentalTinfoilApi::class)

package sh.tinfoil.internal.gateway

import okhttp3.Headers
import okhttp3.HttpUrl
import sh.tinfoil.CatalogEntry
import sh.tinfoil.ConfigurationException
import sh.tinfoil.ExperimentalTinfoilApi
import sh.tinfoil.NetworkException
import sh.tinfoil.TinfoilException
import sh.tinfoil.internal.RouterDiscovery
import sh.tinfoil.internal.transport.Urls
import sh.tinfoil.internal.verification.DocumentFetcher
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Who a gateway selects replicas for: the requests for one model under one
 * `Authorization` header, since a gateway may serve two credentials from
 * different replicas. It holds a credential, so it is not a data class, has
 * no text form of its own, and lasts no longer than its request: what a
 * client keeps for a caller, it keeps under the caller's [key].
 */
internal class Caller(
    val model: String,
    /** The request's `Authorization` header, or the empty string for a request without one. */
    val authorization: String,
) {
    /**
     * What stands for the caller once its request is over: the SHA-256 of
     * the model and the header, in lowercase hex. The model goes behind its
     * length, so that two callers never have one key.
     */
    val key: String = MessageDigest.getInstance(KEY_DIGEST).run {
        val name = model.toByteArray(Charsets.UTF_8)
        update(ByteBuffer.allocate(Int.SIZE_BYTES).putInt(name.size).array())
        update(name)
        digest(authorization.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    }

    private companion object {
        const val KEY_DIGEST = "SHA-256"
    }
}

/** What a gateway answered a request to select a replica. None of it is trusted. */
internal class SelectedReplica(
    /** The label that the gateway names the replica by. */
    val label: String,
    /** What the gateway says of the model, as a catalog's entry says it, with the replica as its one host. */
    val entry: CatalogEntry,
    /** The replica's attestation document for the nonce that was sent. */
    val document: ByteArray,
)

/**
 * Asks a gateway to select a replica for a caller that knows none.
 *
 * The gateway selects as it routes a request, and answers with the
 * replica's attestation document for the nonce that it was sent, with the
 * label that it names the replica by, and with the project and the
 * repository to verify the replica against. None of that is trusted: the
 * label is never resolved or connected to, the project and the repository
 * are held to the rule for a catalog's entry, and the document is verified
 * as one that the client fetched itself.
 */
internal object ReplicaSelection {
    /** The path of the endpoint, under the gateway's URL. */
    const val PATH: String = "replica-attestation"

    /** Names the config registry project of the model's replicas, in an answer. */
    const val PROJECT_HEADER: String = "X-Tinfoil-Project"

    /** Names the repository of the model's replicas, in an answer. */
    const val REPO_HEADER: String = "X-Tinfoil-Repo"

    /** How many replicas one request asks the gateway for while each one fails verification. */
    const val MAX_ANSWERS: Int = 3

    private const val NOT_FOUND = 404

    /**
     * The replica that the gateway at [base], which ends with `/`, selects
     * for [caller]'s request with the cache [prefix], other than those
     * labelled in [exclude], with its attestation document for [nonce].
     *
     * The request carries the model, the caller's `Authorization` header
     * and the prefix, each when there is one, since the gateway selects
     * among the replicas that serve the credential's owner. It is sent to
     * the gateway alone: a redirect is not followed.
     *
     * @throws ConfigurationException if the gateway does not serve the
     *   model, which it answers with a `404`.
     * @throws NetworkException for any other failure to fetch the answer,
     *   and for an answer that names no replica, more than one, or one by
     *   a label that is not a host name.
     */
    @Throws(TinfoilException::class)
    suspend fun fetch(
        fetcher: DocumentFetcher,
        base: HttpUrl,
        caller: Caller,
        prefix: String,
        nonce: ByteArray,
        exclude: List<String>,
    ): SelectedReplica {
        val asking = Headers.Builder().add(GatewayRequest.MODEL_HEADER, GatewayRequest.headerValue(caller.model))
        // These two are a request's own headers, and are sent as the
        // request carries them.
        if (caller.authorization.isNotEmpty()) {
            asking.addUnsafeNonAscii("Authorization", caller.authorization)
        }
        if (prefix.isNotEmpty()) {
            asking.addUnsafeNonAscii(GatewayRequest.CACHE_PREFIX_HEADER, prefix)
        }
        val answer = try {
            fetcher.fetchWithHeaders(RouterDiscovery.url(base, nonce, exclude, PATH), requestHeaders = asking.build())
        } catch (e: NetworkException) {
            if (e.status == NOT_FOUND) {
                throw ConfigurationException("model ${quote(caller.model)} is not served by the gateway", cause = e)
            }
            throw e
        }
        // A repeated header would name more than one replica for one document.
        val labels = answer.headers.values(GatewayRequest.SEAL_HEADER)
        val label = labels.singleOrNull()
            ?: throw NetworkException("the gateway named ${labels.size} replicas in ${GatewayRequest.SEAL_HEADER}")
        try {
            Urls.enclaveUrl(label)
        } catch (_: ConfigurationException) {
            throw NetworkException("the gateway named a replica by a label that is not a host name")
        }
        val entry = CatalogEntry(
            repo = answer.headers.values(REPO_HEADER).firstOrNull().orEmpty(),
            hosts = listOf(label),
            project = answer.headers.values(PROJECT_HEADER).firstOrNull().orEmpty(),
        )
        return SelectedReplica(label, entry, answer.body)
    }
}

/**
 * The replicas that a gateway named for each caller and that verified, each
 * caller's in the order in which they were learnt. A caller is kept by its
 * [key][Caller.key] alone, so no credential is kept here.
 *
 * No more than [MAX_CALLERS] callers are kept, and no more than
 * [MAX_REPLICAS] replicas of each: a new caller takes the place of the one
 * that has been kept longest, and a new replica that of its caller's
 * oldest. It is safe to use from several threads.
 */
internal class CallerReplicas {
    // Guarded by this. By the callers' keys; each list is replaced, never changed.
    private val known = LinkedHashMap<String, List<ReplicaKey>>()

    /** The replicas that are known for [caller], the oldest first. */
    @Synchronized
    fun of(caller: Caller): List<ReplicaKey> = known[caller.key].orEmpty()

    /** Adds [replica] to the replicas that are known for [caller]. */
    @Synchronized
    fun learn(caller: Caller, replica: ReplicaKey) {
        val replicas = known[caller.key]
        if (replicas == null) {
            if (known.size >= MAX_CALLERS) {
                known.remove(known.keys.first())
            }
            known[caller.key] = listOf(replica)
        } else if (replica !in replicas) {
            known[caller.key] = (replicas + replica).takeLast(MAX_REPLICAS)
        }
    }

    /** Drops [replica] from the replicas that are known for [caller]. */
    @Synchronized
    fun forget(caller: Caller, replica: ReplicaKey) {
        val rest = known[caller.key].orEmpty() - replica
        if (rest.isEmpty()) {
            known.remove(caller.key)
        } else {
            known[caller.key] = rest
        }
    }

    /**
     * Drops [replica] from the replicas that are known for every caller. A
     * caller that is left without a replica takes no place.
     */
    @Synchronized
    fun forget(replica: ReplicaKey) {
        val callers = known.entries.iterator()
        while (callers.hasNext()) {
            val caller = callers.next()
            if (replica in caller.value) {
                val rest = caller.value - replica
                if (rest.isEmpty()) {
                    callers.remove()
                } else {
                    caller.setValue(rest)
                }
            }
        }
    }

    internal companion object {
        /** How many callers' replicas a client keeps. */
        const val MAX_CALLERS: Int = 1024

        /** How many replicas of one caller a client keeps. */
        const val MAX_REPLICAS: Int = 64
    }
}
