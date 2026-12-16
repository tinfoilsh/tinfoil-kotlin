@file:OptIn(ExperimentalTinfoilApi::class)

package sh.tinfoil.internal.gateway

import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import sh.tinfoil.CatalogEntry
import sh.tinfoil.ConfigurationException
import sh.tinfoil.ExperimentalTinfoilApi
import sh.tinfoil.NetworkException
import sh.tinfoil.TinfoilException
import sh.tinfoil.internal.RouterDiscovery
import sh.tinfoil.internal.transport.HttpSettings
import sh.tinfoil.internal.transport.Urls
import sh.tinfoil.internal.verification.DocumentFetcher

/**
 * What a gateway selects a replica by: a request's model, its
 * `Authorization` header and its cache hints. It holds a credential, so it
 * is not a data class, has no text form of its own, and lasts no longer than
 * its request: what a client remembers of it, it remembers under its [key].
 */
internal class Caller(
    val model: String,
    /** The request's `Authorization` header, or the empty string for a request without one. */
    val authorization: String = "",
    /** The request's cache hints, or the empty string for a request without them. */
    val hints: String = "",
) {
    /**
     * What a client remembers the request's replica by: its model, and its
     * hints up to their last member, the size of its body, which grows with
     * a conversation. The credential is no part of it.
     */
    val key: MemoryKey = MemoryKey(model, hints.substringBeforeLast(CacheHints.SIZE_MEMBER))
}

/** A model, and cache hints without the size of a body; the model alone for a request without hints. */
internal data class MemoryKey(val model: String, val hints: String)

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
 * A gateway's refusal to select a replica: its answer, with a client or
 * server error status, to a request for one. For a caller's request it is
 * the gateway's answer to that request, as its refusal of a sealed request
 * is, and [error] is what it amounts to for a verification that no request
 * started. It is not authenticated.
 *
 * It is thrown only to reach the one that asked for the replica, so there
 * is no stack trace to fill in.
 */
internal class RefusedSelection(
    private val answer: DocumentFetcher.Fetched,
    val error: TinfoilException,
) : Exception(null, null, false, false) {
    /** The gateway's answer as the response to [request]: its status, its headers and its body. */
    fun responseTo(request: Request): Response = Response.Builder()
        .request(request)
        .protocol(answer.protocol)
        .code(answer.status)
        .message(answer.message)
        .headers(answer.headers)
        .body(answer.body.toResponseBody(answer.headers[CONTENT_TYPE]?.toMediaTypeOrNull()))
        .build()

    private companion object {
        const val CONTENT_TYPE = "Content-Type"
    }
}

/**
 * Asks a gateway to select a replica for a request that the client
 * remembers none for.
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

    /** The statuses that a gateway refuses to select a replica with. */
    private val REFUSALS = 400..599

    /**
     * What fetches a gateway's answers: as attestation documents are
     * fetched, and with a refusal's answer returned for [fetch] to read.
     */
    fun fetcher(settings: HttpSettings): DocumentFetcher = DocumentFetcher(settings, returned = REFUSALS)

    /**
     * The replica that the gateway at [base], which ends with `/`, selects
     * for [caller]'s request, other than those labelled in [exclude], with
     * its attestation document for [nonce].
     *
     * The request carries the model, the caller's `Authorization` header
     * and its cache hints, each when there is one, since the gateway selects
     * among the replicas that serve the credential's owner. It is sent to
     * the gateway alone: a redirect is not followed. [fetcher] is one that
     * [ReplicaSelection.fetcher] made.
     *
     * @throws RefusedSelection if the gateway answers with a client or
     *   server error status. Its error is a [ConfigurationException] for a
     *   `404`, with which the gateway says that it does not serve the
     *   model, and a [NetworkException] for any other.
     * @throws NetworkException for any other failure to fetch the answer,
     *   and for an answer that names no replica, more than one, or one by
     *   a label that is not a host name.
     */
    @Throws(TinfoilException::class, RefusedSelection::class)
    suspend fun fetch(
        fetcher: DocumentFetcher,
        base: HttpUrl,
        caller: Caller,
        nonce: ByteArray,
        exclude: List<String>,
    ): SelectedReplica {
        val asking = Headers.Builder().add(GatewayRequest.MODEL_HEADER, GatewayRequest.headerValue(caller.model))
        // These two are a request's own headers, and are sent as the
        // request carries them.
        if (caller.authorization.isNotEmpty()) {
            asking.addUnsafeNonAscii("Authorization", caller.authorization)
        }
        if (caller.hints.isNotEmpty()) {
            asking.addUnsafeNonAscii(GatewayRequest.CACHE_HINTS_HEADER, caller.hints)
        }
        val url = RouterDiscovery.url(base, nonce, exclude, PATH)
        val answer = fetcher.fetchWithHeaders(url, requestHeaders = asking.build())
        if (answer.status in REFUSALS) {
            val failure = fetcher.failed(url, answer.status)
            throw RefusedSelection(
                answer,
                if (answer.status == NOT_FOUND) {
                    ConfigurationException("model ${quote(caller.model)} is not served by the gateway", cause = failure)
                } else {
                    failure
                },
            )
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
