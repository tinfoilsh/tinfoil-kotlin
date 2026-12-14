package sh.tinfoil

import sh.tinfoil.internal.immutableCopy
import java.util.Collections
import java.util.Objects

/**
 * What a gateway's catalog says of one model: the repository that the
 * model's replicas run or the config registry project that they are
 * launched from, and where the replicas are.
 *
 * None of it is trusted. A catalog only proposes: each replica is verified
 * against the repository or the project before a request is sealed to it.
 *
 * Experimental: the gateway route is new, and this API may change or be
 * removed in a later release.
 */
@ExperimentalTinfoilApi
public class CatalogEntry(
    /** The `owner/name` repository that the model's replicas run, as the gateway reports it; empty if it names none. */
    public val repo: String,
    hosts: List<String>,
    /** The `org/name` config registry project of the model's replicas, as the gateway reports it; empty if it names none. */
    public val project: String = "",
) {
    /** The replicas: each a host with an optional port. */
    public val hosts: List<String> = hosts.immutableCopy()

    override fun equals(other: Any?): Boolean =
        this === other || (other is CatalogEntry && repo == other.repo && hosts == other.hosts && project == other.project)

    override fun hashCode(): Int = Objects.hash(repo, hosts, project)

    override fun toString(): String = "CatalogEntry(repo=$repo, hosts=$hosts, project=$project)"
}

/**
 * A gateway's catalog: the models that the gateway routes, by the name that
 * a request gives its model, each with a [CatalogEntry].
 *
 * It is not trusted; see [CatalogEntry]. A catalog is immutable: it keeps a
 * copy of the entries that it was made from.
 *
 * Experimental: the gateway route is new, and this API may change or be
 * removed in a later release.
 */
@ExperimentalTinfoilApi
public class Catalog(entries: Map<String, CatalogEntry>) {
    /** The entries, by model name, in the order in which they were given. */
    public val entries: Map<String, CatalogEntry> = Collections.unmodifiableMap(LinkedHashMap(entries))

    /** The entry of [model], or null if the catalog does not list it. */
    public operator fun get(model: String): CatalogEntry? = entries[model]

    override fun equals(other: Any?): Boolean = this === other || (other is Catalog && entries == other.entries)

    override fun hashCode(): Int = entries.hashCode()

    override fun toString(): String = "Catalog($entries)"
}

/**
 * Pins a model of the gateway to the config registry project that its
 * replicas must be launched from: `ModelPin(project = "tinfoil-inference/name")`.
 * A pin names exactly one of [project] and the deprecated [repo]; a gateway
 * client refuses one that names both or neither. Two pins are equal when
 * they name the same project, repository and policy.
 *
 * Experimental: the gateway route is new, and this API may change or be
 * removed in a later release.
 */
@ExperimentalTinfoilApi
public class ModelPin(
    /**
     * The config registry project,
     * `tinfoil-inference/name[@revision][@sha256:digest]`; empty if the pin
     * names a [repo] instead. With a revision or a digest, only that config
     * is accepted. It names the project alone: a replica that attests
     * through a repository that is named like it does not satisfy the pin.
     */
    public val project: String,
    /**
     * The repository, `tinfoilsh/name[@tag][@sha256:digest]`; empty if the
     * pin names a [project] instead. Deprecated: name a [project].
     */
    @Deprecated(REPO_DEPRECATION)
    public val repo: String = "",
    /**
     * The policy for this model's replicas. Null uses the policy of the
     * client that the pin is given to; a policy replaces that one entirely,
     * so a value that it leaves at its default takes the default, not the
     * client's.
     */
    public val policy: Policy? = null,
) {
    /**
     * Pins a model to the repository that its replicas must run,
     * `tinfoilsh/name[@tag][@sha256:digest]`. With a tag or a digest, only
     * that release of it is accepted. It names the source repository alone:
     * a replica that attests through a config registry project that is
     * named like it does not satisfy the pin.
     */
    @Deprecated(REPO_DEPRECATION)
    public constructor(repo: String, policy: Policy? = null) : this("", repo, policy)

    @Suppress("DEPRECATION")
    override fun equals(other: Any?): Boolean =
        this === other || (other is ModelPin && project == other.project && repo == other.repo && policy == other.policy)

    @Suppress("DEPRECATION")
    override fun hashCode(): Int = Objects.hash(project, repo, policy)

    @Suppress("DEPRECATION")
    override fun toString(): String {
        val named = if (repo.isEmpty()) "project=$project" else if (project.isEmpty()) "repo=$repo" else "project=$project, repo=$repo"
        return "ModelPin($named, policy=${policy ?: "the client's"})"
    }
}

/** Why [ModelPin.repo] is deprecated, and what to use instead. */
private const val REPO_DEPRECATION: String =
    "A repository pin matches only v2 collateral, and Tinfoil's model enclaves attest through " +
        "tinfoil-inference/ config registry projects: name the project instead, with ModelPin(project = ...). " +
        "Repository pins will be removed together with v2 collateral."

/**
 * A replica that a [GatewayHttpClient] has tried to verify: the
 * verification that its requests are sent under now, if any, and its last
 * attempt at verification, whether it passed or failed.
 *
 * Experimental: the gateway route is new, and this API may change or be
 * removed in a later release.
 */
@ExperimentalTinfoilApi
public class ReplicaVerification internal constructor(
    /**
     * The replica: its host, with an optional port, in a caller's catalog,
     * or the label that the gateway names it by, which has the form of a
     * host and says nothing of where the replica runs.
     */
    public val host: String,
    models: List<String>,
    /**
     * What the replica was verified against: a repository, with the tag or
     * digest of a pin that has one, or the project of a model without a pin.
     */
    public val reference: String,
    /** The model whose [ModelPin] the replica was verified under, or the model without a pin that it was verified for. */
    public val pinnedModel: String,
    /**
     * The report of the replica's verification that requests are sent
     * under now, as [EnclaveHttpClient.currentVerification] describes for
     * one enclave: set while that verification is before its freshness
     * deadline and has not been withdrawn, and null otherwise.
     */
    public val current: VerificationReport?,
    /**
     * The outcome of the last attempt to verify the replica: its
     * [VerificationReport] if it passed, which may have reached its
     * freshness deadline or been withdrawn since; or the [TinfoilException]
     * that it failed with, from which a [VerificationException] and its
     * report are reachable as the cause when the verifier rejected the
     * replica's document. An earlier success is not kept here once a later
     * attempt fails, though [current] keeps it while a failure that is not
     * an [AttestationException] leaves it valid.
     */
    public val lastAttempt: VerificationAttempt,
) {
    /**
     * The models that requests sent to the replica named, sorted. They are
     * what the client's callers asked for, not identities that the replica
     * attested.
     */
    public val models: List<String> = models.immutableCopy()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is ReplicaVerification && host == other.host && models == other.models &&
                reference == other.reference && pinnedModel == other.pinnedModel && current == other.current &&
                lastAttempt == other.lastAttempt
            )

    override fun hashCode(): Int = Objects.hash(host, models, reference, pinnedModel, current, lastAttempt)

    override fun toString(): String =
        "ReplicaVerification(host=$host, models=$models, reference=$reference, pinnedModel=$pinnedModel, " +
            "current=$current, lastAttempt=$lastAttempt)"
}
