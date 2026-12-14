package sh.tinfoil.test

import sh.tinfoil.ArtifactVerification
import sh.tinfoil.ConfigVerification
import sh.tinfoil.CryptoMaterial
import sh.tinfoil.ExpectedFacts
import sh.tinfoil.Measurement
import sh.tinfoil.MeasuredFacts
import sh.tinfoil.PartialFacts
import sh.tinfoil.ReferenceSource
import sh.tinfoil.Step
import sh.tinfoil.StepStatus
import sh.tinfoil.VerificationAttempt
import sh.tinfoil.VerificationLayer
import sh.tinfoil.VerificationMetadata
import sh.tinfoil.VerificationReport
import sh.tinfoil.VerifiedFacts
import sh.tinfoil.internal.CrossArtifact
import java.time.Instant

/**
 * Builds the verification reports and attempts of the `tinfoil` artifact
 * for an app's tests, such as a test of how the app shows a verification
 * that passed or one that the verifier rejected.
 *
 * **Depend on it for tests only** (`testImplementation` or
 * `androidTestImplementation`). What it builds holds whatever a test gives
 * it: it is not a verification, and proves nothing. A client binds its
 * connections only to the facts of a verification that it ran itself, so
 * nothing built here reaches one.
 *
 * The builders keep the invariants of the reports that a client produces:
 * a report that passed has verified facts, no partial facts and no step
 * that failed or did not run; a report of a rejection has partial facts, no
 * verified facts and exactly one failed step, whose message it carries.
 */
public object TestVerifications {
    /** The verifier's layers today, in their order. */
    public val LAYERS: List<VerificationLayer> =
        listOf(VerificationLayer.ENVELOPE, VerificationLayer.PROVENANCE, VerificationLayer.QUOTE, VerificationLayer.POLICY)

    private val parts get() = CrossArtifact.reportParts

    /**
     * A step of [layer]. Only a failed or skipped step has a [message], as
     * in a client's reports.
     */
    public fun step(layer: VerificationLayer, status: StepStatus, message: String? = null): Step {
        require(message == null || status == StepStatus.FAILED || status == StepStatus.SKIPPED) {
            "Only a failed or skipped step has a message"
        }
        return parts.step(layer, status, message)
    }

    /** How a verification at [verifiedAt] was performed, of the enclave at [host], by [verifierName] [verifierVersion]. */
    public fun metadata(
        verifiedAt: Instant,
        host: String? = null,
        verifierName: String = "tinfoil-kt",
        verifierVersion: String = "test",
    ): VerificationMetadata = parts.metadata(parts.softwareIdentity(verifierName, verifierVersion), verifiedAt, host)

    /** What a verification that passed proved, as its report holds it. */
    public fun verifiedFacts(
        codeDigest: String,
        freshnessExpiresAt: Instant,
        configRepo: String? = null,
        codeTag: String? = null,
        codeMeasurement: Measurement? = null,
        enclaveMeasurement: Measurement? = null,
        cryptoMaterial: List<CryptoMaterial> = emptyList(),
        config: ConfigVerification? = null,
        runtime: ArtifactVerification? = null,
        platform: ArtifactVerification? = null,
    ): VerifiedFacts = parts.verifiedFacts(
        configRepo, codeDigest, codeTag, codeMeasurement, enclaveMeasurement, config, runtime, platform,
        cryptoMaterial, freshnessExpiresAt,
    )

    /** A key that an enclave endorses, as its document names it. */
    public fun cryptoMaterial(id: String, format: String, data: String): CryptoMaterial =
        parts.cryptoMaterial(id, format, data)

    /** The `tls` key of an enclave whose TLS key's SHA-256 fingerprint is [fingerprint], as [VerifiedFacts.tlsPublicKeyFingerprint] finds it. */
    public fun tlsKey(fingerprint: String): CryptoMaterial = parts.tlsKey(fingerprint)

    /** The `hpke` key of an enclave whose X25519 HPKE key is [key], as [VerifiedFacts.hpkePublicKey] finds it. */
    public fun hpkeKey(key: String): CryptoMaterial = parts.hpkeKey(key)

    /** The `hpke-pq` key of an enclave whose MLKEM768-X25519 HPKE key is [key], as [VerifiedFacts.hpkePqPublicKey] finds it. */
    public fun hpkePqKey(key: String): CryptoMaterial = parts.hpkePqKey(key)

    /** A config that a verification accepted or expected. */
    public fun config(
        digest: String,
        source: ReferenceSource = ReferenceSource.ENDORSEMENT,
        name: String? = null,
        reference: String? = null,
        signingKeyHint: String? = null,
        approvalTime: Instant? = null,
        registryId: String? = null,
        signatureTime: Instant? = null,
    ): ConfigVerification =
        parts.config(source, name, digest, reference, signingKeyHint, approvalTime, registryId, signatureTime)

    /** A code release, or a runtime or platform artifact, that a verification accepted or expected. */
    public fun artifact(
        digest: String,
        source: ReferenceSource = ReferenceSource.ENDORSEMENT,
        repo: String? = null,
        tag: String? = null,
        name: String? = null,
        commit: String? = null,
        approvalTime: Instant? = null,
    ): ArtifactVerification = parts.artifact(source, repo, tag, digest, name, commit, approvalTime)

    /** What a rejected verification established before its step failed. */
    public fun partialFacts(expected: ExpectedFacts? = null, measured: MeasuredFacts? = null): PartialFacts =
        parts.partialFacts(expected, measured)

    /** The reference values that a rejected verification authenticated. */
    public fun expectedFacts(
        artifact: ArtifactVerification,
        configRepo: String? = null,
        config: ConfigVerification? = null,
        platform: ArtifactVerification? = null,
        codeMeasurement: Measurement? = null,
        measurement: Measurement? = null,
    ): ExpectedFacts = parts.expectedFacts(configRepo, artifact, config, platform, codeMeasurement, measurement)

    /** What a rejected verification's document and hardware evidence claimed, its key fingerprints unverified. */
    public fun measuredFacts(
        cpu: Measurement? = null,
        tlsPublicKeyFingerprint: String? = null,
        hpkePublicKeyFingerprint: String? = null,
        hpkePqPublicKeyFingerprint: String? = null,
    ): MeasuredFacts =
        parts.measuredFacts(cpu, tlsPublicKeyFingerprint, hpkePublicKeyFingerprint, hpkePqPublicKeyFingerprint)

    /**
     * The report of a verification that passed with [verifiedFacts]: one
     * step for each layer, each passed, unless [steps] say that some were
     * skipped.
     */
    public fun passedReport(
        verifiedFacts: VerifiedFacts,
        metadata: VerificationMetadata,
        steps: List<Step> = LAYERS.map { step(it, StepStatus.PASSED) },
    ): VerificationReport {
        requireLayers(steps)
        require(steps.all { it.status == StepStatus.PASSED || it.status == StepStatus.SKIPPED }) {
            "Every step of a verification that passed passed or was skipped"
        }
        return parts.report(steps, verifiedFacts, partialFacts = null, metadata)
    }

    /**
     * The report of a verification that the verifier rejected at
     * [failedLayer] for [message], having established [partialFacts]: the
     * layers before it passed and those after it did not run, unless
     * [steps] say otherwise.
     */
    public fun rejectedReport(
        failedLayer: VerificationLayer,
        message: String,
        partialFacts: PartialFacts,
        metadata: VerificationMetadata,
        steps: List<Step> = stepsUntil(failedLayer, message),
    ): VerificationReport {
        requireLayers(steps)
        val failed = steps.filter { it.status == StepStatus.FAILED }
        require(failed.map { it.layer } == listOf(failedLayer)) { "Only the step of $failedLayer failed" }
        require(failed.single().message == message) { "The failed step carries the rejection's message" }
        return parts.report(steps, verifiedFacts = null, partialFacts, metadata)
    }

    /** The attempt that a client reports for a verification that passed with [report]. */
    public fun passed(report: VerificationReport): VerificationAttempt.Passed {
        require(report.verifiedFacts != null) { "A verification that passed has verified facts" }
        return parts.passed(report)
    }

    /**
     * The attempt that a client reports when the verifier rejects the
     * document with [report]: an [sh.tinfoil.AttestationException] whose
     * cause is a [sh.tinfoil.VerificationException] that carries it.
     */
    public fun rejected(report: VerificationReport): VerificationAttempt.Failed {
        val step = requireNotNull(report.failedStep) { "A rejected verification has a failed step" }
        return parts.failed(parts.rejection(step.layer, requireNotNull(step.message), report))
    }

    /**
     * The attempt that a client reports for an attestation failure without
     * a report, such as a rejection by its verification check.
     */
    public fun refused(detail: String): VerificationAttempt.Failed = parts.failed(parts.attestationException(detail))

    /** The attempt that a client reports when it cannot fetch the attestation document, or the server answers [status]. */
    public fun unreachable(detail: String, status: Int? = null): VerificationAttempt.Failed =
        parts.failed(parts.networkException(detail, status))

    /** The attempt that a client reports when its configuration refuses the verification. */
    public fun misconfigured(detail: String): VerificationAttempt.Failed =
        parts.failed(parts.configurationException(detail))

    private fun stepsUntil(failedLayer: VerificationLayer, message: String): List<Step> {
        val failed = LAYERS.indexOf(failedLayer)
        require(failed >= 0) { "$failedLayer is not one of the verifier's layers" }
        return LAYERS.mapIndexed { index, layer ->
            when {
                index < failed -> step(layer, StepStatus.PASSED)
                index == failed -> step(layer, StepStatus.FAILED, message)
                else -> step(layer, StepStatus.NOT_RUN)
            }
        }
    }

    /** Every layer of the verifier has one step, and no layer has two. */
    private fun requireLayers(steps: List<Step>) {
        val layers = steps.map { it.layer }
        require(layers.toSet().size == layers.size) { "No layer has two steps" }
        require(layers.containsAll(LAYERS)) { "Every layer of the verifier has a step" }
    }
}
