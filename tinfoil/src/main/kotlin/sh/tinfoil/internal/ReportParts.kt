package sh.tinfoil.internal

import sh.tinfoil.ArtifactVerification
import sh.tinfoil.AttestationException
import sh.tinfoil.ConfigVerification
import sh.tinfoil.ConfigurationException
import sh.tinfoil.CpuEvidence
import sh.tinfoil.CryptoMaterial
import sh.tinfoil.ExpectedFacts
import sh.tinfoil.InternalTinfoilApi
import sh.tinfoil.Measurement
import sh.tinfoil.MeasuredFacts
import sh.tinfoil.NetworkException
import sh.tinfoil.PartialFacts
import sh.tinfoil.ReferenceSource
import sh.tinfoil.SoftwareIdentity
import sh.tinfoil.Step
import sh.tinfoil.StepStatus
import sh.tinfoil.TinfoilException
import sh.tinfoil.VerificationAttempt
import sh.tinfoil.VerificationException
import sh.tinfoil.VerificationLayer
import sh.tinfoil.VerificationMetadata
import sh.tinfoil.VerificationReport
import sh.tinfoil.VerifiedFacts
import sh.tinfoil.internal.verification.Attestor
import sh.tinfoil.internal.verification.HpkeKeyFormat
import sh.tinfoil.internal.verification.VerifierErrors
import java.time.Instant

/**
 * The constructors of a verification's report, its facts and its attempts,
 * for `tinfoil-test`, which builds them for apps' tests. Each takes exactly
 * what its constructor takes and checks nothing: `tinfoil-test` keeps a
 * report's invariants.
 *
 * A report authorizes nothing, and a client binds its connections only to
 * the facts of a verification that it ran itself, so nothing built here can
 * change what a client verifies or whom it trusts.
 */
@InternalTinfoilApi
public object ReportParts {
    @JvmSynthetic
    public fun report(
        steps: List<Step>,
        verifiedFacts: VerifiedFacts?,
        partialFacts: PartialFacts?,
        metadata: VerificationMetadata,
    ): VerificationReport = VerificationReport(steps, verifiedFacts, partialFacts, metadata)

    @JvmSynthetic
    public fun step(layer: VerificationLayer, status: StepStatus, message: String?): Step = Step(layer, status, message)

    @JvmSynthetic
    public fun metadata(verifier: SoftwareIdentity, verifiedAt: Instant, host: String?): VerificationMetadata =
        VerificationMetadata(verifier, verifiedAt, host)

    @JvmSynthetic
    public fun softwareIdentity(name: String, version: String): SoftwareIdentity = SoftwareIdentity(name, version)

    @JvmSynthetic
    public fun verifiedFacts(
        configRepo: String?,
        codeDigest: String,
        codeTag: String?,
        codeMeasurement: Measurement?,
        enclaveMeasurement: Measurement?,
        config: ConfigVerification?,
        runtime: ArtifactVerification?,
        platform: ArtifactVerification?,
        cryptoMaterial: List<CryptoMaterial>,
        freshnessExpiresAt: Instant,
    ): VerifiedFacts = VerifiedFacts(
        configRepo, codeDigest, codeTag, codeMeasurement, enclaveMeasurement, config, runtime, platform,
        cryptoMaterial, freshnessExpiresAt,
    )

    @JvmSynthetic
    public fun cryptoMaterial(id: String, format: String, data: String): CryptoMaterial = CryptoMaterial(id, format, data)

    /** The `tls` item of an enclave whose TLS key's fingerprint is [fingerprint]. */
    @JvmSynthetic
    public fun tlsKey(fingerprint: String): CryptoMaterial =
        CryptoMaterial(Attestor.TLS_KEY_ID, Attestor.TLS_KEY_FORMAT, fingerprint)

    /** The `hpke` item of an enclave whose X25519 HPKE key is [key]. */
    @JvmSynthetic
    public fun hpkeKey(key: String): CryptoMaterial =
        CryptoMaterial(Attestor.HPKE_KEY_ID, HpkeKeyFormat.X25519.uri, key)

    /** The `hpke-pq` item of an enclave whose MLKEM768-X25519 HPKE key is [key]. */
    @JvmSynthetic
    public fun hpkePqKey(key: String): CryptoMaterial =
        CryptoMaterial(Attestor.HPKE_PQ_KEY_ID, HpkeKeyFormat.MLKEM768_X25519.uri, key)

    @JvmSynthetic
    public fun config(
        source: ReferenceSource,
        name: String?,
        digest: String,
        reference: String?,
        signingKeyHint: String?,
        approvalTime: Instant?,
        registryId: String?,
        signatureTime: Instant?,
    ): ConfigVerification =
        ConfigVerification(source, name, digest, reference, signingKeyHint, approvalTime, registryId, signatureTime)

    @JvmSynthetic
    public fun artifact(
        source: ReferenceSource,
        repo: String?,
        tag: String?,
        digest: String,
        name: String?,
        commit: String?,
        approvalTime: Instant?,
    ): ArtifactVerification = ArtifactVerification(source, repo, tag, digest, name, commit, approvalTime)

    @JvmSynthetic
    public fun partialFacts(expected: ExpectedFacts?, measured: MeasuredFacts?): PartialFacts =
        PartialFacts(expected, measured)

    @JvmSynthetic
    public fun expectedFacts(
        configRepo: String?,
        artifact: ArtifactVerification,
        config: ConfigVerification?,
        platform: ArtifactVerification?,
        codeMeasurement: Measurement?,
        measurement: Measurement?,
    ): ExpectedFacts = ExpectedFacts(configRepo, artifact, config, platform, codeMeasurement, measurement)

    @JvmSynthetic
    public fun measuredFacts(
        cpu: Measurement?,
        tlsPublicKeyFingerprint: String?,
        hpkePublicKeyFingerprint: String?,
        hpkePqPublicKeyFingerprint: String?,
    ): MeasuredFacts = MeasuredFacts(
        cpu?.let(::CpuEvidence), tlsPublicKeyFingerprint, hpkePublicKeyFingerprint, hpkePqPublicKeyFingerprint,
    )

    @JvmSynthetic
    public fun passed(report: VerificationReport): VerificationAttempt.Passed = VerificationAttempt.Passed(report)

    @JvmSynthetic
    public fun failed(error: TinfoilException): VerificationAttempt.Failed = VerificationAttempt.Failed(error)

    /**
     * The exception that a client reports when the verifier rejects a
     * document at [layer] for [detail], with [report], worded as the
     * verifier's own rejections are.
     */
    @JvmSynthetic
    public fun rejection(layer: VerificationLayer, detail: String, report: VerificationReport): AttestationException {
        val lead = "$layer: $detail"
        return AttestationException(lead, VerificationException("${VerifierErrors.VERIFICATION_PREFIX}$lead", layer, report))
    }

    @JvmSynthetic
    public fun attestationException(detail: String): AttestationException = AttestationException(detail)

    @JvmSynthetic
    public fun networkException(detail: String, status: Int?): NetworkException = NetworkException(detail, status)

    @JvmSynthetic
    public fun configurationException(detail: String): ConfigurationException = ConfigurationException(detail)
}
