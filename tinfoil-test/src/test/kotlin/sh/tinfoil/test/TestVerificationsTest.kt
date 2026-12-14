package sh.tinfoil.test

import org.junit.Test
import sh.tinfoil.AttestationException
import sh.tinfoil.ConfigurationException
import sh.tinfoil.Measurement
import sh.tinfoil.NetworkException
import sh.tinfoil.StepStatus
import sh.tinfoil.VerificationException
import sh.tinfoil.VerificationLayer
import java.time.Instant
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class TestVerificationsTest {
    private val metadata = TestVerifications.metadata(Instant.parse("2026-12-14T10:00:00Z"), host = "enclave.example.com")

    @Test
    fun aRejectionIsReportedAsAClientReportsOne() {
        val measured = TestVerifications.measuredFacts(cpu = MEASUREMENT, tlsPublicKeyFingerprint = FINGERPRINT)
        val report =
            TestVerifications.rejectedReport(
                VerificationLayer.POLICY,
                "the measurements do not match",
                TestVerifications.partialFacts(measured = measured),
                metadata,
            )

        val error = assertIs<AttestationException>(TestVerifications.rejected(report).error)

        assertEquals("policy: the measurements do not match", error.detail)
        val rejection = assertIs<VerificationException>(error.cause)
        assertEquals(VerificationLayer.POLICY, rejection.layer)
        assertSame(report, rejection.report)
        assertEquals(
            listOf(StepStatus.PASSED, StepStatus.PASSED, StepStatus.PASSED, StepStatus.FAILED),
            report.steps.map { it.status },
        )
        assertEquals(MEASUREMENT, report.partialFacts?.measured?.cpu?.measurement)
        assertNull(report.verifiedFacts)
        assertTrue(
            """{"layer":"policy","status":"failed","message":"the measurements do not match"}""" in report.toJson(),
            report.toJson(),
        )
    }

    @Test
    fun aPassedReportsFactsFindTheKeysTheEnclaveEndorses() {
        val facts =
            TestVerifications.verifiedFacts(
                codeDigest = DIGEST,
                freshnessExpiresAt = Instant.parse("2026-12-14T11:00:00Z"),
                configRepo = "tinfoilsh/confidential-tinfoil-harness",
                codeTag = "v0.42.0",
                enclaveMeasurement = MEASUREMENT,
                cryptoMaterial =
                    listOf(
                        TestVerifications.tlsKey(FINGERPRINT),
                        TestVerifications.hpkeKey(HPKE_KEY),
                        TestVerifications.hpkePqKey(HPKE_PQ_KEY),
                    ),
            )

        val attempt = TestVerifications.passed(TestVerifications.passedReport(facts, metadata))

        val verified = attempt.report.verifiedFacts!!
        assertEquals(FINGERPRINT, verified.tlsPublicKeyFingerprint)
        assertEquals(HPKE_KEY, verified.hpkePublicKey)
        assertEquals("https://tinfoil.sh/key/x25519-hpke/v1", verified.hpkePublicKeyFormat)
        assertEquals(HPKE_PQ_KEY, verified.hpkePqPublicKey)
        assertEquals(List(TestVerifications.LAYERS.size) { StepStatus.PASSED }, attempt.report.steps.map { it.status })
        assertNull(attempt.report.failedStep)
    }

    @Test
    fun anAttemptThatFailedWithoutAReportHasItsCategory() {
        val unreachable = assertIs<NetworkException>(TestVerifications.unreachable("timed out", status = 503).error)
        assertEquals(503, unreachable.status)
        assertTrue(unreachable.isRetryable)
        assertIs<ConfigurationException>(TestVerifications.misconfigured("no host").error)
        val refused = assertIs<AttestationException>(TestVerifications.refused("the check refused it").error)
        assertNull(refused.cause, "An attestation failure without a report has no rejection")
    }

    @Test
    fun nothingThatNoClientReportsIsBuilt() {
        val facts = TestVerifications.verifiedFacts(DIGEST, Instant.parse("2026-12-14T11:00:00Z"))
        val failedSteps =
            TestVerifications.LAYERS.map {
                TestVerifications.step(it, if (it == VerificationLayer.QUOTE) StepStatus.FAILED else StepStatus.PASSED, null)
            }
        val rejected =
            TestVerifications.rejectedReport(VerificationLayer.QUOTE, "bad", TestVerifications.partialFacts(), metadata)

        assertFailsWith<IllegalArgumentException> { TestVerifications.passedReport(facts, metadata, failedSteps) }
        assertFailsWith<IllegalArgumentException> { TestVerifications.passedReport(facts, metadata, failedSteps.drop(1)) }
        assertFailsWith<IllegalArgumentException> {
            TestVerifications.rejectedReport(
                VerificationLayer.POLICY,
                "bad",
                TestVerifications.partialFacts(),
                metadata,
                rejected.steps,
            )
        }
        assertFailsWith<IllegalArgumentException> { TestVerifications.passed(rejected) }
        assertFailsWith<IllegalArgumentException> {
            TestVerifications.step(VerificationLayer.QUOTE, StepStatus.PASSED, "a message")
        }
    }

    private companion object {
        val DIGEST = "ab".repeat(32)
        val FINGERPRINT = "cd".repeat(32)
        val HPKE_KEY = "ef".repeat(32)
        val HPKE_PQ_KEY = "01".repeat(1216)
        val MEASUREMENT = Measurement("https://tinfoil.sh/predicate/sev-snp-guest/v2", listOf("23".repeat(48)))
    }
}
