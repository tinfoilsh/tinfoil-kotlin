package sh.tinfoil.test

import org.junit.Test
import sh.tinfoil.AttestationException
import sh.tinfoil.Measurement
import sh.tinfoil.VerificationException
import sh.tinfoil.VerificationLayer
import java.time.Instant
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * The example of this module in `docs/verification.md`, kept here so that
 * it compiles against the API as it is, and builds what the documentation
 * says it does. Change the documentation and this file together.
 */
class DocumentationExamplesTest {
    @Test
    fun theRejectionInTheDocumentationIsTheAttemptItDescribes() {
        val report = TestVerifications.rejectedReport(
            failedLayer = VerificationLayer.POLICY,
            message = "the measurements do not match",
            partialFacts = TestVerifications.partialFacts(
                measured = TestVerifications.measuredFacts(
                    cpu = Measurement("https://tinfoil.sh/predicate/sev-snp-guest/v2", listOf("ab".repeat(48))),
                ),
            ),
            metadata = TestVerifications.metadata(Instant.parse("2026-12-14T10:00:00Z"), host = "enclave.example.com"),
        )
        val attempt = TestVerifications.rejected(report)

        val error = assertIs<AttestationException>(attempt.error)
        assertEquals(report, assertIs<VerificationException>(error.cause).report)
    }
}
