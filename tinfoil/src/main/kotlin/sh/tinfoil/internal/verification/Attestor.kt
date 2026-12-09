package sh.tinfoil.internal.verification

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import sh.tinfoil.AttestationException
import sh.tinfoil.ConfigurationException
import sh.tinfoil.NetworkException
import sh.tinfoil.Pin
import sh.tinfoil.TinfoilException
import sh.tinfoil.VerificationException
import sh.tinfoil.VerificationReport
import sh.tinfoil.VerifiedFacts
import sh.tinfoil.VerificationCheck
import java.time.Instant
import kotlin.coroutines.coroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Verifies an enclave: it fetches the enclave's attestation document and has
 * the verifier appraise it, which makes every trust decision. It keeps no
 * state; its caller decides when to verify again.
 */
internal class Attestor(
    private val verifier: AttestationVerifier,
    /** Obtains a document, and reports a failure as a [TinfoilException]. */
    private val fetch: DocumentSource,
    private val check: VerificationCheck? = null,
    private val clock: () -> Instant = Instant::now,
    private val retryDelay: Duration = RETRY_DELAY,
) {
    /**
     * Throws for a [host] or [pin] that no verification could succeed with.
     * It performs no I/O.
     */
    @Throws(TinfoilException::class)
    fun checkOptions(host: String, pin: Pin) {
        verifier.attestationUrl(host, verifier.newNonce())
        verifier.checkPinVerifiability(pin)
    }

    /**
     * The report of a verification of [host] against [pin], from a document
     * that [fetch] obtains. Its verified facts are fresh, endorse a TLS key,
     * and have passed the caller's check.
     *
     * A failed fetch or a rejected document is tried once more, against
     * fresh evidence, after a short wait. An invalid option is not, and
     * neither is a rejection by the caller's check, which is a decision
     * about the evidence rather than a fault in getting it. [retried] is
     * given the failure of an attempt that is tried again, before the wait;
     * the outcome of the last attempt is this function's.
     */
    @Throws(TinfoilException::class)
    suspend fun attest(host: String, pin: Pin, retried: (TinfoilException) -> Unit = {}): VerificationReport {
        val first = try {
            return attempt(host, pin)
        } catch (e: Final) {
            throw e.error
        } catch (e: ConfigurationException) {
            throw e
        } catch (e: NetworkException) {
            e
        } catch (e: AttestationException) {
            e
        }
        retried(first)
        delay(retryDelay)
        try {
            return attempt(host, pin)
        } catch (e: Final) {
            throw e.error.apply { addSuppressed(first) }
        } catch (e: TinfoilException) {
            throw e.apply { addSuppressed(first) }
        }
    }

    /**
     * A report as [attest] returns it, from [document], which the caller
     * obtained as [host]'s attestation document for [nonce], a nonce that
     * the caller chose with [AttestationVerifier.newNonce]: the steps are
     * those that a document that [fetch] obtains goes through. It makes one
     * attempt, since another would need a new document for a new nonce. It
     * is for a router that discovery obtained together with its document.
     */
    @Throws(TinfoilException::class)
    suspend fun attestDocument(host: String, pin: Pin, document: ByteArray, nonce: ByteArray): VerificationReport =
        try {
            appraise(host, pin, document, nonce)
        } catch (e: Final) {
            throw e.error
        }

    private suspend fun attempt(host: String, pin: Pin): VerificationReport {
        val nonce = verifier.newNonce()
        val document = fetch(host, nonce)
        return appraise(host, pin, document, nonce)
    }

    /** Verifies [document], [host]'s for [nonce], and runs every check on its result. */
    private suspend fun appraise(host: String, pin: Pin, document: ByteArray, nonce: ByteArray): VerificationReport {
        coroutineContext.ensureActive()
        val report = try {
            verifier.verify(document, nonce, pin)
        } catch (e: AttestationException) {
            throw e.namingHost(host)
        }.withHost(host)
        val facts = report.verifiedFacts
            ?: throw AttestationException("the verifier passed $host without verified facts")
        requireTransportKeys(facts)
        requireFresh(facts, host)
        try {
            check?.check(facts)
        } catch (e: Throwable) {
            // A cancelled verification is not the check's rejection.
            if (e is CancellationException) {
                coroutineContext.ensureActive()
            }
            // Anything else that the check throws rejects the enclave, an
            // Error included: a check that cannot finish has not accepted.
            throw Final(
                AttestationException(
                    "verification check rejected $host: ${e.message ?: e.javaClass.simpleName}",
                    cause = e,
                ),
            )
        }
        // The check may have run past the deadline; a retry fetches fresh
        // evidence.
        requireFresh(facts, host)
        return report
    }

    /** A result is expired at the instant of its deadline, not only after it. */
    private fun requireFresh(facts: VerifiedFacts, host: String) {
        if (!clock().isBefore(facts.freshnessExpiresAt)) {
            throw AttestationException("the verification of $host is past its freshness deadline")
        }
    }

    /**
     * Requires the keys that a transport binds traffic to, in the formats
     * that this SDK reads, whichever transport the client uses: a TLS key;
     * an HPKE key, when one is endorsed, in one of the [HpkeKeyFormat]s; and
     * a post-quantum HPKE key, when one is endorsed, in the MLKEM768-X25519
     * format. A document without an HPKE key is refused only where a body
     * would be sealed, since TLS does not need one.
     */
    private fun requireTransportKeys(facts: VerifiedFacts) {
        requireFormat(facts, TLS_KEY_ID, TLS_KEY_FORMAT)
        if (facts.tlsPublicKeyFingerprint == null) {
            throw AttestationException("the attestation document endorses no \"$TLS_KEY_ID\" key")
        }
        facts.cryptoMaterial.firstOrNull { it.id == HPKE_KEY_ID && HpkeKeyFormat.of(it.format) == null }?.let { hpke ->
            throw AttestationException(
                "the endorsed \"$HPKE_KEY_ID\" key has the format \"${hpke.format}\", which is not one of " +
                    HpkeKeyFormat.entries.joinToString { format -> "\"${format.uri}\"" },
            )
        }
        requireFormat(facts, HPKE_PQ_KEY_ID, HpkeKeyFormat.MLKEM768_X25519.uri)
    }

    private fun requireFormat(facts: VerifiedFacts, id: String, format: String) {
        val other = facts.cryptoMaterial.firstOrNull { it.id == id && it.format != format } ?: return
        throw AttestationException("the endorsed \"$id\" key has the format \"${other.format}\", not \"$format\"")
    }

    /**
     * The verifier's rejection, with [host] named in the report that it
     * carries, if it carries one. The verifier does not know where the
     * document came from, and this is the one place that every attempt
     * passes through, so every report that a client hands out, a rejection's
     * included, names the host here.
     */
    private fun AttestationException.namingHost(host: String): AttestationException {
        val rejected = cause as? VerificationException ?: return this
        val named = VerificationException(rejected.message.orEmpty(), rejected.layer, rejected.report.withHost(host))
        named.stackTrace = rejected.stackTrace
        return AttestationException(detail, named).also { renamed ->
            renamed.stackTrace = stackTrace
            suppressed.forEach(renamed::addSuppressed)
        }
    }

    /** An error that ends a verification without another attempt. */
    private class Final(val error: AttestationException) : Exception()

    internal companion object {
        val RETRY_DELAY: Duration = 1.seconds

        const val TLS_KEY_ID: String = "tls"
        const val TLS_KEY_FORMAT: String = "https://tinfoil.sh/key/spki-fp-sha256/v1"
        const val HPKE_KEY_ID: String = "hpke"
        const val HPKE_PQ_KEY_ID: String = "hpke-pq"
    }
}
