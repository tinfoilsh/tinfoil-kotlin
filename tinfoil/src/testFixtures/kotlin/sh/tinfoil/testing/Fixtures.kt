package sh.tinfoil.testing

// What is public here is what the tests of another module use; they cannot
// see this module's internals, so what names one stays internal.

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import sh.tinfoil.AttestationException
import sh.tinfoil.AttestationFetcher
import sh.tinfoil.AttestationRelay
import sh.tinfoil.ConfigurationException
import sh.tinfoil.CryptoMaterial
import sh.tinfoil.EnclaveHttpClient
import sh.tinfoil.EnclaveOptions
import sh.tinfoil.GatewayOptions
import sh.tinfoil.RouterOptions
import sh.tinfoil.ExperimentalTinfoilApi
import sh.tinfoil.GatewayHttpClient
import sh.tinfoil.Pin
import sh.tinfoil.Policy
import sh.tinfoil.RouterHttpClient
import sh.tinfoil.SoftwareIdentity
import sh.tinfoil.Transport
import sh.tinfoil.Trust
import sh.tinfoil.PartialFacts
import sh.tinfoil.Step
import sh.tinfoil.StepStatus
import sh.tinfoil.VerificationAttempt
import sh.tinfoil.VerificationCheck
import sh.tinfoil.VerificationException
import sh.tinfoil.VerificationLayer
import sh.tinfoil.VerificationMetadata
import sh.tinfoil.VerificationReport
import sh.tinfoil.VerifiedFacts
import sh.tinfoil.internal.Internals
import sh.tinfoil.internal.RouterDiscovery
import sh.tinfoil.internal.transport.HttpSettings
import sh.tinfoil.internal.transport.LeafKeyPin
import sh.tinfoil.internal.transport.TlsTrust
import sh.tinfoil.internal.transport.UserCacheSecret
import sh.tinfoil.internal.verification.AttestationVerifier
import sh.tinfoil.internal.verification.Attestor
import sh.tinfoil.internal.verification.HpkeKeyFormat
import sh.tinfoil.internal.verification.VerifierOptions
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import javax.net.ServerSocketFactory
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/** A clock that tests move by hand. */
public class TestClock(start: Instant = Instant.parse("2026-01-01T00:00:00Z")) : () -> Instant {
    private val now = AtomicReference(start)

    override fun invoke(): Instant = now.get()

    public fun advance(seconds: Long) {
        now.updateAndGet { it.plusSeconds(seconds) }
    }
}

/** A certificate authority that test clients trust, and that nothing else does. */
public class TestAuthority {
    private val root: HeldCertificate = HeldCertificate.Builder().certificateAuthority(1).build()

    /** A leaf certificate for [host] with a key of its own. */
    public fun issue(host: String = "localhost"): HeldCertificate =
        HeldCertificate.Builder().addSubjectAlternativeName(host).signedBy(root).build()

    /** A leaf certificate for [host] that carries [key]'s key pair. */
    public fun reissue(key: HeldCertificate, host: String = "localhost"): HeldCertificate =
        HeldCertificate.Builder().keyPair(key.keyPair).addSubjectAlternativeName(host).signedBy(root).build()

    /** The fingerprint of the authority's own key, which signs the leaves. */
    public val fingerprint: String get() = root.fingerprint

    internal val trust: TlsTrust = HandshakeCertificates.Builder().addTrustedCertificate(root.certificate).build()
        .let { TlsTrust(it.sslSocketFactory(), it.trustManager) }

    /**
     * [trust], from a TLS stack that enables only [protocols], such as one
     * that a security provider without TLS 1.3 makes.
     */
    internal fun trustEnabling(vararg protocols: String): TlsTrust =
        TlsTrust(ProtocolLimitingSocketFactory(trust.socketFactory, protocols.toList()), trust.trustManager)
}

public val HeldCertificate.fingerprint: String get() = LeafKeyPin.fingerprint(certificate)

public fun HeldCertificate.serverHandshake(): HandshakeCertificates =
    HandshakeCertificates.Builder().heldCertificate(this).build()

/**
 * A started HTTPS server that presents [certificate], and accepts only the
 * TLS [protocols] when they are given.
 */
public fun httpsServer(certificate: HeldCertificate, port: Int = 0, protocols: List<String>? = null): MockWebServer =
    MockWebServer().apply {
        serverSocketFactory = ReusingServerSockets
        val sockets = certificate.serverHandshake().sslSocketFactory()
        useHttps(if (protocols == null) sockets else ProtocolLimitingSocketFactory(sockets, protocols), false)
        start(port)
    }

/** TLS 1.2 and nothing later, as a server that has no TLS 1.3 accepts. */
public val TLS_1_2_ONLY: List<String> = listOf("TLSv1.2")

/** Makes TLS sockets with [delegate] that enable only [protocols]. */
private class ProtocolLimitingSocketFactory(
    private val delegate: SSLSocketFactory,
    private val protocols: List<String>,
) : SSLSocketFactory() {
    private fun Socket.limited(): Socket = apply { (this as SSLSocket).enabledProtocols = protocols.toTypedArray() }

    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    override fun createSocket(): Socket = delegate.createSocket().limited()

    override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean): Socket =
        delegate.createSocket(s, host, port, autoClose).limited()

    override fun createSocket(host: String?, port: Int): Socket = delegate.createSocket(host, port).limited()

    override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
        delegate.createSocket(host, port, localHost, localPort).limited()

    override fun createSocket(host: InetAddress?, port: Int): Socket = delegate.createSocket(host, port).limited()

    override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
        delegate.createSocket(address, port, localAddress, localPort).limited()
}

/**
 * Makes listening sockets that can be bound again at once to the address of
 * one that was closed, as a test enclave's server is when its key rotates.
 * MockWebServer turns address reuse off for a socket on an ephemeral port,
 * and the sockets that it accepts inherit that, so a connection that is
 * still closing would hold the port; these sockets keep reuse on.
 */
private object ReusingServerSockets : ServerSocketFactory() {
    override fun createServerSocket(): ServerSocket = object : ServerSocket() {
        override fun setReuseAddress(on: Boolean) {
            super.setReuseAddress(true)
        }
    }

    override fun createServerSocket(port: Int): ServerSocket =
        createServerSocket().apply { bind(InetSocketAddress(port)) }

    override fun createServerSocket(port: Int, backlog: Int): ServerSocket =
        createServerSocket().apply { bind(InetSocketAddress(port), backlog) }

    override fun createServerSocket(port: Int, backlog: Int, address: InetAddress?): ServerSocket =
        createServerSocket().apply { bind(InetSocketAddress(address, port), backlog) }
}

public const val TLS_KEY_FORMAT: String = Attestor.TLS_KEY_FORMAT
public val HPKE_X25519_FORMAT: String = HpkeKeyFormat.X25519.uri
public val HPKE_MLKEM768_X25519_FORMAT: String = HpkeKeyFormat.MLKEM768_X25519.uri

/**
 * The format that an attestation endorses [hpkePublicKey] in: the hybrid
 * one for a key of its length, and the X25519 one for any other, malformed
 * keys included.
 */
public fun hpkeFormatOf(hpkePublicKey: String): String =
    if (hpkePublicKey.length == HpkeKeyFormat.MLKEM768_X25519.hexLength) HPKE_MLKEM768_X25519_FORMAT else HPKE_X25519_FORMAT

/**
 * An X25519 key that verifications endorse as their `hpke` key when a test
 * names none, since every attestation endorses one. No test enclave holds
 * its private key.
 */
public const val PLACEHOLDER_HPKE_KEY: String = "5a2e8f0c3b6d9e1f4a7c0b3e6d9f2a5c8b1e4d7a0c3f6b9e2d5a8c1f4b7e0d3a"

/**
 * Verified facts that endorse [fingerprint] as the TLS key, and
 * [hpkePublicKey] as the HPKE key if there is one, in the format that
 * [hpkeFormatOf] gives it, until [expiresAt].
 */
public fun verification(
    fingerprint: String?,
    expiresAt: Instant,
    hpkePublicKey: String? = PLACEHOLDER_HPKE_KEY,
    cryptoMaterial: List<CryptoMaterial> = listOfNotNull(
        fingerprint?.let { CryptoMaterial("tls", TLS_KEY_FORMAT, it) },
        hpkePublicKey?.let { CryptoMaterial("hpke", hpkeFormatOf(it), it) },
    ),
    codeDigest: String = "ab".repeat(32),
): VerifiedFacts = VerifiedFacts(
    configRepo = "tinfoilsh/example",
    codeDigest = codeDigest,
    codeTag = null,
    codeMeasurement = null,
    enclaveMeasurement = null,
    config = null,
    runtime = null,
    platform = null,
    cryptoMaterial = cryptoMaterial,
    freshnessExpiresAt = expiresAt,
)

/**
 * The verified facts of the attempt that [this] describes, which must have
 * passed, or null before the first attempt.
 */
public val VerificationAttempt?.facts: VerifiedFacts?
    get() = when (this) {
        null -> null
        is VerificationAttempt.Passed -> report.verifiedFacts
        is VerificationAttempt.Failed -> throw AssertionError("the attempt failed", error)
    }

/** The four layers of the verifier, in order. */
private val LAYERS = listOf(VerificationLayer.ENVELOPE, VerificationLayer.PROVENANCE, VerificationLayer.QUOTE, VerificationLayer.POLICY)

private val TEST_METADATA = VerificationMetadata(SoftwareIdentity("test", "0"), Instant.EPOCH)

/** The report of a verification that passed every step with [facts]. */
public fun passedReport(facts: VerifiedFacts): VerificationReport =
    VerificationReport(LAYERS.map { Step(it, StepStatus.PASSED, null) }, facts, partialFacts = null, TEST_METADATA)

/**
 * The verifier's rejection of a document at [layer], as the client throws
 * it: an [AttestationException] whose cause is a [VerificationException]
 * with a report in which [layer]'s step failed, the steps before it passed,
 * and those after it did not run.
 */
public fun rejection(
    layer: VerificationLayer = VerificationLayer.QUOTE,
    detail: String = "report signature is invalid",
    partialFacts: PartialFacts = PartialFacts(expected = null, measured = null),
): AttestationException {
    val message = "verification error: $layer: $detail"
    val failed = LAYERS.indexOf(layer)
    val steps = LAYERS.mapIndexed { i, it ->
        when {
            i < failed -> Step(it, StepStatus.PASSED, null)
            i == failed -> Step(it, StepStatus.FAILED, detail)
            else -> Step(it, StepStatus.NOT_RUN, null)
        }
    }
    val report = VerificationReport(steps, verifiedFacts = null, partialFacts, TEST_METADATA)
    return AttestationException("$layer: $detail", VerificationException(message, layer, report))
}

/**
 * A verifier that appraises nothing: it returns what [verify] says for each
 * document, and records what it was asked.
 */
internal class FakeVerifier(
    @Volatile var verify: (document: ByteArray, nonce: ByteArray, pin: Pin) -> VerifiedFacts = { _, _, _ ->
        throw AttestationException("no verification was set up")
    },
) : AttestationVerifier {
    val nonces = CopyOnWriteArrayList<String>()
    val verifications = AtomicInteger()
    val pinChecks = AtomicInteger()

    /** Replaces the check of a pin, which by default refuses only the pin that names nothing. */
    @Volatile
    var checkPin: ((Pin) -> Unit)? = null

    override fun newNonce(): ByteArray =
        ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }

    override fun attestationUrl(host: String, nonce: ByteArray): String {
        if (host.isEmpty() || host.any { it in "/@?# " }) {
            throw ConfigurationException("invalid host: want a host with an optional port")
        }
        val hex = nonce.joinToString("") { "%02x".format(it) }
        return "https://$host/.well-known/tinfoil-attestation?nonce=$hex"
    }

    override fun checkPinVerifiability(pin: Pin) {
        pinChecks.incrementAndGet()
        checkPin?.let { return it(pin) }
        if (pin.repo == null && pin.project == null) {
            throw ConfigurationException("a pin is required under the default config trust")
        }
    }

    override fun verify(document: ByteArray, nonce: ByteArray, pin: Pin): VerificationReport {
        verifications.incrementAndGet()
        nonces += nonce.joinToString("") { "%02x".format(it) }
        return passedReport(verify.invoke(document, nonce, pin))
    }
}

/** A verifier that tells [note] the name of every call into [inner], and then makes it. */
internal class NotingVerifier(
    private val inner: AttestationVerifier,
    private val note: (String) -> Unit,
) : AttestationVerifier {
    override fun newNonce(): ByteArray {
        note("newNonce")
        return inner.newNonce()
    }

    override fun attestationUrl(host: String, nonce: ByteArray): String {
        note("attestationUrl")
        return inner.attestationUrl(host, nonce)
    }

    override fun checkPinVerifiability(pin: Pin) {
        note("checkPinVerifiability")
        inner.checkPinVerifiability(pin)
    }

    override fun verify(document: ByteArray, nonce: ByteArray, pin: Pin): VerificationReport {
        note("verify")
        return inner.verify(document, nonce, pin)
    }
}

/**
 * [inner], under a config trust that the caller supplies or approves: it
 * accepts the pin that names nothing, as the verifier library does then.
 */
internal class CallerAuthorizedVerifier(private val inner: AttestationVerifier) : AttestationVerifier by inner {
    override fun checkPinVerifiability(pin: Pin) {
        if (pin != Pin.NONE) {
            inner.checkPinVerifiability(pin)
        }
    }
}

/**
 * What a client asked of [Internals.newVerifier]: the config trust and the
 * policy that it built its verifier from.
 */
internal class VerifierRequest(val config: VerifierOptions.ConfigTrust?, val policy: VerifierOptions.Policy)

/**
 * A stand-in for the verifier library's constructor that returns [verifier]
 * for every request, and records each in [requests].
 */
internal fun standInVerifiers(
    verifier: AttestationVerifier,
    requests: MutableList<VerifierRequest>,
): (VerifierOptions.ConfigTrust?, VerifierOptions.Policy) -> AttestationVerifier = { config, policy ->
    requests += VerifierRequest(config, policy)
    when (config) {
        is VerifierOptions.ConfigTrust.Authorizer, is VerifierOptions.ConfigTrust.EmbeddedConfig ->
            CallerAuthorizedVerifier(verifier)
        else -> verifier
    }
}

/**
 * Makes HTTP clients under a test's trust anchors, clock and router endpoint in
 * place of the platform's, from options that were read already. It is how
 * the tests of another module put their own clients over a test server.
 */
public class TestConnections internal constructor(private val internals: Internals) {
    public suspend fun enclave(enclave: String, trust: Trust, options: EnclaveOptions.() -> Unit = {}): EnclaveHttpClient =
        EnclaveHttpClient.create(enclave, trust, internals, options)

    public suspend fun router(options: RouterOptions.() -> Unit = {}): RouterHttpClient = RouterHttpClient.create(internals, options)

    @ExperimentalTinfoilApi
    public suspend fun gateway(options: GatewayOptions.() -> Unit = {}): GatewayHttpClient =
        GatewayHttpClient.create(internals, options)
}

/**
 * An enclave for tests: an HTTPS server with a certificate of its own, a
 * relay that serves its attestation document, and a verifier that endorses
 * whatever the test says. Attestation is fetched through the relay, so the
 * enclave's own server sees only attested requests.
 */
public class TestEnclave(
    /** The certificate that the enclave's server presents first. */
    issue: (TestAuthority) -> HeldCertificate = { it.issue() },
    /** The only TLS protocols that the enclave's server and its relay accept, when they are given. */
    private val protocols: List<String>? = null,
) : AutoCloseable {
    public val authority: TestAuthority = TestAuthority()
    public val clock: TestClock = TestClock()
    public var certificate: HeldCertificate = issue(authority)
        private set
    public var server: MockWebServer = httpsServer(certificate, protocols = protocols)
        private set
    public val relay: MockWebServer = httpsServer(authority.issue(), protocols = protocols)
    public val port: Int = server.port
    public val host: String = "localhost:$port"
    public val relayHost: String = "localhost:${relay.port}"

    /** What fetches this enclave's attestation documents through [relay]. */
    public val relayFetcher: AttestationRelay = AttestationRelay("https://$relayHost")

    /** How long a verification stays fresh on [clock]. */
    public val lifetimeSeconds: Long = 3600L

    /** The TLS key that the next verification endorses; the server's own unless a test says otherwise. */
    @Volatile
    public var endorsed: () -> String? = { certificate.fingerprint }

    /** The HPKE key that the next verification endorses; a placeholder unless a test says otherwise. */
    @Volatile
    public var endorsedHpke: () -> String? = { PLACEHOLDER_HPKE_KEY }

    internal val verifier = FakeVerifier { _, _, _ ->
        verification(endorsed(), clock().plusSeconds(lifetimeSeconds), hpkePublicKey = endorsedHpke())
    }

    /** How many documents [verifier] was asked to verify. */
    public val verifications: Int get() = verifier.verifications.get()

    /** How many pins [verifier] was asked to check. */
    public val pinChecks: Int get() = verifier.pinChecks.get()

    /** Replaces what [verifier] says of every document. */
    public fun verifyWith(verify: (document: ByteArray, nonce: ByteArray) -> VerifiedFacts) {
        verifier.verify = { document, nonce, _ -> verify(document, nonce) }
    }

    /** What each client asked of the verifier library's constructor. */
    internal val verifierRequests = CopyOnWriteArrayList<VerifierRequest>()
    private val clients = CopyOnWriteArrayList<AutoCloseable>()

    init {
        relay.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = MockResponse().setBody("document")
        }
    }

    /** How many attestation documents were fetched. */
    public val fetches: Int get() = relay.requestCount

    /** Replaces the enclave's server with one on the same port that holds a new key. */
    public fun rotateKey() {
        server.shutdown()
        certificate = authority.issue()
        server = httpsServer(certificate, port, protocols)
    }

    public fun url(path: String = "/"): HttpUrl = "https://$host$path".toHttpUrl()

    public fun get(path: String = "/"): Request = Request.Builder().url(url(path)).build()

    /**
     * Internals that appraise with [verifier], and tell [note], when it is
     * set, the name of each call into it.
     */
    internal fun internals(
        proxy: Proxy? = null,
        retryDelay: Duration = 1.milliseconds,
        note: ((String) -> Unit)? = null,
        trust: TlsTrust = authority.trust,
    ): Internals =
        Internals(
            http = HttpSettings(trust = trust, proxy = proxy),
            clock = clock,
            retryDelay = retryDelay,
            newVerifier = standInVerifiers(if (note == null) verifier else NotingVerifier(verifier, note), verifierRequests),
        )

    /** Internals under which this enclave is the router that is chosen when the endpoint at [endpoint] proposes none that verifies. */
    internal fun routerInternals(
        endpoint: HttpUrl = NO_ENDPOINT,
        processSecret: UserCacheSecret.ProcessSecret = UserCacheSecret.PROCESS,
        note: ((String) -> Unit)? = null,
        trust: TlsTrust = authority.trust,
    ): Internals = Internals(
        http = HttpSettings(trust = trust),
        clock = clock,
        retryDelay = 1.milliseconds,
        discovery = RouterDiscovery.Settings(endpoint = endpoint, fallback = host),
        newVerifier = standInVerifiers(if (note == null) verifier else NotingVerifier(verifier, note), verifierRequests),
        processSecret = processSecret,
    )

    /**
     * A router client for which this enclave is the router: the one that is
     * chosen when discovery proposes none that verifies.
     */
    internal suspend fun router(
        transport: Transport = Transport.Tls,
        userCacheSecret: String? = null,
        onVerificationAttempt: ((host: String, attempt: VerificationAttempt) -> Unit)? = null,
        internals: Internals = routerInternals(),
    ): RouterHttpClient = RouterHttpClient.create(internals) {
        this.transport = transport
        fetchAttestation = relayFetcher
        this.userCacheSecret = userCacheSecret
        this.onVerificationAttempt = onVerificationAttempt
    }.also { clients += it }

    /**
     * What makes clients as [internals] has them made, telling [note], when
     * it is set, the name of each call into the verifier.
     */
    public fun connections(note: ((String) -> Unit)? = null): TestConnections =
        TestConnections(internals(note = note))

    /** What makes clients as [routerInternals] has them made. */
    public fun routerConnections(endpoint: HttpUrl = NO_ENDPOINT): TestConnections = TestConnections(routerInternals(endpoint))

    internal suspend fun client(
        enclave: String = host,
        trust: Trust = Trust.RepoPin("tinfoilsh/example"),
        transport: Transport = Transport.Tls,
        fetchAttestation: AttestationFetcher? = relayFetcher,
        policy: Policy = Policy(),
        verificationCheck: VerificationCheck? = null,
        onVerificationAttempt: ((host: String, attempt: VerificationAttempt) -> Unit)? = null,
        internals: Internals = internals(),
    ): EnclaveHttpClient = EnclaveHttpClient.create(enclave, trust, internals) {
        this.policy = policy
        this.transport = transport
        this.fetchAttestation = fetchAttestation
        this.verificationCheck = verificationCheck
        this.onVerificationAttempt = onVerificationAttempt
    }.also { clients += it }

    override fun close() {
        clients.forEach { it.close() }
        server.shutdown()
        relay.shutdown()
    }
}

/** A router endpoint that nothing answers, so that discovery falls back. */
private val NO_ENDPOINT: HttpUrl = "https://localhost:1/".toHttpUrl()
