package sh.tinfoil.internal.transport

import okhttp3.MediaType
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.MockWebServer
import okio.BufferedSink
import sh.tinfoil.AttestationException
import sh.tinfoil.ConfigurationException
import sh.tinfoil.CryptoMaterial
import sh.tinfoil.TransportMode
import sh.tinfoil.ehbp.identity.KemId
import sh.tinfoil.ehbp.identity.KemIdMlkem768X25519
import sh.tinfoil.testing.ENCAPSULATED_KEY_HEADER
import sh.tinfoil.testing.HPKE_MLKEM768_X25519_FORMAT
import sh.tinfoil.testing.HPKE_X25519_FORMAT
import sh.tinfoil.testing.SealingDispatcher
import sh.tinfoil.testing.SealingKey
import sh.tinfoil.testing.TestAuthority
import sh.tinfoil.testing.awaitUntil
import sh.tinfoil.testing.containsText
import sh.tinfoil.testing.failingMlKemCheck
import sh.tinfoil.testing.fingerprint
import sh.tinfoil.testing.hpkeFormatOf
import sh.tinfoil.testing.httpsServer
import sh.tinfoil.testing.verification
import java.io.IOException
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class EhbpSealingTest {
    private val authority = TestAuthority()
    private val key = SealingKey()
    private val sealing = SealingDispatcher({ key })
    private val servers = mutableListOf<MockWebServer>()
    private val protocols = mutableListOf<EhbpSealing>()

    @AfterTest
    fun shutDown() {
        protocols.forEach { it.close() }
        servers.forEach { it.shutdown() }
    }

    private fun cleartextServer(): MockWebServer = MockWebServer().also {
        it.dispatcher = sealing
        it.start()
        servers += it
    }

    private fun tlsServer(): MockWebServer = httpsServer(authority.issue()).also {
        it.dispatcher = sealing
        servers += it
    }

    private fun protocol(cleartext: Boolean, enclaveUrl: String? = null): EhbpSealing =
        EhbpSealing(cleartext, enclaveUrl, pinned = false, settings = HttpSettings(authority.trust)).also { protocols += it }

    private fun bind(cleartext: Boolean, hpke: String? = key.publicKey, enclaveUrl: String? = null): EhbpTransport =
        protocol(cleartext, enclaveUrl).bind(verification(authority.fingerprint, Instant.MAX, hpkePublicKey = hpke))

    private fun hpke(data: String) = CryptoMaterial("hpke", hpkeFormatOf(data), data)

    private fun post(url: String) = Request.Builder().url(url).post("""{"q":"$MARKER"}""".toRequestBody()).build()

    @Test
    fun theKeyIsTheAttestedOneAndNothingElseWillDo() {
        assertEquals(TransportMode.EHBP, protocol(cleartext = false).mode)
        val hybrid = SealingKey(hybrid = true)
        assertEquals(key.publicKey, EhbpSealing.identityOf(hpke(key.publicKey)).marshalPublicKeyHex())
        assertEquals(KemId, EhbpSealing.identityOf(hpke(key.publicKey)).kem())
        assertEquals(hybrid.publicKey, EhbpSealing.identityOf(hpke(hybrid.publicKey)).marshalPublicKeyHex())
        assertEquals(KemIdMlkem768X25519, EhbpSealing.identityOf(hpke(hybrid.publicKey)).kem())
        val refused = listOf(
            null, "", "ab", "ab".repeat(31), "ab".repeat(33), "AB".repeat(32), "g".repeat(64), "ab".repeat(32) + "\n",
            hybrid.publicKey.dropLast(2), hybrid.publicKey + "ab", hybrid.publicKey.uppercase(),
        )
        for (data in refused) {
            assertFailsWith<AttestationException>("$data") { EhbpSealing.identityOf(data?.let(::hpke)) }
            assertFailsWith<AttestationException>("$data") { bind(cleartext = false, hpke = data) }
        }
        // The format, not the length, says what the key is.
        val misnamed = listOf(
            CryptoMaterial("hpke", HPKE_MLKEM768_X25519_FORMAT, key.publicKey),
            CryptoMaterial("hpke", HPKE_X25519_FORMAT, hybrid.publicKey),
            CryptoMaterial("hpke", "https://tinfoil.sh/key/other-hpke/v1", key.publicKey),
        )
        for (item in misnamed) {
            assertFailsWith<AttestationException>("$item") { EhbpSealing.identityOf(item) }
        }
    }

    @Test
    fun thePostQuantumKeyIsChosenWhenThereIsOneAndNeverFallsBack() {
        val hybrid = SealingKey(hybrid = true)
        fun facts(vararg items: CryptoMaterial) =
            verification(authority.fingerprint, Instant.MAX, cryptoMaterial = listOf(*items))
        val hpke = CryptoMaterial("hpke", HPKE_X25519_FORMAT, key.publicKey)
        val pq = CryptoMaterial("hpke-pq", HPKE_MLKEM768_X25519_FORMAT, hybrid.publicKey)

        val both = EhbpSealing.sealingKeyOf(facts(hpke, pq))
        assertEquals(KemIdMlkem768X25519, both.kem())
        assertEquals(hybrid.publicKey, both.marshalPublicKeyHex())
        val hpkeOnly = EhbpSealing.sealingKeyOf(facts(hpke))
        assertEquals(KemId, hpkeOnly.kem())
        assertEquals(key.publicKey, hpkeOnly.marshalPublicKeyHex())

        // A post-quantum key that is refused leaves nothing to seal to,
        // whatever the HPKE key is.
        val refused = listOf(
            pq.copy(data = failingMlKemCheck(hybrid.publicKey)),
            pq.copy(data = hybrid.publicKey.dropLast(2)),
            pq.copy(format = HPKE_X25519_FORMAT, data = key.publicKey),
            pq.copy(format = "https://tinfoil.sh/key/other-hpke/v1"),
        )
        for (item in refused) {
            val error = assertFailsWith<AttestationException>("$item") { EhbpSealing.sealingKeyOf(facts(hpke, item)) }
            assertTrue(error.message!!.contains("hpke-pq"), error.message)
        }

        // Without an hpke key there is nothing to seal to, even with an
        // hpke-pq key.
        assertFailsWith<AttestationException> { EhbpSealing.sealingKeyOf(facts(pq)) }
    }

    private fun CryptoMaterial.copy(format: String = this.format, data: String = this.data) = CryptoMaterial(id, format, data)

    @Test
    fun aHybridKeyThatFailsTheMlKemCheckIsRefused() {
        val failing = failingMlKemCheck(SealingKey(hybrid = true).publicKey)

        val error = assertFailsWith<AttestationException> { EhbpSealing.identityOf(hpke(failing)) }

        assertTrue(error.message!!.contains("MLKEM768-X25519"), error.message)
        assertFailsWith<AttestationException> { bind(cleartext = false, hpke = failing) }
    }

    @Test
    fun eachKeyIsSealedToWithTheKemThatItsFormatNames() {
        val server = tlsServer()
        val url = "https://localhost:${server.port}/v1/echo"
        // Encapsulated key lengths: X25519's is 32 bytes, MLKEM768-X25519's 1120.
        for ((sealingKey, encLength) in listOf(SealingKey() to 32, SealingKey(hybrid = true) to 1120)) {
            val dispatcher = SealingDispatcher({ sealingKey })
            server.dispatcher = dispatcher

            bind(cleartext = false, hpke = sealingKey.publicKey).newCall(post(url)).execute().use {
                assertEquals("ok", it.body!!.string())
            }

            val received = dispatcher.received.single()
            assertTrue(received.sealed)
            assertEquals(2 * encLength, received.request.getHeader(ENCAPSULATED_KEY_HEADER)?.length)
            assertEquals("""{"q":"$MARKER"}""", received.text)
        }
    }

    @Test
    fun aTransportThatIsNotForCleartextNeverUsesIt() {
        val server = cleartextServer()
        val transport = bind(cleartext = false)

        assertFailsWith<IOException> { transport.newCall(post("http://localhost:${server.port}/")).execute() }
        assertFailsWith<IOException> {
            transport.newCall(Request.Builder().url("http://localhost:${server.port}/").build()).execute()
        }

        assertEquals(0, server.requestCount)
    }

    @Test
    fun aTransportForCleartextNeverUsesTls() {
        val server = tlsServer()
        val transport = bind(cleartext = true)

        assertFailsWith<IOException> { transport.newCall(post("https://localhost:${server.port}/")).execute() }

        assertEquals(0, server.requestCount)
    }

    @Test
    fun aRequestIsSealedToTheBoundKeyAndCarriesTheEnclaveUrlOnlyForAProxy() {
        val server = tlsServer()
        val url = "https://localhost:${server.port}/v1/echo"

        bind(cleartext = false).newCall(post(url)).execute().use { assertEquals("ok", it.body!!.string()) }
        bind(cleartext = false, enclaveUrl = "https://enclave.example").newCall(post(url)).execute().close()

        val (direct, proxied) = sealing.received
        assertTrue(direct.sealed && proxied.sealed)
        assertFalse(direct.wire.containsText(MARKER) || proxied.wire.containsText(MARKER))
        assertNull(direct.request.getHeader(EhbpSealing.ENCLAVE_URL_HEADER))
        assertEquals("https://enclave.example", proxied.request.getHeader(EhbpSealing.ENCLAVE_URL_HEADER))
    }

    @Test
    fun aBodyThatSaysItIsEmptyAndThenWritesIsNeverSentUnsealed() {
        val server = tlsServer()
        // However often the body is asked before it answers with a length,
        // what it writes does not reach the wire in the clear.
        for (zeros in 0..6) {
            val asked = AtomicInteger()
            val body = object : RequestBody() {
                override fun contentType(): MediaType? = null

                override fun contentLength(): Long = if (asked.incrementAndGet() <= zeros) 0L else MARKER.length.toLong()

                override fun writeTo(sink: BufferedSink) {
                    sink.writeUtf8(MARKER)
                }
            }
            val request = Request.Builder().url("https://localhost:${server.port}/v1/echo").post(body).build()
            val outcome = runCatching { bind(cleartext = false).newCall(request).execute().close() }
            if (zeros == 0) {
                outcome.getOrThrow()
            } else {
                // It said that it was empty, so it is not sealed, and what
                // it then writes is not sent: the request fails.
                assertTrue(outcome.exceptionOrNull() is IOException, "$zeros: $outcome")
            }
        }

        assertTrue(sealing.received.any { it.sealed })
        for (received in sealing.received) {
            assertFalse(received.wire.containsText(MARKER), "sealed=${received.sealed}")
            if (!received.sealed) {
                assertEquals(0, received.wire.size)
                assertEquals("0", received.request.getHeader("Content-Length"))
            }
        }
    }

    @Test
    fun onlyAKeyConfigurationProblemIsAKeyRejection() {
        val server = tlsServer()
        val stranger = SealingKey()
        val transport = bind(cleartext = false, hpke = stranger.publicKey)

        val rejection = assertFailsWith<IOException> { transport.newCall(post("https://localhost:${server.port}/")).execute() }

        assertEquals("the enclave does not hold the attested HPKE key", transport.keyRejection(rejection))
        assertNull(transport.keyRejection(IOException("connection reset")))
        assertNull(transport.keyRejection(IOException("KEY_CONFIG_MISMATCH: said a message, not the protocol")))
    }

    @Test
    fun aClosedProtocolRefusesCallsAndARetiredTransportKeepsNoConnections() {
        val server = tlsServer()
        val protocol = protocol(cleartext = false)
        val transport = protocol.bind(verification(authority.fingerprint, Instant.MAX, hpkePublicKey = key.publicKey))
        val url = "https://localhost:${server.port}/"

        transport.newCall(post(url)).execute().close()
        assertEquals(1, transport.connectionCount)
        transport.retire()
        assertEquals(0, transport.connectionCount)
        transport.newCall(post(url)).execute().close()
        // On a background thread, since the request can end on any thread.
        awaitUntil { transport.connectionCount == 0 }

        protocol.close()
        assertFailsWith<ConfigurationException> { transport.newCall(post(url)) }
    }

    private companion object {
        const val MARKER = "plaintext-marker-41c0aa"
    }
}
