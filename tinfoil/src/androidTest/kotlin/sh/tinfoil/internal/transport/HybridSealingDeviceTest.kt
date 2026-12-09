package sh.tinfoil.internal.transport

import androidx.test.ext.junit.runners.AndroidJUnit4
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.junit.After
import org.junit.runner.RunWith
import sh.tinfoil.AttestationException
import sh.tinfoil.CryptoMaterial
import sh.tinfoil.ehbp.identity.KemIdMlkem768X25519
import sh.tinfoil.testing.ENCAPSULATED_KEY_HEADER
import sh.tinfoil.testing.HPKE_X25519_FORMAT
import sh.tinfoil.testing.SealingDispatcher
import sh.tinfoil.testing.SealingKey
import sh.tinfoil.testing.TLS_KEY_FORMAT
import sh.tinfoil.testing.TestAuthority
import sh.tinfoil.testing.failingMlKemCheck
import sh.tinfoil.testing.httpsServer
import sh.tinfoil.testing.verification
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Seals to an MLKEM768-X25519 key on the device: the KEM is Bouncy Castle's,
 * in Java, so that every Android version that the SDK supports runs it, and
 * this runs it on the one that the tests are on.
 */
@RunWith(AndroidJUnit4::class)
class HybridSealingDeviceTest {
    private val authority = TestAuthority()
    private val key = SealingKey(hybrid = true)
    private val sealing = SealingDispatcher({ key })
    private val server = httpsServer(authority.issue()).also { it.dispatcher = sealing }
    private val protocol = EhbpSealing(cleartext = false, enclaveUrl = null, pinned = false, settings = HttpSettings(authority.trust))

    @After
    fun shutDown() {
        protocol.close()
        server.shutdown()
    }

    @Test
    fun aBodyIsSealedToAHybridKeyAndItsResponseOpens() {
        val identity = EhbpSealing.identityOf(CryptoMaterial("hpke", HYBRID_FORMAT, key.publicKey))
        assertEquals(KemIdMlkem768X25519, identity.kem())
        val transport = protocol.bind(verification(authority.fingerprint, Instant.MAX, hpkePublicKey = key.publicKey))
        val request = Request.Builder().url("https://localhost:${server.port}/v1/echo").post("""{"q":"sealed"}""".toRequestBody()).build()

        transport.newCall(request).execute().use { assertEquals("ok", it.body!!.string()) }

        val received = sealing.received.single()
        assertEquals(2 * 1120, received.request.getHeader(ENCAPSULATED_KEY_HEADER)?.length)
        assertEquals("""{"q":"sealed"}""", received.text)
    }

    @Test
    fun aBodyIsSealedToThePostQuantumKeyNextToAnX25519Key() {
        val transport = protocol.bind(
            verification(
                authority.fingerprint, Instant.MAX,
                cryptoMaterial = listOf(
                    CryptoMaterial("tls", TLS_KEY_FORMAT, authority.fingerprint),
                    CryptoMaterial("hpke", HPKE_X25519_FORMAT, SealingKey().publicKey),
                    CryptoMaterial("hpke-pq", HYBRID_FORMAT, key.publicKey),
                ),
            ),
        )
        val request = Request.Builder().url("https://localhost:${server.port}/v1/echo").post("""{"q":"sealed"}""".toRequestBody()).build()

        transport.newCall(request).execute().use { assertEquals("ok", it.body!!.string()) }

        val received = sealing.received.single()
        assertEquals(2 * 1120, received.request.getHeader(ENCAPSULATED_KEY_HEADER)?.length)
        assertEquals("""{"q":"sealed"}""", received.text)
    }

    @Test
    fun aHybridKeyThatFailsTheMlKemCheckIsRefused() {
        val failing = failingMlKemCheck(key.publicKey)

        assertFailsWith<AttestationException> {
            protocol.bind(verification(authority.fingerprint, Instant.MAX, hpkePublicKey = failing))
        }

        assertEquals(0, server.requestCount)
    }

    private companion object {
        const val HYBRID_FORMAT = "https://tinfoil.sh/key/mlkem768-x25519-hpke/v1"
    }
}
