package sh.tinfoil.internal.verification

import sh.tinfoil.ehbp.identity.KemId
import sh.tinfoil.ehbp.identity.KemIdMlkem768X25519

/**
 * A format that the `hpke` item of an attestation can carry the enclave's
 * HPKE public key in. The format names the KEM that request bodies are
 * sealed with; the key's length alone never chooses it.
 */
internal enum class HpkeKeyFormat(
    /** The item's format URI. */
    val uri: String,
    /** What the key is, for messages. */
    val description: String,
    /** The HPKE KEM identifier that bodies are sealed with. */
    val kemId: Int,
    /** The length of the raw public key, in bytes. */
    val keySize: Int,
) {
    /** A raw X25519 key, for DHKEM(X25519, HKDF-SHA256). */
    X25519("https://tinfoil.sh/key/x25519-hpke/v1", "X25519", KemId, 32),

    /**
     * A raw MLKEM768-X25519 (X-Wing) key: the ML-KEM-768 encapsulation key
     * followed by the X25519 key.
     */
    MLKEM768_X25519("https://tinfoil.sh/key/mlkem768-x25519-hpke/v1", "MLKEM768-X25519", KemIdMlkem768X25519, 1216),
    ;

    /** The length of the key in lowercase hex, as an item carries it. */
    val hexLength: Int get() = 2 * keySize

    companion object {
        /** The format whose URI is [uri], or null for one that this SDK does not know. */
        fun of(uri: String): HpkeKeyFormat? = entries.firstOrNull { it.uri == uri }
    }
}
