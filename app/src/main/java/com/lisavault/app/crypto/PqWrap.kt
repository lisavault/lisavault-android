package com.lisavault.app.crypto

import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import java.security.SecureRandom

/**
 * Post-quantum key wrapping — the port of the web's `lib/crypto/pq-wrap.ts`.
 *
 * Keys handed to another person (a shared-folder key, a vault key for emergency access) can
 * be wrapped with X-Wing (draft-connolly-cfrg-xwing-kem: ML-KEM-768 + X25519) instead of RSA:
 *
 *   (ct, ss) = X-Wing.Encapsulate(recipient public key)
 *   kek      = HKDF-SHA256(ss, info = "lisavault-pq-wrap-v1\n" + purpose)
 *   wrapped  = "pq1." + b64(ct) + "." + b64(iv) + "." + b64(AES-256-GCM(kek, key))
 *
 * X-Wing is assembled here from Bouncy Castle's ML-KEM-768, X25519, SHAKE256 and SHA3-256,
 * exactly as the current draft defines it — the private key is a 32-byte seed. Bouncy
 * Castle's own X-Wing class predates the seed format, so it is deliberately not used.
 * `PqWrapTest` proves this opens the web's wraps byte for byte (`crypto-vectors.json` → pqWrap).
 *
 * 🔴 Change this file and `pq-wrap.ts` together, or not at all.
 */
object PqWrap {

    const val PREFIX = "pq1"
    private const val LABEL = "lisavault-pq-wrap-v1"
    const val PURPOSE_COLLECTION = "collection"
    const val PURPOSE_EMERGENCY = "emergency"

    const val PUBLIC_KEY_BYTES = 1216
    const val CIPHERTEXT_BYTES = 1120
    private const val MLKEM_PK = 1184
    private const val MLKEM_CT = 1088

    /** "\.//^\" — X-Wing's domain-separation label. */
    private val XWING_LABEL = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)

    data class KeyPair(val pqPublicKey: String, val protectedPqPrivateKey: String)

    private class Expanded(val mlkemPrivate: MLKEMPrivateKeyParameters, val mlkemPublic: ByteArray, val xPrivate: ByteArray, val xPublic: ByteArray) {
        val publicKey: ByteArray get() = mlkemPublic + xPublic
        fun wipe() = xPrivate.fill(0)
    }

    /** X-Wing key generation from a 32-byte seed: SHAKE256(seed, 96) → ML-KEM (d, z) + X25519. */
    private fun expand(seed: ByteArray): Expanded {
        require(seed.size == 32) { "X-Wing seed must be 32 bytes" }
        val expanded = ByteArray(96)
        SHAKEDigest(256).apply { update(seed, 0, seed.size); doFinal(expanded, 0, 96) }
        try {
            val generator = MLKEMKeyPairGenerator().apply {
                init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
            }
            val pair = generator.internalGenerateKeyPair(expanded.copyOfRange(0, 32), expanded.copyOfRange(32, 64))
            val xPrivate = expanded.copyOfRange(64, 96)
            val xPublic = ByteArray(32).also { X25519.scalarMultBase(xPrivate, 0, it, 0) }
            return Expanded(
                pair.private as MLKEMPrivateKeyParameters,
                (pair.public as MLKEMPublicKeyParameters).encoded,
                xPrivate,
                xPublic,
            )
        } finally {
            expanded.fill(0)
        }
    }

    private fun combine(ssM: ByteArray, ssX: ByteArray, ctX: ByteArray, pkX: ByteArray): ByteArray {
        val digest = SHA3Digest(256)
        for (part in listOf(ssM, ssX, ctX, pkX, XWING_LABEL)) digest.update(part, 0, part.size)
        return ByteArray(32).also { digest.doFinal(it, 0) }
    }

    private fun kek(sharedSecret: ByteArray, purpose: String): ByteArray {
        require(purpose == PURPOSE_COLLECTION || purpose == PURPOSE_EMERGENCY) { "Unknown purpose" }
        return Kdf.hkdf(sharedSecret, "$LABEL\n$purpose", 32)
    }

    /** The public key for a seed (also what sign-up sends). */
    fun publicKeyFor(seed: ByteArray): ByteArray {
        val e = expand(seed)
        try { return e.publicKey } finally { e.wipe() }
    }

    /** A new key pair; the seed is encrypted under the vault key before it leaves this function. */
    fun generateKeyPair(vaultKey: ByteArray): KeyPair {
        val seed = Encoding.randomBytes(32)
        try {
            return KeyPair(Encoding.toBase64(publicKeyFor(seed)), EncString.encrypt(seed, vaultKey))
        } finally {
            seed.fill(0)
        }
    }

    fun isPqWrap(value: String?): Boolean = value != null && value.startsWith("$PREFIX.")

    /** Wrap a 32-byte key to a recipient's post-quantum public key. */
    fun wrap(rawKey: ByteArray, pqPublicKey: String, purpose: String): String {
        require(rawKey.size == 32) { "Key must be 32 bytes" }
        val pk = Encoding.fromBase64(pqPublicKey)
        require(pk.size == PUBLIC_KEY_BYTES) { "Not a post-quantum public key" }
        val pkM = pk.copyOfRange(0, MLKEM_PK)
        val pkX = pk.copyOfRange(MLKEM_PK, PUBLIC_KEY_BYTES)

        val random = SecureRandom()
        val encapsulated = MLKEMGenerator(random)
            .generateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, pkM))
        val ctM = encapsulated.encapsulation
        val ssM = encapsulated.secret

        val ephemeral = ByteArray(32).also { random.nextBytes(it) }
        val ctX = ByteArray(32).also { X25519.scalarMultBase(ephemeral, 0, it, 0) }
        val ssX = ByteArray(32).also { X25519.scalarMult(ephemeral, 0, pkX, 0, it, 0) }
        ephemeral.fill(0)

        val ss = combine(ssM, ssX, ctX, pkX)
        val key = kek(ss, purpose)
        try {
            val sealed = EncString.encrypt(rawKey, key)
            val parts = sealed.split(".")
            return "$PREFIX.${Encoding.toBase64(ctM + ctX)}.${parts[1]}.${parts[2]}"
        } finally {
            listOf(ssM, ssX, ss, key).forEach { it.fill(0) }
        }
    }

    /** Open a pq1 wrap with my own private seed (itself encrypted under my vault key). Caller wipes the result. */
    fun unwrap(wrapped: String, protectedPqPrivateKey: String, vaultKey: ByteArray, purpose: String): ByteArray {
        val parts = wrapped.split(".")
        require(parts.size == 4 && parts[0] == PREFIX) { "Unrecognised wrapped key" }
        val ct = Encoding.fromBase64(parts[1])
        require(ct.size == CIPHERTEXT_BYTES) { "Unrecognised wrapped key" }

        val seed = EncString.decrypt(protectedPqPrivateKey, vaultKey)
        val e = expand(seed)
        seed.fill(0)
        val ctX = ct.copyOfRange(MLKEM_CT, CIPHERTEXT_BYTES)
        val ssM = MLKEMExtractor(e.mlkemPrivate).extractSecret(ct.copyOfRange(0, MLKEM_CT))
        val ssX = ByteArray(32)
        X25519.scalarMult(e.xPrivate, 0, ctX, 0, ssX, 0)
        val ss = combine(ssM, ssX, ctX, e.xPublic)
        e.wipe()
        val key = kek(ss, purpose)
        try {
            val raw = EncString.decrypt("v1.${parts[2]}.${parts[3]}", key)
            require(raw.size == 32) { "Wrong key length" }
            return raw
        } finally {
            listOf(ssM, ssX, ss, key).forEach { it.fill(0) }
        }
    }
}
