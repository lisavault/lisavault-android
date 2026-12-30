package com.lisavault.app.crypto

/**
 * The Recovery Kit.
 *
 * One printed secret; two independent derived values:
 *
 *   recoverySecret (160 bits, on the printed kit)
 *     ├── HKDF(info="bitsaver-recovery-key-v1")  → recoveryKey      (stays on device)
 *     └── HKDF(info="bitsaver-recovery-auth-v1") → recoveryVerifier (sent to server)
 *
 * Because HKDF outputs under different labels are independent, the verifier the server
 * stores reveals nothing about the key that opens the vault.
 *
 * Mirrors the web client's `lib/crypto/recovery.ts`.
 */
object Recovery {

    private const val SECRET_BYTES = 20 // 160 bits
    private const val PREFIX = "BS1"

    data class Material(val recoveryKey: ByteArray, val recoveryVerifier: String) {
        // Data classes with array members need these to behave sanely.
        override fun equals(other: Any?): Boolean =
            other is Material &&
                recoveryKey.contentEquals(other.recoveryKey) &&
                recoveryVerifier == other.recoveryVerifier

        override fun hashCode(): Int = 31 * recoveryKey.contentHashCode() + recoveryVerifier.hashCode()
    }

    /** Format: BS1-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX */
    fun generateCode(): String {
        val secret = Encoding.randomBytes(SECRET_BYTES)
        val encoded = Encoding.toBase32(secret) // 32 characters
        Encoding.wipe(secret)
        return "$PREFIX-" + encoded.chunked(8).joinToString("-")
    }

    /** Strip formatting so "bs1 abcd efgh…" and "BS1-ABCD-EFGH-…" are the same code. */
    fun normalize(code: String): String {
        val cleaned = code.trim().uppercase().replace(Regex("[\\s-]"), "")
        return if (cleaned.startsWith(PREFIX)) cleaned.removePrefix(PREFIX) else cleaned
    }

    fun isValidFormat(code: String): Boolean {
        val body = normalize(code)
        if (body.length != 32) return false
        return runCatching { Encoding.fromBase32(body) }.isSuccess
    }

    fun deriveMaterial(code: String): Material {
        require(isValidFormat(code)) { "That doesn't look like a valid Recovery Kit code." }

        val secret = Encoding.fromBase32(normalize(code))
        val keyBytes = Kdf.hkdf(secret, "bitsaver-recovery-key-v1", 32)
        val verifierBytes = Kdf.hkdf(secret, "bitsaver-recovery-auth-v1", 32)
        Encoding.wipe(secret)

        return Material(keyBytes, Encoding.toBase64(verifierBytes))
    }
}
