package com.lisavault.app.crypto

import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * EncString — the only ciphertext format that crosses the wire.
 *
 *     v1.<iv-base64>.<ciphertext-base64>
 *
 * AES-256-GCM, fresh 96-bit IV per encryption, 128-bit tag appended to the ciphertext
 * (which is what WebCrypto does, so the two are byte-compatible).
 *
 * Mirrors the web client's `lib/crypto/encstring.ts`.
 */
object EncString {

    private const val VERSION = "v1"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    class DecryptionException(message: String) : Exception(message)

    fun isEncString(value: String): Boolean =
        Regex("^v1\\.[A-Za-z0-9+/=]+\\.[A-Za-z0-9+/=]+$").matches(value)

    fun encrypt(plaintext: ByteArray, key: ByteArray): String {
        require(key.size == 32) { "AES key must be 32 bytes" }
        val iv = Encoding.randomBytes(IV_BYTES)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
        }
        val ciphertext = cipher.doFinal(plaintext)
        return "$VERSION.${Encoding.toBase64(iv)}.${Encoding.toBase64(ciphertext)}"
    }

    fun decrypt(value: String, key: ByteArray): ByteArray {
        val parts = value.split(".")
        if (parts.size != 3 || parts[0] != VERSION) {
            throw DecryptionException("Unrecognised encrypted value")
        }
        return try {
            val iv = Encoding.fromBase64(parts[1])
            val ciphertext = Encoding.fromBase64(parts[2])
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
                doFinal(ciphertext)
            }
        } catch (error: Exception) {
            // GCM authentication failed: wrong key, or the data was altered. Both mean
            // "we cannot read this", and saying which would be a small oracle.
            throw DecryptionException("Could not decrypt — wrong key or corrupted data")
        }
    }

    fun encryptText(text: String, key: ByteArray): String = encrypt(Encoding.utf8(text), key)

    fun decryptText(value: String, key: ByteArray): String =
        Encoding.fromUtf8(decrypt(value, key))
}
