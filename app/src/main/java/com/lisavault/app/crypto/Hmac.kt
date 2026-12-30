package com.lisavault.app.crypto

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** HMAC-SHA256/SHA1/SHA512, used by HKDF, PBKDF2 and TOTP. */
object Hmac {
    fun sha256(key: ByteArray, data: ByteArray): ByteArray = mac("HmacSHA256", key, data)
    fun sha1(key: ByteArray, data: ByteArray): ByteArray = mac("HmacSHA1", key, data)
    fun sha512(key: ByteArray, data: ByteArray): ByteArray = mac("HmacSHA512", key, data)

    private fun mac(algorithm: String, key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance(algorithm).run {
            // An all-zero HKDF salt is legitimate; SecretKeySpec rejects an EMPTY key,
            // so callers pass a 32-byte zero block rather than a zero-length array.
            init(SecretKeySpec(key, algorithm))
            doFinal(data)
        }
}
