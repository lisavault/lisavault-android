package com.lisavault.app.crypto

import java.security.SecureRandom

/**
 * Byte/string conversions.
 *
 * Mirrors the web client's `src/lib/crypto/encoding.ts` exactly. Every function here has
 * a counterpart there, and the two must agree byte for byte — a vault created on the web
 * has to open on Android and vice versa.
 *
 * ⚠️  Base64 here is deliberately NOT android.util.Base64: that class is unavailable in
 *     plain JVM unit tests, and the crypto parity suite has to run on the JVM. This uses
 *     java.util.Base64, which exists on API 26+... which is below our minSdk of 24, so
 *     it is implemented by hand below. Same reason: correctness on every device we
 *     support, and testability without an emulator.
 */
object Encoding {

    private val secureRandom = SecureRandom()

    fun randomBytes(length: Int): ByteArray = ByteArray(length).also(secureRandom::nextBytes)

    /** Overwrite key material once it is no longer needed. */
    fun wipe(bytes: ByteArray) = bytes.fill(0)

    fun utf8(text: String): ByteArray = text.toByteArray(Charsets.UTF_8)

    fun fromUtf8(bytes: ByteArray): String = String(bytes, Charsets.UTF_8)

    // ── hex ─────────────────────────────────────────────────────
    fun toHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    fun fromHex(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "hex string must have an even length" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    // ── base64 (standard alphabet, with padding — matches btoa/atob) ──
    private const val B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    fun toBase64(bytes: ByteArray): String {
        val out = StringBuilder((bytes.size + 2) / 3 * 4)
        var i = 0
        while (i + 2 < bytes.size) {
            val n = ((bytes[i].toInt() and 0xff) shl 16) or
                ((bytes[i + 1].toInt() and 0xff) shl 8) or
                (bytes[i + 2].toInt() and 0xff)
            out.append(B64[(n ushr 18) and 63]).append(B64[(n ushr 12) and 63])
                .append(B64[(n ushr 6) and 63]).append(B64[n and 63])
            i += 3
        }
        when (bytes.size - i) {
            1 -> {
                val n = (bytes[i].toInt() and 0xff) shl 16
                out.append(B64[(n ushr 18) and 63]).append(B64[(n ushr 12) and 63]).append("==")
            }
            2 -> {
                val n = ((bytes[i].toInt() and 0xff) shl 16) or ((bytes[i + 1].toInt() and 0xff) shl 8)
                out.append(B64[(n ushr 18) and 63]).append(B64[(n ushr 12) and 63])
                    .append(B64[(n ushr 6) and 63]).append('=')
            }
        }
        return out.toString()
    }

    fun fromBase64(value: String): ByteArray {
        val cleaned = value.trim().trimEnd('=')
        val out = ByteArray(cleaned.length * 6 / 8)
        var buffer = 0
        var bits = 0
        var index = 0
        for (char in cleaned) {
            val position = B64.indexOf(char)
            require(position >= 0) { "invalid base64 character: $char" }
            buffer = (buffer shl 6) or position
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out[index++] = ((buffer ushr bits) and 0xff).toByte()
            }
        }
        return if (index == out.size) out else out.copyOf(index)
    }

    // ── Crockford base32 (the Recovery Kit encoding) ────────────
    // No I, L, O or U, so nothing on a printed kit can be confused with 1 or 0.
    private const val CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    fun toBase32(bytes: ByteArray): String {
        var bits = 0
        var value = 0
        val out = StringBuilder()
        for (byte in bytes) {
            value = (value shl 8) or (byte.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                out.append(CROCKFORD[(value ushr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) out.append(CROCKFORD[(value shl (5 - bits)) and 31])
        return out.toString()
    }

    fun fromBase32(input: String): ByteArray {
        // Map the lookalikes people actually mistype when copying a kit off paper.
        val cleaned = input.uppercase()
            .replace(Regex("[\\s-]"), "")
            .replace('O', '0')
            .replace('I', '1')
            .replace('L', '1')

        var bits = 0
        var value = 0
        val out = ArrayList<Byte>(cleaned.length * 5 / 8 + 1)
        for (char in cleaned) {
            val index = CROCKFORD.indexOf(char)
            require(index >= 0) { "Invalid character in code: $char" }
            value = (value shl 5) or index
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.add(((value ushr bits) and 0xff).toByte())
            }
        }
        return out.toByteArray()
    }

    /** RFC 4648 base32 — the alphabet TOTP secrets use. Different from Crockford above. */
    private const val RFC4648 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun fromRfc4648Base32(input: String): ByteArray {
        val cleaned = input.uppercase().replace(Regex("[\\s=-]"), "")
        var bits = 0
        var value = 0
        val out = ArrayList<Byte>()
        for (char in cleaned) {
            val index = RFC4648.indexOf(char)
            require(index >= 0) { "Invalid base32 secret" }
            value = (value shl 5) or index
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.add(((value ushr bits) and 0xff).toByte())
            }
        }
        return out.toByteArray()
    }

    /** Constant-time comparison for anything an attacker partially controls. */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
        return diff == 0
    }
}
