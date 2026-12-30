package com.lisavault.app.security

import com.lisavault.app.crypto.Encoding
import com.lisavault.app.crypto.Hmac

/**
 * TOTP (RFC 6238) — the built-in authenticator.
 *
 * Bitwarden charges for this; here it is free, matching the web. Implemented on the
 * platform's HMAC, no dependency — the spec has not moved since 2011.
 */
data class TotpConfig(
    val secret: String,
    val digits: Int = 6,
    val period: Int = 30,
    /** "SHA-1" (what virtually every issuer uses), "SHA-256" or "SHA-512". */
    val algorithm: String = "SHA-1",
    val issuer: String? = null,
    val account: String? = null,
)

data class TotpCode(val code: String, val secondsRemaining: Int, val progress: Float)

object Totp {

    /** Accepts a bare base32 secret or a full otpauth:// URI (what QR codes encode). */
    fun parse(input: String): TotpConfig? {
        val raw = input.trim()
        if (raw.isEmpty()) return null

        if (!raw.lowercase().startsWith("otpauth://")) {
            val secret = raw.replace(Regex("\\s"), "")
            if (!Regex("^[A-Za-z2-7=]+$").matches(secret) || secret.length < 8) return null
            return TotpConfig(secret)
        }

        // The lenient reader (shared with QR import): a label with a raw space or a stray
        // `%` used to make java.net.URI refuse a perfectly good code.
        val entry = (OtpImport.parseOtpauth(raw) as? OtpImport.Single.Totp)?.entry ?: return null
        return TotpConfig(
            secret = entry.secret,
            digits = entry.digits,
            period = entry.period,
            algorithm = entry.algorithm,
            issuer = entry.issuer.ifBlank { null },
            account = entry.account.ifBlank { null },
        )
    }

    /** The current code, plus how long it stays valid. */
    fun generate(config: TotpConfig, atMillis: Long = System.currentTimeMillis()): TotpCode {
        val period = if (config.period > 0) config.period else 30
        val counter = atMillis / 1000 / period
        val code = hotp(config, counter)

        val elapsed = (atMillis / 1000.0) % period
        return TotpCode(
            code = code,
            secondsRemaining = kotlin.math.ceil(period - elapsed).toInt(),
            progress = (elapsed / period).toFloat(),
        )
    }

    /** HOTP (RFC 4226) — TOTP is this with the counter derived from the clock. */
    private fun hotp(config: TotpConfig, counter: Long): String {
        val key = Encoding.fromRfc4648Base32(config.secret)

        val counterBytes = ByteArray(8)
        var value = counter
        for (i in 7 downTo 0) {
            counterBytes[i] = (value and 0xff).toByte()
            value = value ushr 8
        }

        val mac = when (config.algorithm) {
            "SHA-256" -> Hmac.sha256(key, counterBytes)
            "SHA-512" -> Hmac.sha512(key, counterBytes)
            else -> Hmac.sha1(key, counterBytes)
        }

        // Dynamic truncation: the low nibble of the last byte picks the 4-byte window.
        val offset = mac[mac.size - 1].toInt() and 0x0f
        val binary = ((mac[offset].toInt() and 0x7f) shl 24) or
            ((mac[offset + 1].toInt() and 0xff) shl 16) or
            ((mac[offset + 2].toInt() and 0xff) shl 8) or
            (mac[offset + 3].toInt() and 0xff)

        val digits = if (config.digits > 0) config.digits else 6
        val modulo = Math.pow(10.0, digits.toDouble()).toLong()
        return (binary % modulo).toString().padStart(digits, '0')
    }

    /** "123456" → "123 456", so it can be read aloud without losing your place. */
    fun format(code: String): String =
        if (code.length == 6) "${code.take(3)} ${code.drop(3)}" else code
}
