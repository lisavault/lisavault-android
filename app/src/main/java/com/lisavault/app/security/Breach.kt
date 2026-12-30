package com.lisavault.app.security

import com.lisavault.app.crypto.Encoding
import okhttp3.OkHttpClient
import okhttp3.Request
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Breach checking against Have I Been Pwned, using k-anonymity.
 *
 * ── how a password is checked without revealing it ──────────────
 *
 *   1. SHA-1 the password locally.                    → 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
 *   2. Send ONLY the first five hex characters.       → 5BAA6
 *   3. HIBP returns every suffix under that prefix.   → ~800 hashes
 *   4. Match locally.
 *
 * HIBP sees a prefix shared by hundreds of thousands of distinct passwords, and never the
 * password, the full hash, or which account it belongs to. This is a well-studied
 * construction, not something we invented.
 *
 * SHA-1 here is **not** a security choice — it is the format HIBP publishes, used purely as
 * a lookup key against a public dataset, never to protect anything.
 *
 * The request goes straight from the device to HIBP, so our server is not in the loop at
 * all. The proxy (`vault/hibp/:prefix`) is a fallback for networks that block it, and even
 * then only ever sees the five characters.
 *
 * ⚠️ **Never send the full hash, and never log a prefix alongside anything identifying an
 * item.** The construction's whole value is that the two are never seen together.
 */
class BreachChecker(
    private val http: OkHttpClient,
    /** Fallback used only when the direct request fails. */
    private val proxyRange: suspend (prefix: String) -> String,
) {

    /**
     * Cached for the process lifetime — a health scan checks the same reused password
     * many times, and the answer doesn't change mid-scan.
     *
     * Keyed by the **full local hash**, which never leaves the device.
     */
    private val cache = ConcurrentHashMap<String, Int>()

    /**
     * How many times this password appears in known breaches.
     *
     * `0` means "not found". **`null` means the check could not be completed** — the
     * caller must never render that as "safe". Getting this wrong tells someone their
     * breached password is fine, which is worse than saying nothing.
     */
    suspend fun check(password: String): Int? {
        if (password.isEmpty()) return 0

        val hash = sha1Hex(password)
        cache[hash]?.let { return it }

        val prefix = hash.substring(0, 5)
        val suffix = hash.substring(5)

        val body = fetchRange(prefix) ?: return null
        val count = countInRange(body, suffix)
        cache[hash] = count
        return count
    }

    private suspend fun fetchRange(prefix: String): String? {
        // Straight to HIBP first — nothing of ours touches the request.
        runCatching {
            val request = Request.Builder()
                .url("$HIBP_URL$prefix")
                .header("Add-Padding", "true") // blunts response-size fingerprinting
                .build()
            http.newCall(request).execute().use { response ->
                if (response.isSuccessful) return response.body?.string()
            }
        }

        // Fall back to our own proxy, which also only ever sees the prefix.
        return runCatching { proxyRange(prefix) }.getOrNull()
    }

    companion object {
        private const val HIBP_URL = "https://api.pwnedpasswords.com/range/"

        fun sha1Hex(value: String): String {
            val digest = MessageDigest.getInstance("SHA-1").digest(value.toByteArray())
            return Encoding.toHex(digest).uppercase(Locale.ROOT)
        }

        /**
         * Parse HIBP's `SUFFIX:COUNT` lines.
         *
         * Tolerant of padding rows (count 0), CRLF, and blank lines — all of which HIBP
         * actually sends.
         */
        fun countInRange(body: String, suffix: String): Int {
            body.lineSequence().forEach { line ->
                val trimmed = line.trim()
                if (trimmed.isEmpty()) return@forEach
                val separator = trimmed.indexOf(':')
                if (separator <= 0) return@forEach
                if (trimmed.substring(0, separator).equals(suffix, ignoreCase = true)) {
                    return trimmed.substring(separator + 1).trim().toIntOrNull() ?: 0
                }
            }
            return 0
        }
    }
}
