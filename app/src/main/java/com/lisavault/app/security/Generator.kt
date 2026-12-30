package com.lisavault.app.security

import android.content.Context
import com.lisavault.app.R
import com.lisavault.app.crypto.Encoding
import kotlin.math.ceil
import kotlin.math.ln
import kotlin.math.log2
import kotlin.math.pow

/**
 * Password and passphrase generation — the Kotlin mirror of the web's
 * `lib/security/generator.ts`.
 *
 * Two rules this module exists to enforce:
 *   1. Randomness comes from SecureRandom. Never Random().
 *   2. Selection is UNBIASED — see [pickIndex].
 */
data class PasswordOptions(
    val length: Int = 20,
    val uppercase: Boolean = true,
    val lowercase: Boolean = true,
    val numbers: Boolean = true,
    val symbols: Boolean = true,
    /** Drop l, I, 1, O, 0 — for passwords that get read off a screen. */
    val avoidAmbiguous: Boolean = false,
    /** Guarantee at least one character from every enabled set. */
    val requireEach: Boolean = true,
)

data class PassphraseOptions(
    val words: Int = 5,
    val separator: String = "-",
    val capitalize: Boolean = true,
    val includeNumber: Boolean = true,
)

class Generator(private val wordlist: List<String>) {

    companion object {
        private const val UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        private const val LOWER = "abcdefghijklmnopqrstuvwxyz"
        private const val DIGITS = "0123456789"
        private const val SYMBOLS = "!@#\$%^&*()-_=+[]{};:,.?"
        private val AMBIGUOUS = Regex("[lI1O0]")

        /** Reads res/raw/eff_wordlist.txt once. 7,776 words, 12.92 bits each. */
        fun fromResources(context: Context): Generator {
            val words = context.resources.openRawResource(R.raw.eff_wordlist)
                .bufferedReader()
                .readLines()
                .filter { it.isNotBlank() }
            return Generator(words)
        }

        /**
         * A uniformly random integer in [0, bound) with no modulo bias.
         *
         * ⚠️  The byte width is NOT optional. The web shipped a version that always drew
         * a single byte and computed `limit = floor(256 / bound) * bound`. For any bound
         * above 256 that limit is **0**, so the rejection test never passes and the loop
         * spins forever — which froze the browser tab, because the passphrase mode draws
         * from a 7,776-word list. Any change here must keep working well past 256.
         */
        fun pickIndex(bound: Int): Int {
            require(bound >= 1) { "pickIndex needs a positive bound, got $bound" }
            if (bound == 1) return 0

            val bytesNeeded = ceil(log2(bound.toDouble()) / 8.0).toInt().coerceAtLeast(1)
            val range = 256.0.pow(bytesNeeded)
            val limit = (range / bound).toLong() * bound

            while (true) {
                val bytes = Encoding.randomBytes(bytesNeeded)
                var value = 0L
                for (byte in bytes) value = value * 256 + (byte.toInt() and 0xff)
                if (value < limit) return (value % bound).toInt()
            }
        }
    }

    private fun pick(alphabet: String): Char = alphabet[pickIndex(alphabet.length)]

    /** Fisher–Yates with unbiased picks, so requireEach doesn't pin characters in place. */
    private fun <T> shuffle(items: List<T>): List<T> {
        val out = items.toMutableList()
        for (i in out.indices.reversed()) {
            if (i == 0) break
            val j = pickIndex(i + 1)
            val tmp = out[i]; out[i] = out[j]; out[j] = tmp
        }
        return out
    }

    fun password(options: PasswordOptions = PasswordOptions()): String {
        val enabled = buildList {
            if (options.uppercase) add(UPPER)
            if (options.lowercase) add(LOWER)
            if (options.numbers) add(DIGITS)
            if (options.symbols) add(SYMBOLS)
        }
        // Never return an empty string: a half-configured UI must still be safe.
        val base = enabled.ifEmpty { listOf(LOWER) }

        val sets = if (options.avoidAmbiguous) {
            base.map { it.replace(AMBIGUOUS, "") }.filter { it.isNotEmpty() }
        } else {
            base
        }

        val alphabet = sets.joinToString("")
        val length = options.length.coerceAtLeast(4)

        if (!options.requireEach) {
            return (1..length).map { pick(alphabet) }.joinToString("")
        }

        val required = sets.map { pick(it) }
        val rest = (1..(length - required.size).coerceAtLeast(0)).map { pick(alphabet) }
        return shuffle(required + rest).joinToString("")
    }

    /**
     * Diceware-style passphrase. Five words is ~64 bits — strong, and far easier to
     * retype on a phone than 20 random characters, which is the right default here.
     */
    fun passphrase(options: PassphraseOptions = PassphraseOptions()): String {
        val count = options.words.coerceAtLeast(3)
        val words = (1..count).map {
            val word = wordlist[pickIndex(wordlist.size)]
            if (options.capitalize) word.replaceFirstChar(Char::uppercase) else word
        }.toMutableList()

        if (options.includeNumber) {
            // A digit on one random word, not always the last.
            val index = pickIndex(words.size)
            words[index] = words[index] + pickIndex(10)
        }

        return words.joinToString(options.separator.ifEmpty { "-" })
    }

    fun username(): String {
        val a = wordlist[pickIndex(wordlist.size)]
        val b = wordlist[pickIndex(wordlist.size)]
        return a + b.replaceFirstChar(Char::uppercase) + pickIndex(100)
    }

    /** log2(alphabet ^ length) — honest for GENERATED secrets, not user-chosen ones. */
    fun passwordEntropy(options: PasswordOptions): Int {
        var size = 0
        if (options.uppercase) size += 26
        if (options.lowercase) size += 26
        if (options.numbers) size += 10
        if (options.symbols) size += SYMBOLS.length
        if (options.avoidAmbiguous) size -= 5
        if (size <= 0) return 0
        return (options.length * log2(size.toDouble())).toInt()
    }

    fun passphraseEntropy(options: PassphraseOptions): Int {
        val base = options.words * log2(wordlist.size.toDouble())
        return (base + if (options.includeNumber) log2(10.0) else 0.0).toInt()
    }
}
