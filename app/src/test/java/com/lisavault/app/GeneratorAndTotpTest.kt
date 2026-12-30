package com.lisavault.app

import com.lisavault.app.security.Generator
import com.lisavault.app.security.PassphraseOptions
import com.lisavault.app.security.PasswordOptions
import com.lisavault.app.security.Totp
import com.lisavault.app.security.TotpConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Generator and TOTP.
 *
 * The generator tests exist because the web shipped a hang here: `pickIndex` drew a
 * single byte and rejected everything for any bound above 256, so drawing from the
 * 7,776-word list looped forever and froze the tab. Every test below finishes in
 * milliseconds — a regression of that class shows up as a timeout.
 */
class GeneratorAndTotpTest {

    // A stand-in for the 7,776-word resource; the size is what matters, since the bug
    // only appears above 256.
    private val wordlist = (1..7776).map { "word$it" }
    private val generator = Generator(wordlist)

    // ── the freeze regression ───────────────────────────────────

    @Test(timeout = 5000)
    fun `pickIndex handles bounds far above 256`() {
        // The exact call that used to spin forever.
        for (bound in listOf(2, 255, 256, 257, 1000, 7776, 65537)) {
            repeat(50) {
                val index = Generator.pickIndex(bound)
                assertTrue("index $index out of range for bound $bound", index in 0 until bound)
            }
        }
    }

    @Test(timeout = 5000)
    fun `generates a passphrase from the full wordlist without hanging`() {
        val phrase = generator.passphrase(PassphraseOptions(words = 5, includeNumber = false))
        assertEquals(5, phrase.split("-").size)
    }

    @Test(timeout = 10000)
    fun `reaches indices beyond the first 256 entries`() {
        // The old single-byte draw could only ever have produced the first 256 words.
        val seen = mutableSetOf<String>()
        repeat(400) {
            generator.passphrase(PassphraseOptions(words = 5, separator = " ", capitalize = false, includeNumber = false))
                .split(" ")
                .forEach { seen.add(it) }
        }
        val high = seen.count { wordlist.indexOf(it) > 256 }
        assertTrue("only low indices were produced — pickIndex is truncating", high > 0)
    }

    // ── passwords ───────────────────────────────────────────────

    @Test
    fun `respects the requested length`() {
        for (length in listOf(8, 20, 64)) {
            assertEquals(length, generator.password(PasswordOptions(length = length)).length)
        }
    }

    @Test
    fun `honours the selected character sets`() {
        val digitsOnly = generator.password(
            PasswordOptions(length = 40, uppercase = false, lowercase = false, symbols = false, numbers = true),
        )
        assertTrue(digitsOnly, Regex("^\\d{40}$").matches(digitsOnly))
    }

    @Test
    fun `includes one of each set when requireEach is on`() {
        repeat(40) {
            val password = generator.password(PasswordOptions(length = 8, requireEach = true))
            assertTrue(password, password.any { it.isUpperCase() })
            assertTrue(password, password.any { it.isLowerCase() })
            assertTrue(password, password.any { it.isDigit() })
            assertTrue(password, password.any { !it.isLetterOrDigit() })
        }
    }

    @Test
    fun `omits look-alike characters when asked`() {
        repeat(30) {
            val password = generator.password(PasswordOptions(length = 48, avoidAmbiguous = true))
            assertTrue(password, password.none { it in "lI1O0" })
        }
    }

    @Test
    fun `never returns an empty password even with every set disabled`() {
        val password = generator.password(
            PasswordOptions(uppercase = false, lowercase = false, numbers = false, symbols = false),
        )
        assertTrue(password.length >= 4)
    }

    @Test
    fun `does not repeat itself`() {
        val generated = (1..200).map { generator.password() }.toSet()
        assertEquals(200, generated.size)
    }

    @Test
    fun `is not biased toward the start of the alphabet`() {
        val counts = mutableMapOf<Char, Int>()
        repeat(300) {
            generator.password(
                PasswordOptions(length = 32, uppercase = false, numbers = false, symbols = false, requireEach = false),
            ).forEach { counts[it] = (counts[it] ?: 0) + 1 }
        }
        val a = counts['a'] ?: 0
        val z = counts['z'] ?: 0
        assertTrue("'a' never appeared", a > 0)
        assertTrue("'z' never appeared", z > 0)
        // Generous — catches gross bias, not noise.
        assertTrue("bias: a=$a z=$z", maxOf(a, z).toDouble() / minOf(a, z) < 2.0)
    }

    @Test
    fun `entropy figures are honest`() {
        assertTrue(generator.passwordEntropy(PasswordOptions()) > 120)
        val five = generator.passphraseEntropy(PassphraseOptions(words = 5, includeNumber = false))
        assertTrue("expected ~64 bits, got $five", five in 63..65)
    }

    // ── TOTP ────────────────────────────────────────────────────

    // RFC 6238 appendix B: ASCII "12345678901234567890" in base32.
    private val rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    @Test
    fun `matches the RFC 6238 test vectors`() {
        val config = TotpConfig(secret = rfcSecret, digits = 8, period = 30, algorithm = "SHA-1")
        assertEquals("94287082", Totp.generate(config, 59_000L).code)
        assertEquals("07081804", Totp.generate(config, 1_111_111_109_000L).code)
        assertEquals("89005924", Totp.generate(config, 1_234_567_890_000L).code)
    }

    @Test
    fun `produces six digits by default and counts down`() {
        val result = Totp.generate(TotpConfig(secret = rfcSecret))
        assertEquals(6, result.code.length)
        assertTrue(result.secondsRemaining in 1..30)
        assertTrue(result.progress in 0f..1f)
    }

    @Test
    fun `parses a bare base32 secret`() {
        val parsed = Totp.parse(rfcSecret)
        assertEquals(rfcSecret, parsed?.secret)
        assertEquals(6, parsed?.digits)
    }

    @Test
    fun `parses an otpauth URI from a QR code`() {
        val parsed = Totp.parse(
            "otpauth://totp/ACME%20Co:aditi@example.in?secret=$rfcSecret" +
                "&issuer=ACME%20Co&digits=8&period=60&algorithm=SHA256",
        )
        assertNotNull(parsed)
        assertEquals(rfcSecret, parsed!!.secret)
        assertEquals(8, parsed.digits)
        assertEquals(60, parsed.period)
        assertEquals("SHA-256", parsed.algorithm)
        assertEquals("ACME Co", parsed.issuer)
    }

    @Test
    fun `rejects nonsense`() {
        assertNull(Totp.parse(""))
        assertNull(Totp.parse("not a secret!!"))
    }
}
