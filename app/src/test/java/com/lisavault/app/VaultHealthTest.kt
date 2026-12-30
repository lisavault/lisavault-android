package com.lisavault.app

import com.lisavault.app.security.BreachChecker
import com.lisavault.app.security.IssueKind
import com.lisavault.app.security.PasswordStrength
import com.lisavault.app.security.VaultHealth
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.temporal.ChronoUnit

/**
 * Vault health, password strength, and the breach-range parser.
 *
 * The rules here are ported from the web's `lib/security/health.ts`, so the tests are
 * written against the **numbers**, not just the behaviour: a vault that scores 72 on the
 * web has to score 72 here, or the two products contradict each other about the same
 * data and neither is believable.
 *
 * The other thing under test is the direction of failure. A security report that stays
 * quiet about a check it couldn't run reads as a clean bill of health, which is the one
 * outcome worse than showing nothing.
 */
class VaultHealthTest {

    private fun login(
        id: String,
        name: String,
        password: String,
        totp: String? = null,
        uri: String = "https://example.com",
        updatedDaysAgo: Long? = null,
        deleted: Boolean = false,
    ) = DecryptedCipher(
        id = id,
        type = CipherType.LOGIN,
        favorite = false,
        folderId = null,
        deletedAt = if (deleted) "2026-01-01T00:00:00Z" else null,
        revisionDate = "",
        createdAt = Instant.now().minus(10, ChronoUnit.DAYS).toString(),
        data = CipherData(
            name = name,
            login = LoginData(
                username = "user",
                password = password,
                totp = totp,
                uris = listOf(LoginUri(uri)),
                passwordUpdatedAt = updatedDaysAgo?.let {
                    Instant.now().minus(it, ChronoUnit.DAYS).toString()
                },
            ),
        ),
    )

    // ── reuse ───────────────────────────────────────────────────

    @Test
    fun `reuse flags EVERY item sharing a password, not just the duplicates`() {
        val vault = listOf(
            login("1", "A", "SharedPassword!234"),
            login("2", "B", "SharedPassword!234"),
            login("3", "C", "SharedPassword!234"),
            login("4", "D", "UniqueOne!234567"),
        )
        val reused = VaultHealth.analyze(vault).of(IssueKind.REUSED)

        // All three, because the problem belongs to the set — telling someone about two
        // of three shared accounts leaves the third quietly exposed.
        assertEquals(3, reused.size)
        assertEquals(setOf("1", "2", "3"), reused.map { it.cipher.id }.toSet())
        assertTrue(reused.all { it.detail == 3 })
    }

    @Test
    fun `a unique password is not reuse`() {
        val vault = listOf(login("1", "A", "OnlyOnce!2345678"))
        assertTrue(VaultHealth.analyze(vault).of(IssueKind.REUSED).isEmpty())
    }

    // ── breaches: the direction of failure ──────────────────────

    @Test
    fun `a failed breach lookup is reported, NEVER counted as safe`() {
        val vault = listOf(login("1", "A", "SomePassword!2345"))
        // null = the check could not be completed.
        val report = VaultHealth.analyze(vault, mapOf("SomePassword!2345" to null))

        assertTrue("the failure must be surfaced", report.breachCheckFailed)
        assertTrue("an unknown result is not a breach", report.of(IssueKind.BREACHED).isEmpty())
    }

    @Test
    fun `a breached password is flagged with its count`() {
        val vault = listOf(login("1", "A", "Password123456!"))
        val report = VaultHealth.analyze(vault, mapOf("Password123456!" to 4823))

        val breached = report.of(IssueKind.BREACHED)
        assertEquals(1, breached.size)
        assertEquals(4823, breached.first().detail)
        assertFalse(report.breachCheckFailed)
    }

    @Test
    fun `zero occurrences is not a breach`() {
        val vault = listOf(login("1", "A", "NeverSeenBefore!987"))
        val report = VaultHealth.analyze(vault, mapOf("NeverSeenBefore!987" to 0))
        assertTrue(report.of(IssueKind.BREACHED).isEmpty())
        assertFalse(report.breachCheckFailed)
    }

    // ── scoring, matching the web exactly ───────────────────────

    @Test
    fun `a clean vault scores 100 and grades A`() {
        val vault = listOf(
            login("1", "A", "correct horse battery staple", totp = "JBSWY3DPEHPK3PXP"),
            login("2", "B", "trombone glacier pumpkin lantern", totp = "JBSWY3DPEHPK3PXP"),
        )
        val report = VaultHealth.analyze(vault)
        assertEquals(100, report.score)
        assertEquals('A', report.grade)
    }

    @Test
    fun `an empty vault scores 100 rather than dividing by zero`() {
        val report = VaultHealth.analyze(emptyList())
        assertEquals(100, report.score)
        assertEquals(0, report.totalLogins)
    }

    @Test
    fun `informational issues do NOT drag the score down`() {
        // Missing TOTP and an http:// URI are advice, not failures. If they counted, a
        // perfectly-run vault could never score full marks and the number would be noise.
        val vault = listOf(login("1", "A", "correct horse battery staple", uri = "http://example.com"))
        val report = VaultHealth.analyze(vault)

        assertEquals(1, report.of(IssueKind.NO_TOTP).size)
        assertEquals(1, report.of(IssueKind.UNSECURED_URI).size)
        assertEquals(100, report.score)
    }

    @Test
    fun `the score is the average penalty per login, so vault size does not distort it`() {
        // One breached (40) + one reused pair (25 each) over 2 logins = 90/2 = 45 → 55.
        val vault = listOf(
            login("1", "A", "Shared!12345678"),
            login("2", "B", "Shared!12345678"),
        )
        val report = VaultHealth.analyze(vault, mapOf("Shared!12345678" to 12))
        // breached 40×2 = 80, reused 25×2 = 50 → 130 / 2 = 65 → 35
        assertEquals(35, report.score)
        assertEquals('F', report.grade)
    }

    @Test
    fun `grade boundaries match the web exactly`() {
        // Tested at the edges, since an off-by-one here means the two products show a
        // different letter for the same vault.
        assertEquals('A', VaultHealth.gradeFor(100))
        assertEquals('A', VaultHealth.gradeFor(90))
        assertEquals('B', VaultHealth.gradeFor(89))
        assertEquals('B', VaultHealth.gradeFor(75))
        assertEquals('C', VaultHealth.gradeFor(74))
        assertEquals('C', VaultHealth.gradeFor(60))
        assertEquals('D', VaultHealth.gradeFor(59))
        assertEquals('D', VaultHealth.gradeFor(40))
        assertEquals('F', VaultHealth.gradeFor(39))
        assertEquals('F', VaultHealth.gradeFor(0))
    }

    // ── exclusions ──────────────────────────────────────────────

    @Test
    fun `deleted items are not analysed`() {
        val vault = listOf(
            login("1", "A", "Password123456!", deleted = true),
            login("2", "B", "Password123456!", deleted = true),
        )
        val report = VaultHealth.analyze(vault, mapOf("Password123456!" to 900))
        assertEquals(0, report.totalLogins)
        assertTrue(report.issues.isEmpty())
        assertEquals(100, report.score)
    }

    @Test
    fun `notes and cards are not treated as logins`() {
        val note = DecryptedCipher(
            id = "n", type = CipherType.NOTE, favorite = false, folderId = null,
            deletedAt = null, revisionDate = "", createdAt = "",
            data = CipherData(name = "A note", notes = "text"),
        )
        assertEquals(0, VaultHealth.analyze(listOf(note)).totalLogins)
    }

    @Test
    fun `age is measured from the password's own update time, not the item's`() {
        val vault = listOf(login("1", "A", "correct horse battery staple", updatedDaysAgo = 400))
        assertEquals(1, VaultHealth.analyze(vault).of(IssueKind.OLD).size)

        val fresh = listOf(login("2", "B", "correct horse battery staple", updatedDaysAgo = 30))
        assertTrue(VaultHealth.analyze(fresh).of(IssueKind.OLD).isEmpty())
    }
}

/**
 * Password strength.
 *
 * The point of these is the gap the web's length-only fallback leaves: a long password
 * built from a dictionary word is *weaker* than a short random one, and any scorer that
 * looks only at length gets that exactly backwards.
 */
class PasswordStrengthTest {

    private fun score(password: String) = PasswordStrength.analyze(password).score

    @Test
    fun `long but dictionary-based passwords are still WEAK`() {
        // Length alone would rate every one of these 3 out of 4.
        assertTrue("passwordpassword", score("passwordpassword") <= 1)
        assertTrue("Password123!", score("Password123!") <= 1)
        assertTrue("letmeinletmein12", score("letmeinletmein12") <= 1)
        assertTrue("P4ssw0rd!2345678", score("P4ssw0rd!2345678") <= 1)
    }

    @Test
    fun `repeated units are weak however long`() {
        assertTrue(score("abcabcabcabcabcabc") <= 1)
        assertTrue(score("aaaaaaaaaaaaaaaa") <= 1)
    }

    @Test
    fun `keyboard and alphabet runs are weak`() {
        assertTrue(score("qwertyuiop") <= 1)
        assertTrue(score("abcdefghij") <= 1)
        assertTrue(score("1234567890") <= 1)
    }

    @Test
    fun `short passwords are weak`() {
        assertTrue(score("aB3\$x") <= 1)
        assertEquals(0, score(""))
    }

    @Test
    fun `a long random passphrase is strong`() {
        assertTrue(score("trombone glacier pumpkin lantern") >= 3)
        assertTrue(score("Xk9\$mR2vLq8#nT4wZp6@") >= 3)
    }

    @Test
    fun `a master password built from the email address is rejected`() {
        val issues = PasswordStrength.masterPasswordIssues(
            "ashaSomething2026", 3, "asha@example.com",
        )
        assertTrue(issues.any { it.contains("email") })
    }

    @Test
    fun `a short master password is rejected on length alone`() {
        val issues = PasswordStrength.masterPasswordIssues("short1!", 4, "a@b.com")
        assertTrue(issues.any { it.contains("12 characters") })
    }
}

/**
 * HIBP range parsing.
 *
 * HIBP's response is not as tidy as the docs suggest — it uses CRLF, and with padding
 * enabled (which we request, to blunt response-size fingerprinting) it includes rows with
 * a count of zero. Misparsing any of that means a breached password reads as clean.
 */
class BreachRangeTest {

    @Test
    fun `finds the matching suffix and returns its count`() {
        val body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2"
        assertEquals(1, BreachChecker.countInRange(body, "0018A45C4D1DEF81644B54AB7F969B88D65"))
        assertEquals(2, BreachChecker.countInRange(body, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"))
    }

    @Test
    fun `a suffix that is absent means not found, which is zero`() {
        val body = "0018A45C4D1DEF81644B54AB7F969B88D65:1"
        assertEquals(0, BreachChecker.countInRange(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"))
    }

    @Test
    fun `matching is case-insensitive`() {
        val body = "0018a45c4d1def81644b54ab7f969b88d65:42"
        assertEquals(42, BreachChecker.countInRange(body, "0018A45C4D1DEF81644B54AB7F969B88D65"))
    }

    @Test
    fun `padding rows and blank lines are tolerated`() {
        val body = "\r\nAAAA:0\r\n\r\n0018A45C4D1DEF81644B54AB7F969B88D65:7\r\n"
        assertEquals(7, BreachChecker.countInRange(body, "0018A45C4D1DEF81644B54AB7F969B88D65"))
    }

    @Test
    fun `an empty or malformed body is zero, not a crash`() {
        assertEquals(0, BreachChecker.countInRange("", "ABC"))
        assertEquals(0, BreachChecker.countInRange("garbage without a colon", "ABC"))
    }

    @Test
    fun `sha1 matches the published HIBP vector for 'password'`() {
        // The canonical example from HIBP's own documentation.
        assertEquals(
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8",
            BreachChecker.sha1Hex("password"),
        )
    }
}
