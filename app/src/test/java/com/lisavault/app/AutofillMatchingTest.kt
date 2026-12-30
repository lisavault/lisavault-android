package com.lisavault.app

import com.lisavault.app.autofill.AutofillParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Autofill domain matching.
 *
 * This is the security-critical half of autofill. Matching too loosely hands credentials
 * to a lookalike domain; matching too tightly makes the feature useless because
 * `accounts.google.com` won't offer the item saved for `google.com`.
 *
 * The rule: exact match, or a match across a **dot boundary**. Never a bare suffix
 * match — that is what lets `evil-google.com` collect `google.com` credentials.
 */
class AutofillMatchingTest {

    @Test
    fun `normalises the shapes a domain arrives in`() {
        val expected = "example.com"
        for (input in listOf(
            "example.com",
            "EXAMPLE.COM",
            "www.example.com",
            "https://example.com",
            "http://example.com/login",
            "https://www.example.com/a/b?c=d",
            "example.com:8443",
        )) {
            assertEquals("failed for: $input", expected, AutofillParser.normalizeDomain(input))
        }
    }

    @Test
    fun `matches the same domain`() {
        assertTrue(AutofillParser.domainsMatch("example.com", "example.com"))
        assertTrue(AutofillParser.domainsMatch("https://www.example.com", "example.com"))
        assertTrue(AutofillParser.domainsMatch("EXAMPLE.com", "example.com"))
    }

    @Test
    fun `matches subdomains, which is what people expect`() {
        // An item saved for google.com should offer on accounts.google.com.
        assertTrue(AutofillParser.domainsMatch("google.com", "accounts.google.com"))
        assertTrue(AutofillParser.domainsMatch("accounts.google.com", "google.com"))
        assertTrue(AutofillParser.domainsMatch("netbanking.hdfcbank.com", "hdfcbank.com"))
    }

    @Test
    fun `does NOT match a lookalike domain`() {
        // The attack this rule exists to stop: a bare suffix match would let every one
        // of these collect credentials saved for the real site.
        assertFalse(AutofillParser.domainsMatch("google.com", "evil-google.com"))
        assertFalse(AutofillParser.domainsMatch("google.com", "notgoogle.com"))
        assertFalse(AutofillParser.domainsMatch("hdfcbank.com", "hdfcbank.com.attacker.io"))
        assertFalse(AutofillParser.domainsMatch("paypal.com", "paypal.com.evil.net"))
    }

    @Test
    fun `does not match unrelated domains`() {
        assertFalse(AutofillParser.domainsMatch("example.com", "example.org"))
        assertFalse(AutofillParser.domainsMatch("hdfcbank.com", "icicibank.com"))
    }

    @Test
    fun `treats empty input as no match rather than a wildcard`() {
        assertFalse(AutofillParser.domainsMatch("", "example.com"))
        assertFalse(AutofillParser.domainsMatch("example.com", ""))
        assertFalse(AutofillParser.domainsMatch("", ""))
    }

    @Test
    fun `subdomain rule is symmetric`() {
        // Which side the longer name is on must not change the answer.
        assertEquals(
            AutofillParser.domainsMatch("a.example.com", "example.com"),
            AutofillParser.domainsMatch("example.com", "a.example.com"),
        )
    }
}
