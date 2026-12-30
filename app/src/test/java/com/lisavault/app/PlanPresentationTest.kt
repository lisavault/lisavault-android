package com.lisavault.app

import com.lisavault.app.vault.Entitlements
import com.lisavault.app.vault.PlanPresentation
import com.lisavault.app.vault.PlanState
import com.lisavault.app.vault.SubscriptionState
import com.lisavault.app.vault.SubscriptionSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * What this app is allowed to say about money.
 *
 * Two kinds of test here, and the second kind is the one that protects the listing.
 *
 *  1. Ordinary correctness — the right plan name, the right sentence for a cancelled or
 *     failing subscription, and never claiming "Free" when we simply do not know.
 *
 *  2. **Policy tests.** Google Play requires purchases of digital content used in an app
 *     to go through Play Billing, and steering users to an outside payment method is one
 *     of the most reliably enforced grounds for removal. Payment for LisaVault is
 *     web-only, so this screen must never render a price or a call to action. That is not
 *     enforced by a type or a lint rule — it is enforced by whoever writes the next
 *     string. These tests fail if that person slips.
 */
class PlanPresentationTest {

    private val date = { iso: String -> iso.take(10) }

    private fun state(
        effective: String = "free",
        stored: String = "free",
        paidLive: Boolean = true,
        provider: String? = null,
        status: String = "active",
        sub: SubscriptionSummary? = null,
        periodEnd: String? = null,
    ) = SubscriptionState(
        plan = PlanState(tier = stored, status = status, currentPeriodEnd = periodEnd, provider = provider),
        entitlements = Entitlements(tier = stored, effectiveTier = effective, paidLive = paidLive),
        subscription = sub,
    )

    // ── the policy boundary ─────────────────────────────────────

    /**
     * Every string this object can produce, across every state it has. None may contain
     * a price or anything that reads as a purchase invitation.
     */
    private fun everyString(): List<String> {
        val cases = listOf(
            null,
            state(),
            state(paidLive = false),
            state(effective = "premium", stored = "premium", periodEnd = "2026-10-04T00:00:00.000Z"),
            state(effective = "family", stored = "family", provider = "manual"),
            state(
                effective = "premium", stored = "premium", status = "past_due",
                sub = SubscriptionSummary(status = "halted", currentPeriodEnd = "2026-10-04T00:00:00.000Z"),
            ),
            state(
                effective = "premium", stored = "premium",
                sub = SubscriptionSummary(
                    status = "active", cancelAtPeriodEnd = true,
                    currentPeriodEnd = "2026-10-04T00:00:00.000Z",
                ),
            ),
        )
        return cases.flatMap {
            val d = PlanPresentation.of(it, date)
            listOf(d.planName, d.detail)
        } + PlanPresentation.managedOn("LisaVault", "https://lisavault.com")
    }

    @Test
    fun `never shows a price`() {
        // ₹, Rs, digits followed by a currency word — anything that reads as an amount.
        val priceLike = Regex("""₹|\bRs\.?\b|\bINR\b|\bUSD\b|\$\d|\d+\s*(/|per)\s*(mo|month|yr|year)""",
            RegexOption.IGNORE_CASE)
        everyString().forEach { text ->
            assertFalse("a price reached the app: \"$text\"", priceLike.containsMatchIn(text))
        }
    }

    @Test
    fun `never invites a purchase`() {
        // Wording that would read as a call to action or steer somebody to pay elsewhere.
        val ctaLike = Regex(
            """\bupgrade\b|\bbuy\b|\bsubscribe\b|\bpurchase\b|\bcheckout\b|\bget premium\b|""" +
                """\bstart (your )?(free )?trial\b|\btap (here|below)\b|\bclick\b|\bvisit\b|\bgo to\b""",
            RegexOption.IGNORE_CASE,
        )
        everyString().forEach { text ->
            assertFalse("a purchase call-to-action reached the app: \"$text\"", ctaLike.containsMatchIn(text))
        }
    }

    @Test
    fun `never embeds a tappable URL`() {
        // A bare host in a sentence is fine; a scheme is what turns into a link.
        everyString().forEach { text ->
            assertFalse("a URL reached the app: \"$text\"", text.contains("http://") || text.contains("https://"))
        }
    }

    // ── correctness ─────────────────────────────────────────────

    @Test
    fun `an unknown plan is never rendered as Free`() {
        // Telling a paying customer they are on the free plan because a request failed is
        // a support ticket. Say nothing instead.
        val d = PlanPresentation.of(null, date)
        assertFalse(d.planName.equals("free", ignoreCase = true))
        assertTrue(d.detail.contains("Checking", ignoreCase = true))
    }

    @Test
    fun `shows the tier actually in force, not the one that was bought`() {
        // A lapsed subscription: bought premium, entitled to nothing.
        val d = PlanPresentation.of(state(effective = "free", stored = "premium"), date)
        assertEquals("Free", d.planName)
    }

    @Test
    fun `says everything is unlocked while gating is off`() {
        val d = PlanPresentation.of(state(paidLive = false), date)
        assertTrue(d.detail.contains("unlocked", ignoreCase = true))
    }

    @Test
    fun `names the renewal date for an active subscription`() {
        val d = PlanPresentation.of(
            state(
                effective = "premium", stored = "premium",
                sub = SubscriptionSummary(status = "active", currentPeriodEnd = "2026-10-04T00:00:00.000Z"),
            ),
            date,
        )
        assertEquals("Premium", d.planName)
        assertTrue(d.detail.contains("2026-10-04"))
        assertTrue(d.detail.contains("Renews", ignoreCase = true))
        assertFalse(d.needsAttention)
    }

    @Test
    fun `a cancelled subscription says what you keep and until when`() {
        val d = PlanPresentation.of(
            state(
                effective = "premium", stored = "premium",
                sub = SubscriptionSummary(
                    status = "active", cancelAtPeriodEnd = true,
                    currentPeriodEnd = "2026-10-04T00:00:00.000Z",
                ),
            ),
            date,
        )
        // "Cancelled" alone would read as though access had already gone.
        assertTrue(d.detail.contains("keep", ignoreCase = true))
        assertTrue(d.detail.contains("2026-10-04"))
        assertTrue(d.needsAttention)
    }

    @Test
    fun `a failing payment says access continues`() {
        val d = PlanPresentation.of(
            state(
                effective = "premium", stored = "premium", status = "past_due",
                sub = SubscriptionSummary(status = "halted", currentPeriodEnd = "2026-10-04T00:00:00.000Z"),
            ),
            date,
        )
        assertTrue(d.detail.contains("did not go through", ignoreCase = true))
        // The reassurance matters as much as the warning.
        assertTrue(d.detail.contains("keeps working", ignoreCase = true))
        assertTrue(d.needsAttention)
    }

    @Test
    fun `a granted plan is not described as renewing`() {
        // An operator comp has no billing behind it; offering a renewal date would be a
        // fiction, and pointing at "manage your subscription" would lead nowhere.
        val d = PlanPresentation.of(state(effective = "family", stored = "family", provider = "manual"), date)
        assertEquals("Family", d.planName)
        assertTrue(d.detail.contains("Granted", ignoreCase = true))
        assertFalse(d.detail.contains("Renews", ignoreCase = true))
    }

    @Test
    fun `the free plan names what it includes rather than what it lacks`() {
        val d = PlanPresentation.of(state(), date)
        assertEquals("Free", d.planName)
        assertTrue(d.detail.contains("authenticator", ignoreCase = true))
    }

    @Test
    fun `managedOn strips the scheme so it renders as text, not a link`() {
        val text = PlanPresentation.managedOn("LisaVault", "https://lisavault.com")
        assertTrue(text.contains("lisavault.com"))
        assertFalse(text.contains("https://"))
    }

    @Test
    fun `managedOn degrades gracefully with no configured host`() {
        assertTrue(PlanPresentation.managedOn("LisaVault", "").contains("the web"))
    }
}
