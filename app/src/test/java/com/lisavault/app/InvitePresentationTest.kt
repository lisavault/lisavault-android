package com.lisavault.app

import com.lisavault.app.vault.InvitePresentation
import com.lisavault.app.vault.ReferralFriend
import com.lisavault.app.vault.ReferralReward
import com.lisavault.app.vault.ReferralStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class InvitePresentationTest {

    private fun status(state: String = "none", until: String? = null, qualified: Int = 1) = ReferralStatus(
        code = "AB12CD34",
        friendsNeeded = 3,
        itemsToCount = 5,
        rewardDays = 365,
        joined = 2,
        qualified = qualified,
        reward = ReferralReward(state, until),
        friends = listOf(
            ReferralFriend("ra•••@gmail.com", "2026-12-01T00:00:00.000Z", counted = true),
            ReferralFriend("su•••@gmail.com", "2026-12-02T00:00:00.000Z", counted = false),
        ),
    )

    private fun everyString(): List<String> =
        listOf("none", "active", "waiting", "ended", "something-new").flatMap { state ->
            val s = status(state, until = "2027-12-06T00:00:00.000Z")
            val link = InvitePresentation.link("https://lisavault.com", s.code)
            listOf(
                InvitePresentation.headline(s),
                InvitePresentation.progressTitle(s),
                InvitePresentation.codeLine(s),
                InvitePresentation.message("LisaVault", link),
            ) + InvitePresentation.rules(s) +
                s.friends.map { InvitePresentation.friendStatus(it, s) } +
                listOfNotNull(InvitePresentation.reward(s) { "6 December 2027" })
        }

    @Test
    fun `the link is the web's link`() {
        assertEquals("https://lisavault.com/?ref=AB12CD34", InvitePresentation.link("https://lisavault.com/", "AB12CD34"))
    }

    @Test
    fun `every condition is stated up front`() {
        val rules = InvitePresentation.rules(status()).joinToString(" ")
        assertTrue(InvitePresentation.headline(status()).contains("3 friends"))
        assertTrue(rules.contains("saved 5 items"))
        assertTrue(rules.contains("One free year per account"))
        assertTrue(rules.contains("waits and starts by itself"))
    }

    @Test
    fun `progress never shows more than the number needed`() {
        assertEquals("3 of 3 friends counted", InvitePresentation.progressTitle(status(qualified = 7)))
    }

    @Test
    fun `no reward line until one is earned, and an unknown state is not a reward`() {
        assertNull(InvitePresentation.reward(status("none")) { it })
        assertNull(InvitePresentation.reward(status("something-new")) { it })
        assertTrue(InvitePresentation.reward(status("waiting")) { it }!!.contains("starts by itself"))
        assertTrue(
            InvitePresentation.reward(status("active", "2027-12-06T00:00:00.000Z")) { "6 December 2027" }!!
                .contains("until 6 December 2027"),
        )
    }

    @Test
    fun `never shows a price`() {
        val priceLike = Regex(
            """₹|\bRs\.?\b|\bINR\b|\bUSD\b|\$\d|\d+\s*(/|per)\s*(mo|month|yr|year)""",
            RegexOption.IGNORE_CASE,
        )
        everyString().forEach { assertFalse("a price reached the app: \"$it\"", priceLike.containsMatchIn(it)) }
    }

    @Test
    fun `never asks anybody to buy`() {
        val ctaLike = Regex(
            """\bupgrade\b|\bbuy\b|\bsubscribe\b|\bpurchase\b|\bcheckout\b|\bget premium\b|""" +
                """\bstart (your )?(free )?trial\b|\btap (here|below)\b|\bclick\b|\bvisit\b|\bgo to\b""",
            RegexOption.IGNORE_CASE,
        )
        everyString().forEach { assertFalse("a purchase call-to-action reached the app: \"$it\"", ctaLike.containsMatchIn(it)) }
    }
}
