package com.lisavault.app

import com.lisavault.app.ui.FirstRun
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * First-run rules. A Play user reported that a fresh install opened on "Welcome back" when
 * he had no account — these pin that it cannot come back.
 */
class FirstRunTest {
    @Test
    fun `welcome cards show only on a phone that never had an account`() {
        assertTrue(FirstRun.shouldShowWelcome(seen = false, hadAccount = false))
        assertFalse(FirstRun.shouldShowWelcome(seen = true, hadAccount = false))
        // An existing user who updates the app and later signs out must not get them.
        assertFalse(FirstRun.shouldShowWelcome(seen = false, hadAccount = true))
    }

    @Test
    fun `a fresh install is never greeted with Welcome back`() {
        assertEquals("Sign in", FirstRun.loginTitle(hadAccount = false))
        assertEquals("Welcome back", FirstRun.loginTitle(hadAccount = true))
        assertFalse(FirstRun.loginSubtitle(hadAccount = false).contains("back", ignoreCase = true))
    }

    @Test
    fun `the tour runs once per account and never without one`() {
        assertTrue(FirstRun.shouldShowTour(alreadySeen = false, userId = "u1"))
        assertFalse(FirstRun.shouldShowTour(alreadySeen = true, userId = "u1"))
        assertFalse(FirstRun.shouldShowTour(alreadySeen = false, userId = null))
    }

    @Test
    fun `the tour covers every bottom tab in order, then the menu`() {
        assertEquals(
            listOf(FirstRun.Spot.VAULT, FirstRun.Spot.CODES, FirstRun.Spot.SEND, FirstRun.Spot.GENERATOR, FirstRun.Spot.MENU),
            FirstRun.TOUR.map { it.spot },
        )
    }

    /** Play policy: nothing shown in the app may carry a price, a buy prompt or a link. */
    @Test
    fun `first-run copy has no price, purchase wording or link`() {
        val banned = Regex("""₹|\bRs\b|\bINR\b|\bfree\b|upgrade|\bbuy\b|subscri|premium|checkout|https?://""", RegexOption.IGNORE_CASE)
        val all = FirstRun.WELCOME.flatMap { listOf(it.title, it.text) } + FirstRun.TOUR.flatMap { listOf(it.title, it.text) }
        all.forEach { assertFalse("not allowed in the app: $it", banned.containsMatchIn(it)) }
        assertTrue(all.all { it.isNotBlank() })
    }
}
