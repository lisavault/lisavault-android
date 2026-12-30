package com.lisavault.app

import com.lisavault.app.data.api.SendSummary
import com.lisavault.app.ui.tools.SendInfo
import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

/** What the Send list says about each Send. */
class SendInfoTest {
    private val now = Instant.parse("2026-12-08T06:00:00Z")
    private val ist = ZoneId.of("Asia/Kolkata")

    @Test fun `a fresh Send with no limits`() {
        val s = SendSummary(createdAt = "2026-12-08T05:00:00Z", expiresAt = "2026-12-15T05:00:00Z")
        assertEquals(
            listOf("Created 8 Dec 2026 · Expires in 6 days", "Not opened yet", "No password"),
            SendInfo.of(s, now, ist).lines,
        )
    }

    @Test fun `views, limit and password are all stated`() {
        val s = SendSummary(createdAt = "2026-12-07T20:00:00Z", expiresAt = "2026-12-08T09:30:00Z", hasPassword = true, maxViews = 5, viewCount = 4, viewsLeft = 1)
        assertEquals(
            // 20:00 UTC on the 7th is already the 8th in India: the day shown is the reader's.
            listOf("Created 8 Dec 2026 · Expires in 3 h", "Opened 4 times · 1 view left of 5", "Protected by a password"),
            SendInfo.of(s, now, ist).lines,
        )
    }

    @Test fun `opened once, and an unreadable date is left out rather than invented`() {
        val s = SendSummary(createdAt = "", expiresAt = "2026-12-08T06:20:00Z", viewCount = 1)
        assertEquals(listOf("Expires in 20 min", "Opened once", "No password"), SendInfo.of(s, now, ist).lines)
    }
}
