package com.lisavault.app

import com.lisavault.app.ui.tools.WhatsNew
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WhatsNewTest {
    @Test fun `opens the Android tab in embed mode - no site nav, so no link to Pricing (Play policy)`() {
        val url = WhatsNew.url("https://lisavault.com")
        assertEquals("https://lisavault.com/releases?platform=android&embed=1", url)
        assertTrue(url.contains("embed=1"))
    }

    @Test fun `a trailing slash on the base does not double up`() {
        assertEquals("https://lisavault.com/releases?platform=android&embed=1", WhatsNew.url("https://lisavault.com/"))
    }
}
