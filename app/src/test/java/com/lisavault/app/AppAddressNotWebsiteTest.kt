package com.lisavault.app

import com.lisavault.app.autofill.AutofillParser
import com.lisavault.app.autofill.AutofillSave
import com.lisavault.app.autofill.CapturedLogin
import com.lisavault.app.autofill.SavePlan
import com.lisavault.app.passkey.PasskeyStore
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import com.lisavault.app.vault.isWebAddress
import com.lisavault.app.vault.primaryHost
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 🔴 A login saved for an APP is never offered on a website.
 *
 * Before 2026-12-09, `androidapp://com.hdfcbank.mobile` was read as a URI whose host is
 * `com.hdfcbank.mobile`; the dot-boundary rule then matched a website called
 * `hdfcbank.mobile` (anyone can register one) — in Chrome autofill and in the passkey
 * "which login" list. The same applies to the iPhone app's `iosapp:<App ID>`.
 */
class AppAddressNotWebsiteTest {

    private fun login(id: String, vararg uris: String) = DecryptedCipher(
        id = id, type = CipherType.LOGIN, folderId = null, favorite = false,
        data = CipherData(name = id, login = LoginData(username = "asha", password = "pw", uris = uris.map { LoginUri(uri = it) })),
        deletedAt = null, revisionDate = "", createdAt = "",
    )

    private val android = login("android", "androidapp://com.hdfcbank.mobile")
    private val iphone = login("iphone", "iosapp:A1B2C3D4E5.com.hdfcbank.mobile")
    private val iphoneOldForm = login("iphone-old", "iosapp://A1B2C3D4E5.com.hdfcbank.mobile")
    private val otherScheme = login("ftp", "ftp://hdfcbank.mobile")

    @Test
    fun `an app login is not offered on a lookalike website`() {
        for (item in listOf(android, iphone, iphoneOldForm, otherScheme)) {
            for (site in listOf("hdfcbank.mobile", "com.hdfcbank.mobile", "www.hdfcbank.mobile")) {
                assertFalse("${item.id} offered on $site", AutofillParser.webMatches(item, site))
            }
            assertNull(item.id, item.primaryHost())
        }
    }

    @Test
    fun `an app login is not a place for a website's passkey`() {
        val items = listOf(android, iphone, iphoneOldForm)
        assertTrue(PasskeyStore.candidates(items, "hdfcbank.mobile", "asha").isEmpty())
    }

    @Test
    fun `a website saved after an app address still matches`() {
        val both = login("both", "androidapp://com.hdfcbank.mobile", "https://www.hdfcbank.com/login")
        assertTrue(AutofillParser.webMatches(both, "netbanking.hdfcbank.com"))
        assertEquals("hdfcbank.com", both.primaryHost())
        assertFalse(AutofillParser.webMatches(both, "hdfcbank.mobile"))
    }

    @Test
    fun `every website on an item matches, not only the first`() {
        val two = login("two", "https://example.com", "https://example.org")
        assertTrue(AutofillParser.webMatches(two, "example.org"))
    }

    @Test
    fun `website addresses are told apart from everything else`() {
        for (web in listOf("example.com", "example.com/login", "https://example.com", "HTTP://example.com", "example.com:8443")) {
            assertTrue(web, isWebAddress(web))
        }
        for (notWeb in listOf("androidapp://com.example", "iosapp:A1B2C3D4E5.com.example", "ftp://example.com", " ", "")) {
            assertFalse(notWeb, isWebAddress(notWeb))
        }
    }

    @Test
    fun `saving a website login ignores app logins`() {
        val captured = CapturedLogin(username = "asha", password = "new", webDomain = "hdfcbank.mobile", packageName = "com.android.chrome")
        assertEquals(SavePlan.Create, AutofillSave.plan(captured, listOf(android, iphone)))
    }
}
