package com.lisavault.app

import com.lisavault.app.autofill.AutofillSave
import com.lisavault.app.autofill.CapturedLogin
import com.lisavault.app.autofill.PendingAutofillSave
import com.lisavault.app.autofill.SavePlan
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import com.lisavault.app.vault.PasswordHistoryEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Saving a login typed in another app or on a website.
 *
 * The decisions that can damage a vault are pinned here: overwriting the wrong login,
 * adding a duplicate, saving an empty password, or losing the old password on an update.
 */
class AutofillSaveTest {

    private val now = "2026-12-06T10:00:00Z"

    private fun login(
        id: String,
        uri: String,
        username: String,
        password: String,
        deletedAt: String? = null,
        history: List<PasswordHistoryEntry>? = null,
        name: String = id,
    ) = DecryptedCipher(
        id = id,
        type = CipherType.LOGIN,
        folderId = "folder-1",
        favorite = true,
        data = CipherData(
            name = name,
            notes = "keep me",
            login = LoginData(
                username = username,
                password = password,
                totp = "JBSWY3DPEHPK3PXP",
                uris = listOf(LoginUri(uri)),
                passwordHistory = history,
            ),
        ),
        deletedAt = deletedAt,
        revisionDate = "",
        createdAt = "",
    )

    private fun web(username: String, password: String, domain: String = "example.com") =
        CapturedLogin(username, password, domain, "com.android.chrome")

    private fun app(username: String, password: String, pkg: String = "com.example.bank") =
        CapturedLogin(username, password, null, pkg)

    // ── what is worth saving ────────────────────────────────────

    @Test
    fun `an empty password is never offered`() {
        assertFalse(AutofillSave.isWorthSaving(web("me@example.com", "")))
        assertFalse(AutofillSave.isWorthSaving(web("me@example.com", "   ")))
        assertTrue(AutofillSave.isWorthSaving(web("", "hunter2")))
    }

    @Test
    fun `a login with nowhere to belong is not offered`() {
        assertFalse(AutofillSave.isWorthSaving(CapturedLogin("me", "hunter2", null, null)))
    }

    // ── new login ───────────────────────────────────────────────

    @Test
    fun `nothing saved for the site means a new login`() {
        assertEquals(SavePlan.Create, AutofillSave.plan(web("me@example.com", "hunter2"), emptyList()))
    }

    @Test
    fun `a new website login is stored by its domain`() {
        val captured = web("  me@example.com ", "hunter2", "https://www.Example.com/login")
        val data = AutofillSave.newItem(captured, name = "", username = captured.username, now = now)

        assertEquals("example.com", data.name)
        assertEquals("me@example.com", data.login!!.username)
        assertEquals("hunter2", data.login!!.password)
        assertEquals(listOf(LoginUri("https://example.com")), data.login!!.uris)
        assertEquals(now, data.login!!.passwordUpdatedAt)
    }

    @Test
    fun `a new app login is stored against the app, which is what the fill path trusts`() {
        val captured = app("9876543210", "pin-1234")
        val data = AutofillSave.newItem(captured, name = "My Bank", username = captured.username, now = now)

        assertEquals("My Bank", data.name)
        assertEquals(listOf(LoginUri("androidapp://com.example.bank")), data.login!!.uris)
        assertEquals("My Bank", AutofillSave.suggestedName(captured, appLabel = "My Bank"))
        assertEquals("com.example.bank", AutofillSave.suggestedName(captured, appLabel = null))
    }

    @Test
    fun `the password saved is exactly what was typed, spaces included`() {
        val data = AutofillSave.newItem(web("me", " pass word "), "x", "me", now)
        assertEquals(" pass word ", data.login!!.password)
    }

    // ── changed password ────────────────────────────────────────

    @Test
    fun `same site and username with a different password is an update`() {
        val saved = login("a", "https://example.com/login", "Me@Example.com", "old")
        val plan = AutofillSave.plan(web("me@example.com", "new", "accounts.example.com"), listOf(saved))
        assertEquals(SavePlan.Update(saved), plan)
    }

    @Test
    fun `same site, username and password is already saved`() {
        val saved = login("a", "example.com", "me@example.com", "same")
        assertEquals(SavePlan.AlreadySaved(saved), AutofillSave.plan(web("me@example.com", "same"), listOf(saved)))
    }

    @Test
    fun `a different username on the same site is a new login, never an overwrite`() {
        val saved = login("a", "example.com", "work@example.com", "old")
        assertEquals(SavePlan.Create, AutofillSave.plan(web("home@example.com", "new"), listOf(saved)))
    }

    @Test
    fun `a lookalike domain never matches a saved login`() {
        val saved = login("a", "google.com", "me@gmail.com", "old")
        assertEquals(SavePlan.Create, AutofillSave.plan(web("me@gmail.com", "new", "evil-google.com"), listOf(saved)))
    }

    @Test
    fun `no username - updates only when one login is saved for the place`() {
        val one = login("a", "example.com", "me@example.com", "old")
        val two = login("b", "example.com", "other@example.com", "old2")

        assertEquals(SavePlan.Update(one), AutofillSave.plan(web("", "new"), listOf(one)))
        assertEquals(SavePlan.Create, AutofillSave.plan(web("", "new"), listOf(one, two)))
    }

    @Test
    fun `a login in the trash is never matched`() {
        val trashed = login("a", "example.com", "me@example.com", "old", deletedAt = "2026-12-01T00:00:00Z")
        assertEquals(SavePlan.Create, AutofillSave.plan(web("me@example.com", "new"), listOf(trashed)))
    }

    @Test
    fun `a website login and an app login are different places`() {
        val webItem = login("a", "example.com", "me", "old")
        val appItem = login("b", "androidapp://com.example.bank", "me", "old")

        assertEquals(SavePlan.Create, AutofillSave.plan(app("me", "new"), listOf(webItem)))
        assertEquals(SavePlan.Update(appItem), AutofillSave.plan(app("me", "new"), listOf(webItem, appItem)))
        assertEquals(SavePlan.Create, AutofillSave.plan(app("me", "new", "com.example.bank.fake"), listOf(appItem)))
    }

    @Test
    fun `an update keeps everything else and moves the old password into history`() {
        val older = PasswordHistoryEntry("older", "2026-01-01T00:00:00Z")
        val saved = login("a", "example.com", "me@example.com", "old", history = listOf(older), name = "Example")

        val data = AutofillSave.changedPassword(saved, web("me@example.com", "new"), now)

        assertEquals("new", data.login!!.password)
        assertEquals(listOf(PasswordHistoryEntry("old", now), older), data.login!!.passwordHistory)
        assertEquals(now, data.login!!.passwordUpdatedAt)
        // untouched
        assertEquals("Example", data.name)
        assertEquals("keep me", data.notes)
        assertEquals("me@example.com", data.login!!.username)
        assertEquals("JBSWY3DPEHPK3PXP", data.login!!.totp)
        assertEquals(saved.data.login!!.uris, data.login!!.uris)
    }

    @Test
    fun `password history never grows past ten`() {
        val history = (1..10).map { PasswordHistoryEntry("p$it", "t$it") }
        val saved = login("a", "example.com", "me", "old", history = history)

        val updated = AutofillSave.changedPassword(saved, web("me", "new"), now).login!!.passwordHistory!!

        assertEquals(10, updated.size)
        assertEquals("old", updated.first().password)
        assertEquals("p9", updated.last().password)
    }

    @Test
    fun `an update fills in a missing username but never replaces one`() {
        val blank = login("a", "example.com", "", "old")
        assertEquals("me", AutofillSave.changedPassword(blank, web("me", "new"), now).login!!.username)

        val named = login("b", "example.com", "Me@Example.com", "old")
        assertEquals("Me@Example.com", AutofillSave.changedPassword(named, web("me@example.com", "new"), now).login!!.username)
    }

    // ── the in-memory hand-off ──────────────────────────────────

    @Test
    fun `the waiting login is gone once cleared`() {
        PendingAutofillSave.put(web("me", "hunter2"))
        assertEquals("hunter2", PendingAutofillSave.peek()!!.password)
        PendingAutofillSave.clear()
        assertNull(PendingAutofillSave.peek())
    }
}
