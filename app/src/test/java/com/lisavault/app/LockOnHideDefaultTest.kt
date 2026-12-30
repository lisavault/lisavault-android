package com.lisavault.app

import com.lisavault.app.vault.Profile
import com.lisavault.app.vault.UserPrefs
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * "Lock when I switch away" is OFF for new users (decided 2026-11-13). MainActivity locks
 * on background only when `prefs.lockOnHide == true`, so these pin every way a new account's
 * profile can arrive: no prefs at all, prefs without the field, and the server's own default.
 */
class LockOnHideDefaultTest {
    private val json = Json { ignoreUnknownKeys = true }

    @Test fun `default prefs do not lock on switch-away`() {
        assertFalse(UserPrefs().lockOnHide)
    }

    @Test fun `new accounts lock after 30 minutes idle`() {
        assertEquals(30, UserPrefs().autoLockMinutes)
        assertEquals(30, json.decodeFromString<Profile>("""{"id":"u1"}""").prefs.autoLockMinutes)
    }

    @Test fun `a profile with no prefs does not lock on switch-away`() {
        assertFalse(json.decodeFromString<Profile>("""{"id":"u1","email":"new@example.com"}""").prefs.lockOnHide)
    }

    @Test fun `prefs without the field do not lock on switch-away`() {
        val p = json.decodeFromString<Profile>("""{"id":"u1","prefs":{"theme":"system","autoLockMinutes":15}}""")
        assertFalse(p.prefs.lockOnHide)
        assertEquals(15, p.prefs.autoLockMinutes)
    }

    @Test fun `the server default for a new account is respected`() {
        assertFalse(json.decodeFromString<Profile>("""{"prefs":{"lockOnHide":false}}""").prefs.lockOnHide)
    }
}
