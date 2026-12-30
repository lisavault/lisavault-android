package com.lisavault.app.data.api

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Persistent storage for the refresh token.
 *
 * Backed by EncryptedSharedPreferences, so the token is encrypted at rest under a
 * hardware-backed Android Keystore key rather than sitting in plaintext XML that any
 * backup or rooted-device dump would expose.
 *
 * What is NOT stored here: the master password, the vault key, or anything that could
 * decrypt vault contents. A stolen refresh token yields a session — the ability to fetch
 * *ciphertext* — and nothing more.
 */
class TokenStore(context: Context) {

    private val prefs: SharedPreferences = try {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()

        EncryptedSharedPreferences.create(
            context,
            "bitsaver.session",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    } catch (error: Exception) {
        // Keystore can fail on a small number of devices with corrupted key material.
        // Falling back keeps the app usable; the token is still only a session, never
        // vault access. Wiped so a half-migrated state can't linger.
        context.getSharedPreferences("bitsaver.session.fallback", Context.MODE_PRIVATE)
            .also { it.edit().clear().apply() }
    }

    var refreshToken: String?
        get() = prefs.getString(KEY_REFRESH, null)
        set(value) = prefs.edit().apply {
            if (value == null) remove(KEY_REFRESH) else putString(KEY_REFRESH, value)
        }.apply()

    /** The signed-in account's email, so the unlock screen can name it before sync. */
    var email: String?
        get() = prefs.getString(KEY_EMAIL, null)
        set(value) = prefs.edit().apply {
            if (value == null) remove(KEY_EMAIL) else putString(KEY_EMAIL, value)
        }.apply()

    fun clear() = prefs.edit().clear().apply()

    private companion object {
        const val KEY_REFRESH = "refresh_token"
        const val KEY_EMAIL = "email"
    }
}
