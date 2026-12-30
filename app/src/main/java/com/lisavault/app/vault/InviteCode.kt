package com.lisavault.app.vault

import android.content.Context
import com.android.installreferrer.api.InstallReferrerClient
import com.android.installreferrer.api.InstallReferrerStateListener
import java.net.URLDecoder

/**
 * The invite code a NEW user arrived with, so a friend who signs up in this app counts
 * for the person who invited them (rules: the server's referral.service.js).
 *
 * Two ways in, same destination:
 *  1. Google Play hands over `referrer=ref%3DCODE` from the store link the website
 *     builds (`androidStoreUrl` in the web's lib/referral.ts). Read once, on first open.
 *  2. The "Invite code" box on sign-up, for everyone the first way misses.
 *
 * The code is not a secret — it names who invited, nothing else. A wrong or made-up
 * code never fails a sign-up; the server simply does not count it.
 */
object InviteCode {
    // Crockford base32 without I, L, O, U — the alphabet the server issues. 8 characters.
    private val CODE = Regex("^[0-9A-HJKMNP-TV-Z]{8}$")

    fun clean(value: String?): String? =
        value?.trim()?.uppercase()?.takeIf { CODE.matches(it) }

    /** `ref=CODE` out of Play's referrer string (`utm_source=x&ref=CODE`, maybe still encoded). */
    fun fromInstallReferrer(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val decoded = runCatching { URLDecoder.decode(raw, "UTF-8") }.getOrDefault(raw)
        return decoded.split('&')
            .firstOrNull { it.startsWith("ref=") }
            ?.let { clean(it.removePrefix("ref=")) }
    }
}

/** Where the pending code waits between first open and sign-up. One phone, one code. */
class InviteCodeStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("lisavault.invite", Context.MODE_PRIVATE)

    fun pending(): String? = InviteCode.clean(prefs.getString(PENDING, null))

    fun save(code: String?) {
        InviteCode.clean(code)?.let { prefs.edit().putString(PENDING, it).apply() }
    }

    fun clear() = prefs.edit().remove(PENDING).apply()

    /**
     * Ask Play once per install. Everything here may fail (no Play services, sideloaded
     * build, emulator) and every failure means the same thing: no code, no error.
     */
    fun readFromPlayOnce(context: Context) {
        if (prefs.getBoolean(ASKED, false)) return
        runCatching {
            val client = InstallReferrerClient.newBuilder(context.applicationContext).build()
            client.startConnection(object : InstallReferrerStateListener {
                override fun onInstallReferrerSetupFinished(responseCode: Int) {
                    runCatching {
                        if (responseCode == InstallReferrerClient.InstallReferrerResponse.OK) {
                            save(InviteCode.fromInstallReferrer(client.installReferrer.installReferrer))
                        }
                        // Any definite answer ends it; only a dropped connection retries next start.
                        prefs.edit().putBoolean(ASKED, true).apply()
                        client.endConnection()
                    }
                }

                override fun onInstallReferrerServiceDisconnected() = Unit
            })
        }
    }

    private companion object {
        const val PENDING = "pending"
        const val ASKED = "asked-play"
    }
}
