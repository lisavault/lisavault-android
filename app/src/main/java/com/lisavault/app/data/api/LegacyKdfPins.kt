package com.lisavault.app.data.api

import android.content.Context

/**
 * Deletes the KDF pins an earlier build kept. Nothing writes them any more.
 *
 * When the KDF was per-account, pinning the proven answer was how a later downgrade was
 * caught. Since `AccountKdf.ACCOUNT_KDF` there is one configuration and `resolve()`
 * refuses anything else — strictly stronger, needing no per-account history, so the pin
 * could no longer fire.
 *
 * 🔴 Deleted rather than abandoned. The pins were keyed by email in plaintext and
 * deliberately survived sign-out, so left alone they would sit on the device as a list of
 * the addresses used on it, outliving the sign-out a user expects to clear their traces.
 * Dead state with a privacy cost is worse than no state.
 *
 * This app has not shipped to the store yet, so nothing in the wild carries these — the
 * purge is for developer installs and can be removed once Android has had a release.
 */
object LegacyKdfPins {
    fun purge(context: Context) {
        context.getSharedPreferences("lisavault.kdfpins", Context.MODE_PRIVATE)
            .edit().clear().apply()
    }
}
