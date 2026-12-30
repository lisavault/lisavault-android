package com.lisavault.app.ui

import android.content.Context
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvPrimaryButtonColors

/**
 * Offer fingerprint / face unlock once, right after the master password has opened the
 * vault on this phone (decided 2026-12-05).
 *
 * It used to live only in Settings, on the reasoning that it is a security decision to make
 * deliberately. In practice almost nobody found it, and a long master password typed on a
 * phone every time is the fastest way to make someone stop opening the app. So: ask once,
 * with the tradeoff in the same breath, and never nag — "Not now" is remembered and the
 * switch stays in Settings.
 *
 * Asked once per ACCOUNT on this device. Only a boolean is stored; no secret.
 */
object BiometricOffer {
    private const val PREFS = "lisavault.ui"
    private fun key(userId: String) = "biometric.offered.$userId"

    /** Pure, so the rule is testable: offer only when it can work, is off, and was never asked. */
    fun shouldOffer(available: Boolean, enabled: Boolean, alreadyAsked: Boolean, userId: String?): Boolean =
        available && !enabled && !alreadyAsked && !userId.isNullOrBlank()

    fun wasAsked(context: Context, userId: String?): Boolean =
        userId.isNullOrBlank() ||
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(key(userId), false)

    fun markAsked(context: Context, userId: String?) {
        if (userId.isNullOrBlank()) return
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(key(userId), true).apply()
    }
}

@Composable
fun BiometricOfferDialog(
    busy: Boolean,
    error: String?,
    onTurnOn: () -> Unit,
    onNotNow: () -> Unit,
) {
    AlertDialog(
        // Tapping outside is not an answer; only the two buttons are.
        onDismissRequest = {},
        title = { Text("Unlock with your fingerprint or face?") },
        text = {
            Column {
                Text(
                    "Next time you won't have to type your master password to open LisaVault on this phone.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    "Anyone whose fingerprint or face unlocks this phone could then open your vault. " +
                        "Your master password still works, and you still need it on a new device — keep it safe.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 10.dp),
                )
                error?.let {
                    Text(
                        it,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.padding(top = 10.dp),
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = onTurnOn, enabled = !busy, colors = lvPrimaryButtonColors(), shape = ControlShape) {
                Text(if (busy) "Waiting…" else "Turn on")
            }
        },
        dismissButton = { TextButton(onClick = onNotNow, enabled = !busy) { Text("Not now") } },
    )
}
