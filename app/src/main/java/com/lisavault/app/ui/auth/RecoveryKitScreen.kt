package com.lisavault.app.ui.auth

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

import com.lisavault.app.R
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvOutlineBorder
import com.lisavault.app.ui.theme.lvOutlineButtonColors

/**
 * The Recovery Kit, shown exactly once.
 *
 * This screen is the entire safety net for a zero-knowledge product, so it is built to
 * be hard to skip and easy to act on. Sharing (to a password-protected note, a printer,
 * wherever the user keeps important things) and copying are one tap; the confirmation is
 * a separate deliberate step.
 *
 * If someone loses both this and their master password, the vault is unrecoverable — by
 * them and by us. The copy says that plainly rather than burying it.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RecoveryKitScreen(
    recoveryCode: String,
    email: String,
    saved: Boolean,
    onSavedChange: (Boolean) -> Unit,
    onContinue: () -> Unit,
) {
    val context = LocalContext.current

    AuthScaffold(
        title = "Save your Recovery Kit",
        subtitle = "One last step — and the most important one.",
    ) {
        Surface(
            shape = RoundedCornerShape(8.dp),
            color = MaterialTheme.colorScheme.primaryContainer,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(18.dp)) {
                Text(
                    "YOUR RECOVERY CODE",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                )
                Spacer(Modifier.height(10.dp))
                // Grouped exactly as the web prints it, in monospace, so it can be
                // transcribed onto paper without ambiguity.
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    recoveryCode.split("-").forEach { group ->
                        Text(
                            group,
                            style = MaterialTheme.typography.titleMedium.copy(
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                            ),
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(colors = lvOutlineButtonColors(), border = lvOutlineBorder(), shape = ControlShape, onClick = { shareKit(context, recoveryCode, email) }, modifier = Modifier.weight(1f)) {
                Text("Share / save")
            }
            OutlinedButton(colors = lvOutlineButtonColors(), border = lvOutlineBorder(), shape = ControlShape, onClick = { copyKit(context, recoveryCode) }, modifier = Modifier.weight(1f)) {
                Text("Copy")
            }
        }

        Spacer(Modifier.height(16.dp))

        Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                Text("This is the only copy.", style = MaterialTheme.typography.titleSmall)
                Spacer(Modifier.height(6.dp))
                Text(
                    "We never receive this code, so we can't send it to you later or " +
                        "recover it for you. Lose both this and your master password and " +
                        "your vault can't be opened — not by you, not by us. Keep it " +
                        "somewhere physical, and not inside the vault it protects.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Spacer(Modifier.height(16.dp))

        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = saved, onCheckedChange = onSavedChange)
            Text(
                "I've saved my Recovery Kit somewhere safe",
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(start = 4.dp),
            )
        }

        Spacer(Modifier.height(16.dp))
        PrimaryButton("Open my vault", enabled = saved, onClick = onContinue)
    }
}

/**
 * The saved/printed kit. The brand name comes from `R.string.app_name` — the one place
 * it is defined on Android, mirroring the web's `VITE_BRAND_NAME` — because this file is
 * the longest-lived thing the product produces: users print it and keep it for years,
 * and a stale name on it is a document nobody can match to the app they installed.
 */
private fun kitText(brand: String, recoveryCode: String, email: String): String = buildString {
    appendLine("${brand.uppercase()} RECOVERY KIT")
    appendLine("=".repeat(46))
    appendLine()
    appendLine("Account:  $email")
    appendLine()
    appendLine("RECOVERY CODE")
    appendLine(recoveryCode)
    appendLine()
    appendLine("-".repeat(46))
    appendLine("This code can unlock your vault if you forget your master")
    appendLine("password. It is the only way back in.")
    appendLine()
    appendLine("$brand never receives this code and cannot recover it for")
    appendLine("you. If you lose both this code and your master password,")
    appendLine("your vault cannot be opened by anyone, including us.")
    appendLine()
    appendLine("  - Print it and store it somewhere physically secure.")
    appendLine("  - Do not save it in the vault it protects.")
    appendLine("  - Anyone who has this code can open your vault.")
}

private fun shareKit(context: Context, recoveryCode: String, email: String) {
    val brand = context.getString(R.string.app_name)
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, "$brand Recovery Kit")
        putExtra(Intent.EXTRA_TEXT, kitText(brand, recoveryCode, email))
    }
    context.startActivity(Intent.createChooser(intent, "Save your Recovery Kit"))
}

private fun copyKit(context: Context, recoveryCode: String) {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    manager.setPrimaryClip(
        ClipData.newPlainText("${context.getString(R.string.app_name)} Recovery Kit", recoveryCode),
    )
}
