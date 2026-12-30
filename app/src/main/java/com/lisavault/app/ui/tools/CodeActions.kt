package com.lisavault.app.ui.tools

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.lisavault.app.crypto.BiometricVaultKey
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.security.OtpImport
import com.lisavault.app.security.QrEncode
import com.lisavault.app.ui.auth.MasterPasswordField
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvPrimaryButtonColors
import com.lisavault.app.vault.DecryptedCipher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * What can be done with a stored authenticator code, from the Codes tab (2026-12-05):
 * take it off the login, or show it as a QR code so another app or phone can scan it.
 *
 * Moving between the owner's own devices needs neither — a code is part of a login in the
 * vault, so it is wherever they sign in. These are for leaving a code behind, or carrying
 * one to a different authenticator app.
 */

/** Removing a code never deletes the login, and says what it can cost. */
@Composable
fun RemoveCodeDialog(vault: VaultRepository, cipher: DecryptedCipher, onDone: (removed: Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val name = cipher.data.name.ifBlank { "this login" }

    AlertDialog(
        onDismissRequest = { if (!busy) onDone(false) },
        title = { Text("Remove the code for $name?") },
        text = {
            Column {
                Text(
                    "LisaVault will stop making codes for this login. The login and its password stay in your vault.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    "If two-step login is still switched on at that website, switch it off there first, or make " +
                        "sure another app has this code. Otherwise you may not be able to sign in to it.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
                error?.let {
                    Spacer(Modifier.height(10.dp))
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy,
                onClick = {
                    val login = cipher.data.login ?: return@TextButton onDone(false)
                    busy = true; error = null
                    scope.launch {
                        try {
                            vault.updateCipher(cipher.id, cipher.data.copy(login = login.copy(totp = null)), cipher.folderId)
                            onDone(true)
                        } catch (e: Exception) {
                            error = "It was not removed: ${e.message ?: "please try again."}"
                            busy = false
                        }
                    }
                },
            ) { Text(if (busy) "Removing…" else "Remove code", color = MaterialTheme.colorScheme.error) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = { onDone(false) }) { Text("Cancel") } },
    )
}

/**
 * Show a code's key as a QR code — after the master password or a fingerprint.
 *
 * 🔴 The check is not optional. Whoever scans this QR can make the login's codes for ever,
 * and an unlocked phone handed to someone for a minute must not be enough to take it.
 * The window is FLAG_SECURE (inherited), so it cannot be screenshotted either.
 */
@Composable
fun ShowCodeQrDialog(
    vault: VaultRepository,
    biometrics: BiometricVaultKey,
    activity: FragmentActivity?,
    cipher: DecryptedCipher,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var confirmed by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val name = cipher.data.name.ifBlank { "this login" }
    val canUseBiometrics = remember { activity != null && biometrics.isEnabled() }

    val link = remember(cipher.id) {
        OtpImport.exportLink(cipher.data.login?.totp.orEmpty(), cipher.data.name, cipher.data.login?.username.orEmpty())
    }

    if (!confirmed) {
        fun checkPassword() {
            if (password.isEmpty() || busy) return
            busy = true; error = null
            scope.launch {
                val ok = withContext(Dispatchers.Default) { runCatching { vault.verifyMasterPassword(password) }.getOrDefault(false) }
                busy = false
                if (ok) { password = ""; confirmed = true } else error = "That is not your master password."
            }
        }
        AlertDialog(
            onDismissRequest = { if (!busy) onDismiss() },
            title = { Text("Confirm it’s you") },
            text = {
                Column {
                    Text(
                        "The QR code lets another app or phone make the codes for $name. Enter your master password to show it.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(Modifier.height(14.dp))
                    MasterPasswordField(value = password, onValueChange = { password = it }, enabled = !busy, onSubmit = ::checkPassword)
                    error?.let {
                        Spacer(Modifier.height(8.dp))
                        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                    if (canUseBiometrics && activity != null) {
                        // Fired from a tap, so the activity is RESUMED (see BiometricVaultKey.prompt).
                        TextButton(
                            enabled = !busy,
                            onClick = {
                                error = null
                                scope.launch {
                                    val outcome = runCatching { biometrics.unlock(activity) }.getOrNull()
                                    if (outcome is BiometricVaultKey.UnlockOutcome.Success) {
                                        outcome.key.fill(0)
                                        confirmed = true
                                    }
                                }
                            },
                        ) { Text("Use fingerprint or face instead") }
                    }
                }
            },
            confirmButton = {
                Button(
                    colors = lvPrimaryButtonColors(), shape = ControlShape,
                    enabled = password.isNotEmpty() && !busy,
                    onClick = ::checkPassword,
                ) { Text(if (busy) "Checking…" else "Show QR code") }
            },
            dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text("Cancel") } },
        )
        return
    }

    val matrix = remember(link) { link?.let { runCatching { QrEncode.matrix(it) }.getOrNull() } }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(name) },
        text = {
            Column {
                if (matrix == null) {
                    Text("This code could not be turned into a QR code.", style = MaterialTheme.typography.bodyMedium)
                } else {
                    // Always dark on white, whatever the theme: that is what scanners expect.
                    Canvas(Modifier.fillMaxWidth().aspectRatio(1f).background(Color.White)) {
                        val cell = size.width / matrix.size
                        for (y in matrix.indices) for (x in matrix[y].indices) {
                            if (matrix[y][x]) drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    Text(
                        "Scan this with the other authenticator app or phone. The code stays in LisaVault too.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "Anyone who scans it can make this login’s codes from then on. Show it only to your own device.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Done") } },
    )
}
