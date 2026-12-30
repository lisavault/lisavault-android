package com.lisavault.app.ui.vault

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import kotlinx.coroutines.launch

/**
 * Read-only view of a vault item.
 *
 * Secrets stay masked until explicitly revealed, and revealing does not persist. Copying
 * is preferred to revealing wherever possible: the value never has to appear on screen,
 * which matters on a phone held in public.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemDetailScreen(
    cipher: DecryptedCipher,
    clipboardClearSeconds: Int,
    onEdit: () -> Unit,
    onBack: () -> Unit,
    /** Share this item as an encrypted link (a Send). Null hides the action. */
    onShare: (() -> Unit)? = null,
    /** Remove one passkey from this login (by credential id). Null hides the action. */
    onRemovePasskey: ((String) -> Unit)? = null,
) {
    var passkeyToRemove by remember { mutableStateOf<com.lisavault.app.vault.Fido2Credential?>(null) }
    passkeyToRemove?.let { passkey ->
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { passkeyToRemove = null },
            title = { Text("Remove this passkey?") },
            text = {
                Text(
                    "You will no longer be able to sign in to ${passkey.rpId} with it, on any of your devices. " +
                        "First make sure the website has another way to sign in, such as a password. " +
                        "The login itself stays in your vault.",
                )
            },
            confirmButton = {
                androidx.compose.material3.TextButton(onClick = {
                    passkeyToRemove = null
                    onRemovePasskey?.invoke(passkey.credentialId)
                }) { Text("Remove passkey", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                androidx.compose.material3.TextButton(onClick = { passkeyToRemove = null }) { Text("Keep") }
            },
        )
    }

    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }

    fun copy(label: String, value: String, sensitive: Boolean) {
        copyToClipboard(context, label, value, sensitive)
        scope.launch {
            snackbar.showMessage(
                if (sensitive && clipboardClearSeconds > 0) {
                    "$label copied — clears in ${clipboardClearSeconds}s"
                } else {
                    "$label copied"
                },
            )
        }
        if (sensitive && clipboardClearSeconds > 0) {
            scope.launch {
                kotlinx.coroutines.delay(clipboardClearSeconds * 1000L)
                clearClipboardIfUnchanged(context, value)
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(cipher.data.name.ifBlank { "Untitled" }) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    // Not for a trashed or unreadable item: there is nothing sound to copy.
                    if (onShare != null && cipher.deletedAt == null && cipher.decryptError == null) {
                        IconButton(onClick = onShare) {
                            Icon(Icons.Filled.Share, contentDescription = "Share as a link")
                        }
                    }
                    IconButton(onClick = onEdit) {
                        Icon(Icons.Filled.Edit, contentDescription = "Edit item")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
        ) {
            cipher.integrity?.let { issue ->
                // Item format v2: copied or rolled back. Shown, never hidden (ItemIntegrity).
                Spacer(Modifier.height(12.dp))
                Text(
                    com.lisavault.app.vault.ItemIntegrity.message(issue),
                    style = MaterialTheme.typography.bodyMedium,
                    color = com.lisavault.app.ui.theme.LvTheme.colors.warning,
                )
            }
            if (cipher.decryptError != null) {
                Spacer(Modifier.height(12.dp))
                Text(
                    "This item could not be decrypted. Nothing else in your vault is affected.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }

            when (cipher.type) {
                CipherType.LOGIN -> cipher.data.login?.let { login ->
                    SectionLabel("Login")
                    ValueRow("Username", login.username, onCopy = { copy("Username", login.username, false) })
                    SecretRow("Password", login.password, onCopy = { copy("Password", login.password, true) })
                    login.totp?.takeIf { it.isNotBlank() }?.let {
                        ValueRow("Authenticator key", "Stored", onCopy = null)
                    }
                    login.uris.filter { it.uri.isNotBlank() }.forEach {
                        ValueRow("Website", it.uri, onCopy = { copy("Website", it.uri, false) })
                    }
                    // A passkey is shown as a fact, never as a value: there is nothing to reveal or copy.
                    login.fido2Credentials.orEmpty().forEach { passkey ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Passkey", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(
                                    "Saved for ${passkey.rpId}" + passkeyDate(passkey.creationDate),
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                            }
                            if (onRemovePasskey != null && cipher.deletedAt == null) {
                                androidx.compose.material3.TextButton(onClick = { passkeyToRemove = passkey }) { Text("Remove") }
                            }
                        }
                    }
                }

                CipherType.CARD -> cipher.data.card?.let { card ->
                    SectionLabel("Card")
                    ValueRow("Cardholder", card.cardholderName, onCopy = null)
                    SecretRow("Number", card.number, mono = true, onCopy = { copy("Card number", card.number, true) })
                    ValueRow("Expires", "${card.expMonth}/${card.expYear}", onCopy = null)
                    SecretRow("Security code", card.code, mono = true, onCopy = { copy("Security code", card.code, true) })
                }

                CipherType.IDENTITY -> cipher.data.identity?.let { identity ->
                    SectionLabel("Identity")
                    ValueRow("Name", "${identity.firstName} ${identity.lastName}".trim(), onCopy = null)
                    ValueRow("Email", identity.email, onCopy = { copy("Email", identity.email, false) })
                    ValueRow("Phone", identity.phone, onCopy = { copy("Phone", identity.phone, false) })
                    SecretRow("PAN", identity.panNumber, mono = true, onCopy = { copy("PAN", identity.panNumber, true) })
                    SecretRow("Aadhaar", identity.aadhaarNumber, mono = true, onCopy = { copy("Aadhaar", identity.aadhaarNumber, true) })
                }
            }

            cipher.data.fields.filter { it.name.isNotBlank() }.forEach { field ->
                if (field.type == "hidden") {
                    SecretRow(field.name, field.value, onCopy = { copy(field.name, field.value, true) })
                } else {
                    ValueRow(field.name, field.value, onCopy = { copy(field.name, field.value, false) })
                }
            }

            if (cipher.data.notes.isNotBlank()) {
                SectionLabel("Notes")
                Text(cipher.data.notes, style = MaterialTheme.typography.bodyMedium)
            }

            // When it was saved and last changed. Quiet, at the bottom: useful when two
            // logins look alike, never in the way.
            val created = passkeyDate(cipher.createdAt).removePrefix(" · ")
            val changed = passkeyDate(cipher.revisionDate).removePrefix(" · ")
            if (created.isNotEmpty() || changed.isNotEmpty()) {
                Spacer(Modifier.height(24.dp))
                Text(
                    listOfNotNull(
                        created.takeIf { it.isNotEmpty() }?.let { "Created $it" },
                        changed.takeIf { it.isNotEmpty() && it != created }?.let { "Last changed $it" },
                    ).joinToString("  ·  "),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Spacer(Modifier.height(32.dp))
        }
    }
}

@Composable
private fun SectionLabel(text: String) {
    Spacer(Modifier.height(20.dp))
    Text(
        text.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    Spacer(Modifier.height(8.dp))
}

@Composable
private fun ValueRow(label: String, value: String, onCopy: (() -> Unit)?) {
    if (value.isBlank()) return
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, style = MaterialTheme.typography.bodyMedium)
        }
        if (onCopy != null) {
            IconButton(onClick = onCopy) {
                Icon(Icons.Filled.ContentCopy, contentDescription = "Copy $label")
            }
        }
    }
}

@Composable
private fun SecretRow(label: String, value: String, mono: Boolean = false, onCopy: () -> Unit) {
    if (value.isBlank()) return
    var revealed by remember { mutableStateOf(false) }

    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                if (revealed) value else "••••••••••••",
                style = MaterialTheme.typography.bodyMedium.copy(
                    fontFamily = if (mono || revealed) FontFamily.Monospace else FontFamily.Default,
                ),
            )
        }
        IconButton(onClick = { revealed = !revealed }) {
            Icon(
                if (revealed) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                contentDescription = if (revealed) "Hide $label" else "Show $label",
            )
        }
        IconButton(onClick = onCopy) {
            Icon(Icons.Filled.ContentCopy, contentDescription = "Copy $label")
        }
    }
}

private suspend fun SnackbarHostState.showMessage(text: String) {
    currentSnackbarData?.dismiss()
    showSnackbar(text)
}

/**
 * Copy, flagging sensitive values so the OS keeps them out of clipboard previews and
 * (on Android 13+) out of the clipboard history overlay.
 */
private fun copyToClipboard(context: Context, label: String, value: String, sensitive: Boolean) {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText(label, value)
    if (sensitive) {
        clip.description.extras = PersistableBundle().apply {
            // Recognised from API 33; harmless on older versions.
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
    }
    manager.setPrimaryClip(clip)
}

/**
 * Clear the clipboard only if it still holds what we put there — never wipe something
 * the user copied in the meantime.
 */
private fun clearClipboardIfUnchanged(context: Context, expected: String) {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val current = manager.primaryClip?.getItemAt(0)?.text?.toString()
    if (current == expected) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            manager.clearPrimaryClip()
        } else {
            manager.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}

/** " · 7 December 2026", or nothing when the date is missing or unreadable. */
private fun passkeyDate(iso: String): String = runCatching {
    " · " + java.time.Instant.parse(iso).atZone(java.time.ZoneId.systemDefault())
        .format(java.time.format.DateTimeFormatter.ofPattern("d MMMM yyyy", java.util.Locale.ENGLISH))
}.getOrDefault("")
