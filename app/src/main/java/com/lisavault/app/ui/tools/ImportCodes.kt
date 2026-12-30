package com.lisavault.app.ui.tools

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.security.OtpBatch
import com.lisavault.app.security.OtpEntry
import com.lisavault.app.security.OtpImport
import com.lisavault.app.security.OtpTarget
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvPrimaryButtonColors
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import kotlinx.coroutines.launch

/** "Enter a setup key": the key a website shows under its QR code, typed by hand. */
@Composable
private fun SetupKeyDialog(onEntry: (OtpEntry) -> Unit, onDismiss: () -> Unit) {
    var name by remember { mutableStateOf("") }
    var account by remember { mutableStateOf("") }
    var key by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Enter a setup key") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(name, { name = it }, label = { Text("Website or app") }, singleLine = true, shape = ControlShape, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(account, { account = it }, label = { Text("Account (email or username)") }, singleLine = true, shape = ControlShape, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    key, { key = it; error = null }, label = { Text("Your key") }, singleLine = true, shape = ControlShape,
                    textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    error ?: "The website shows this key next to its QR code, often under “Can't scan it?”.",
                    style = MaterialTheme.typography.bodySmall,
                    color = if (error != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {
            Button(
                colors = lvPrimaryButtonColors(), shape = ControlShape,
                onClick = {
                    val entry = OtpImport.fromSetupKey(name, account, key)
                    when {
                        name.isBlank() && account.isBlank() -> error = "Say which website or account this key is for."
                        entry == null -> error = "That does not look like a setup key. Check it against the website."
                        else -> onEntry(entry)
                    }
                },
            ) { Text("Continue") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/**
 * Add authenticator codes by scanning a QR code — a website's own, or Google
 * Authenticator's "Transfer accounts" export (many codes, sometimes over several QRs).
 *
 * Scan → review → add. Nothing is written until the review is confirmed, and the review
 * says where each code will go: onto the login it belongs to, or into a new one. Mirrors
 * the web's ImportCodesDialog; the rules are in `OtpImport`.
 */
@Composable
fun ImportCodesFlow(
    vault: VaultRepository,
    ciphers: List<DecryptedCipher>,
    onDone: (added: Int) -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var entries by remember { mutableStateOf<List<OtpEntry>>(emptyList()) }
    var skipped by remember { mutableStateOf(0) }
    var batch by remember { mutableStateOf<OtpBatch?>(null) }
    var unticked by remember { mutableStateOf<Set<Int>>(emptySet()) }
    var scanning by remember { mutableStateOf(true) }
    var saving by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    var typing by remember { mutableStateOf(false) }
    val context = LocalContext.current

    if (typing) {
        SetupKeyDialog(
            onEntry = { entry ->
                entries = entries + entry
                typing = false
                scanning = false
            },
            onDismiss = { typing = false },
        )
    }

    if (scanning) {
        if (typing) return // the key form is in front; keep the camera off behind it
        QrScannerDialog(
            title = "Scan a QR code",
            hint = "Point at the QR a website shows for two-step login, at Google Authenticator's " +
                "Transfer accounts screen, or at a passkey sign-in QR on another screen.",
            extraLabel = "Enter a setup key",
            onExtra = { typing = true },
            onText = { text ->
                val result = if (OtpImport.isPasskeyQr(text)) null else OtpImport.parse(text)
                when {
                    OtpImport.isPasskeyQr(text) -> {
                        // A passkey sign-in from another device. Android runs that link itself
                        // and then offers the passkeys saved in LisaVault.
                        val opened = runCatching {
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(text.trim())))
                        }.isSuccess
                        if (opened) { onDismiss(); null } else "This phone cannot use a passkey QR code."
                    }
                    result == null -> "That QR code is not an authenticator code."
                    result.entries.isEmpty() ->
                        "That code is the counter kind, which LisaVault does not generate."
                    else -> {
                        entries = entries + result.entries
                        skipped += result.skipped
                        batch = result.batch
                        scanning = false
                        null
                    }
                }
            },
            // Closing the camera with codes already found goes back to the review, not away.
            onDismiss = { if (entries.isEmpty()) onDismiss() else scanning = false },
        )
        return
    }

    val plan = OtpImport.plan(entries, ciphers)
    fun ticked(index: Int) = plan[index].target !is OtpTarget.Duplicate && index !in unticked
    val count = plan.indices.count(::ticked)

    AlertDialog(
        onDismissRequest = { if (!saving) onDismiss() },
        title = { Text(if (plan.size == 1) "1 code found" else "${plan.size} codes found") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                plan.forEachIndexed { index, row ->
                    val duplicate = row.target is OtpTarget.Duplicate
                    Row(
                        Modifier.fillMaxWidth()
                            .clickable(enabled = !duplicate && !saving) {
                                unticked = if (index in unticked) unticked - index else unticked + index
                            }
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = ticked(index), onCheckedChange = null, enabled = !duplicate)
                        Column(Modifier.padding(start = 12.dp)) {
                            Text(
                                OtpImport.itemName(row.entry) +
                                    if (row.entry.issuer.isNotEmpty() && row.entry.account.isNotEmpty()) " · ${row.entry.account}" else "",
                                style = MaterialTheme.typography.bodyLarge,
                            )
                            Text(
                                when (val t = row.target) {
                                    is OtpTarget.Existing -> "Goes onto your “${t.name}” login"
                                    is OtpTarget.Duplicate -> "Already in your vault (${t.name})"
                                    OtpTarget.New -> "Saved as a new login"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                batch?.let {
                    Text(
                        "That was QR code ${it.index} of ${it.size} in this export. Scan the others too.",
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(top = 10.dp),
                    )
                }
                if (skipped > 0) {
                    Text(
                        "$skipped counter-based ${if (skipped == 1) "code was" else "codes were"} left out — " +
                            "LisaVault makes time-based codes only.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 10.dp),
                    )
                }
                error?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 10.dp))
                }
            }
        },
        confirmButton = {
            Button(
                colors = lvPrimaryButtonColors(), shape = ControlShape,
                enabled = count > 0 && !saving,
                onClick = {
                    saving = true; error = null
                    scope.launch {
                        var added = 0
                        try {
                            plan.forEachIndexed { index, row ->
                                if (!ticked(index)) return@forEachIndexed
                                val target = row.target
                                val existing = (target as? OtpTarget.Existing)
                                    ?.let { t -> vault.ciphers.value.firstOrNull { it.id == t.cipherId } }
                                val login = existing?.data?.login
                                if (existing != null && login != null) {
                                    vault.updateCipher(
                                        existing.id,
                                        existing.data.copy(login = login.copy(totp = OtpImport.storageValue(row.entry))),
                                        existing.folderId,
                                    )
                                } else {
                                    vault.createCipher(CipherType.LOGIN, OtpImport.newItemData(row.entry))
                                }
                                added++
                            }
                            onDone(added)
                        } catch (e: Exception) {
                            error = "$added added, then it stopped: ${e.message ?: "please try the rest again."}"
                            // What was saved now shows as "already in your vault" on the next plan.
                        } finally {
                            saving = false
                        }
                    }
                },
            ) { Text(if (saving) "Adding…" else if (count == 1) "Add 1 code" else "Add $count codes") }
        },
        dismissButton = {
            Row {
                TextButton(onClick = { scanning = true }, enabled = !saving) { Text("Scan another") }
                TextButton(onClick = onDismiss, enabled = !saving) { Text("Cancel") }
            }
        },
    )
}
