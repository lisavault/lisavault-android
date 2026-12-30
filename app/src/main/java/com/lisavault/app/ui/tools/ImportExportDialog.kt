package com.lisavault.app.ui.tools

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.vault.VaultExporter
import com.lisavault.app.vault.VaultImporter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant

/**
 * Import and export, on the phone.
 *
 * Free on every plan and never gated — a manager you cannot move into or out of is
 * holding data hostage, and the product says so publicly.
 *
 * Files go through the Storage Access Framework, so the app needs no storage permission
 * and never sees a path it was not handed. Reading and writing happen off the main
 * thread; a vault of several hundred items is not a small string.
 *
 * 🔴 **The plaintext formats are the dangerous part.** A CSV or plain JSON export is
 * every password in the clear, sitting in Downloads where any app with storage access can
 * read it. That is genuinely useful — it is what a competitor can import — so it is
 * offered, but it requires a deliberate second confirmation, and the warning says exactly
 * what the file will contain. Do not smooth that step away.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ImportExportDialog(vault: VaultRepository, onDismiss: () -> Unit, startWithImport: Boolean = false) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    // Get started opens straight on Import — no "import or export?" question first.
    var mode by remember { mutableStateOf<Mode?>(if (startWithImport) Mode.IMPORT else null) }

    when (mode) {
        null -> ChooserDialog(
            onExport = { mode = Mode.EXPORT },
            onImport = { mode = Mode.IMPORT },
            onDismiss = onDismiss,
        )
        Mode.EXPORT -> ExportDialog(vault, scope, context, onDone = onDismiss)
        Mode.IMPORT -> ImportDialog(vault, scope, context, onDone = onDismiss)
    }
}

private enum class Mode { EXPORT, IMPORT }

@Composable
private fun ChooserDialog(onExport: () -> Unit, onImport: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Import & export") },
        text = {
            Text(
                "Move your vault in from another password manager, or take a copy out. " +
                    "Both are free on every plan, and neither ever sends your items to us — " +
                    "the file is built and read on this device.",
                style = MaterialTheme.typography.bodyMedium,
            )
        },
        confirmButton = { TextButton(onClick = onExport) { Text("Export") } },
        dismissButton = { TextButton(onClick = onImport) { Text("Import") } },
    )
}

// ── export ──────────────────────────────────────────────────────

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ExportDialog(
    vault: VaultRepository,
    scope: kotlinx.coroutines.CoroutineScope,
    context: android.content.Context,
    onDone: () -> Unit,
) {
    var format by remember { mutableStateOf(VaultExporter.Format.JSON_ENCRYPTED) }
    var password by remember { mutableStateOf("") }
    var confirmPlain by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<String?>(null) }

    // SAF: the user picks where it goes. No storage permission, no path we invented.
    val saver = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(VaultExporter.mimeType(format)),
    ) { uri: Uri? ->
        val contents = pending
        pending = null
        if (uri == null || contents == null) { busy = false; return@rememberLauncherForActivityResult }
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use {
                        it.write(contents.toByteArray())
                    } ?: error("Could not write to that location.")
                }
                onDone()
            } catch (e: Exception) {
                error = e.message ?: "Could not save the file."
            } finally {
                busy = false
            }
        }
    }

    val encrypted = format == VaultExporter.Format.JSON_ENCRYPTED
    val plainAcknowledged = encrypted || confirmPlain

    fun start() {
        error = null
        if (encrypted && password.length < 8) {
            error = "Use at least 8 characters. This password is the only thing protecting the file."
            return
        }
        busy = true
        scope.launch {
            try {
                val ciphers = vault.ciphers.value
                val folders = vault.folders.value
                val profile = vault.profile.value
                val now = Instant.now().toString()

                val contents = withContext(Dispatchers.Default) {
                    when (format) {
                        VaultExporter.Format.JSON_ENCRYPTED -> VaultExporter.exportEncrypted(
                            brand = "LisaVault",
                            ciphers = ciphers,
                            folders = folders,
                            archivePassword = password,
                            // The account's own KDF settings, so a low-memory device that
                            // fell back to PBKDF2 can still open its own archive.
                            kdf = com.lisavault.app.crypto.AccountKdf.resolve(profile?.kdf),
                            now = now,
                        )
                        VaultExporter.Format.JSON -> VaultExporter.exportJson("LisaVault", ciphers, folders, now)
                        VaultExporter.Format.CSV -> VaultExporter.exportCsv(ciphers, folders)
                    }
                }
                pending = contents
                saver.launch(VaultExporter.filename(format, "lisavault", now))
            } catch (e: Exception) {
                error = e.message ?: "Could not build the export."
                busy = false
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) onDone() },
        title = { Text("Export your vault") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()).heightIn(max = 420.dp)) {
                Text("Format", style = MaterialTheme.typography.labelLarge)
                Spacer(Modifier.height(6.dp))
                FormatChips(format) { format = it; confirmPlain = false; error = null }

                Spacer(Modifier.height(12.dp))
                Text(
                    when (format) {
                        VaultExporter.Format.JSON_ENCRYPTED ->
                            "Password-protected. Safe to keep in cloud storage or email to " +
                                "yourself, and it opens on the web app too."
                        VaultExporter.Format.JSON ->
                            "Every password in plain text. Other managers can read it — so can " +
                                "anything else on your device."
                        VaultExporter.Format.CSV ->
                            "Every password in plain text, as a spreadsheet. Other managers can " +
                                "read it — so can anything else on your device."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (encrypted) {
                    Spacer(Modifier.height(12.dp))
                    androidx.compose.material3.OutlinedTextField(
                        value = password,
                        onValueChange = { password = it; error = null },
                        label = { Text("Password for this file") },
                        singleLine = true,
                        visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        // Deliberately separate from the master password: an archive gets
                        // shared and kept for years, and one should not unlock the other.
                        "Choose something other than your master password. We cannot recover " +
                            "this — if you lose it, the file is unreadable.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Spacer(Modifier.height(12.dp))
                    androidx.compose.foundation.layout.Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                        androidx.compose.material3.Checkbox(
                            checked = confirmPlain,
                            onCheckedChange = { confirmPlain = it },
                        )
                        Text(
                            "I understand this file contains my passwords in readable form.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }

                error?.let {
                    Spacer(Modifier.height(10.dp))
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = ::start, enabled = !busy && plainAcknowledged) {
                Text(if (busy) "Preparing…" else "Choose where to save")
            }
        },
        dismissButton = { TextButton(onClick = onDone, enabled = !busy) { Text("Cancel") } },
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FormatChips(selected: VaultExporter.Format, onSelect: (VaultExporter.Format) -> Unit) {
    androidx.compose.foundation.layout.FlowRow(
        horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(8.dp),
    ) {
        listOf(
            VaultExporter.Format.JSON_ENCRYPTED to "Encrypted",
            VaultExporter.Format.JSON to "JSON",
            VaultExporter.Format.CSV to "CSV",
        ).forEach { (value, label) ->
            FilterChip(selected = selected == value, onClick = { onSelect(value) }, label = { Text(label) })
        }
    }
}

// ── import ──────────────────────────────────────────────────────

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ImportDialog(
    vault: VaultRepository,
    scope: kotlinx.coroutines.CoroutineScope,
    context: android.content.Context,
    onDone: () -> Unit,
) {
    var format by remember { mutableStateOf(VaultImporter.Format.CHROME) }
    var notice by remember { mutableStateOf<String?>(null) }
    var contents by remember { mutableStateOf<String?>(null) }
    var password by remember { mutableStateOf("") }
    var needsPassword by remember { mutableStateOf(false) }
    var parsed by remember { mutableStateOf<VaultImporter.Parsed?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf<String?>(null) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            try {
                val text = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                        ?: error("Could not read that file.")
                }
                contents = text
                notice = null
                // Picked the wrong app in the list? Recognise the file and use the right reader
                // (same rule as the web importer) instead of answering "nothing to import".
                val detected = VaultImporter.detectFormat(text)
                val tryFirst = runCatching { VaultImporter.parse(format, text) }
                val firstOk = tryFirst.getOrNull()?.items?.isNotEmpty() == true
                if (!firstOk && detected != null && detected != format) {
                    format = detected
                    notice = "This looks like a " + (VaultImporter.SOURCES.firstOrNull { it.first == detected }?.second ?: "different") +
                        " export — switched to the matching importer."
                }
                needsPassword = format == VaultImporter.Format.LISAVAULT && VaultImporter.needsPassword(text)
                error = null
                if (!needsPassword) {
                    parsed = withContext(Dispatchers.Default) { VaultImporter.parse(format, text) }
                    if (parsed?.items.isNullOrEmpty()) error = "No items were found in that file."
                }
            } catch (e: Exception) {
                error = e.message ?: "Could not read that file."
            }
        }
    }

    fun unlockAndParse() {
        val text = contents ?: return
        scope.launch {
            try {
                parsed = withContext(Dispatchers.Default) { VaultImporter.parse(format, text, password) }
                error = null
            } catch (e: Exception) {
                error = e.message ?: "Could not read that file."
            }
        }
    }

    fun write() {
        val result = parsed ?: return
        busy = true
        scope.launch {
            try {
                val written = vault.importItems(result) { done, total -> progress = "Saving $done of $total…" }
                progress = null
                // Report what actually happened. Claiming success for items that failed
                // would leave somebody believing a password is in their vault when it is not.
                if (written < result.items.size) {
                    error = "Imported $written of ${result.items.size} items. Try again for the rest."
                    busy = false
                } else {
                    // Ticks "Import your passwords" in Get started.
                    com.lisavault.app.ui.vault.Onboarding.set(context, vault.profile.value?.id, com.lisavault.app.ui.vault.Onboarding.IMPORTED)
                    onDone()
                }
            } catch (e: Exception) {
                progress = null
                error = e.message ?: "Could not save the imported items."
                busy = false
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) onDone() },
        title = { Text("Import into your vault") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()).heightIn(max = 420.dp)) {
                Text("Where from", style = MaterialTheme.typography.labelLarge)
                Spacer(Modifier.height(6.dp))
                androidx.compose.foundation.layout.FlowRow(
                    horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(8.dp),
                ) {
                    VaultImporter.SOURCES.forEach { (value, label, _) ->
                        FilterChip(
                            selected = format == value,
                            onClick = { format = value; contents = null; parsed = null; error = null; notice = null },
                            label = { Text(label) },
                        )
                    }
                }

                Spacer(Modifier.height(12.dp))
                Text(
                    "Where to find it: " + (VaultImporter.SOURCES.firstOrNull { it.first == format }?.third ?: ""),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                notice?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                }

                if (needsPassword && parsed == null) {
                    Spacer(Modifier.height(12.dp))
                    androidx.compose.material3.OutlinedTextField(
                        value = password,
                        onValueChange = { password = it; error = null },
                        label = { Text("Password for this file") },
                        singleLine = true,
                        visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(6.dp))
                    TextButton(onClick = ::unlockAndParse, enabled = password.isNotEmpty()) { Text("Unlock file") }
                }

                parsed?.let { result ->
                    Spacer(Modifier.height(12.dp))
                    Text(
                        "${result.items.size} item(s) ready to import" +
                            if (result.folders.isNotEmpty()) ", in ${result.folders.size} folder(s)." else ".",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    // Skipped rows are surfaced, never swallowed — see VaultImporter.
                    result.warnings.forEach { warning ->
                        Spacer(Modifier.height(4.dp))
                        Text(warning, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Items are added to your vault. Nothing already there is changed or removed.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                progress?.let {
                    Spacer(Modifier.height(10.dp))
                    Text(it, style = MaterialTheme.typography.bodySmall)
                }
                error?.let {
                    Spacer(Modifier.height(10.dp))
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = {
            if (parsed == null) {
                TextButton(onClick = { picker.launch("*/*") }, enabled = !busy) { Text("Choose file") }
            } else {
                TextButton(onClick = ::write, enabled = !busy) {
                    Text(if (busy) "Importing…" else "Import ${parsed!!.items.size} item(s)")
                }
            }
        },
        dismissButton = { TextButton(onClick = onDone, enabled = !busy) { Text("Cancel") } },
    )
}
