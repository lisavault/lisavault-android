package com.lisavault.app.ui.vault

import android.content.Intent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvOutlineBorder
import com.lisavault.app.ui.theme.lvOutlineButtonColors
import com.lisavault.app.ui.theme.lvPrimaryButtonColors
import com.lisavault.app.ui.tools.SEND_DEFAULT_EXPIRY_HOURS
import com.lisavault.app.ui.tools.SEND_EXPIRY
import com.lisavault.app.ui.tools.SEND_VIEWS
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.ItemShare
import kotlinx.coroutines.launch

/**
 * Share a vault item as a link — a Send made from the item, so nothing is typed twice.
 * Mirror of the web's ShareItemDialog; the fields, defaults and text are in [ItemShare].
 *
 * The link carries a COPY of the ticked fields as they are right now. Changing the item
 * later does not change the link, and deleting the link (Send tab) does not touch the
 * item. Same encryption and the same options as any other Send; shared through the system
 * share sheet only — never a wa.me URL, which would put the key in a web request.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ShareItemScreen(
    vault: VaultRepository,
    cipher: DecryptedCipher,
    onCopy: (String) -> Unit,
    onBack: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val fields = remember(cipher) { ItemShare.fields(cipher) }
    val name = cipher.data.name.ifBlank { "Untitled" }

    var chosen by remember { mutableStateOf(ItemShare.defaultChosen(fields)) }
    var expiry by remember { mutableStateOf(SEND_DEFAULT_EXPIRY_HOURS) }
    var views by remember { mutableStateOf<Int?>(null) }
    var password by remember { mutableStateOf("") }
    var creating by remember { mutableStateOf(false) }
    var link by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    val text = ItemShare.text(cipher.data.name, fields, chosen)
    val tooLong = text.length > ItemShare.MAX_CHARS

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Share as a link") },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                "Makes an encrypted link with a copy of what you tick from “$name”. We can't read it, " +
                    "and the other person doesn't need an account.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            link?.let { made ->
                Surface(shape = RoundedCornerShape(8.dp), color = MaterialTheme.colorScheme.primaryContainer) {
                    Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Link ready", style = MaterialTheme.typography.titleSmall)
                        Text(made, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, maxLines = 2)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(colors = lvOutlineButtonColors(), border = lvOutlineBorder(), shape = ControlShape, onClick = { onCopy(made) }) {
                                Icon(Icons.Filled.ContentCopy, null); Spacer(Modifier.padding(2.dp)); Text("Copy link")
                            }
                            Button(
                                colors = lvPrimaryButtonColors(), shape = ControlShape,
                                onClick = {
                                    val intent = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, made)
                                    context.startActivity(Intent.createChooser(intent, "Share secure link"))
                                },
                            ) { Icon(Icons.Filled.Share, null); Spacer(Modifier.padding(2.dp)); Text("Share") }
                        }
                        Text(
                            "It holds a copy made just now — later changes to this item won't reach it. " +
                                "Delete it any time from the Send tab.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                Button(colors = lvPrimaryButtonColors(), shape = ControlShape, onClick = onBack, modifier = Modifier.fillMaxWidth()) {
                    Text("Done")
                }
                return@Column
            }

            Text("What to include", style = MaterialTheme.typography.labelLarge)
            if (fields.isEmpty()) {
                Text("This item has nothing filled in to share.", style = MaterialTheme.typography.bodyMedium)
            }
            fields.forEach { f ->
                Row(
                    Modifier.fillMaxWidth()
                        .clickable(enabled = !creating) { chosen = if (f.id in chosen) chosen - f.id else chosen + f.id }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(checked = f.id in chosen, onCheckedChange = null)
                    Column(Modifier.padding(start = 12.dp)) {
                        Text(f.label, style = MaterialTheme.typography.bodyLarge)
                        Text(
                            when {
                                f.id == "totp" -> "Whoever has this key can make sign-in codes for as long as it stays the same."
                                f.secret -> "••••••••"
                                f.value.length > 60 -> f.value.take(60) + "…"
                                else -> f.value
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                        )
                    }
                }
            }
            if (tooLong) {
                Text(
                    "That is too much text for one link (${ItemShare.MAX_CHARS} characters at most). Untick something.",
                    color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall,
                )
            }

            Text("Expires after", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SEND_EXPIRY.forEach { (h, l) -> FilterChip(selected = expiry == h, onClick = { expiry = h }, label = { Text(l) }) }
            }
            Text("Can be opened", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SEND_VIEWS.forEach { (v, l) -> FilterChip(selected = views == v, onClick = { views = v }, label = { Text(l) }) }
            }

            OutlinedTextField(
                value = password, onValueChange = { password = it },
                label = { Text("Password (optional)") },
                supportingText = { Text("Share it separately — say, on a call — not in the same message.") },
                singleLine = true, visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp),
            )

            Button(
                colors = lvPrimaryButtonColors(), shape = ControlShape,
                enabled = chosen.isNotEmpty() && !tooLong && !creating,
                onClick = {
                    creating = true; error = null
                    scope.launch {
                        runCatching { vault.createSend(text, password.ifEmpty { null }, name, expiry, views) }
                            .onSuccess { link = it; password = "" }
                            .onFailure { error = it.message ?: "Could not create the link." }
                        creating = false
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (creating) CircularProgressIndicator(Modifier.height(18.dp), strokeWidth = 2.dp) else Text("Create link")
            }
            error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            Spacer(Modifier.height(24.dp))
        }
    }
}
