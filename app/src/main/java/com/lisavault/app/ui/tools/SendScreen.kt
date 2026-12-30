package com.lisavault.app.ui.tools

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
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
import androidx.compose.runtime.LaunchedEffect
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
import androidx.activity.compose.BackHandler
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.TextButton
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import com.lisavault.app.data.api.SendSummary
import com.lisavault.app.ui.theme.CardShape
import com.lisavault.app.ui.theme.LvTheme
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import com.lisavault.app.data.VaultRepository
import kotlinx.coroutines.launch
import java.time.Duration
import java.time.Instant
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvOutlineBorder
import com.lisavault.app.ui.theme.lvOutlineButtonColors
import com.lisavault.app.ui.theme.lvPrimaryButtonColors

/**
 * Send — share a password or note by link, encrypted on this phone. Mirror of the web's
 * SendPage. Opening a Send happens in any browser at lisavault.com/send/…; the key is in
 * the link's #fragment and never reaches our server. Free on every plan (nothing is sold
 * here, so no Play Billing question arises).
 *
 * The tab opens on the list of active Sends (what each one is, when it ends, how often it
 * was opened). The gold button at the bottom right opens the "New Send" form — the same
 * place as "new item" in the vault and "scan" on Codes.
 *
 * Sharing uses the system share sheet (ACTION_SEND): the link goes straight to the chosen
 * app on this device. Never a wa.me/?text= URL — that would put the key in a request to
 * WhatsApp's web server.
 */
internal const val SEND_DEFAULT_EXPIRY_HOURS = 168
private const val MAX_CHARS = 10_000
internal val SEND_EXPIRY = listOf(1 to "1 hour", 24 to "1 day", 168 to "7 days", 720 to "30 days")
internal val SEND_VIEWS = listOf<Pair<Int?, String>>(null to "No limit", 1 to "1 view", 2 to "2", 5 to "5", 10 to "10")

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SendScreen(
    vault: VaultRepository,
    onCopy: (String) -> Unit,
    /** Top-left slot — the account avatar when Send is a bottom-bar tab. */
    navigationIcon: @Composable () -> Unit = {},
    /** False during the first-run tour, whose card sits where the button is. */
    showCreateButton: Boolean = true,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    var composing by remember { mutableStateOf(false) }
    var created by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var rows by remember { mutableStateOf<List<VaultRepository.SendRow>?>(null) }
    var refresh by remember { mutableStateOf(0) }
    var deleting by remember { mutableStateOf<VaultRepository.SendRow?>(null) }

    LaunchedEffect(refresh) {
        runCatching { vault.listSends() }
            .onSuccess { rows = it; error = null }
            .onFailure { if (rows == null) rows = emptyList(); error = "Could not load your Sends. Check your connection and try again." }
    }

    fun share(link: String) {
        val intent = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, link)
        context.startActivity(Intent.createChooser(intent, "Share secure link"))
    }

    if (composing) {
        NewSendScreen(
            vault = vault,
            onCreated = { link -> created = link; composing = false; refresh++ },
            onBack = { composing = false },
        )
        return
    }

    deleting?.let { row ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete this Send?") },
            text = { Text("“${row.label}” stops working at once. Anyone who has the link will no longer be able to open it.") },
            confirmButton = {
                TextButton(onClick = {
                    deleting = null
                    scope.launch {
                        runCatching { vault.deleteSend(row.summary.id) }.onFailure { error = "Could not delete that Send." }
                        refresh++
                    }
                }) { Text("Delete", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Keep it") } },
        )
    }

    Scaffold(
        topBar = { TopAppBar(title = { Text("Send") }, navigationIcon = navigationIcon) },
        floatingActionButton = {
            if (showCreateButton) {
                FloatingActionButton(
                    onClick = { composing = true },
                    containerColor = LvTheme.colors.brandSolid,
                    contentColor = LvTheme.colors.brandFg,
                    shape = ControlShape,
                ) { Icon(Icons.Filled.Add, contentDescription = "New Send") }
            }
        },
    ) { padding ->
        Column(
            // Room at the end so the button never covers the last Send.
            Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp).padding(bottom = 80.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            created?.let { link ->
                Surface(shape = RoundedCornerShape(8.dp), color = MaterialTheme.colorScheme.primaryContainer) {
                    Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Link ready", style = MaterialTheme.typography.titleSmall)
                        Text(link, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, maxLines = 2)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(colors = lvOutlineButtonColors(), border = lvOutlineBorder(), shape = ControlShape, onClick = { onCopy(link) }) {
                                Icon(Icons.Filled.ContentCopy, null); Spacer(Modifier.padding(2.dp)); Text("Copy link")
                            }
                            Button(colors = lvPrimaryButtonColors(), shape = ControlShape, onClick = { share(link) }) {
                                Icon(Icons.Filled.Share, null); Spacer(Modifier.padding(2.dp)); Text("Share")
                            }
                        }
                        Text(
                            "Anyone with this link can open it until it expires. You can copy or share it again from the list below.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        TextButton(onClick = { created = null }) { Text("Done") }
                    }
                }
            }

            error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }

            when (val list = rows) {
                null -> CircularProgressIndicator(Modifier.align(Alignment.CenterHorizontally).padding(top = 40.dp))
                else -> if (list.isEmpty()) {
                    Column(
                        Modifier.fillMaxWidth().padding(top = 56.dp, start = 12.dp, end = 12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        Text("No active Sends", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Share a password or a note by a link that expires. It is encrypted on this phone, " +
                                "we cannot read it, and the person who opens it needs no account.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Text(
                            "Tap the + button to make one.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else {
                    Text(
                        if (list.size == 1) "1 active Send" else "${list.size} active Sends",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    list.forEach { row ->
                        val info = SendInfo.of(row.summary, Instant.now())
                        Surface(shape = CardShape, color = MaterialTheme.colorScheme.surfaceVariant) {
                            Column(Modifier.fillMaxWidth().padding(start = 14.dp, top = 12.dp, end = 4.dp, bottom = 4.dp)) {
                                Text(row.label, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Spacer(Modifier.height(4.dp))
                                info.lines.forEach {
                                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                    // A Send made before the vault existed has no link kept; the buttons would do nothing.
                                    val link = runCatching { vault.sendLink(row) }.getOrNull()
                                    if (link != null) {
                                        TextButton(onClick = { onCopy(link) }) {
                                            Icon(Icons.Filled.ContentCopy, null); Text("  Copy link")
                                        }
                                        TextButton(onClick = { share(link) }) {
                                            Icon(Icons.Filled.Share, null); Text("  Share")
                                        }
                                    }
                                    IconButton(onClick = { deleting = row }) {
                                        Icon(Icons.Filled.Delete, contentDescription = "Delete Send")
                                    }
                                }
                            }
                        }
                    }
                    Text(
                        "A Send deletes itself when it expires or runs out of views.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

/** The "New Send" form, opened from the button on the list. Back returns to the list. */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun NewSendScreen(vault: VaultRepository, onCreated: (String) -> Unit, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    var label by remember { mutableStateOf("") }
    var text by remember { mutableStateOf("") }
    var expiry by remember { mutableStateOf(SEND_DEFAULT_EXPIRY_HOURS) }
    var views by remember { mutableStateOf<Int?>(null) }
    var password by remember { mutableStateOf("") }
    var creating by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    BackHandler(enabled = !creating, onBack = onBack)

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("New Send") },
                navigationIcon = {
                    IconButton(onClick = onBack, enabled = !creating) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                "Share a password or note by link. It's encrypted on this phone — we can't read it, " +
                    "and the person you send it to doesn't need an account.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            OutlinedTextField(
                value = label, onValueChange = { label = it.take(80) },
                label = { Text("Label (only you see this)") }, singleLine = true,
                modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp),
            )
            OutlinedTextField(
                value = text, onValueChange = { text = it.take(MAX_CHARS) },
                label = { Text("Text to send") },
                supportingText = { Text("${text.length} / $MAX_CHARS characters") },
                modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp), shape = RoundedCornerShape(12.dp),
            )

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

            error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }

            Button(
                colors = lvPrimaryButtonColors(),
                shape = ControlShape,
                onClick = {
                    creating = true; error = null
                    scope.launch {
                        runCatching { vault.createSend(text, password.ifEmpty { null }, label, expiry, views) }
                            .onSuccess(onCreated)
                            .onFailure { error = it.message ?: "Could not create the Send."; creating = false }
                    }
                },
                enabled = text.isNotBlank() && !creating,
                modifier = Modifier.fillMaxWidth(),
            ) {
                if (creating) CircularProgressIndicator(Modifier.height(18.dp), strokeWidth = 2.dp) else Text("Create link")
            }
            Spacer(Modifier.height(40.dp))
        }
    }
}

/** What the list says about one Send. Pure, so the wording is tested (`SendInfoTest`). */
internal object SendInfo {
    data class Lines(val lines: List<String>)

    private val DAY = DateTimeFormatter.ofPattern("d MMM yyyy", Locale.ENGLISH)

    fun of(send: SendSummary, now: Instant, zone: ZoneId = ZoneId.systemDefault()): Lines {
        val made = runCatching { "Created ${Instant.parse(send.createdAt).atZone(zone).format(DAY)}" }.getOrNull()
        val ends = "Expires ${expiresIn(send.expiresAt, now)}"
        val opened = when (send.viewCount) {
            0 -> "Not opened yet"
            1 -> "Opened once"
            else -> "Opened ${send.viewCount} times"
        }
        val left = send.maxViews?.let { max ->
            val n = send.viewsLeft ?: (max - send.viewCount).coerceAtLeast(0)
            if (n == 1) "1 view left of $max" else "$n views left of $max"
        }
        return Lines(
            listOf(
                listOfNotNull(made, ends).joinToString(" · "),
                listOfNotNull(opened, left).joinToString(" · "),
                if (send.hasPassword) "Protected by a password" else "No password",
            ),
        )
    }

    fun expiresIn(iso: String, now: Instant): String = runCatching {
        val mins = Duration.between(now, Instant.parse(iso)).toMinutes()
        when {
            mins <= 0 -> "now"
            mins < 60 -> "in $mins min"
            mins < 48 * 60 -> "in ${mins / 60} h"
            else -> "in ${mins / (60 * 24)} days"
        }
    }.getOrDefault("soon")
}
