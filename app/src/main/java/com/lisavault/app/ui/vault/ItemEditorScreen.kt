package com.lisavault.app.ui.vault

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Autorenew
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.runtime.collectAsState
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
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
import com.lisavault.app.security.CardScan
import com.lisavault.app.security.OtpImport
import androidx.compose.material.icons.filled.PhotoCamera
import com.lisavault.app.ui.tools.QrScannerDialog
import androidx.compose.material.icons.filled.QrCodeScanner
import com.lisavault.app.security.Generator
import com.lisavault.app.ui.auth.ErrorNote
import com.lisavault.app.ui.auth.PrimaryButton
import com.lisavault.app.vault.CardData
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.IdentityData
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import com.lisavault.app.vault.PasswordHistoryEntry
import com.lisavault.app.vault.emptyCipherData
import kotlinx.coroutines.launch
import java.time.Instant

/**
 * Create and edit vault items.
 *
 * One form for all four types; the type-specific block swaps out. Everything is held in
 * local state and encrypted in one pass on save — no draft syncing, and no half-typed
 * password ever leaves the device.
 *
 * Password history is maintained here, exactly as on the web: when the password changes,
 * the old one is pushed onto the item's own encrypted history. The server cannot see
 * that a password changed, let alone what it was.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemEditorScreen(
    vault: VaultRepository,
    existing: DecryptedCipher?,
    initialType: Int = CipherType.LOGIN,
    onDone: () -> Unit,
    onCancel: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val generator = remember { Generator.fromResources(context) }

    val isNew = existing == null
    var type by remember { mutableStateOf(existing?.type ?: initialType) }
    var data by remember { mutableStateOf(existing?.data ?: emptyCipherData(initialType)) }
    var folderId by remember { mutableStateOf(existing?.folderId) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var scanningTotp by remember { mutableStateOf(false) }
    var scanningCard by remember { mutableStateOf(false) }

    if (scanningCard) {
        CardScannerDialog(
            onResult = { found ->
                // Only what was read is filled in; anything already typed stays where the scan found nothing.
                val card = data.card ?: CardData()
                val number = found.number ?: card.number
                val brand = CardScan.brand(number).ifBlank { card.brand }
                data = data.copy(
                    name = data.name.ifBlank {
                        if (found.number != null) "${brand.ifBlank { "Card" }} •••• ${number.takeLast(4)}" else ""
                    },
                    card = card.copy(
                        cardholderName = found.name ?: card.cardholderName,
                        brand = brand,
                        number = number,
                        expMonth = found.expMonth ?: card.expMonth,
                        expYear = found.expYear ?: card.expYear,
                        code = found.code ?: card.code,
                    ),
                )
                scanningCard = false
            },
            onDismiss = { scanningCard = false },
        )
    }

    if (scanningTotp) {
        QrScannerDialog(
            title = "Scan the QR code",
            hint = "Point at the QR code the website shows when you turn on two-step login.",
            onText = { text ->
                val entry = OtpImport.parse(text)?.entries?.firstOrNull()
                val login = data.login
                if (entry == null || login == null) {
                    "That QR code is not an authenticator code."
                } else {
                    data = data.copy(login = login.copy(totp = OtpImport.storageValue(entry)))
                    scanningTotp = false
                    null
                }
            },
            onDismiss = { scanningTotp = false },
        )
    }

    // Kept so we can tell on save whether the password actually changed.
    val originalPassword = remember { existing?.data?.login?.password.orEmpty() }

    fun save() {
        if (data.name.isBlank()) { error = "Give this item a name."; return }
        busy = true; error = null

        scope.launch {
            try {
                var payload = data

                payload.login?.let { login ->
                    val changed = login.password != originalPassword
                    var updated = login.copy(uris = login.uris.filter { it.uri.isNotBlank() })

                    if (changed && originalPassword.isNotBlank()) {
                        updated = updated.copy(
                            passwordHistory = listOf(
                                PasswordHistoryEntry(originalPassword, Instant.now().toString()),
                            ) + (login.passwordHistory ?: emptyList()).take(9),
                        )
                    }
                    if (changed) updated = updated.copy(passwordUpdatedAt = Instant.now().toString())
                    payload = payload.copy(login = updated)
                }

                payload = payload.copy(fields = payload.fields.filter { it.name.isNotBlank() })

                if (isNew) {
                    vault.createCipher(type, payload, folderId)
                } else {
                    vault.updateCipher(existing!!.id, payload, folderId)
                }
                onDone()
            } catch (e: Exception) {
                error = e.message ?: "Could not save."
                busy = false
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (isNew) "New item" else "Edit item") },
                navigationIcon = {
                    IconButton(onClick = onCancel) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Cancel")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
        ) {
            if (isNew) {
                Row(modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
                    listOf(
                        CipherType.LOGIN to "Login",
                        CipherType.CARD to "Card",
                        CipherType.IDENTITY to "Identity",
                        CipherType.NOTE to "Note",
                    ).forEach { (value, label) ->
                        FilterChip(
                            selected = type == value,
                            onClick = {
                                type = value
                                // Keep what's already typed; swap in the type's shape.
                                data = emptyCipherData(value).copy(name = data.name, notes = data.notes)
                            },
                            label = { Text(label) },
                            modifier = Modifier.padding(end = 6.dp),
                        )
                    }
                }
            }

            Field("Name", data.name) { data = data.copy(name = it) }

            when (type) {
                CipherType.LOGIN -> data.login?.let { login ->
                    Field("Username or email", login.username) {
                        data = data.copy(login = login.copy(username = it))
                    }
                    Row(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.weight(1f)) {
                            Field("Password", login.password, mono = true) {
                                data = data.copy(login = login.copy(password = it))
                            }
                        }
                        IconButton(
                            onClick = {
                                data = data.copy(login = login.copy(password = generator.password()))
                            },
                            modifier = Modifier.padding(top = 20.dp),
                        ) {
                            Icon(Icons.Filled.Autorenew, contentDescription = "Generate a password")
                        }
                    }
                    Field("Authenticator key (TOTP)", login.totp.orEmpty(), mono = true) {
                        data = data.copy(login = login.copy(totp = it))
                    }
                    // A website shows this key as a QR code — scan it instead of typing it.
                    TextButton(onClick = { scanningTotp = true }) {
                        Icon(Icons.Filled.QrCodeScanner, contentDescription = null)
                        Text("  Scan the QR code")
                    }
                    Field("Website", login.uris.firstOrNull()?.uri.orEmpty()) { value ->
                        data = data.copy(login = login.copy(uris = listOf(LoginUri(value))))
                    }
                }

                CipherType.CARD -> {
                    val card = data.card ?: CardData()
                    // Reads the card with the camera and fills the boxes below; check them before saving.
                    TextButton(onClick = { scanningCard = true }) {
                        Icon(Icons.Filled.PhotoCamera, contentDescription = null)
                        Text("  Scan the card")
                    }
                    Field("Cardholder name", card.cardholderName) { data = data.copy(card = card.copy(cardholderName = it)) }
                    Field("Number", card.number, mono = true) { data = data.copy(card = card.copy(number = it)) }
                    Row(modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.weight(1f)) { Field("Month", card.expMonth) { data = data.copy(card = card.copy(expMonth = it)) } }
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) { Field("Year", card.expYear) { data = data.copy(card = card.copy(expYear = it)) } }
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) { Field("CVV", card.code, mono = true) { data = data.copy(card = card.copy(code = it)) } }
                    }
                }

                CipherType.IDENTITY -> {
                    val identity = data.identity ?: IdentityData()
                    Field("First name", identity.firstName) { data = data.copy(identity = identity.copy(firstName = it)) }
                    Field("Last name", identity.lastName) { data = data.copy(identity = identity.copy(lastName = it)) }
                    Field("Email", identity.email) { data = data.copy(identity = identity.copy(email = it)) }
                    Field("Phone", identity.phone) { data = data.copy(identity = identity.copy(phone = it)) }
                    Field("PAN", identity.panNumber, mono = true) { data = data.copy(identity = identity.copy(panNumber = it)) }
                    Field("Aadhaar", identity.aadhaarNumber, mono = true) { data = data.copy(identity = identity.copy(aadhaarNumber = it)) }
                }
            }

            Field("Notes", data.notes, singleLine = false) { data = data.copy(notes = it) }

            // Folders are a filing convenience, not a security boundary — their names are
            // encrypted like everything else, so the server can't group a user's accounts.
            val folders by vault.folders.collectAsState()
            if (folders.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    "Folder",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                ) {
                    FilterChip(
                        selected = folderId == null,
                        onClick = { folderId = null },
                        label = { Text("None") },
                    )
                    folders.forEach { folder ->
                        FilterChip(
                            selected = folderId == folder.id,
                            onClick = { folderId = folder.id },
                            label = { Text(folder.name.ifBlank { "Untitled" }) },
                        )
                    }
                }
            }

            error?.let { Spacer(Modifier.height(12.dp)); ErrorNote(it) }

            Spacer(Modifier.height(20.dp))
            PrimaryButton(if (isNew) "Save item" else "Save changes", loading = busy, onClick = ::save)

            if (!isNew) {
                Spacer(Modifier.height(8.dp))
                TextButton(
                    onClick = {
                        scope.launch {
                            runCatching { vault.deleteCipher(existing!!.id) }
                            onDone()
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Filled.Delete, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Move to trash")
                }
            }

            Spacer(Modifier.height(40.dp))
        }
    }
}

@Composable
private fun Field(
    label: String,
    value: String,
    mono: Boolean = false,
    singleLine: Boolean = true,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = singleLine,
        minLines = if (singleLine) 1 else 3,
        textStyle = if (mono) {
            MaterialTheme.typography.bodyLarge.copy(
                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
            )
        } else {
            MaterialTheme.typography.bodyLarge
        },
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
    )
}
