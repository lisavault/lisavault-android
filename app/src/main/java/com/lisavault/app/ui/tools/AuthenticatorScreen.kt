package com.lisavault.app.ui.tools

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.material3.FloatingActionButton
import com.lisavault.app.ui.theme.LvTheme
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.text.style.TextAlign
import com.lisavault.app.data.VaultRepository
import androidx.compose.foundation.clickable
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.fragment.app.FragmentActivity
import com.lisavault.app.crypto.BiometricVaultKey
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvPrimaryButtonColors
import kotlinx.coroutines.launch
import com.lisavault.app.security.Totp
import com.lisavault.app.security.TotpConfig
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import kotlinx.coroutines.delay

/**
 * The built-in authenticator — live TOTP codes for every login that has one stored.
 *
 * Free here, as on the web. Bitwarden charges for it, and for most people it is a better
 * deal than a standalone authenticator app: the seeds sit inside a vault that is already
 * encrypted, already backed up, and already recoverable if the phone goes in a river.
 *
 * The honest counterpoint is on screen rather than hidden: password and second factor in
 * one place means one compromise instead of two.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AuthenticatorScreen(
    vault: VaultRepository,
    ciphers: List<DecryptedCipher>,
    onCopy: (String) -> Unit,
    navigationIcon: @Composable () -> Unit = {},
    biometrics: BiometricVaultKey? = null,
    activity: FragmentActivity? = null,
    onOpenItem: (DecryptedCipher) -> Unit = {},
    showScanButton: Boolean = true,
) {
    var importing by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf<DecryptedCipher?>(null) }
    var showingQr by remember { mutableStateOf<DecryptedCipher?>(null) }
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    if (importing) {
        ImportCodesFlow(
            vault = vault,
            ciphers = ciphers,
            onDone = { added ->
                importing = false
                scope.launch { snackbar.showSnackbar(if (added == 1) "Code added" else "$added codes added") }
            },
            onDismiss = { importing = false },
        )
    }

    removing?.let { target ->
        RemoveCodeDialog(vault, target) { removed ->
            removing = null
            if (removed) scope.launch { snackbar.showSnackbar("Code removed") }
        }
    }
    showingQr?.let { target ->
        if (biometrics != null) {
            ShowCodeQrDialog(vault, biometrics, activity, target, onDismiss = { showingQr = null })
        }
    }

    val entries = remember(ciphers) {
        ciphers.filter {
            it.deletedAt == null &&
                it.type == CipherType.LOGIN &&
                !it.data.login?.totp.isNullOrBlank() &&
                Totp.parse(it.data.login!!.totp!!) != null
        }.sortedBy { it.data.name.lowercase() }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Authenticator") },
                navigationIcon = navigationIcon,
            )
        },
        // Same place and look as the vault's "new item" button. Hidden during the tour,
        // whose card sits there.
        floatingActionButton = {
            if (showScanButton) {
                FloatingActionButton(
                    onClick = { importing = true },
                    containerColor = LvTheme.colors.brandSolid,
                    contentColor = LvTheme.colors.brandFg,
                    shape = ControlShape,
                ) {
                    Icon(Icons.Filled.QrCodeScanner, contentDescription = "Scan a QR code")
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        if (entries.isEmpty()) {
            Box(Modifier.padding(padding).fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        "No authenticator codes yet.\nScan the QR code a website shows for two-step login, " +
                            "or bring your codes over from another authenticator app.\nTap the scan button to begin.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        } else {
            // Room at the end so the scan button never covers the last code.
            LazyColumn(modifier = Modifier.padding(padding).fillMaxSize(), contentPadding = PaddingValues(bottom = 88.dp)) {
                items(entries, key = { it.id }) { cipher ->
                    TotpRow(
                        cipher = cipher,
                        onCopy = { code ->
                            onCopy(code)
                            scope.launch { snackbar.showSnackbar("Code copied") }
                        },
                        onOpen = { onOpenItem(cipher) },
                        onShowQr = if (biometrics != null) ({ showingQr = cipher }) else null,
                        onRemove = { removing = cipher },
                    )
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                }
                item {
                    Text(
                        "Tap a code to copy it. Your codes are saved with your logins, so they are on every " +
                            "device where you sign in to LisaVault — there is nothing to transfer.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp),
                    )
                    Text(
                        "Worth knowing: storing a login's password and its two-factor key " +
                            "together means one compromise gets both. For most people that " +
                            "still beats losing access when a phone dies — but it's why " +
                            "two-factor on your LisaVault account itself belongs in a " +
                            "different app.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun TotpRow(
    cipher: DecryptedCipher,
    onCopy: (String) -> Unit,
    onOpen: () -> Unit,
    onShowQr: (() -> Unit)?,
    onRemove: () -> Unit,
) {
    // Keyed on the stored value too: a re-scanned key must not keep showing the old code.
    val config = remember(cipher.id, cipher.data.login?.totp) { Totp.parse(cipher.data.login!!.totp!!) } ?: return
    var menu by remember { mutableStateOf(false) }
    var code by remember { mutableStateOf(Totp.generate(config)) }

    // Recomputed from the wall clock each second rather than by stepping a counter, so
    // it stays correct across a sleeping device or a throttled background tab.
    LaunchedEffect(cipher.id) {
        while (true) {
            code = Totp.generate(config)
            delay(1000)
        }
    }

    val urgent = code.secondsRemaining <= 5

    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClickLabel = "Copy code") { onCopy(code.code) }
            .padding(start = 16.dp, top = 12.dp, bottom = 12.dp, end = 4.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(cipher.data.name.ifBlank { "Untitled" }, style = MaterialTheme.typography.bodyLarge)
            Text(
                cipher.data.login?.username.orEmpty(),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        Text(
            Totp.format(code.code),
            style = MaterialTheme.typography.titleLarge.copy(
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
            ),
            color = if (urgent) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.padding(end = 10.dp),
        )

        // The countdown is not decoration: a six-digit code is useless without knowing
        // whether it has two seconds left.
        Box(contentAlignment = Alignment.Center) {
            CircularProgressIndicator(
                progress = { 1f - code.progress },
                modifier = Modifier.size(28.dp),
                strokeWidth = 3.dp,
                color = if (urgent) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
            )
        }

        Box {
            IconButton(onClick = { menu = true }) {
                Icon(Icons.Filled.MoreVert, contentDescription = "More for ${cipher.data.name.ifBlank { "this code" }}")
            }
            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                DropdownMenuItem(text = { Text("Open login") }, onClick = { menu = false; onOpen() })
                if (onShowQr != null) {
                    DropdownMenuItem(text = { Text("Show QR code") }, onClick = { menu = false; onShowQr() })
                }
                DropdownMenuItem(
                    text = { Text("Remove code", color = MaterialTheme.colorScheme.error) },
                    onClick = { menu = false; onRemove() },
                )
            }
        }
    }
}
