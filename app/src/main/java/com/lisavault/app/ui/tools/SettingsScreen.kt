package com.lisavault.app.ui.tools

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.SwapVert
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.WorkspacePremium
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.lisavault.app.BuildConfig
import com.lisavault.app.R
import com.lisavault.app.crypto.BiometricVaultKey
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.data.api.DeviceSession
import com.lisavault.app.ui.auth.RecoveryKitScreen
import com.lisavault.app.vault.PlanPresentation
import com.lisavault.app.vault.SubscriptionState
import com.lisavault.app.vault.UserPrefs
import java.time.Duration
import java.time.Instant
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Settings — account, biometric unlock, and signing out.
 *
 * Biometric unlock is also OFFERED once, right after the master password first opens the
 * vault on this phone (ui/BiometricOffer.kt, decided 2026-12-05) — hidden in here
 * almost nobody found it. This switch is where it is turned off, or on later.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    vault: VaultRepository,
    biometrics: BiometricVaultKey,
    onSignOut: () -> Unit,
    onBack: () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val activity = context as? FragmentActivity

    val profile by vault.profile.collectAsState()

    /**
     * The plan, resolved by the server.
     *
     * Deliberately NOT read from `profile.plan.tier`: that is the tier the account
     * BOUGHT, and it keeps saying "premium" after a subscription has lapsed. The server
     * returns what is actually in force. Null while loading or if the call fails — and
     * `PlanPresentation` renders that as "checking", never as "Free", because telling a
     * paying customer they are on the free plan because a request timed out is worse than
     * telling them nothing.
     */
    var subscription by remember { mutableStateOf<SubscriptionState?>(null) }
    LaunchedEffect(Unit) { subscription = vault.subscription() }
    val planDisplay = remember(subscription) {
        PlanPresentation.of(subscription) { iso -> formatPlanDate(iso) }
    }
    var biometricEnabled by remember { mutableStateOf(biometrics.isEnabled()) }
    var message by remember { mutableStateOf<String?>(null) }

    // Account deletion — required by Google Play for any app with accounts.
    var showDevices by remember { mutableStateOf(false) }
    var showImportExport by remember { mutableStateOf(false) }
    var showChangePassword by remember { mutableStateOf(false) }
    var showRotateKit by remember { mutableStateOf(false) }

    // A kit is shown ONCE. Whichever flow produced it, the user cannot leave this screen
    // until they've acknowledged it — the previous kit is already dead by this point.
    var newKit by remember { mutableStateOf<String?>(null) }
    var kitSaved by remember { mutableStateOf(false) }
    var deleteStage by remember { mutableStateOf(0) } // 0 none, 1 confirm, 2 verify
    var deleteCode by remember { mutableStateOf("") }
    var deletePassword by remember { mutableStateOf("") }
    var deleteBusy by remember { mutableStateOf(false) }
    var deleteError by remember { mutableStateOf<String?>(null) }

    val availability = remember { biometrics.availability() }

    // A newly minted kit takes over the whole screen, and does so BEFORE the settings UI
    // is composed — otherwise it renders alongside settings rather than replacing it.
    // Deliberately not dismissible: the previous kit is already retired by this point, so
    // backing out would leave the account with no working recovery path.
    val pendingKit = newKit
    if (pendingKit != null) {
        RecoveryKitScreen(
            recoveryCode = pendingKit,
            email = profile?.email.orEmpty(),
            saved = kitSaved,
            onSavedChange = { kitSaved = it },
            onContinue = { newKit = null },
        )
        return
    }

    // Feedback goes to a snackbar rather than a line of text wedged into the layout: it
    // used to sit between the biometric row and the buttons below, so every message
    // shoved the rest of the screen down a line.
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(message) {
        message?.let {
            snackbar.showSnackbar(it)
            message = null
        }
    }

    val prefs = profile?.prefs
    fun savePrefs(transform: (UserPrefs) -> UserPrefs) {
        scope.launch {
            try {
                vault.updatePrefs(transform)
            } catch (e: Exception) {
                message = e.message ?: "Could not save that preference."
            }
        }
    }

    fun setBiometric(wanted: Boolean) {
        if (!wanted) {
            biometrics.disable()
            biometricEnabled = false
            message = "Biometric unlock turned off."
            return
        }
        val host = activity ?: return
        scope.launch {
            val ok = runCatching { biometrics.enable(host, vault.requireVaultKey()) }
                .getOrDefault(false)
            biometricEnabled = ok
            message = if (ok) "Biometric unlock is on." else "Could not turn it on."
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Settings") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        // 🔴 verticalScroll is load-bearing. This screen is roughly twice a phone's height,
        // and without it Compose simply clips everything past the fold — silently, with no
        // error — so Preferences, Sign out and the whole danger zone were unreachable.
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
        ) {
            Spacer(Modifier.height(12.dp))

            AccountCard(email = profile?.email.orEmpty(), plan = planDisplay)

            PlanCard(planDisplay)

            SectionHeader("Security")
            SettingsCard {
                SwitchRow(
                    icon = Icons.Filled.Fingerprint,
                    title = "Unlock with biometrics",
                    subtitle = when (availability) {
                        // Shorter than it was, but both caveats stay — the master
                        // password still works, and biometrics are only as strong as
                        // whoever this device will unlock for. Don't trim those away.
                        BiometricVaultKey.Availability.AVAILABLE ->
                            "Sealed by this device's secure hardware, released only by your " +
                                "fingerprint or face. Your master password still works — and " +
                                "anyone this device unlocks for can open the vault."
                        BiometricVaultKey.Availability.NOT_ENROLLED ->
                            "Set up a fingerprint or face unlock in Android settings first."
                        BiometricVaultKey.Availability.NO_HARDWARE ->
                            "This device has no biometric hardware."
                        else -> "Biometrics are unavailable on this device."
                    },
                    checked = biometricEnabled,
                    enabled = availability == BiometricVaultKey.Availability.AVAILABLE &&
                        activity != null,
                    onCheckedChange = ::setBiometric,
                )
                // Android 14+ only: older versions cannot use another app's passkeys.
                if (android.os.Build.VERSION.SDK_INT >= 34) {
                    RowDivider()
                    ActionRow(
                        icon = Icons.Filled.VpnKey,
                        title = "Passkeys",
                        subtitle = "Let LisaVault save and use passkeys. Opens your phone's settings: " +
                            "switch LisaVault on under passwords, passkeys and accounts.",
                        onClick = { com.lisavault.app.passkey.PasskeySettings.open(context) },
                    )
                }
                RowDivider()
                ActionRow(
                    icon = Icons.Filled.Devices,
                    title = "Signed-in devices",
                    subtitle = "See where you're signed in, and cut off a lost phone.",
                    onClick = { showDevices = true },
                )
                RowDivider()
                ActionRow(
                    icon = Icons.Filled.SwapVert,
                    title = "Import & export",
                    subtitle = "Bring a vault in from another manager, or take a copy out. " +
                        "Free on every plan — the file is built on this device and never sent to us.",
                    onClick = { showImportExport = true },
                )
                RowDivider()
                ActionRow(
                    icon = Icons.Filled.Password,
                    title = "Change master password",
                    subtitle = "Re-wraps your vault key. Your items are untouched.",
                    onClick = { showChangePassword = true },
                )
                RowDivider()
                ActionRow(
                    icon = Icons.Filled.VpnKey,
                    title = "New Recovery Kit",
                    subtitle = "Replaces the kit you saved. The old one stops working.",
                    onClick = { showRotateKit = true },
                )
            }

            // Stored on the account, so a change here shows up on the web too.
            SectionHeader("Preferences")
            SettingsCard {
                ChoiceRow(
                    label = "Theme",
                    options = listOf("system" to "System", "light" to "Light", "dark" to "Dark"),
                    selected = prefs?.theme ?: "system",
                    onSelect = { value -> savePrefs { it.copy(theme = value) } },
                )
                RowDivider()
                // 0 means "only when I lock it" — offered, but the note says what it costs.
                ChoiceRow(
                    label = "Lock after",
                    options = listOf(
                        "1" to "1 min", "5" to "5 min", "15" to "15 min",
                        "30" to "30 min", "60" to "1 hour", "0" to "Never",
                    ),
                    selected = (prefs?.autoLockMinutes ?: 30).toString(),
                    onSelect = { value -> savePrefs { it.copy(autoLockMinutes = value.toInt()) } },
                    note = if (prefs?.autoLockMinutes == 0) {
                        "The vault stays open until you lock it or close the app."
                    } else null,
                )
                RowDivider()
                ChoiceRow(
                    label = "Clear clipboard after",
                    options = listOf("0" to "Never", "10" to "10s", "30" to "30s", "60" to "60s"),
                    selected = (prefs?.clipboardClearSeconds ?: 30).toString(),
                    onSelect = { value -> savePrefs { it.copy(clipboardClearSeconds = value.toInt()) } },
                )
                RowDivider()
                // The Security tab reads this. Off means the dashboard says so rather than
                // implying a clean bill of health it never checked for.
                SwitchRow(
                    title = "Check for breached passwords",
                    subtitle = "Sends only the first five characters of a hash — a prefix " +
                        "shared by hundreds of thousands of passwords. Your password never " +
                        "leaves the device.",
                    checked = prefs?.showBreachWarnings != false,
                    onCheckedChange = { value -> savePrefs { it.copy(showBreachWarnings = value) } },
                )
                RowDivider()
                SwitchRow(
                    title = "Lock when the app is hidden",
                    subtitle = "Locks the moment you switch apps, not after a delay.",
                    checked = prefs?.lockOnHide == true,
                    onCheckedChange = { value -> savePrefs { it.copy(lockOnHide = value) } },
                )
            }

            SectionHeader("Session")
            SettingsCard {
                ActionRow(
                    icon = Icons.AutoMirrored.Filled.Logout,
                    title = "Sign out",
                    subtitle = "Locks this device and clears the vault from memory.",
                    onClick = onSignOut,
                )
            }

            SectionHeader("Danger zone", tone = MaterialTheme.colorScheme.error)
            SettingsCard {
                Text(
                    "Deleting your account removes every item in your vault. Because it is " +
                        "encrypted with a key we never hold, we have no readable copy to " +
                        "restore — this cannot be undone. Export your vault first if you " +
                        "might want it.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                )
                RowDivider()
                ActionRow(
                    icon = Icons.Filled.DeleteForever,
                    title = "Delete account",
                    subtitle = "Needs your master password and an emailed code.",
                    onClick = { deleteStage = 1; deleteError = null },
                    tone = MaterialTheme.colorScheme.error,
                )
            }

            // Clears the bottom navigation bar on the last scroll position.
            Spacer(Modifier.height(32.dp))
        }
    }

    if (showDevices) {
        DevicesDialog(vault = vault, onDismiss = { showDevices = false })
    }

    if (showImportExport) {
        ImportExportDialog(vault = vault, onDismiss = { showImportExport = false })
    }

    if (showChangePassword) {
        MasterPasswordDialog(
            title = "Change master password",
            body = "Your items stay exactly as they are — only the key that wraps them is " +
                "re-encrypted. Every other device is signed out, and you'll get a new " +
                "Recovery Kit.",
            confirmLabel = "Change password",
            needsNewPassword = true,
            onDismiss = { showChangePassword = false },
            onSubmit = { current, next ->
                val code = vault.changeMasterPassword(current, next)
                showChangePassword = false
                kitSaved = false
                newKit = code
            },
        )
    }

    if (showRotateKit) {
        MasterPasswordDialog(
            title = "New Recovery Kit",
            body = "This replaces your current kit — the old one stops working immediately. " +
                "Your master password and vault are unchanged.",
            confirmLabel = "Generate new kit",
            needsNewPassword = false,
            onDismiss = { showRotateKit = false },
            onSubmit = { current, _ ->
                val code = vault.rotateRecoveryKit(current)
                showRotateKit = false
                kitSaved = false
                newKit = code
            },
        )
    }

    // Step 1 — explain, then send a code to the registered address.
    if (deleteStage == 1) {
        AlertDialog(
            onDismissRequest = { if (!deleteBusy) deleteStage = 0 },
            title = { Text("Delete your account?") },
            text = {
                Text(
                    "This permanently deletes your account and every item in your vault. " +
                        "We'll email you a confirmation code, and you'll also need your " +
                        "master password.",
                )
            },
            confirmButton = {
                TextButton(
                    enabled = !deleteBusy,
                    onClick = {
                        deleteBusy = true; deleteError = null
                        scope.launch {
                            try {
                                vault.startAccountDeletion()
                                deleteStage = 2
                            } catch (e: Exception) {
                                deleteError = e.message ?: "Could not send the code."
                            }
                            deleteBusy = false
                        }
                    },
                ) { Text("Send code", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(enabled = !deleteBusy, onClick = { deleteStage = 0 }) { Text("Cancel") }
            },
        )
    }

    // Step 2 — require BOTH the emailed code and the master password.
    if (deleteStage == 2) {
        AlertDialog(
            onDismissRequest = { if (!deleteBusy) deleteStage = 0 },
            title = { Text("Confirm deletion") },
            text = {
                Column {
                    Text("Enter the code we emailed you, and your master password.")
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = deleteCode,
                        onValueChange = { deleteCode = it.filter(Char::isDigit).take(6) },
                        label = { Text("Emailed code") },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = deletePassword,
                        onValueChange = { deletePassword = it },
                        label = { Text("Master password") },
                        singleLine = true,
                        visualTransformation =
                            androidx.compose.ui.text.input.PasswordVisualTransformation(),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    deleteError?.let {
                        Spacer(Modifier.height(8.dp))
                        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !deleteBusy && deleteCode.length == 6 && deletePassword.isNotBlank(),
                    onClick = {
                        deleteBusy = true; deleteError = null
                        scope.launch {
                            try {
                                // Runs the KDF, so keep it off the main thread.
                                withContext(Dispatchers.Default) {
                                    vault.deleteAccount(deletePassword, deleteCode)
                                }
                                // Repository signs out locally; navigation follows state.
                                deleteStage = 0
                            } catch (e: Exception) {
                                deleteError = e.message ?: "Could not delete the account."
                            }
                            deleteBusy = false
                        }
                    },
                ) { Text("Delete permanently", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(enabled = !deleteBusy, onClick = { deleteStage = 0 }) { Text("Cancel") }
            },
        )
    }
}

// ── building blocks ─────────────────────────────────────────────
//
// Settings is a long screen, so it is built out of five pieces rather than a flat run of
// Text and TextButton. Grouping related controls into cards gives the eye somewhere to
// stop, and every row shares one geometry — 16dp side padding, a 44dp icon gutter, the
// control on the right — so titles, descriptions and switches line up down the column
// instead of each row inventing its own inset.

private val ROW_PADDING = 16.dp
private val ICON_GUTTER = 44.dp

/** The card every settings group sits in. Matches the Security tab's 18dp surfaces. */
@Composable
private fun SettingsCard(content: @Composable () -> Unit) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column { content() }
    }
}

@Composable
private fun SectionHeader(text: String, tone: Color? = null) {
    Text(
        text.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        letterSpacing = 0.8.sp,
        color = tone ?: MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(start = 4.dp, top = 24.dp, bottom = 8.dp),
    )
}

/** Inset to the icon gutter, so the rule starts under the text, not under the icon. */
@Composable
private fun RowDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(start = ROW_PADDING + ICON_GUTTER),
        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f),
    )
}

/**
 * "2026-10-04T00:00:00.000Z" → "4 October 2026".
 *
 * Renewal dates are the one thing on this screen a user might act on — a card about to
 * be charged, a plan about to end — so an ISO timestamp is not good enough. Falls back to
 * the raw string rather than throwing: a badly-formed date should cost a nice label, not
 * the whole settings screen.
 */
private fun formatPlanDate(iso: String): String = runCatching {
    val date = java.time.Instant.parse(iso).atZone(java.time.ZoneId.systemDefault()).toLocalDate()
    val month = date.month.getDisplayName(
        java.time.format.TextStyle.FULL,
        java.util.Locale.getDefault(),
    )
    "${date.dayOfMonth} $month ${date.year}"
}.getOrDefault(iso.take(10))

/**
 * The plan card.
 *
 * 🔴 READ THIS BEFORE ADDING ANYTHING TO IT.
 *
 * There is no price here, no "Upgrade" button, no link to a checkout, and that is not an
 * oversight. Google Play requires purchases of digital content used in an app to go
 * through Play Billing, and directing users to an out-of-app payment method instead is
 * one of the most reliably enforced grounds for having a listing rejected or removed.
 *
 * The three paid features — file attachments, emergency access and shared collections —
 * do not exist in this app at all. So there is nothing here to sell, nothing a phone user
 * is missing out on, and no reason whatsoever to take that risk.
 *
 * What this card does is tell somebody the truth about their own account: which plan is
 * in force, whether a payment is failing, and when it renews or ends. That is account
 * information, and it is what a user would otherwise have to open a browser to discover.
 *
 * If a paid feature ever ships on Android, the answer is Play Billing — not a link.
 */
@Composable
private fun PlanCard(plan: PlanPresentation.Display) {
    SettingsCard {
        Row(
            verticalAlignment = Alignment.Top,
            modifier = Modifier.padding(ROW_PADDING),
        ) {
            RowIcon(
                if (plan.needsAttention) Icons.Filled.ErrorOutline else Icons.Filled.WorkspacePremium,
            )
            Column(Modifier.weight(1f)) {
                Text(plan.planName, style = MaterialTheme.typography.bodyLarge)
                Spacer(Modifier.height(2.dp))
                Text(
                    plan.detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (plan.needsAttention) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    // Plain text, never a tappable link. A sentence saying where a
                    // subscription lives is information; a control that opens a checkout
                    // is a purchase flow, and this app must not have one.
                    PlanPresentation.managedOn(
                        stringResource(R.string.app_name),
                        BuildConfig.WEB_BASE,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/** Who you are signed in as. First thing on the screen, because it frames everything below. */
@Composable
private fun AccountCard(email: String, plan: PlanPresentation.Display) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(ROW_PADDING),
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(44.dp)
                    .background(MaterialTheme.colorScheme.primaryContainer, RoundedCornerShape(12.dp)),
            ) {
                Text(
                    email.firstOrNull()?.uppercase() ?: "?",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                )
            }
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    email,
                    style = MaterialTheme.typography.bodyLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    // The old copy said "everything is free during launch", which stopped
                    // being true the day the paid tiers went on sale. It now states the
                    // plan actually in force.
                    "${plan.planName} plan",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/**
 * A row that toggles something.
 *
 * The switch gets its own column with a fixed gap in front of it. Previously the text ran
 * to the edge of the switch, so a long description touched it — and the whole row is
 * `heightIn(min = 64.dp)` so a one-line row is still a comfortable target.
 */
@Composable
private fun SwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    icon: ImageVector? = null,
    enabled: Boolean = true,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .padding(horizontal = ROW_PADDING, vertical = 14.dp),
    ) {
        RowIcon(icon)
        Column(Modifier.weight(1f)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
            Spacer(Modifier.height(2.dp))
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(16.dp))
        Switch(checked = checked, enabled = enabled, onCheckedChange = onCheckedChange)
    }
}

/**
 * A row that opens something.
 *
 * These were full-width `TextButton`s, which centre their label — so every action sat in
 * the middle of the screen while every heading and description was left-aligned, and the
 * row gave no clue that it opened a dialog. Now the whole row is the touch target, with a
 * leading icon and a chevron.
 */
@Composable
private fun ActionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    tone: Color? = null,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .heightIn(min = 64.dp)
            .padding(horizontal = ROW_PADDING, vertical = 14.dp),
    ) {
        RowIcon(icon, tone)
        Column(Modifier.weight(1f)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                color = tone ?: MaterialTheme.colorScheme.onSurface,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(12.dp))
        Icon(
            Icons.Filled.ChevronRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** Keeps the text column at the same x-offset whether or not a row has an icon. */
@Composable
private fun RowIcon(icon: ImageVector?, tone: Color? = null) {
    Box(Modifier.width(ICON_GUTTER)) {
        if (icon != null) {
            Icon(
                icon,
                contentDescription = null,
                tint = tone ?: MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(22.dp),
            )
        }
    }
}

/**
 * A labelled row of choices.
 *
 * Deliberately chips rather than a dropdown: every option is visible at a glance, which
 * matters most for "Lock after" — a setting people get wrong precisely because they never
 * see what it currently is. They **wrap** rather than scrolling sideways; the scrolling
 * version cut "Never" off the right edge of a narrow phone with no hint it was there,
 * which is the one option with a real security cost.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ChoiceRow(
    label: String,
    options: List<Pair<String, String>>,
    selected: String,
    onSelect: (String) -> Unit,
    note: String? = null,
) {
    Column(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = ROW_PADDING, vertical = 14.dp),
    ) {
        Text(label, style = MaterialTheme.typography.bodyLarge)
        Spacer(Modifier.height(8.dp))
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            options.forEach { (value, text) ->
                FilterChip(
                    selected = selected == value,
                    onClick = { if (selected != value) onSelect(value) },
                    label = { Text(text) },
                )
            }
        }
        note?.let {
            Spacer(Modifier.height(6.dp))
            Text(
                it,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/**
 * Signed-in devices.
 *
 * The point of this screen is a lost or stolen phone: the user needs to cut it off from
 * whatever device they still have, and they need it to take effect *now*. Revoking kills
 * the refresh token; "sign out everywhere" additionally rotates the account's security
 * stamp, so access tokens already issued stop working immediately instead of running out
 * their remaining minutes.
 *
 * The list is loaded on open rather than kept in memory — it is metadata, it changes
 * server-side, and a stale device list is worse than no device list.
 */
@Composable
private fun DevicesDialog(vault: VaultRepository, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    var sessions by remember { mutableStateOf<List<DeviceSession>?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var confirmAll by remember { mutableStateOf(false) }

    suspend fun load() {
        try {
            sessions = vault.listSessions()
            error = null
        } catch (e: Exception) {
            error = e.message ?: "Could not load your devices."
        }
    }

    LaunchedEffect(Unit) { load() }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Signed-in devices") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                when {
                    error != null -> Text(
                        error!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )

                    sessions == null -> Text(
                        "Loading…",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    sessions!!.isEmpty() -> Text(
                        "No other devices are signed in.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    else -> sessions!!.forEach { session ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    session.deviceName.ifBlank {
                                        session.userAgent.take(40).ifBlank { "Unknown device" }
                                    },
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                                Text(
                                    listOfNotNull(
                                        session.ip.takeIf { it.isNotBlank() },
                                        formatLastUsed(session.lastUsedAt),
                                    ).joinToString(" · "),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            TextButton(
                                enabled = !busy,
                                onClick = {
                                    busy = true
                                    scope.launch {
                                        try {
                                            vault.revokeSession(session.id)
                                            load()
                                        } catch (e: Exception) {
                                            error = e.message ?: "Could not revoke that device."
                                        }
                                        busy = false
                                    }
                                },
                            ) { Text("Revoke") }
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))
                HorizontalDivider()
                Spacer(Modifier.height(8.dp))
                TextButton(
                    enabled = !busy,
                    onClick = { confirmAll = true },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Sign out everywhere", color = MaterialTheme.colorScheme.error) }
                Text(
                    "Signs out every device, including this one.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text("Done") } },
    )

    if (confirmAll) {
        AlertDialog(
            onDismissRequest = { if (!busy) confirmAll = false },
            title = { Text("Sign out everywhere?") },
            text = {
                Text(
                    "Every signed-in device is cut off immediately, including this one. " +
                        "You'll need your master password to sign back in — your vault " +
                        "itself is untouched.",
                )
            },
            confirmButton = {
                TextButton(
                    enabled = !busy,
                    onClick = {
                        busy = true
                        scope.launch {
                            try {
                                // Signs this device out too, so navigation follows state.
                                vault.signOutEverywhere()
                            } catch (e: Exception) {
                                error = e.message ?: "Could not sign out everywhere."
                                busy = false
                                confirmAll = false
                            }
                        }
                    },
                ) { Text("Sign out everywhere", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(enabled = !busy, onClick = { confirmAll = false }) { Text("Cancel") }
            },
        )
    }
}

/** "Last used 3 hours ago" — vague on purpose; an exact timestamp helps nobody here. */
private fun formatLastUsed(iso: String?): String? {
    if (iso.isNullOrBlank()) return null
    val then = runCatching { Instant.parse(iso) }.getOrNull() ?: return null
    val minutes = Duration.between(then, Instant.now()).toMinutes()
    return when {
        minutes < 2 -> "active now"
        minutes < 60 -> "$minutes min ago"
        minutes < 60 * 24 -> "${minutes / 60} h ago"
        else -> "${minutes / (60 * 24)} d ago"
    }
}

/**
 * Asks for the master password, and optionally a new one.
 *
 * The password is re-derived here and never stored — the same proof the server requires
 * for anything that could later unlock the vault. Argon2id runs off the main thread.
 */
@Composable
private fun MasterPasswordDialog(
    title: String,
    body: String,
    confirmLabel: String,
    needsNewPassword: Boolean,
    onDismiss: () -> Unit,
    onSubmit: suspend (current: String, next: String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var current by remember { mutableStateOf("") }
    var next by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    val ready = current.isNotBlank() &&
        (!needsNewPassword || (next.length >= 12 && next == confirm))

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(body, style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(12.dp))

                PasswordField("Current master password", current, { current = it }, !busy)

                if (needsNewPassword) {
                    Spacer(Modifier.height(8.dp))
                    PasswordField("New master password", next, { next = it }, !busy)
                    Spacer(Modifier.height(8.dp))
                    PasswordField("Confirm new password", confirm, { confirm = it }, !busy)
                    if (next.isNotEmpty() && next.length < 12) {
                        Text(
                            "At least 12 characters. Length beats complexity.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                error?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = ready && !busy,
                onClick = {
                    busy = true; error = null
                    scope.launch {
                        try {
                            withContext(Dispatchers.Default) { onSubmit(current, next) }
                        } catch (e: Exception) {
                            error = e.message ?: "That didn't work. Check your master password."
                            busy = false
                        }
                    }
                },
            ) { Text(if (busy) "Working…" else confirmLabel) }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = onDismiss) { Text("Cancel") }
        },
    )
}

@Composable
private fun PasswordField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    enabled: Boolean,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        enabled = enabled,
        visualTransformation = PasswordVisualTransformation(),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth(),
    )
}
