package com.lisavault.app.ui.vault

import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.ui.tools.ImportExportDialog
import kotlinx.coroutines.flow.MutableStateFlow
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvOutlineBorder
import com.lisavault.app.ui.theme.lvOutlineButtonColors
import com.lisavault.app.ui.theme.lvPrimaryButtonColors

/**
 * "Get started" on Android — the same four steps as the web, ticking themselves off from
 * real signals (2026-11-13):
 *   account    always done
 *   import     an import finished here (the import dialog marks it) — or "Starting fresh"
 *   extension  a sign-in labelled "LisaVault browser extension" — it can't be installed
 *              on a phone, so here it says "on your computer" and is never the next step
 *   health     the Security tab has been opened
 * State is per account in SharedPreferences; nothing about it leaves the phone.
 */
object Onboarding {
    const val EXTENSION_DEVICE_LABEL = "LisaVault browser extension"
    /** Bumped on every write so every screen showing progress recomposes. */
    val version = MutableStateFlow(0)

    private fun prefs(context: Context, userId: String?) =
        context.getSharedPreferences("lisavault.onboarding.${userId ?: "anon"}", Context.MODE_PRIVATE)

    fun get(context: Context, userId: String?, key: String) = prefs(context, userId).getBoolean(key, false)

    fun set(context: Context, userId: String?, key: String, value: Boolean = true) {
        prefs(context, userId).edit().putBoolean(key, value).apply()
        version.value++
    }

    const val HIDDEN = "hidden"
    const val EXPANDED = "expanded"
    const val IMPORTED = "imported"
    const val SKIP_IMPORT = "skipImport"
    const val EXTENSION_DONE = "extensionDone"
    const val HEALTH_VISITED = "healthVisited"
}

data class OnboardingProgress(val import: Boolean, val extension: Boolean, val health: Boolean) {
    val done get() = 1 + listOf(import, extension, health).count { it }
    val total get() = 4
    val allDone get() = done == total
}

@Composable
fun rememberOnboardingProgress(vault: VaultRepository): OnboardingProgress {
    val context = LocalContext.current
    val profile by vault.profile.collectAsState()
    val version by Onboarding.version.collectAsState()
    val uid = profile?.id
    var extensionSeen by remember { mutableStateOf(false) }
    LaunchedEffect(uid) {
        extensionSeen = runCatching { vault.listSessions() }.getOrDefault(emptyList())
            .any { it.deviceName == Onboarding.EXTENSION_DEVICE_LABEL }
    }
    @Suppress("UNUSED_EXPRESSION") version // read so writes recompose
    return OnboardingProgress(
        import = Onboarding.get(context, uid, Onboarding.IMPORTED) || Onboarding.get(context, uid, Onboarding.SKIP_IMPORT),
        extension = extensionSeen || Onboarding.get(context, uid, Onboarding.EXTENSION_DONE),
        health = Onboarding.get(context, uid, Onboarding.HEALTH_VISITED),
    )
}

@Composable
fun GetStartedCard(vault: VaultRepository, onOpenSecurity: () -> Unit) {
    val context = LocalContext.current
    val profile by vault.profile.collectAsState()
    val version by Onboarding.version.collectAsState()
    val uid = profile?.id
    val p = rememberOnboardingProgress(vault)
    var showImport by remember { mutableStateOf(false) }
    @Suppress("UNUSED_EXPRESSION") version

    if (showImport) ImportExportDialog(vault = vault, onDismiss = { showImport = false }, startWithImport = true)
    if (Onboarding.get(context, uid, Onboarding.HIDDEN)) return
    val expanded = Onboarding.get(context, uid, Onboarding.EXPANDED)

    // The step to highlight: the first undone one that can be done on a PHONE.
    val next = when {
        !p.import -> "import"
        !p.health -> "health"
        !p.extension -> "extension"
        else -> null
    }

    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth().clickable { Onboarding.set(context, uid, Onboarding.EXPANDED, !expanded) },
            ) {
                Box(contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(progress = { p.done / p.total.toFloat() }, modifier = Modifier.size(38.dp), strokeWidth = 4.dp)
                    Text("${p.done}/${p.total}", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(if (p.allDone) "You’re all set" else "Get started", style = MaterialTheme.typography.titleSmall)
                    Text(
                        when (next) {
                            "import" -> "Next: Import your passwords"
                            "health" -> "Next: Check your password health"
                            "extension" -> "Next: Add the extension on your computer"
                            else -> "Every step is done."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Icon(if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, contentDescription = if (expanded) "Collapse" else "Expand")
            }

            if (expanded) {
                Spacer(Modifier.size(8.dp))
                Step("Create your account", null, done = true, highlight = false) {}
                Step(
                    "Import your passwords",
                    "Moving from Chrome, Apple Passwords, Bitwarden, LastPass, Zoho Vault, 1Password or another app? Bring everything across in about a minute.",
                    done = p.import, highlight = next == "import",
                ) {
                    Button(colors = lvPrimaryButtonColors(), shape = ControlShape, onClick = { showImport = true }) { Text("Import passwords") }
                    TextButton(onClick = { Onboarding.set(context, uid, Onboarding.SKIP_IMPORT) }) { Text("Starting fresh? Skip") }
                }
                Step(
                    "Check your password health",
                    "See weak, reused and breached passwords in one place.",
                    done = p.health, highlight = next == "health",
                ) {
                    if (next == "health") Button(colors = lvPrimaryButtonColors(), shape = ControlShape, onClick = onOpenSecurity) { Text("Run the check") }
                    else OutlinedButton(colors = lvOutlineButtonColors(), border = lvOutlineBorder(), shape = ControlShape, onClick = onOpenSecurity) { Text("Run the check") }
                }
                Step(
                    "Add the browser extension",
                    "On your computer: open lisavault.com and add the extension to Chrome, Edge, Brave or Opera. It fills and saves passwords as you sign in.",
                    done = p.extension, highlight = next == "extension",
                ) {
                    TextButton(onClick = { Onboarding.set(context, uid, Onboarding.EXTENSION_DONE) }) { Text("Already installed it") }
                }
                TextButton(
                    onClick = { Onboarding.set(context, uid, Onboarding.HIDDEN) },
                    modifier = Modifier.align(Alignment.CenterHorizontally),
                ) { Text(if (p.allDone) "Hide this" else "Hide this checklist") }
            }
        }
    }
}

@Composable
private fun Step(
    title: String,
    description: String?,
    done: Boolean,
    highlight: Boolean,
    actions: @Composable () -> Unit,
) {
    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
        Surface(
            shape = RoundedCornerShape(50),
            color = if (done) MaterialTheme.colorScheme.tertiaryContainer else MaterialTheme.colorScheme.surface,
            modifier = Modifier.size(28.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                if (done) Icon(Icons.Filled.Check, contentDescription = "Done", modifier = Modifier.size(16.dp))
            }
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = if (highlight) FontWeight.SemiBold else FontWeight.Normal,
                color = if (done) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
            )
            if (!done && description != null) {
                Text(description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) { actions() }
            }
        }
    }
}
