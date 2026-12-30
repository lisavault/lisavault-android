package com.lisavault.app.ui.tools

import com.lisavault.app.ui.theme.LvTheme
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.security.BreachChecker
import com.lisavault.app.security.HealthReport
import com.lisavault.app.security.IssueKind
import com.lisavault.app.security.VaultHealth
import com.lisavault.app.vault.DecryptedCipher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The security dashboard.
 *
 * Bitwarden charges for this; here it is free, and that is a deliberate competitive
 * choice. It is also the most *useful* screen in the product — "eleven accounts share one
 * password and it's in a breach" is a problem someone can actually go and fix.
 *
 * Everything is computed on-device against the already-decrypted vault. The breach check
 * is k-anonymous and can be turned off entirely in Settings; when it is off, or when it
 * fails, the screen **says so** rather than quietly implying a clean bill of health.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecurityScreen(
    vault: VaultRepository,
    breachChecker: BreachChecker,
    onOpenItem: (DecryptedCipher) -> Unit,
    navigationIcon: @Composable () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    val ciphers by vault.ciphers.collectAsState()
    val onboardingContext = androidx.compose.ui.platform.LocalContext.current
    // Opening this tab completes "Check your password health" in Get started.
    androidx.compose.runtime.LaunchedEffect(Unit) {
        com.lisavault.app.ui.vault.Onboarding.set(onboardingContext, vault.profile.value?.id, com.lisavault.app.ui.vault.Onboarding.HEALTH_VISITED)
    }
    val profile by vault.profile.collectAsState()

    var report by remember { mutableStateOf<HealthReport?>(null) }
    var scanning by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(0f) }

    val breachesEnabled = profile?.prefs?.showBreachWarnings != false

    fun scan() {
        if (scanning) return
        scanning = true
        progress = 0f
        scope.launch {
            val counts = mutableMapOf<String, Int?>()

            if (breachesEnabled) {
                // Deduplicated first: a reused password is one lookup, not ten.
                val passwords = ciphers
                    .filter { it.deletedAt == null }
                    .mapNotNull { it.data.login?.password?.takeIf(String::isNotEmpty) }
                    .distinct()

                passwords.forEachIndexed { index, password ->
                    counts[password] = runCatching { breachChecker.check(password) }.getOrNull()
                    progress = (index + 1f) / passwords.size
                }
            }

            // The analysis itself is pure CPU over the whole vault — off the main thread.
            report = withContext(Dispatchers.Default) { VaultHealth.analyze(ciphers, counts) }
            scanning = false
        }
    }

    LaunchedEffect(ciphers.size, breachesEnabled) { if (report == null) scan() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Security") },
                navigationIcon = navigationIcon,
                actions = {
                    IconButton(onClick = { scan() }, enabled = !scanning) {
                        Icon(Icons.Filled.Refresh, contentDescription = "Rescan")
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
            val current = report

            if (current == null) {
                Box(Modifier.fillMaxWidth().padding(48.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
                return@Column
            }

            if (scanning) {
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(
                    progress = { progress },
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    "Checking passwords against known breaches…",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }

            Spacer(Modifier.height(12.dp))
            ScoreCard(current)

            // Honesty about coverage. A dashboard that stays silent about a check it
            // didn't run is worse than one that admits it.
            if (!breachesEnabled) {
                Spacer(Modifier.height(10.dp))
                Note(
                    "Breach checking is off, so nothing here reflects known breaches. " +
                        "Turn it on in Settings — it only ever sends the first five " +
                        "characters of a hash.",
                )
            } else if (current.breachCheckFailed) {
                Spacer(Modifier.height(10.dp))
                Note(
                    "Some passwords couldn't be checked against known breaches. Those are " +
                        "not shown as safe — they're simply unknown.",
                    tone = MaterialTheme.colorScheme.error,
                )
            }

            Spacer(Modifier.height(20.dp))

            // Ordered by severity: what to fix first, first.
            listOf(
                IssueKind.BREACHED,
                IssueKind.REUSED,
                IssueKind.WEAK,
                IssueKind.OLD,
                IssueKind.NO_TOTP,
                IssueKind.UNSECURED_URI,
            ).forEach { kind ->
                val group = current.of(kind)
                if (group.isNotEmpty()) {
                    IssueSection(kind, group.map { it.cipher to it.detail }, onOpenItem)
                    Spacer(Modifier.height(20.dp))
                }
            }

            if (current.issues.isEmpty() && current.totalLogins > 0) {
                Note("Nothing to fix. Every login is unique, strong, and not in a known breach.")
                Spacer(Modifier.height(20.dp))
            }

            if (current.totalLogins == 0) {
                Note("No logins saved yet — add one and this report will fill in.")
                Spacer(Modifier.height(20.dp))
            }

            Text(
                "All of this is worked out on your phone. Your passwords are never sent " +
                    "anywhere; the breach check sends only the first five characters of a " +
                    "hash, which is shared by hundreds of thousands of different passwords.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(32.dp))
        }
    }
}

@Composable
private fun ScoreCard(report: HealthReport) {
    // Gold is brand, never state: the grade is coloured with the status tokens.
    val c = LvTheme.colors
    val (tone, toneSoft) = when (report.grade) {
        'A', 'B' -> c.success to c.successSoft
        'C' -> c.warning to c.warningSoft
        else -> c.danger to c.dangerSoft
    }

    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(20.dp),
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    "Vault health",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    "${report.score}",
                    style = MaterialTheme.typography.displaySmall,
                    fontWeight = FontWeight.SemiBold,
                    color = tone,
                )
                Text(
                    "across ${report.totalLogins} login${if (report.totalLogins == 1) "" else "s"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Surface(shape = RoundedCornerShape(8.dp), color = toneSoft, modifier = Modifier.size(52.dp)) {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        report.grade.toString(),
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                        color = tone,
                    )
                }
            }
        }
    }
}

@Composable
private fun IssueSection(
    kind: IssueKind,
    entries: List<Pair<DecryptedCipher, Int>>,
    onOpenItem: (DecryptedCipher) -> Unit,
) {
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                VaultHealth.title(kind),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
            )
            Text(
                "${entries.size}",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(4.dp))
        Text(
            VaultHealth.description(kind),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(10.dp))

        entries.forEach { (cipher, detail) ->
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onOpenItem(cipher) }
                    .padding(vertical = 10.dp),
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        cipher.data.name.ifBlank { "Untitled" },
                        style = MaterialTheme.typography.bodyMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    detailLabel(kind, detail)?.let {
                        Text(
                            it,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Text(
                    "Fix",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
        }
    }
}

private fun detailLabel(kind: IssueKind, detail: Int): String? = when (kind) {
    IssueKind.BREACHED -> "seen ${"%,d".format(detail)} times in breaches"
    IssueKind.REUSED -> "shared with ${detail - 1} other item${if (detail == 2) "" else "s"}"
    IssueKind.OLD -> "last changed ${detail / 365} year${if (detail / 365 == 1) "" else "s"} ago"
    else -> null
}

@Composable
private fun Note(text: String, tone: androidx.compose.ui.graphics.Color? = null) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text,
            style = MaterialTheme.typography.bodySmall,
            color = tone ?: MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Start,
            modifier = Modifier.padding(14.dp),
        )
    }
}
