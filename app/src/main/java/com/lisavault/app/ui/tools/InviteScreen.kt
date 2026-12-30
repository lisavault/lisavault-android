package com.lisavault.app.ui.tools

import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.lisavault.app.BuildConfig
import com.lisavault.app.R
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.ui.theme.LvTheme
import com.lisavault.app.vault.InvitePresentation
import com.lisavault.app.vault.ReferralStatus
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Invite friends. The same offer, rules and progress as the web's /vault/invite — all
 * text comes from [InvitePresentation], all numbers from the server.
 *
 * A failed load says so and offers a retry; it never shows an empty "0 friends", which
 * would read as "nobody joined".
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InviteScreen(vault: VaultRepository, onCopy: (String) -> Unit, onBack: () -> Unit) {
    val context = LocalContext.current
    val brand = context.getString(R.string.app_name)

    var status by remember { mutableStateOf<ReferralStatus?>(null) }
    var failed by remember { mutableStateOf(false) }
    var attempt by remember { mutableIntStateOf(0) }
    var copied by remember { mutableStateOf(false) }

    LaunchedEffect(attempt) {
        failed = false
        val loaded = vault.referral()
        if (loaded == null || loaded.code.isBlank()) failed = true else status = loaded
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Invite friends") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            verticalArrangement = Arrangement.spacedBy(16.dp),
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
        ) {
            val current = status
            when {
                current == null && failed -> {
                    Text(
                        "Could not load your invite link. Check your connection and try again.",
                        style = MaterialTheme.typography.bodyLarge,
                    )
                    OutlinedButton(onClick = { attempt++ }) { Text("Try again") }
                }

                current == null -> Box(Modifier.fillMaxWidth().padding(top = 48.dp), Alignment.Center) {
                    CircularProgressIndicator()
                }

                else -> {
                    val link = InvitePresentation.link(BuildConfig.WEB_BASE, current.code)
                    val message = InvitePresentation.message(brand, link)

                    Text(InvitePresentation.headline(current), style = MaterialTheme.typography.bodyLarge)

                    InvitePresentation.reward(current, ::longDate)?.let { earned ->
                        Surface(shape = RoundedCornerShape(8.dp), color = LvTheme.colors.brandSoft) {
                            Text(
                                earned,
                                color = LvTheme.colors.brandOnSoft,
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier.fillMaxWidth().padding(14.dp),
                            )
                        }
                    }

                    InviteCard("Your link") {
                        Text(link, style = MaterialTheme.typography.bodyMedium)
                        Spacer(Modifier.height(6.dp))
                        Text(
                            InvitePresentation.codeLine(current),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(12.dp))
                        Button(
                            onClick = {
                                val intent = Intent(Intent.ACTION_SEND)
                                    .setType("text/plain")
                                    .putExtra(Intent.EXTRA_TEXT, message)
                                context.startActivity(Intent.createChooser(intent, "Invite a friend"))
                            },
                            colors = ButtonDefaults.buttonColors(
                                containerColor = LvTheme.colors.brandSolid,
                                contentColor = LvTheme.colors.brandFg,
                            ),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        ) { Text("Share with a friend") }
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = {
                                onCopy(link)
                                copied = true
                            },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        ) { Text(if (copied) "Link copied" else "Copy link") }
                    }

                    InviteCard(InvitePresentation.progressTitle(current)) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                            repeat(current.friendsNeeded) { index ->
                                Box(
                                    Modifier
                                        .weight(1f)
                                        .height(8.dp)
                                        .background(
                                            if (index < InvitePresentation.counted(current)) LvTheme.colors.brandSolid
                                            else MaterialTheme.colorScheme.outlineVariant,
                                            RoundedCornerShape(4.dp),
                                        ),
                                )
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        if (current.friends.isEmpty()) {
                            Text(
                                "Nobody has joined with your link yet.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        } else {
                            current.friends.forEachIndexed { index, friend ->
                                if (index > 0) HorizontalDivider()
                                Column(Modifier.padding(vertical = 10.dp)) {
                                    Text(friend.email, style = MaterialTheme.typography.bodyLarge)
                                    Text(
                                        "Joined ${longDate(friend.joinedAt)} · ${InvitePresentation.friendStatus(friend, current)}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }

                    InviteCard("How it works") {
                        InvitePresentation.rules(current).forEach { rule ->
                            Row(Modifier.padding(vertical = 4.dp)) {
                                Text("•  ", style = MaterialTheme.typography.bodyMedium)
                                Text(rule, style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                }
            }
        }
    }
}

@Composable
private fun InviteCard(title: String, content: @Composable () -> Unit) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(10.dp))
            content()
        }
    }
}

private val LONG_DATE = DateTimeFormatter.ofPattern("d MMMM yyyy", Locale.ENGLISH)

/** An ISO instant as "6 December 2027" in the phone's zone; the raw text if unreadable. */
private fun longDate(iso: String): String =
    runCatching { Instant.parse(iso).atZone(ZoneId.systemDefault()).format(LONG_DATE) }.getOrDefault(iso)
