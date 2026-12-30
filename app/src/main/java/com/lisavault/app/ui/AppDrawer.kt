package com.lisavault.app.ui

import com.lisavault.app.ui.theme.LvTheme
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CardGiftcard
import androidx.compose.material.icons.filled.Checklist
import androidx.compose.material.icons.filled.NewReleases
import androidx.compose.material.icons.outlined.Explore
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * The account drawer, opened from the avatar at the top-left of every tab (Spotify's
 * pattern). It holds the things you visit rarely — Password health, Settings, What's new, Get started — so
 * the bottom bar can stay for the four things you use every day.
 */

/** The display letter for an account: name first, else email, never blank. */
internal fun avatarInitial(name: String, email: String): String =
    (name.trim().firstOrNull() ?: email.trim().firstOrNull())?.uppercase() ?: "?"

/** A circular initial avatar. Clickable when [onClick] is given. */
@Composable
fun ProfileAvatar(initial: String, size: Dp = 32.dp) {
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .size(size)
            .background(LvTheme.colors.brandSolid, CircleShape),
    ) {
        Text(
            initial,
            color = LvTheme.colors.brandFg,
            fontWeight = FontWeight.SemiBold,
            fontSize = (size.value * 0.45f).sp,
        )
    }
}

/** The top-bar button: an avatar, 48dp touch target, labelled for TalkBack. */
@Composable
fun DrawerAvatarButton(initial: String, onClick: () -> Unit) {
    IconButton(onClick = onClick) {
        Box(contentAlignment = Alignment.Center) {
            ProfileAvatar(initial = initial, size = 32.dp)
        }
    }
}

@Composable
fun AppDrawerContent(
    initial: String,
    displayName: String,
    email: String,
    versionName: String,
    whatsNewUnseen: Boolean,
    onboardingDone: Int,
    onboardingTotal: Int,
    onOpenSettings: () -> Unit,
    onOpenSecurity: () -> Unit,
    onOpenWhatsNew: () -> Unit,
    onOpenGetStarted: () -> Unit,
    onOpenTour: () -> Unit = {},
    onOpenInvite: () -> Unit = {},
) {
    ModalDrawerSheet(
        drawerShape = RoundedCornerShape(topEnd = 0.dp, bottomEnd = 0.dp),
        modifier = Modifier.width(320.dp),
    ) {
        Column(Modifier.fillMaxHeight().padding(horizontal = 12.dp)) {
            Spacer(Modifier.size(16.dp))

            // Account header — tapping it is "view profile", which here is Settings.
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = MaterialTheme.colorScheme.surfaceVariant,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .clickable(onClick = onOpenSettings)
                        .padding(14.dp),
                ) {
                    ProfileAvatar(initial = initial, size = 56.dp)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            displayName,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (displayName != email && email.isNotBlank()) {
                            Text(
                                email,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Text(
                            "View account",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            Spacer(Modifier.size(12.dp))

            if (onboardingDone < onboardingTotal) {
                DrawerRow(
                    icon = Icons.Filled.Checklist,
                    label = "Get started",
                    badge = "$onboardingDone/$onboardingTotal",
                    onClick = onOpenGetStarted,
                )
            }
            DrawerRow(
                icon = Icons.Outlined.Shield,
                label = "Password health",
                onClick = onOpenSecurity,
            )
            DrawerRow(
                icon = Icons.Filled.CardGiftcard,
                label = "Invite friends",
                onClick = onOpenInvite,
            )
            DrawerRow(
                icon = Icons.Filled.NewReleases,
                label = "What’s new",
                badge = if (whatsNewUnseen) "New" else null,
                onClick = onOpenWhatsNew,
            )
            DrawerRow(
                icon = Icons.Outlined.Settings,
                label = "Settings",
                onClick = onOpenSettings,
            )
            DrawerRow(
                icon = Icons.Outlined.Explore,
                label = "Quick tour",
                onClick = onOpenTour,
            )

            Spacer(Modifier.weight(1f))
            HorizontalDivider()
            Text(
                "LisaVault · version $versionName",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 16.dp),
            )
        }
    }
}

@Composable
private fun DrawerRow(icon: ImageVector, label: String, badge: String? = null, onClick: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(18.dp),
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp),
    ) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(26.dp))
        Text(label, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
        if (badge != null) {
            Surface(shape = RoundedCornerShape(6.dp), color = LvTheme.colors.brandSoft) {
                Text(
                    badge,
                    style = MaterialTheme.typography.labelLarge,
                    color = LvTheme.colors.brandOnSoft,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                )
            }
        }
    }
}
