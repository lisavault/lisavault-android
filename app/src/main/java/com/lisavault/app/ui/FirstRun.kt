package com.lisavault.app.ui

import android.content.Context
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.lisavault.app.R
import com.lisavault.app.ui.theme.CardShape
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.LvTheme
import com.lisavault.app.ui.theme.lvPrimaryButtonColors
import kotlinx.coroutines.launch

/**
 * What a person sees the first time (2026-12-05, from a Play user's feedback: a fresh
 * install opened on "Welcome back" for somebody who had no account).
 *
 *   1. WELCOME   — a few cards saying what LisaVault is, shown once per install, before
 *                  sign-in. "Create an account" and "I already have an account" are on
 *                  every card, so nobody has to swipe through to get on with it.
 *   2. TOUR      — after the vault first opens for an account on this phone: one small card
 *                  per bottom tab, plus the profile menu. Skippable, replayable from the
 *                  menu ("Quick tour").
 *
 * Only booleans are stored, on this phone. The copy carries no price and no buy / upgrade
 * wording (Play policy; pinned by FirstRunTest).
 */
object FirstRun {
    private const val PREFS = "lisavault.ui"
    private const val WELCOME_SEEN = "welcome.seen"
    private const val HAD_ACCOUNT = "account.seen"
    private fun tourKey(userId: String) = "tour.seen.$userId"

    data class Card(val title: String, val text: String)

    /** The welcome cards, in order. */
    val WELCOME = listOf(
        Card(
            "One password to remember",
            "LisaVault keeps your passwords, cards and notes in one vault. You remember one master password and it remembers the rest.",
        ),
        Card(
            "Only you can open it",
            "Everything is locked on your phone before it is sent. We never receive your master password and cannot read what you store.",
        ),
        Card(
            "A way back in",
            "When you create an account you get a Recovery Kit. If you ever forget your master password, the kit and a code sent to your email get you back in.",
        ),
        Card(
            "It does the typing",
            "Sign in to apps and websites with a tap, see your two-step login codes, and get a warning when a password is weak or has leaked.",
        ),
    )

    /** Where a tour step points: one of the four bottom tabs, or the profile menu. */
    enum class Spot { VAULT, SEND, CODES, GENERATOR, MENU }

    data class Step(val spot: Spot, val title: String, val text: String)

    /** The tour, in the bottom bar's own order, then the menu. */
    val TOUR = listOf(
        Step(Spot.VAULT, "Vault", "Your saved passwords, cards and notes live here. Tap the + button to add one, and tap any item to copy or edit it."),
        Step(Spot.CODES, "Codes", "The 6-digit codes for two-step login. Add one by scanning the QR code a website shows you."),
        Step(Spot.SEND, "Send", "Share a password or a note with someone by a link that expires. They open it in any browser, with no account."),
        Step(Spot.GENERATOR, "Generator", "Makes a strong password or passphrase whenever you need a new one."),
        Step(Spot.MENU, "Your menu", "Tap your picture at the top left for Password health, Settings and What’s new. You can run this tour again from there."),
    )

    /**
     * Pure, so the rule is testable. The welcome is for a phone that has never had an
     * account on it: once seen, or once anybody has signed in here, it never returns.
     */
    fun shouldShowWelcome(seen: Boolean, hadAccount: Boolean): Boolean = !seen && !hadAccount

    /** "Welcome back" only for a phone that has been signed in before. */
    fun loginTitle(hadAccount: Boolean): String = if (hadAccount) "Welcome back" else "Sign in"

    fun loginSubtitle(hadAccount: Boolean): String =
        if (hadAccount) "Unlock your vault with your master password."
        else "Use the email and master password of your LisaVault account."

    fun shouldShowTour(alreadySeen: Boolean, userId: String?): Boolean = !alreadySeen && !userId.isNullOrBlank()

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun welcomeSeen(context: Context) = prefs(context).getBoolean(WELCOME_SEEN, false)
    fun markWelcomeSeen(context: Context) = prefs(context).edit().putBoolean(WELCOME_SEEN, true).apply()

    fun hadAccount(context: Context) = prefs(context).getBoolean(HAD_ACCOUNT, false)
    fun markHadAccount(context: Context) {
        if (!hadAccount(context)) prefs(context).edit().putBoolean(HAD_ACCOUNT, true).apply()
    }

    fun tourSeen(context: Context, userId: String?): Boolean =
        userId.isNullOrBlank() || prefs(context).getBoolean(tourKey(userId), false)

    fun markTourSeen(context: Context, userId: String?) {
        if (userId.isNullOrBlank()) return
        prefs(context).edit().putBoolean(tourKey(userId), true).apply()
    }
}

private val WELCOME_ICONS: List<ImageVector> = listOf(Icons.Filled.Key, Icons.Filled.Lock, Icons.Outlined.Shield, Icons.Filled.Bolt)

/** The welcome cards. Both ways forward are on screen the whole time. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun WelcomeScreen(onCreateAccount: () -> Unit, onSignIn: () -> Unit) {
    val cards = FirstRun.WELCOME
    val pager = rememberPagerState(pageCount = { cards.size })
    val scope = rememberCoroutineScope()
    val last = pager.currentPage == cards.lastIndex

    Column(
        Modifier
            .fillMaxSize()
            .windowInsetsPadding(WindowInsets.systemBars.union(WindowInsets.displayCutout))
            .padding(horizontal = 24.dp, vertical = 16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.weight(1f)) {
                Text(
                    stringResource(R.string.app_name),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary,
                )
                Text(
                    stringResource(R.string.app_tagline),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            // "Next" walks the cards; on the last one there is nothing left to skip to.
            if (!last) {
                TextButton(onClick = { scope.launch { pager.animateScrollToPage(pager.currentPage + 1) } }) {
                    Text("Next")
                }
            }
        }

        HorizontalPager(state = pager, modifier = Modifier.weight(1f).fillMaxWidth()) { page ->
            // Scrolls by itself: large text on a short screen must not be clipped.
            Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 4.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Surface(shape = RoundedCornerShape(20.dp), color = LvTheme.colors.brandSoft, modifier = Modifier.size(88.dp)) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(WELCOME_ICONS[page], contentDescription = null, tint = LvTheme.colors.brandOnSoft, modifier = Modifier.size(40.dp))
                    }
                }
                Spacer(Modifier.height(28.dp))
                Text(cards[page].title, style = MaterialTheme.typography.headlineMedium, textAlign = TextAlign.Center)
                Spacer(Modifier.height(12.dp))
                Text(
                    cards[page].text,
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
            }
        }

        Row(Modifier.fillMaxWidth().padding(vertical = 16.dp), horizontalArrangement = Arrangement.Center) {
            repeat(cards.size) { index ->
                Box(
                    Modifier
                        .padding(horizontal = 4.dp)
                        .height(8.dp)
                        .width(if (index == pager.currentPage) 22.dp else 8.dp)
                        .background(
                            if (index == pager.currentPage) LvTheme.colors.brandSolid else LvTheme.colors.borderStrong,
                            CircleShape,
                        ),
                )
            }
        }

        Button(
            colors = lvPrimaryButtonColors(),
            shape = ControlShape,
            onClick = onCreateAccount,
            modifier = Modifier.fillMaxWidth().height(48.dp),
        ) {
            Text("Create an account", style = MaterialTheme.typography.titleMedium)
        }
        TextButton(onClick = onSignIn, modifier = Modifier.fillMaxWidth()) {
            Text("I already have an account", style = MaterialTheme.typography.bodyMedium)
        }
    }
}

private fun spotIcon(spot: FirstRun.Spot): ImageVector = when (spot) {
    FirstRun.Spot.VAULT -> Icons.Filled.VpnKey
    FirstRun.Spot.SEND -> Icons.AutoMirrored.Filled.Send
    FirstRun.Spot.CODES -> Icons.Filled.Timer
    FirstRun.Spot.GENERATOR -> Icons.Filled.AutoAwesome
    FirstRun.Spot.MENU -> Icons.Filled.AccountCircle
}

/**
 * One tour step, drawn as a card just above the bottom bar. No scrim: the real screen for
 * the step is showing behind it (the caller switches the tab), which is the point.
 */
@Composable
fun TourCard(
    index: Int,
    onBack: () -> Unit,
    onNext: () -> Unit,
    onSkip: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val steps = FirstRun.TOUR
    val step = steps[index]
    val last = index == steps.lastIndex

    Surface(
        shape = CardShape,
        color = MaterialTheme.colorScheme.inverseSurface,
        contentColor = MaterialTheme.colorScheme.inverseOnSurface,
        shadowElevation = 8.dp,
        modifier = modifier.fillMaxWidth().padding(12.dp),
    ) {
        Column(Modifier.padding(start = 16.dp, end = 8.dp, top = 14.dp, bottom = 6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(spotIcon(step.spot), contentDescription = null, modifier = Modifier.size(22.dp))
                Spacer(Modifier.width(10.dp))
                Text(step.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                Text("${index + 1} of ${steps.size}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(end = 8.dp))
            }
            Spacer(Modifier.height(6.dp))
            Text(step.text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(end = 8.dp))
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                if (!last) TourButton("Skip", onSkip)
                Spacer(Modifier.weight(1f))
                if (index > 0) TourButton("Back", onBack)
                TourButton(if (last) "Done" else "Next", onNext, strong = true)
            }
        }
    }
}

@Composable
private fun TourButton(label: String, onClick: () -> Unit, strong: Boolean = false) {
    TextButton(onClick = onClick) {
        Text(
            label,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = if (strong) FontWeight.Bold else FontWeight.Normal,
            color = MaterialTheme.colorScheme.inverseOnSurface,
        )
    }
}
