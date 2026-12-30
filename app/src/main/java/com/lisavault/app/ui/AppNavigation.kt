package com.lisavault.app.ui

import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.LvTheme
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.rememberDrawerState
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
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
import androidx.compose.ui.platform.LocalContext
import androidx.fragment.app.FragmentActivity
import com.lisavault.app.AppContainer
import com.lisavault.app.BuildConfig
import com.lisavault.app.data.LockReason
import com.lisavault.app.data.SessionStatus
import com.lisavault.app.ui.auth.LoginScreen
import com.lisavault.app.ui.auth.RecoverScreen
import com.lisavault.app.ui.auth.SignupScreen
import com.lisavault.app.ui.auth.UnlockScreen
import com.lisavault.app.ui.tools.AuthenticatorScreen
import com.lisavault.app.ui.tools.GeneratorScreen
import com.lisavault.app.ui.tools.SecurityScreen
import com.lisavault.app.ui.tools.SendScreen
import com.lisavault.app.ui.tools.SettingsScreen
import com.lisavault.app.ui.tools.WhatsNew
import com.lisavault.app.ui.vault.Onboarding
import com.lisavault.app.ui.vault.rememberOnboardingProgress
import com.lisavault.app.ui.vault.ItemDetailScreen
import com.lisavault.app.ui.vault.ItemEditorScreen
import com.lisavault.app.ui.vault.ShareItemScreen
import com.lisavault.app.crypto.BiometricVaultKey
import com.lisavault.app.ui.vault.VaultListScreen
import com.lisavault.app.vault.DecryptedCipher
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Top-level navigation, driven by session status rather than a route stack.
 *
 * The three states are the app's real structure, and they mirror the web exactly:
 *
 *   SIGNED_OUT  → sign in / sign up
 *   LOCKED      → unlock (session intact, no vault key in memory)
 *   UNLOCKED    → the vault
 *
 * Being signed in is not enough to see anything. Making that the top-level branch —
 * rather than a guard bolted onto routes — means vault content cannot be rendered while
 * locked even by mistake.
 */
// Settings is NOT a tab: it lives in the account drawer (avatar, top-left), so the bottom
// bar holds only the four things used every day.
/** Bottom-bar order is the declaration order: Vault · Send · Codes · Generator. */
private enum class Tab { VAULT, SEND, AUTHENTICATOR, GENERATOR }

private sealed interface Screen {
    data object List : Screen
    /** [from] is where back returns: the list, or the Security report the item was opened from. */
    data class Detail(val cipher: DecryptedCipher, val from: Screen = List) : Screen
    data class Edit(val cipher: DecryptedCipher?, val from: Screen = List) : Screen
    /** Share an item as a Send link; back returns to the item. */
    data class Share(val cipher: DecryptedCipher, val from: Screen = List) : Screen
    data object Settings : Screen
    data object Invite : Screen
    /** Password health — opened from the drawer (or Get started), not the bottom bar. */
    data object Security : Screen
}

@Composable
fun AppNavigation(container: AppContainer) {
    val vault = container.vault
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    val status by vault.status.collectAsState()
    val profile by vault.profile.collectAsState()
    val ciphers by vault.ciphers.collectAsState()

    var showSignup by remember { mutableStateOf(false) }
    var showRecover by remember { mutableStateOf(false) }
    // First run: welcome cards before sign-in, a short tour after the vault first opens.
    var hadAccount by remember { mutableStateOf(FirstRun.hadAccount(context)) }
    var showWelcome by remember {
        mutableStateOf(FirstRun.shouldShowWelcome(FirstRun.welcomeSeen(context), FirstRun.hadAccount(context)))
    }
    var tourStep by remember { mutableStateOf<Int?>(null) }
    var tab by remember { mutableStateOf(Tab.VAULT) }
    var screen by remember { mutableStateOf<Screen>(Screen.List) }

    LaunchedEffect(Unit) { vault.bootstrap() }

    // Any change of state closes whatever was open, so a locked vault can never leave a
    // decrypted screen behind it.
    LaunchedEffect(status) {
        if (status != SessionStatus.UNLOCKED) {
            screen = Screen.List
            tab = Tab.VAULT
        }
        if (status == SessionStatus.UNLOCKED) {
            // Recovery ends by applying a session; clear the flags so signing out later
            // lands on the login screen rather than back inside the finished flow.
            showRecover = false
            showSignup = false
        }
        if (status == SessionStatus.UNLOCKED || status == SessionStatus.LOCKED) {
            // Somebody has an account on this phone: no welcome cards again, and the
            // sign-in screen may say "Welcome back" from now on.
            FirstRun.markHadAccount(context)
            hadAccount = true
            showWelcome = false
        }
    }

    // The tour, once per account on this phone, when the vault first opens.
    LaunchedEffect(status, profile?.id) {
        if (status != SessionStatus.UNLOCKED) {
            tourStep = null
        } else if (tourStep == null && FirstRun.shouldShowTour(FirstRun.tourSeen(context, profile?.id), profile?.id)) {
            tourStep = 0
        }
    }
    fun endTour() {
        FirstRun.markTourSeen(context, profile?.id)
        tourStep = null
        tab = Tab.VAULT
    }

    // Idle auto-lock. The most valuable security feature here, because the realistic
    // threat to a phone is not cryptanalysis — it is someone else picking it up.
    val autoLockMinutes = profile?.prefs?.autoLockMinutes ?: 30
    LaunchedEffect(status, autoLockMinutes) {
        if (status == SessionStatus.UNLOCKED && autoLockMinutes > 0) {
            delay(autoLockMinutes * 60_000L)
            vault.lock(LockReason.IDLE)
        }
    }

    fun copy(value: String) = copyToClipboard(context, value)

    // Offer fingerprint / face unlock once, after the master password has opened the vault
    // (sign-in, sign-up or unlock). Decided when the vault opens; see BiometricOffer.
    val activity = context as? FragmentActivity
    var offerBiometric by remember { mutableStateOf(false) }
    var offerBusy by remember { mutableStateOf(false) }
    var offerError by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(status, profile?.id) {
        offerError = null
        offerBiometric = status == SessionStatus.UNLOCKED && activity != null &&
            BiometricOffer.shouldOffer(
                available = container.biometrics.availability() == BiometricVaultKey.Availability.AVAILABLE,
                enabled = container.biometrics.isEnabled(),
                alreadyAsked = BiometricOffer.wasAsked(context, profile?.id),
                userId = profile?.id,
            )
    }

    when (status) {
        SessionStatus.LOADING -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            CircularProgressIndicator()
        }

        SessionStatus.SIGNED_OUT ->
            if (showWelcome) {
                WelcomeScreen(
                    onCreateAccount = {
                        FirstRun.markWelcomeSeen(context)
                        showWelcome = false
                        showSignup = true
                    },
                    onSignIn = {
                        FirstRun.markWelcomeSeen(context)
                        showWelcome = false
                    },
                )
            } else if (showRecover) {
                RecoverScreen(
                    vault = vault,
                    api = container.api,
                    onBackToLogin = { showRecover = false },
                )
            } else if (showSignup) {
                SignupScreen(
                    vault = vault,
                    api = container.api,
                    onBackToLogin = { showSignup = false },
                )
            } else {
                LoginScreen(
                    vault = vault,
                    onSignUp = { showSignup = true },
                    onRecover = { showRecover = true },
                    returning = hadAccount,
                )
            }

        SessionStatus.LOCKED -> UnlockScreen(
            vault = vault,
            biometrics = container.biometrics,
            activity = context as? FragmentActivity,
            onSignOut = { scope.launch { vault.signOut() } },
        )

        SessionStatus.UNLOCKED -> when (val current = screen) {
            is Screen.Detail -> {
                // Back returns to the list. Without this the system back closes the app
                // and the user has to unlock again just to leave an item.
                BackHandler { screen = current.from }
                ItemDetailScreen(
                cipher = current.cipher,
                clipboardClearSeconds = profile?.prefs?.clipboardClearSeconds ?: 30,
                    onEdit = { screen = Screen.Edit(current.cipher, from = current.from) },
                    onBack = { screen = current.from },
                    onShare = { screen = Screen.Share(current.cipher, from = current.from) },
                    onRemovePasskey = { credentialId ->
                        scope.launch {
                            // Back to the list either way; a failed save leaves the passkey in place.
                            runCatching {
                                vault.updateCipher(
                                    current.cipher.id,
                                    com.lisavault.app.passkey.PasskeyStore.withoutPasskey(current.cipher.data, credentialId),
                                    current.cipher.folderId,
                                )
                            }
                            screen = current.from
                        }
                    },
                )
            }

            is Screen.Share -> {
                BackHandler { screen = Screen.Detail(current.cipher, current.from) }
                ShareItemScreen(
                    vault = vault,
                    cipher = current.cipher,
                    onCopy = ::copy,
                    onBack = { screen = Screen.Detail(current.cipher, current.from) },
                )
            }

            is Screen.Edit -> {
                // Back out of the editor to wherever the user came from.
                BackHandler { screen = current.cipher?.let { Screen.Detail(it, current.from) } ?: current.from }
                ItemEditorScreen(
                vault = vault,
                existing = current.cipher,
                    onDone = { screen = Screen.List },
                    onCancel = {
                        screen = current.cipher?.let { Screen.Detail(it, current.from) } ?: current.from
                    },
                )
            }

            Screen.Security -> {
                BackHandler { screen = Screen.List }
                SecurityScreen(
                    vault = vault,
                    breachChecker = container.breachChecker,
                    // "Fix" jumps straight to the item — a report you can't act on from is
                    // just a list of bad news. Back from the item returns to the report.
                    onOpenItem = { screen = Screen.Detail(it, from = Screen.Security) },
                    navigationIcon = {
                        IconButton(onClick = { screen = Screen.List }) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                        }
                    },
                )
            }

            Screen.Invite -> {
                BackHandler { screen = Screen.List }
                com.lisavault.app.ui.tools.InviteScreen(
                    vault = vault,
                    onCopy = ::copy,
                    onBack = { screen = Screen.List },
                )
            }

            Screen.Settings -> {
                BackHandler { screen = Screen.List }
                SettingsScreen(
                    vault = vault,
                    biometrics = container.biometrics,
                    onSignOut = { scope.launch { vault.signOut() } },
                    onBack = { screen = Screen.List },
                )
            }

            Screen.List -> {
                val drawerState = rememberDrawerState(DrawerValue.Closed)
                val onboarding = rememberOnboardingProgress(vault)
                var whatsNewUnseen by remember { mutableStateOf(WhatsNew.isUnseen(context, BuildConfig.VERSION_NAME)) }
                val email = profile?.email.orEmpty()
                val name = profile?.name.orEmpty().trim()
                val initial = avatarInitial(name, email)

                fun closeDrawerThen(action: () -> Unit) {
                    scope.launch { drawerState.close() }
                    action()
                }
                val avatar: @Composable () -> Unit = {
                    DrawerAvatarButton(initial = initial, onClick = { scope.launch { drawerState.open() } })
                }

                // From a tool tab, back returns to the vault rather than leaving the app.
                BackHandler(enabled = tab != Tab.VAULT) { tab = Tab.VAULT }
                // Declared after, so it wins while the drawer is open.
                BackHandler(enabled = drawerState.isOpen) { scope.launch { drawerState.close() } }

                ModalNavigationDrawer(
                    drawerState = drawerState,
                    // Swipe only closes it: an edge swipe to open fights the filter chips'
                    // horizontal scroll. The avatar is the way in.
                    gesturesEnabled = drawerState.isOpen,
                    drawerContent = {
                        AppDrawerContent(
                            initial = initial,
                            displayName = name.ifBlank { email },
                            email = email,
                            versionName = BuildConfig.VERSION_NAME,
                            whatsNewUnseen = whatsNewUnseen,
                            onboardingDone = onboarding.done,
                            onboardingTotal = onboarding.total,
                            onOpenSettings = { closeDrawerThen { screen = Screen.Settings } },
                            onOpenSecurity = { closeDrawerThen { screen = Screen.Security } },
                            onOpenInvite = { closeDrawerThen { screen = Screen.Invite } },
                            onOpenWhatsNew = {
                                closeDrawerThen {
                                    WhatsNew.markSeen(context, BuildConfig.VERSION_NAME)
                                    whatsNewUnseen = false
                                    runCatching {
                                        context.startActivity(
                                            android.content.Intent(
                                                android.content.Intent.ACTION_VIEW,
                                                android.net.Uri.parse(WhatsNew.url(BuildConfig.WEB_BASE)),
                                            ),
                                        )
                                    }
                                }
                            },
                            onOpenTour = {
                                closeDrawerThen {
                                    tab = Tab.VAULT
                                    tourStep = 0
                                }
                            },
                            onOpenGetStarted = {
                                closeDrawerThen {
                                    val uid = vault.profile.value?.id
                                    Onboarding.set(context, uid, Onboarding.HIDDEN, false)
                                    Onboarding.set(context, uid, Onboarding.EXPANDED, true)
                                    tab = Tab.VAULT
                                }
                            },
                        )
                    },
                ) {
                    Scaffold(
                        bottomBar = {
                            NavigationBar {
                                NavigationBarItem(
                                    selected = tab == Tab.VAULT,
                                    onClick = { tab = Tab.VAULT },
                                    icon = { Icon(Icons.Filled.VpnKey, contentDescription = null) },
                                    label = { Text("Vault") },
                                )
                                NavigationBarItem(
                                    selected = tab == Tab.AUTHENTICATOR,
                                    onClick = { tab = Tab.AUTHENTICATOR },
                                    icon = { Icon(Icons.Filled.Timer, contentDescription = null) },
                                    label = { Text("Codes") },
                                )
                                NavigationBarItem(
                                    selected = tab == Tab.SEND,
                                    onClick = { tab = Tab.SEND },
                                    icon = { Icon(Icons.AutoMirrored.Filled.Send, contentDescription = null) },
                                    label = { Text("Send") },
                                )
                                NavigationBarItem(
                                    selected = tab == Tab.GENERATOR,
                                    onClick = { tab = Tab.GENERATOR },
                                    icon = { Icon(Icons.Filled.AutoAwesome, contentDescription = null) },
                                    label = { Text("Generator") },
                                )
                            }
                        },
                        floatingActionButton = {
                            // Hidden during the tour: its card sits where the button is.
                            if (tab == Tab.VAULT && tourStep == null) {
                                FloatingActionButton(
                                    onClick = { screen = Screen.Edit(null) },
                                    // The web's primary action: gold fill, near-black icon.
                                    containerColor = LvTheme.colors.brandSolid,
                                    contentColor = LvTheme.colors.brandFg,
                                    shape = ControlShape,
                                ) {
                                    Icon(Icons.Filled.Add, contentDescription = "New item")
                                }
                            }
                        },
                    ) { padding ->
                        Box(Modifier.padding(padding)) {
                            when (tab) {
                                Tab.VAULT -> VaultListScreen(
                                    vault = vault,
                                    onOpenItem = { screen = Screen.Detail(it) },
                                    onOpenSecurity = { screen = Screen.Security },
                                    navigationIcon = avatar,
                                )
                                Tab.SEND -> SendScreen(
                                    vault = vault,
                                    onCopy = ::copy,
                                    navigationIcon = avatar,
                                    showCreateButton = tourStep == null,
                                )
                                Tab.GENERATOR -> GeneratorScreen(
                                    onCopy = ::copy,
                                    onBack = { tab = Tab.VAULT },
                                    navigationIcon = avatar,
                                )
                                Tab.AUTHENTICATOR -> AuthenticatorScreen(
                                    vault = vault,
                                    ciphers = ciphers,
                                    onCopy = ::copy,
                                    navigationIcon = avatar,
                                    biometrics = container.biometrics,
                                    activity = activity,
                                    onOpenItem = { screen = Screen.Detail(it) },
                                    showScanButton = tourStep == null,
                                )
                            }
                            tourStep?.let { step ->
                                // Show the real screen each step talks about.
                                fun go(to: Int) {
                                    tourStep = to
                                    tab = when (FirstRun.TOUR[to].spot) {
                                        FirstRun.Spot.SEND -> Tab.SEND
                                        FirstRun.Spot.CODES -> Tab.AUTHENTICATOR
                                        FirstRun.Spot.GENERATOR -> Tab.GENERATOR
                                        FirstRun.Spot.VAULT, FirstRun.Spot.MENU -> Tab.VAULT
                                    }
                                }
                                TourCard(
                                    index = step,
                                    onBack = { go(step - 1) },
                                    onNext = { if (step == FirstRun.TOUR.lastIndex) endTour() else go(step + 1) },
                                    onSkip = { endTour() },
                                    modifier = Modifier.align(Alignment.BottomCenter),
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    // Drawn over the vault. The prompt itself is fired from a button tap, so the activity
    // is RESUMED — never from a bare LaunchedEffect (see BiometricVaultKey.prompt).
    // One thing at a time: the fingerprint question waits until the tour is over.
    if (offerBiometric && tourStep == null && status == SessionStatus.UNLOCKED && activity != null) {
        BiometricOfferDialog(
            busy = offerBusy,
            error = offerError,
            onTurnOn = {
                offerBusy = true
                offerError = null
                scope.launch {
                    val ok = runCatching { container.biometrics.enable(activity, vault.requireVaultKey()) }
                        .getOrDefault(false)
                    offerBusy = false
                    if (ok) {
                        BiometricOffer.markAsked(context, profile?.id)
                        offerBiometric = false
                    } else {
                        offerError = "It wasn't turned on. Try again, or choose Not now — the switch is in Settings."
                    }
                }
            },
            onNotNow = {
                BiometricOffer.markAsked(context, profile?.id)
                offerBiometric = false
            },
        )
    }
}

private fun copyToClipboard(context: Context, value: String) {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    manager.setPrimaryClip(ClipData.newPlainText("LisaVault", value))
}
