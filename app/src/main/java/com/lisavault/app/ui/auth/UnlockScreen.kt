package com.lisavault.app.ui.auth

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.compose.foundation.layout.fillMaxWidth
import com.lisavault.app.crypto.EncString
import com.lisavault.app.crypto.KdfUnavailableException
import com.lisavault.app.crypto.BiometricVaultKey
import com.lisavault.app.data.LockReason
import com.lisavault.app.data.VaultRepository
import androidx.fragment.app.FragmentActivity
import androidx.compose.material3.OutlinedButton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.lvOutlineBorder
import com.lisavault.app.ui.theme.lvOutlineButtonColors

/**
 * The lock screen — session intact, vault key gone.
 *
 * Unlocking is entirely local: derive, unwrap, done. No network call, so nobody can
 * rate-limit-probe a server for guesses; equally, we cannot lock an attacker out after N
 * attempts. The defence is the KDF — every guess costs the same Argon2id work the real
 * user pays.
 */
@Composable
fun UnlockScreen(
    vault: VaultRepository,
    biometrics: BiometricVaultKey? = null,
    activity: FragmentActivity? = null,
    onSignOut: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val profile by vault.profile.collectAsState()
    val lockReason by vault.lockReason.collectAsState()
    val lifecycleOwner = LocalLifecycleOwner.current

    var password by remember { mutableStateOf("") }
    // busy = we are deriving a key from the master password. It disables the form, so it
    // must NEVER be set while merely waiting on the biometric sheet — that was the bug:
    // the sheet is a system window the user can dismiss, or that never appears at all if
    // the activity isn't resumed, and the screen underneath was left with a spinning
    // Unlock button and a disabled password field, with nothing able to clear it.
    var busy by remember { mutableStateOf(false) }
    /** The system sheet is up. Greys out the biometric button only — the form stays live. */
    var biometricPending by remember { mutableStateOf(false) }
    /** Cleared when the USER declines, so we don't shove the sheet back in their face. */
    var offerBiometric by remember { mutableStateOf(true) }
    var error by remember { mutableStateOf<String?>(null) }

    val biometricAvailable = biometrics != null && activity != null && biometrics.isEnabled()

    suspend fun runBiometric() {
        val helper = biometrics ?: return
        val host = activity ?: return
        biometricPending = true
        error = null
        try {
            when (val outcome = helper.unlock(host)) {
                is BiometricVaultKey.UnlockOutcome.Success -> {
                    vault.unlockWithKey(outcome.key)
                    vault.loadFromCache()
                    runCatching { vault.sync() }
                }
                // The user chose the master password. Leave them to it.
                BiometricVaultKey.UnlockOutcome.Declined -> offerBiometric = false
                // The system pulled the sheet (we went to the background). Say nothing and
                // offer again when the screen is genuinely in front of them.
                BiometricVaultKey.UnlockOutcome.Dismissed -> Unit
                BiometricVaultKey.UnlockOutcome.Unavailable -> offerBiometric = false
                is BiometricVaultKey.UnlockOutcome.Failed -> {
                    error = outcome.message
                    offerBiometric = false
                }
            }
        } catch (e: BiometricVaultKey.KeyInvalidatedException) {
            // Biometrics were re-enrolled, so the Keystore key is gone. Legitimate
            // state: fall back to the master password.
            error = e.message
            offerBiometric = false
        } catch (e: Exception) {
            error = "Biometric unlock failed: ${e.message ?: "unknown error"}"
            offerBiometric = false
        } finally {
            // Also runs when the scope is cancelled, which is the whole point: leaving the
            // screen or backgrounding the app can no longer strand this flag.
            biometricPending = false
        }
    }

    // Offer it as soon as the screen is actually IN FRONT of the user — the point of
    // biometrics is not typing a passphrase, but a prompt fired at a stopped activity
    // never appears and never calls back. repeatOnLifecycle re-runs this on every return
    // to the foreground and cancels it on the way out, so the sheet's lifetime matches
    // the screen's.
    LaunchedEffect(biometricAvailable) {
        if (!biometricAvailable) return@LaunchedEffect
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            if (offerBiometric) runBiometric()
        }
    }

    fun submit() {
        if (password.isBlank() || busy) return
        busy = true
        error = null
        scope.launch {
            try {
                // Argon2id is CPU-heavy; off the main thread so the UI keeps breathing.
                withContext(Dispatchers.Default) { vault.unlock(password) }
                vault.loadFromCache()
                runCatching { vault.sync() }
            } catch (e: Exception) {
                error = when (e) {
                    is KdfUnavailableException -> e.message
                    is EncString.DecryptionException -> "That master password is not correct."
                    else -> "Could not unlock: ${e.message ?: "unexpected error"}"
                }
                busy = false
            }
        }
    }

    AuthScaffold(
        title = "Your vault is locked",
        subtitle = profile?.email,
    ) {
        LockBadge()
        Spacer(Modifier.height(20.dp))

        when (lockReason) {
            LockReason.IDLE -> HintLine("Locked after a period of inactivity.")
            LockReason.BACKGROUND -> HintLine("Locked when you switched away.")
            else -> Unit
        }

        MasterPasswordField(
            value = password,
            onValueChange = { password = it },
            enabled = !busy,
            onSubmit = ::submit,
        )

        error?.let {
            Spacer(Modifier.height(14.dp))
            ErrorNote(it)
        }

        Spacer(Modifier.height(20.dp))
        PrimaryButton(
            text = if (busy) "Unlocking…" else "Unlock",
            enabled = password.isNotBlank(),
            loading = busy,
            onClick = ::submit,
        )

        if (biometricAvailable) {
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                colors = lvOutlineButtonColors(),
                border = lvOutlineBorder(),
                shape = ControlShape,
                onClick = { scope.launch { runBiometric() } },
                enabled = !busy && !biometricPending,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(if (biometricPending) "Waiting for biometrics…" else "Unlock with biometrics") }
        }

        Spacer(Modifier.height(6.dp))
        LinkButton("Sign out", onSignOut)
    }
}

@Composable
private fun HintLine(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = TextAlign.Center,
        modifier = Modifier.fillMaxWidth(),
    )
    Spacer(Modifier.height(14.dp))
}
