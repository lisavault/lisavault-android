package com.lisavault.app.ui.auth

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.text.KeyboardOptions
import com.lisavault.app.crypto.KdfUnavailableException
import com.lisavault.app.crypto.EncString
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.data.api.ApiException
import kotlinx.coroutines.launch

/**
 * Sign in.
 *
 *   1. prelogin  — fetch this account's KDF parameters
 *   2. derive    — Argon2id on this device; the master password never leaves
 *   3. login     — send only the derived authHash, get back the WRAPPED vault key
 *
 * The wrapped key is then unwrapped locally, which is what proves the password. A server
 * that wanted to could lie about step 3 and still learn nothing.
 */
@Composable
fun LoginScreen(
    vault: VaultRepository,
    onSignUp: () -> Unit,
    onRecover: () -> Unit,
    /** Has anybody signed in on this phone before? A fresh install must not say "Welcome back". */
    returning: Boolean = true,
) {
    val scope = rememberCoroutineScope()

    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var totp by remember { mutableStateOf("") }
    var needsTotp by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    fun submit() {
        if (email.isBlank() || password.isBlank()) return
        busy = true
        error = null
        scope.launch {
            try {
                val outcome = vault.login(email.trim(), password, totp.ifBlank { null })
                if (outcome is VaultRepository.LoginOutcome.TwoFactorRequired) {
                    needsTotp = true
                    busy = false
                }
                // On success the repository flips status to UNLOCKED and the nav host
                // swaps this screen out.
            } catch (e: Exception) {
                // Three different failures, and conflating them is how a broken
                // environment gets misreported as a bad password.
                error = when (e) {
                    is KdfUnavailableException -> e.message
                    is EncString.DecryptionException -> "Incorrect email or master password."
                    is ApiException -> e.message
                    else -> "Could not sign in: ${e.message ?: "unexpected error"}"
                }
                busy = false
            }
        }
    }

    AuthScaffold(
        title = com.lisavault.app.ui.FirstRun.loginTitle(returning),
        subtitle = com.lisavault.app.ui.FirstRun.loginSubtitle(returning),
    ) {
        OutlinedTextField(
            value = email,
            onValueChange = { email = it },
            label = { Text("Email") },
            singleLine = true,
            enabled = !busy && !needsTotp,
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Email,
                imeAction = ImeAction.Next,
            ),
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier.fillMaxWidth(),
        )

        Spacer(Modifier.height(14.dp))

        MasterPasswordField(
            value = password,
            onValueChange = { password = it },
            enabled = !busy && !needsTotp,
            onSubmit = ::submit,
        )

        if (needsTotp) {
            Spacer(Modifier.height(14.dp))
            OutlinedTextField(
                value = totp,
                onValueChange = { totp = it.filter(Char::isDigit).take(6) },
                label = { Text("Authentication code") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            )
        }

        error?.let {
            Spacer(Modifier.height(14.dp))
            ErrorNote(it)
        }

        Spacer(Modifier.height(20.dp))
        PrimaryButton(
            text = if (busy) "Unlocking…" else "Unlock vault",
            enabled = email.isNotBlank() && password.isNotBlank(),
            loading = busy,
            onClick = ::submit,
        )

        Spacer(Modifier.height(6.dp))
        LinkButton("Create an account", onSignUp)
        LinkButton("Forgotten your master password?", onRecover)
    }
}
