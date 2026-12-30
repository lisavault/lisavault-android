package com.lisavault.app.ui.auth

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.lisavault.app.crypto.AccountKdf
import com.lisavault.app.crypto.KdfParams
import com.lisavault.app.crypto.KdfUnavailableException
import com.lisavault.app.crypto.Recovery
import com.lisavault.app.crypto.VaultKeys
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.data.api.ApiException
import com.lisavault.app.data.api.LisaVaultApi
import com.lisavault.app.data.api.RecoverCompleteRequest
import com.lisavault.app.data.api.RecoverVerifyRequest
import com.lisavault.app.data.api.SessionResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Account recovery — getting back in with the Recovery Kit after forgetting the master
 * password.
 *
 * This is the flow that justifies the whole two-wrap design. The vault key was wrapped
 * twice at signup: once under the master password, once under the Recovery Kit. Recovery
 * unwraps it with the *kit*, re-wraps the **same key** under a new password, and uploads
 * only the 32-byte wrappers. **Not one stored item is re-encrypted**, and the server never
 * sees the key at any point.
 *
 * Four steps, mirroring the web's `RecoverPage`:
 *
 *   EMAIL    → `auth/recover/start` emails a code
 *   VERIFY   → code **and** Recovery Kit; the server returns the recovery-wrapped key
 *   PASSWORD → unwrap locally, choose a new master password, re-wrap, upload
 *   KIT      → the **new** Recovery Kit, shown once
 *
 * Two things are load-bearing:
 *
 *  1. **Both factors are required.** The emailed code alone can't recover an account, and
 *     neither can a stolen kit. Someone with access to the mailbox still cannot get in.
 *  2. **🔴 The session is DEFERRED.** Recovery mints a *replacement* kit — the old one no
 *     longer opens the vault. Applying the session early flips the app to UNLOCKED and
 *     navigates away, leaving the user with no working recovery path at all. The same bug
 *     shipped on the web's signup once. [pendingSession] is applied only when the user
 *     acknowledges the new kit.
 */
private enum class RecoverStep { EMAIL, VERIFY, PASSWORD, KIT }

@Composable
fun RecoverScreen(
    vault: VaultRepository,
    api: LisaVaultApi,
    onBackToLogin: () -> Unit,
) {
    val scope = rememberCoroutineScope()

    var step by remember { mutableStateOf(RecoverStep.EMAIL) }
    var email by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var kitCode by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var hint by remember { mutableStateOf("") }
    var understood by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    // Carried between steps.
    var recoveryToken by remember { mutableStateOf("") }
    var protectedRecovery by remember { mutableStateOf("") }
    // 🔴 The constant, never the server's word. This used to be assigned from
    // `response.kdf` below and then fed straight into completeRecovery — the same
    // server-chooses-your-KDF shape as the login bug, in the flow a locked-out user
    // reaches for. AccountKdf.resolve() returns the compiled-in value and throws if the
    // server states anything else.
    var accountKdf by remember { mutableStateOf(AccountKdf.ACCOUNT_KDF) }

    // The new kit, and the session it unlocks — held back until acknowledged.
    var newRecoveryCode by remember { mutableStateOf("") }
    var kitSaved by remember { mutableStateOf(false) }
    var pendingSession by remember { mutableStateOf<Pair<SessionResponse, ByteArray>?>(null) }

    /**
     * Never blame the user's input for a local failure. The web learned this the hard way
     * when a blocked WASM module surfaced as "check your master password".
     */
    fun fail(e: Exception, fallback: String) {
        error = when (e) {
            is ApiException -> e.message
            is KdfUnavailableException ->
                "This device couldn't run the key derivation. ${e.message.orEmpty()}".trim()
            else -> e.message ?: fallback
        }
        busy = false
    }

    // Step-wise back. Without this the system back gesture LEAVES THE APP from a
    // multi-step flow — verified on a device, and the same bug the vault screens had.
    //
    // On the KIT step it is deliberately swallowed: the replacement kit has already been
    // issued and the old one is dead, so backing out here would strand the account with
    // no working recovery path. The only way off that step is acknowledging the kit.
    BackHandler {
        when (step) {
            RecoverStep.EMAIL -> onBackToLogin()
            RecoverStep.VERIFY -> { step = RecoverStep.EMAIL; error = null }
            RecoverStep.PASSWORD -> { step = RecoverStep.VERIFY; error = null }
            RecoverStep.KIT -> Unit
        }
    }

    when (step) {
        RecoverStep.EMAIL -> AuthScaffold(
            title = "Recover your account",
            subtitle = "You'll need the Recovery Kit you saved when you signed up, and " +
                "access to your email. Both — one alone isn't enough.",
        ) {
            OutlinedTextField(
                value = email,
                onValueChange = { email = it },
                label = { Text("Email") },
                singleLine = true,
                enabled = !busy,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            )

            error?.let { Spacer(Modifier.height(14.dp)); ErrorNote(it) }
            Spacer(Modifier.height(20.dp))

            PrimaryButton(
                text = if (busy) "Sending…" else "Send code",
                enabled = email.contains("@"),
                loading = busy,
            ) {
                busy = true; error = null
                scope.launch {
                    try {
                        api.recoverStart(email.trim())
                        // Answers identically whether or not the address exists — an
                        // account's existence is not ours to confirm.
                        step = RecoverStep.VERIFY
                        busy = false
                    } catch (e: Exception) { fail(e, "Could not send the code") }
                }
            }
            LinkButton("Back to sign in", onBackToLogin)
        }

        RecoverStep.VERIFY -> AuthScaffold(
            title = "Confirm it's you",
            subtitle = "Enter the code we emailed, and your Recovery Kit.",
        ) {
            OutlinedTextField(
                value = code,
                onValueChange = { code = it.filter(Char::isDigit).take(6) },
                label = { Text("Emailed code") },
                singleLine = true,
                enabled = !busy,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(14.dp))
            OutlinedTextField(
                value = kitCode,
                onValueChange = { kitCode = it },
                label = { Text("Recovery Kit") },
                placeholder = { Text("BS1-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX") },
                singleLine = true,
                enabled = !busy,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                "Dashes and capitals don't matter.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp),
            )

            error?.let { Spacer(Modifier.height(14.dp)); ErrorNote(it) }
            Spacer(Modifier.height(20.dp))

            PrimaryButton(
                text = if (busy) "Checking…" else "Continue",
                enabled = code.length == 6 && kitCode.isNotBlank(),
                loading = busy,
            ) {
                busy = true; error = null
                scope.launch {
                    try {
                        // Check the format here so a mistyped kit is a clear message rather
                        // than a failed round trip.
                        if (!Recovery.isValidFormat(kitCode)) {
                            error = "That doesn't look like a Recovery Kit code. It starts " +
                                "with BS1- and has 32 letters and digits."
                            busy = false
                            return@launch
                        }

                        // Only the verifier goes to the server. The half that unwraps the
                        // vault key never leaves this device.
                        val material = Recovery.deriveMaterial(kitCode)
                        val response = api.recoverVerify(
                            RecoverVerifyRequest(
                                email = email.trim(),
                                code = code,
                                recoveryVerifier = material.recoveryVerifier,
                            ),
                        )

                        recoveryToken = response.recoveryToken
                        protectedRecovery = response.protectedSymmetricKeyRecovery
                        accountKdf = AccountKdf.resolve(response.kdf)
                        step = RecoverStep.PASSWORD
                        busy = false
                    } catch (e: Exception) { fail(e, "Could not verify that") }
                }
            }
            LinkButton("Use a different email", { step = RecoverStep.EMAIL; error = null })
        }

        RecoverStep.PASSWORD -> AuthScaffold(
            title = "Choose a new master password",
            subtitle = "Your vault items stay exactly as they are — only the lock changes.",
        ) {
            MasterPasswordField(password, { password = it }, enabled = !busy)
            Spacer(Modifier.height(14.dp))
            MasterPasswordField(confirm, { confirm = it }, label = "Confirm", enabled = !busy)
            Spacer(Modifier.height(14.dp))
            OutlinedTextField(
                value = hint,
                onValueChange = { hint = it },
                label = { Text("Hint (optional)") },
                singleLine = true,
                enabled = !busy,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            )

            Spacer(Modifier.height(14.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = understood, onCheckedChange = { understood = it }, enabled = !busy)
                Text(
                    "I understand this replaces my Recovery Kit — the old one will stop " +
                        "working, and I'll need to save the new one.",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(start = 4.dp),
                )
            }

            error?.let { Spacer(Modifier.height(14.dp)); ErrorNote(it) }
            Spacer(Modifier.height(20.dp))

            PrimaryButton(
                text = if (busy) "Re-locking your vault…" else "Set new password",
                enabled = understood && password.length >= 12 && password == confirm,
                loading = busy,
            ) {
                busy = true; error = null
                scope.launch {
                    try {
                        // The whole recovery happens here, on this device: unwrap with the
                        // kit, re-wrap under the new password, mint a replacement kit.
                        // Argon2id at 64 MiB — never on the main thread.
                        val result = withContext(Dispatchers.Default) {
                            VaultKeys.completeRecovery(
                                email = email.trim(),
                                recoveryCode = kitCode,
                                protectedSymmetricKeyRecovery = protectedRecovery,
                                newPassword = password,
                                kdf = accountKdf,
                            )
                        }

                        val session = api.recoverComplete(
                            RecoverCompleteRequest(
                                recoveryToken = recoveryToken,
                                authHash = result.authHash,
                                kdf = result.kdf,
                                protectedSymmetricKey = result.protectedSymmetricKey,
                                protectedSymmetricKeyRecovery = result.protectedSymmetricKeyRecovery,
                                recoveryVerifier = result.recoveryVerifier,
                                masterPasswordHint = hint,
                            ),
                        )

                        // 🔴 Do NOT apply the session yet — see the header. The new kit is
                        // the only copy, and applying it here navigates this screen away.
                        pendingSession = session to result.vaultKey
                        newRecoveryCode = result.recoveryCode
                        step = RecoverStep.KIT
                        busy = false
                    } catch (e: Exception) {
                        // The most likely cause by far is a kit that doesn't match this
                        // account — the unwrap fails locally, before any request.
                        fail(e, "Could not recover the account. Check your Recovery Kit.")
                    }
                }
            }
        }

        RecoverStep.KIT -> RecoveryKitScreen(
            recoveryCode = newRecoveryCode,
            email = email,
            saved = kitSaved,
            onSavedChange = { kitSaved = it },
            onContinue = {
                pendingSession?.let { (session, key) -> vault.applySession(session, key) }
            },
        )
    }
}
