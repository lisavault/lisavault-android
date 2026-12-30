package com.lisavault.app.ui.auth

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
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
import com.lisavault.app.crypto.VaultKeys
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.data.api.ApiException
import com.lisavault.app.data.api.LisaVaultApi
import com.lisavault.app.data.api.RegisterCompleteRequest
import com.lisavault.app.data.api.SessionResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Signup, in four steps: email → emailed code → master password → Recovery Kit.
 *
 * Step 3 is where the account really exists: keys are generated on the device, the vault
 * key is wrapped twice, and only ciphertext plus a derived hash is posted.
 *
 * ⚠️  Step 4 carries a trap the web fell into. Applying the session as soon as the
 *     account is created flips the app to UNLOCKED, and the navigation immediately
 *     replaces this screen with the vault — so the Recovery Kit is **never shown**, and
 *     the account exists with no recovery path at all. The session is therefore held in
 *     [pendingSession] and only applied when the user acknowledges the kit.
 */
private enum class Step { EMAIL, CODE, PASSWORD, KIT }

@Composable
fun SignupScreen(
    vault: VaultRepository,
    api: LisaVaultApi,
    onBackToLogin: () -> Unit,
) {
    val scope = rememberCoroutineScope()

    var step by remember { mutableStateOf(Step.EMAIL) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var mailDegraded by remember { mutableStateOf(false) }

    var email by remember { mutableStateOf("") }
    // Filled in by Play when the friend installed from an invite link; typed otherwise.
    val inviteStore = androidx.compose.ui.platform.LocalContext.current.let { ctx -> remember { com.lisavault.app.vault.InviteCodeStore(ctx) } }
    var inviteCode by remember { mutableStateOf(inviteStore.pending().orEmpty()) }
    var inviteBoxOpen by remember { mutableStateOf(false) }
    var code by remember { mutableStateOf("") }
    var registrationToken by remember { mutableStateOf("") }

    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var hint by remember { mutableStateOf("") }
    var understood by remember { mutableStateOf(false) }

    var recoveryCode by remember { mutableStateOf("") }
    var kitSaved by remember { mutableStateOf(false) }

    // Held back until the kit is acknowledged — see the class note above.
    var pendingSession by remember { mutableStateOf<Pair<SessionResponse, ByteArray>?>(null) }

    fun fail(e: Exception, fallback: String) {
        error = when (e) {
            is KdfUnavailableException -> e.message
            is ApiException -> e.message
            else -> "$fallback: ${e.message ?: "unexpected error"}"
        }
        busy = false
    }

    // Same trap as recovery: without this, back from any signup step exits the app.
    // The KIT step swallows it — the account exists by then and its Recovery Kit is the
    // only copy, so leaving here would create an account with no way back into it.
    BackHandler {
        when (step) {
            Step.EMAIL -> onBackToLogin()
            Step.CODE -> { step = Step.EMAIL; error = null }
            Step.PASSWORD -> { step = Step.CODE; error = null }
            Step.KIT -> Unit
        }
    }

    when (step) {
        Step.EMAIL -> AuthScaffold(
            title = "Create your vault",
            subtitle = "Free, unlimited passwords. No card needed.",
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
            Spacer(Modifier.height(12.dp))
            // Quiet on purpose: most people have no code, and an always-visible code box
            // makes a sign-up screen look like a coupon page. The box opens only on a tap.
            when {
                inviteBoxOpen -> OutlinedTextField(
                    value = inviteCode,
                    onValueChange = { inviteCode = it.uppercase().take(8) },
                    label = { Text("Invite code") },
                    singleLine = true,
                    enabled = !busy,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                com.lisavault.app.vault.InviteCode.clean(inviteCode) != null -> Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Invited by a friend",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        "Change",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier
                            .clickable(enabled = !busy) { inviteBoxOpen = true }
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                    )
                }
                else -> Text(
                    "Have an invite code?",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier
                        .clickable(enabled = !busy) { inviteBoxOpen = true }
                        .padding(vertical = 8.dp),
                )
            }
            error?.let { Spacer(Modifier.height(14.dp)); ErrorNote(it) }
            Spacer(Modifier.height(20.dp))
            PrimaryButton("Continue", enabled = email.isNotBlank(), loading = busy) {
                busy = true; error = null
                scope.launch {
                    try {
                        val response = api.registerStart(email.trim())
                        mailDegraded = response.emailDelivery == "degraded"
                        step = Step.CODE
                        busy = false
                    } catch (e: Exception) { fail(e, "Could not send the code") }
                }
            }
            LinkButton("Already have an account? Sign in", onBackToLogin)
        }

        Step.CODE -> AuthScaffold(
            title = "Confirm your email",
            subtitle = "We sent a 6-digit code to $email.",
        ) {
            if (mailDegraded) {
                // Only possible in development, where the server logs the code instead.
                ErrorNote(
                    "No email was actually sent — the server couldn't reach its mail " +
                        "provider and printed your code to its console instead.",
                )
                Spacer(Modifier.height(14.dp))
            }
            OutlinedTextField(
                value = code,
                onValueChange = { code = it.filter(Char::isDigit).take(6) },
                label = { Text("Verification code") },
                singleLine = true,
                enabled = !busy,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            error?.let { Spacer(Modifier.height(14.dp)); ErrorNote(it) }
            Spacer(Modifier.height(20.dp))
            PrimaryButton("Verify email", enabled = code.length == 6, loading = busy) {
                busy = true; error = null
                scope.launch {
                    try {
                        registrationToken = api.registerVerify(email.trim(), code).registrationToken
                        step = Step.PASSWORD
                        busy = false
                    } catch (e: Exception) { fail(e, "That code did not work") }
                }
            }
            LinkButton("Change email", { step = Step.EMAIL; error = null })
        }

        Step.PASSWORD -> AuthScaffold(
            title = "Choose a master password",
            subtitle = "This one password protects everything else.",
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
                    "I understand this password can't be reset. It never reaches the " +
                        "servers, so only my Recovery Kit can get me back in.",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(start = 4.dp),
                )
            }

            error?.let { Spacer(Modifier.height(14.dp)); ErrorNote(it) }
            Spacer(Modifier.height(20.dp))

            PrimaryButton(
                text = if (busy) "Generating your keys…" else "Create vault",
                enabled = understood && password.length >= 12 && password == confirm,
                loading = busy,
            ) {
                busy = true; error = null
                scope.launch {
                    try {
                        // All of this happens on this device. Off the main thread —
                        // Argon2id at 64 MiB is deliberately expensive.
                        val account = withContext(Dispatchers.Default) {
                            VaultKeys.createAccountKeys(email.trim(), password, AccountKdf.ACCOUNT_KDF)
                        }

                        val session = api.registerComplete(
                            RegisterCompleteRequest(
                                registrationToken = registrationToken,
                                authHash = account.authHash,
                                kdf = account.kdf,
                                protectedSymmetricKey = account.protectedSymmetricKey,
                                protectedSymmetricKeyRecovery = account.protectedSymmetricKeyRecovery,
                                recoveryVerifier = account.recoveryVerifier,
                                publicKey = account.publicKey,
                                protectedPrivateKey = account.protectedPrivateKey,
                                pqPublicKey = account.pqPublicKey,
                                protectedPqPrivateKey = account.protectedPqPrivateKey,
                                masterPasswordHint = hint,
                                referralCode = com.lisavault.app.vault.InviteCode.clean(inviteCode),
                            ),
                        )
                        // Sent once. A later account on this phone is not this friend's invite.
                        inviteStore.clear()

                        // Do NOT apply the session yet — the kit is the only copy.
                        pendingSession = session to account.vaultKey
                        recoveryCode = account.recoveryCode
                        step = Step.KIT
                        busy = false
                    } catch (e: Exception) { fail(e, "Could not create your account") }
                }
            }
        }

        Step.KIT -> RecoveryKitScreen(
            recoveryCode = recoveryCode,
            email = email,
            saved = kitSaved,
            onSavedChange = { kitSaved = it },
            onContinue = {
                pendingSession?.let { (session, key) -> vault.applySession(session, key) }
            },
        )
    }
}
