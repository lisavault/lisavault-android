package com.lisavault.app.autofill

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.lisavault.app.LisaVaultApplication
import com.lisavault.app.data.SessionStatus
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.ui.auth.AuthScaffold
import com.lisavault.app.ui.auth.ErrorNote
import com.lisavault.app.ui.auth.LinkButton
import com.lisavault.app.ui.auth.PrimaryButton
import com.lisavault.app.ui.auth.UnlockScreen
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.LisaVaultTheme
import com.lisavault.app.vault.CipherType
import kotlinx.coroutines.launch
import java.time.Instant

/**
 * "Save this login?" — shown after the user typed a login in another app or on a website
 * and accepted Android's save prompt.
 *
 * The user unlocks if the vault is locked (the usual case), sees exactly what will be
 * saved, can correct the name and username, and confirms. Nothing reaches the vault
 * before that tap. When the same site and username are already saved with a different
 * password, the screen offers to update that login instead of adding a second one.
 *
 * The login itself comes from [PendingAutofillSave] (memory), not from the Intent.
 */
@RequiresApi(Build.VERSION_CODES.O)
class AutofillSaveActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // The password is on this screen: no screenshots, no recents preview.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()

        val container = (application as LisaVaultApplication).container
        val captured = PendingAutofillSave.peek()

        if (captured == null) {
            // The app was closed between the prompt and this screen. Nothing to save.
            finish()
            return
        }

        val appLabel = captured.packageName
            ?.takeIf { captured.webDomain.isNullOrBlank() }
            ?.let { pkg ->
                runCatching {
                    packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
                }.getOrNull()
            }

        setContent {
            LisaVaultTheme {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    val status by container.vault.status.collectAsState()

                    // A cold start (the app was not running) has not restored the session yet.
                    LaunchedEffect(Unit) {
                        if (container.vault.status.value == SessionStatus.LOADING) container.vault.bootstrap()
                    }

                    when (status) {
                        SessionStatus.LOADING -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator()
                        }

                        SessionStatus.SIGNED_OUT -> AuthScaffold(
                            title = "Sign in first",
                            subtitle = "Open LisaVault and sign in. Then this login can be saved the next time you use it.",
                        ) {
                            PrimaryButton(text = "Close") { done() }
                        }

                        SessionStatus.LOCKED -> UnlockScreen(
                            vault = container.vault,
                            biometrics = container.biometrics,
                            activity = this@AutofillSaveActivity,
                            onSignOut = { done() },
                        )

                        SessionStatus.UNLOCKED -> SaveLogin(
                            vault = container.vault,
                            captured = captured,
                            appLabel = appLabel,
                            onSaved = { message ->
                                Toast.makeText(this@AutofillSaveActivity, message, Toast.LENGTH_SHORT).show()
                                done()
                            },
                            onCancel = { done() },
                        )
                    }
                }
            }
        }
    }

    private fun done() {
        PendingAutofillSave.clear()
        finish()
    }

    override fun onDestroy() {
        // Back gesture or swipe-away: the typed password must not stay in memory.
        if (isFinishing) PendingAutofillSave.clear()
        super.onDestroy()
    }
}

@Composable
private fun SaveLogin(
    vault: VaultRepository,
    captured: CapturedLogin,
    appLabel: String?,
    onSaved: (String) -> Unit,
    onCancel: () -> Unit,
) {
    val scope = rememberCoroutineScope()

    // Unlocking decrypts nothing by itself; read the vault the way the fill path does.
    var plan by remember { mutableStateOf<SavePlan?>(null) }
    LaunchedEffect(Unit) {
        runCatching { vault.loadFromCache() }
        val decided = AutofillSave.plan(captured, vault.ciphers.value)
        if (decided is SavePlan.AlreadySaved) onSaved("Already saved in LisaVault") else plan = decided
    }

    val current = plan ?: return
    val existing = (current as? SavePlan.Update)?.existing

    var name by remember { mutableStateOf(AutofillSave.suggestedName(captured, appLabel)) }
    var username by remember { mutableStateOf(captured.username) }
    var showPassword by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    val place = AutofillSave.suggestedName(captured, appLabel)

    AuthScaffold(
        title = if (existing != null) "Update this password?" else "Save this login?",
        subtitle = if (existing != null) {
            "“${existing.data.name.ifBlank { place }}” is already in your vault with a different password. " +
                "The old one is kept in its password history."
        } else {
            "For $place. It is encrypted on this phone before it is saved."
        },
    ) {
        if (existing == null) {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Name") },
                singleLine = true,
                shape = ControlShape,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text("Username or email") },
                singleLine = true,
                shape = ControlShape,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Done),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
        } else if (existing.data.login?.username?.isNotBlank() == true) {
            OutlinedTextField(
                value = existing.data.login.username,
                onValueChange = {},
                readOnly = true,
                label = { Text("Username or email") },
                singleLine = true,
                shape = ControlShape,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(12.dp))
        }

        // Shown so a mistyped password can be spotted before it is saved; not editable
        // here, because what gets saved must be what was actually typed into the form.
        OutlinedTextField(
            value = captured.password,
            onValueChange = {},
            readOnly = true,
            label = { Text(if (existing != null) "New password" else "Password") },
            singleLine = true,
            shape = ControlShape,
            visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { showPassword = !showPassword }) {
                    Icon(
                        if (showPassword) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                        contentDescription = if (showPassword) "Hide password" else "Show password",
                    )
                }
            },
            modifier = Modifier.fillMaxWidth(),
        )

        error?.let {
            Spacer(Modifier.height(12.dp))
            ErrorNote(it)
        }

        Spacer(Modifier.height(20.dp))
        PrimaryButton(
            text = if (existing != null) "Update password" else "Save",
            loading = busy,
        ) {
            busy = true
            error = null
            scope.launch {
                try {
                    val now = Instant.now().toString()
                    if (existing != null) {
                        vault.updateCipher(
                            existing.id,
                            AutofillSave.changedPassword(existing, captured, now),
                            existing.folderId,
                        )
                        onSaved("Password updated in LisaVault")
                    } else {
                        vault.createCipher(
                            CipherType.LOGIN,
                            AutofillSave.newItem(captured, name, username, now),
                        )
                        onSaved("Saved to LisaVault")
                    }
                } catch (e: Exception) {
                    // Nothing was saved. Keep the screen so the user can try again.
                    error = "Could not save. Check your internet connection and try again."
                    busy = false
                }
            }
        }
        Spacer(Modifier.height(4.dp))
        LinkButton(text = "Not now", onClick = onCancel)
    }
}
