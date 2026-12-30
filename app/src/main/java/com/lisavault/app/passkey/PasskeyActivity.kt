package com.lisavault.app.passkey

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.withResumed
import com.lisavault.app.AppContainer
import com.lisavault.app.LisaVaultApplication
import com.lisavault.app.autofill.DigitalAssetLinks
import com.lisavault.app.data.SessionStatus
import com.lisavault.app.ui.auth.AuthScaffold
import com.lisavault.app.ui.auth.ErrorNote
import com.lisavault.app.ui.auth.LinkButton
import com.lisavault.app.ui.auth.MasterPasswordField
import com.lisavault.app.ui.auth.PrimaryButton
import com.lisavault.app.ui.auth.UnlockScreen
import com.lisavault.app.ui.theme.LisaVaultTheme
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.time.Instant
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume

/**
 * The screen behind every passkey request. Android opens it when the person taps a
 * LisaVault row in the system's passkey sheet.
 *
 * Three jobs, chosen by the intent action:
 *  - [ACTION_UNLOCK]: the vault was locked when a site asked to sign in. Unlock, then hand
 *    Android the real list of passkeys.
 *  - [ACTION_CREATE]: a site wants a new passkey. Show what will be saved and where, and
 *    save only on the person's tap.
 *  - [ACTION_GET]: sign in with one stored passkey.
 *
 * 🔴 The order is fixed, for every job: (1) vault unlocked, (2) the caller is who it says
 * it is — [PasskeyCaller], (3) the person is verified, (4) only then is a key made or used.
 * 🔴 A new passkey is saved to the vault BEFORE the website is answered. Answer first and a
 * failed save leaves the website holding a passkey that exists nowhere.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PasskeyActivity : FragmentActivity() {

    /** True once this screen has shown the lock screen: unlocking here verified the person. */
    private var unlockedHere = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()

        val container = (application as LisaVaultApplication).container
        val action = intent.action

        setContent {
            LisaVaultTheme {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    val status by container.vault.status.collectAsState()

                    LaunchedEffect(Unit) {
                        if (container.vault.status.value == SessionStatus.LOADING) container.vault.bootstrap()
                    }

                    when (status) {
                        SessionStatus.LOADING -> Working()
                        SessionStatus.SIGNED_OUT -> Problem("Sign in to LisaVault first, then try again.") { fail(it) }
                        SessionStatus.LOCKED -> {
                            unlockedHere = true
                            UnlockScreen(
                                vault = container.vault,
                                biometrics = container.biometrics,
                                activity = this@PasskeyActivity,
                                onSignOut = { cancel() },
                            )
                        }
                        SessionStatus.UNLOCKED -> {
                          if (unlockedHere) verifiedAt = android.os.SystemClock.elapsedRealtime()
                          when (action) {
                            ACTION_UNLOCK -> AfterUnlock(container)
                            ACTION_CREATE -> Create(container)
                            ACTION_GET -> Get(container)
                            else -> LaunchedEffect(Unit) { cancel() }
                          }
                        }
                    }
                }
            }
        }
    }

    // ── job 1: unlock, then list ─────────────────────────────────

    @Composable
    private fun AfterUnlock(container: AppContainer) {
        Working()
        LaunchedEffect(Unit) {
            val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)
            if (request == null) { cancel(); return@LaunchedEffect }
            val ciphers = loadCiphers(container)
            val response = androidx.credentials.provider.BeginGetCredentialResponse.Builder()
            LisaVaultCredentialService.entries(this@PasskeyActivity, request, ciphers).forEach(response::addCredentialEntry)
            val result = Intent()
            PendingIntentHandler.setBeginGetCredentialResponse(result, response.build())
            setResult(Activity.RESULT_OK, result)
            finish()
        }
    }

    // ── job 2: create ────────────────────────────────────────────

    private class CreatePlan(
        val request: WebAuthn.CreateRequest,
        val caller: PasskeyCaller.Caller,
        val clientDataHash: ByteArray?,
        val candidates: List<DecryptedCipher>,
        val preselected: String?,
    )

    @Composable
    private fun Create(container: AppContainer) {
        var plan by remember { mutableStateOf<CreatePlan?>(null) }
        var problem by remember { mutableStateOf<String?>(null) }
        var saveError by remember { mutableStateOf<String?>(null) }
        var busy by remember { mutableStateOf(false) }
        var needsPassword by remember { mutableStateOf(false) }
        var target by remember { mutableStateOf<String?>(null) } // a login's id, or null for a new login
        val scope = rememberCoroutineScope()

        LaunchedEffect(Unit) {
            try {
                val provider = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                val calling = provider?.callingRequest as? CreatePublicKeyCredentialRequest
                    ?: throw PasskeyCaller.Refused("LisaVault can only save passkeys here.")
                val parsed = WebAuthn.parseCreate(calling.requestJson)
                if (!parsed.supportsEs256) throw PasskeyCaller.Refused("This website does not accept the kind of passkey LisaVault makes.")
                val caller = withContext(Dispatchers.IO) { PasskeyCaller.resolve(this@PasskeyActivity, provider.callingAppInfo, parsed.rpId) }
                val ciphers = loadCiphers(container)
                if (PasskeyStore.alreadyRegistered(ciphers, caller.rpId, parsed.excludeIds)) {
                    throw PasskeyCaller.Refused("LisaVault already holds a passkey for this account on ${caller.rpId}.")
                }
                val candidates = PasskeyStore.candidates(ciphers, caller.rpId, parsed.userName)
                val pre = PasskeyStore.preselected(candidates, parsed.userName)?.id
                target = pre
                plan = CreatePlan(parsed, caller, calling.clientDataHash, candidates, pre)
            } catch (e: Exception) {
                problem = readable(e)
            }
        }

        fun save(current: CreatePlan, verified: Boolean) {
            busy = true; saveError = null
            scope.launch {
                try {
                    val registration = withContext(Dispatchers.Default) {
                        WebAuthn.register(
                            request = current.request,
                            rpId = current.caller.rpId,
                            origin = current.caller.origin,
                            packageName = current.caller.packageName,
                            clientDataHash = current.clientDataHash,
                            userVerified = verified,
                            now = Instant.now().toString(),
                        )
                    }
                    // Saved first. Only a passkey that is safely in the vault is given to the website.
                    val existing = container.vault.ciphers.value.firstOrNull { it.id == target }
                    if (existing != null) {
                        container.vault.updateCipher(existing.id, PasskeyStore.withPasskey(existing.data, registration.credential), existing.folderId)
                    } else {
                        container.vault.createCipher(CipherType.LOGIN, PasskeyStore.newLogin(registration.credential))
                    }
                    val result = Intent()
                    PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(registration.responseJson))
                    setResult(Activity.RESULT_OK, result)
                    finish()
                } catch (e: Exception) {
                    busy = false
                    saveError = "The passkey was not saved, so nothing was sent to the website. " +
                        "Check your connection and try again."
                }
            }
        }

        val current = plan
        when {
            problem != null -> Problem(problem!!) { fail(it) }
            current == null -> Working()
            needsPassword -> ConfirmWithPassword(container, onCancel = { cancel() }) { needsPassword = false; save(current, verified = true) }
            else -> AuthScaffold(
                title = "Save a passkey",
                subtitle = "For ${current.caller.rpId}" +
                    (current.request.userName.takeIf { it.isNotBlank() }?.let { " · $it" } ?: ""),
            ) {
                Text(
                    "A passkey replaces the password on this website. It is kept encrypted in your vault, " +
                        "and you confirm with your fingerprint or screen lock each time you use it.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(16.dp))
                if (current.candidates.isNotEmpty()) {
                    Text("Keep it in", style = MaterialTheme.typography.labelLarge)
                    Spacer(Modifier.height(4.dp))
                    current.candidates.take(5).forEach { cipher ->
                        Choice(
                            selected = target == cipher.id,
                            title = cipher.data.name.ifBlank { "Untitled" },
                            subtitle = cipher.data.login?.username.orEmpty(),
                            enabled = !busy,
                        ) { target = cipher.id }
                    }
                    Choice(selected = target == null, title = "A new login", subtitle = "", enabled = !busy) { target = null }
                }
                saveError?.let { Spacer(Modifier.height(12.dp)); ErrorNote(it) }
                Spacer(Modifier.height(20.dp))
                PrimaryButton("Save passkey", enabled = !busy, loading = busy) {
                    scope.launch {
                        when (verifyPerson("Save a passkey", "For ${current.caller.rpId}")) {
                            Verification.VERIFIED -> save(current, verified = true)
                            Verification.NEEDS_PASSWORD -> needsPassword = true
                            Verification.CANCELLED -> Unit // stay on the screen; nothing was made
                        }
                    }
                }
                LinkButton("Cancel") { cancel() }
            }
        }
    }

    // ── job 3: sign in ───────────────────────────────────────────

    private class GetPlan(
        val stored: PasskeyStore.Stored,
        val request: WebAuthn.GetRequest,
        val caller: PasskeyCaller.Caller,
        val clientDataHash: ByteArray?,
    )

    @Composable
    private fun Get(container: AppContainer) {
        var plan by remember { mutableStateOf<GetPlan?>(null) }
        var problem by remember { mutableStateOf<String?>(null) }
        var needsPassword by remember { mutableStateOf(false) }

        fun answer(current: GetPlan, verified: Boolean) {
            try {
                val json = WebAuthn.assert(
                    credential = current.stored.credential,
                    challenge = current.request.challenge,
                    origin = current.caller.origin,
                    packageName = current.caller.packageName,
                    clientDataHash = current.clientDataHash,
                    userVerified = verified,
                )
                val result = Intent()
                PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(json)))
                setResult(Activity.RESULT_OK, result)
                finish()
            } catch (e: Exception) {
                problem = "This passkey could not be used. ${readable(e)}"
            }
        }

        LaunchedEffect(Unit) {
            try {
                val provider = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
                val option = provider?.credentialOptions?.filterIsInstance<GetPublicKeyCredentialOption>()?.firstOrNull()
                    ?: throw PasskeyCaller.Refused("LisaVault can only sign in with a passkey here.")
                val parsed = WebAuthn.parseGet(option.requestJson)
                val caller = withContext(Dispatchers.IO) { PasskeyCaller.resolve(this@PasskeyActivity, provider.callingAppInfo, parsed.rpId) }
                val stored = PasskeyStore.find(
                    loadCiphers(container),
                    intent.getStringExtra(EXTRA_CIPHER_ID).orEmpty(),
                    intent.getStringExtra(EXTRA_CREDENTIAL_ID).orEmpty(),
                ) ?: throw PasskeyCaller.Refused("That passkey is no longer in your vault.")
                // The row was built for one website; the request that arrives must be for the same one.
                if (WebAuthn.matching(listOf(stored.credential), caller.rpId, parsed.allowIds).isEmpty()) {
                    throw PasskeyCaller.Refused("That passkey does not belong to ${caller.rpId}.")
                }
                val current = GetPlan(stored, parsed, caller, option.clientDataHash)
                plan = current

                if (unlockedHere || recentlyVerified()) {
                    answer(current, verified = true) // the unlock a moment ago was the verification
                } else when (verifyPerson("Sign in to ${caller.rpId}", PasskeyStore.label(stored.credential))) {
                    Verification.VERIFIED -> answer(current, verified = true)
                    Verification.NEEDS_PASSWORD -> needsPassword = true
                    Verification.CANCELLED -> cancel()
                }
            } catch (e: Exception) {
                problem = readable(e)
            }
        }

        val current = plan
        when {
            problem != null -> Problem(problem!!) { fail(it) }
            needsPassword && current != null ->
                ConfirmWithPassword(container, onCancel = { cancel() }) { needsPassword = false; answer(current, verified = true) }
            else -> Working()
        }
    }

    // ── verifying the person ─────────────────────────────────────

    private enum class Verification { VERIFIED, CANCELLED, NEEDS_PASSWORD }

    /**
     * Fingerprint, face or the phone's screen lock. A phone with no screen lock at all
     * cannot verify anybody, so the caller falls back to the master password.
     */
    private suspend fun verifyPerson(title: String, subtitle: String): Verification {
        val allowed = BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        if (BiometricManager.from(this).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
            return Verification.NEEDS_PASSWORD
        }
        // A prompt asked for while the activity is not in front never shows and never answers.
        lifecycle.withResumed { }
        return suspendCancellableCoroutine { continuation ->
            val settled = AtomicBoolean(false)
            fun settle(value: Verification) {
                if (settled.compareAndSet(false, true) && continuation.isActive) continuation.resume(value)
            }
            val prompt = BiometricPrompt(
                this,
                ContextCompat.getMainExecutor(this),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = settle(Verification.VERIFIED)
                    override fun onAuthenticationError(code: Int, message: CharSequence) = settle(Verification.CANCELLED)
                    // onAuthenticationFailed is one bad attempt; the sheet stays up, so nothing to settle.
                },
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(allowed)
                .build()
            runCatching { prompt.authenticate(info) }.onFailure { settle(Verification.CANCELLED) }
            continuation.invokeOnCancellation { runCatching { prompt.cancelAuthentication() } }
        }
    }

    @Composable
    private fun ConfirmWithPassword(container: AppContainer, onCancel: () -> Unit, onVerified: () -> Unit) {
        var password by remember { mutableStateOf("") }
        var busy by remember { mutableStateOf(false) }
        var wrong by remember { mutableStateOf(false) }
        val scope = rememberCoroutineScope()

        AuthScaffold(
            title = "Confirm it is you",
            subtitle = "This phone has no screen lock, so enter your master password.",
        ) {
            MasterPasswordField(password, { password = it; wrong = false }, enabled = !busy)
            if (wrong) { Spacer(Modifier.height(12.dp)); ErrorNote("That is not your master password.") }
            Spacer(Modifier.height(20.dp))
            PrimaryButton("Confirm", enabled = password.isNotEmpty(), loading = busy) {
                busy = true
                scope.launch {
                    val ok = withContext(Dispatchers.Default) { runCatching { container.vault.verifyMasterPassword(password) }.getOrDefault(false) }
                    busy = false
                    if (ok) onVerified() else wrong = true
                }
            }
            LinkButton("Cancel", onCancel)
        }
    }

    // ── shared pieces ────────────────────────────────────────────

    private fun loadCiphers(container: AppContainer): List<DecryptedCipher> {
        if (container.vault.ciphers.value.isEmpty()) runCatching { container.vault.loadFromCache() }
        return container.vault.ciphers.value
    }

    private fun readable(e: Exception): String = when (e) {
        is PasskeyCaller.Refused, is WebAuthn.RequestException -> e.message ?: "The request was refused."
        else -> "Something went wrong (${e.javaClass.simpleName})."
    }

    @Composable
    private fun Working() {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
    }

    @Composable
    private fun Problem(message: String, onClose: (String) -> Unit) {
        AuthScaffold(title = "Passkey not used", subtitle = "Nothing was sent to the website.") {
            ErrorNote(message)
            Spacer(Modifier.height(20.dp))
            PrimaryButton("Close", enabled = true, loading = false) { onClose(message) }
        }
    }

    @Composable
    private fun Choice(selected: Boolean, title: String, subtitle: String, enabled: Boolean, onSelect: () -> Unit) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth().clickable(enabled = enabled, onClick = onSelect).padding(vertical = 4.dp),
        ) {
            RadioButton(selected = selected, onClick = onSelect, enabled = enabled)
            Column(Modifier.padding(start = 4.dp)) {
                Text(title, style = MaterialTheme.typography.bodyLarge)
                if (subtitle.isNotBlank()) {
                    Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }

    private fun cancel() {
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    /** Tell the calling app why nothing came back, in the form its request expects. */
    private fun fail(message: String) {
        val result = Intent()
        when (intent.action) {
            ACTION_CREATE -> PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException(message))
            ACTION_GET -> PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException(message))
            else -> { cancel(); return }
        }
        setResult(Activity.RESULT_OK, result)
        finish()
    }

    companion object {
        const val ACTION_CREATE = "com.lisavault.app.passkey.CREATE"
        const val ACTION_GET = "com.lisavault.app.passkey.GET"
        const val ACTION_UNLOCK = "com.lisavault.app.passkey.UNLOCK"
        const val EXTRA_CIPHER_ID = "cipherId"
        const val EXTRA_CREDENTIAL_ID = "credentialId"

        /**
         * When the person last unlocked the vault inside a passkey request. A locked vault
         * means two screens — unlock, then pick the passkey — and asking for the fingerprint
         * twice in ten seconds proves nothing more. Memory only; one minute.
         */
        @Volatile private var verifiedAt = 0L
        private fun recentlyVerified(): Boolean =
            verifiedAt != 0L && android.os.SystemClock.elapsedRealtime() - verifiedAt < 60_000
    }
}

/**
 * Who is asking for a passkey, and for which website — checked, never taken on trust.
 *
 *  - **A browser** names the page's origin itself. We believe it only when the browser is
 *    on Google's published list of trusted browsers (a copy ships in the app as
 *    `assets/privileged_browsers.json`) with the right signing certificate; then the page
 *    must be on the passkey's website or a sub-domain of it.
 *  - **Any other app** may use passkeys only for a website that names that exact app and
 *    signing certificate in its `assetlinks.json` — the same check autofill uses.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
object PasskeyCaller {

    class Refused(message: String) : Exception(message)

    /** [packageName] is null for a browser: the browser writes the client data itself. */
    data class Caller(val origin: String, val packageName: String?, val rpId: String)

    @Volatile private var allowlist: String? = null

    private fun allowlist(context: Context): String =
        allowlist ?: context.assets.open("privileged_browsers.json").bufferedReader().use { it.readText() }.also { allowlist = it }

    /** Blocking (it may fetch assetlinks.json) — call off the main thread. */
    fun resolve(context: Context, info: CallingAppInfo, requestedRpId: String?): Caller {
        if (info.isOriginPopulated()) {
            val origin = try {
                info.getOrigin(allowlist(context))
            } catch (_: IllegalStateException) {
                null
            } ?: throw Refused("LisaVault does not recognise this browser, so it will not use a passkey in it.")

            val clean = origin.trimEnd('/')
            val host = WebAuthn.webOriginHost(clean) ?: throw Refused("Passkeys work only on secure (https) pages.")
            val rpId = requestedRpId ?: host
            if (!WebAuthn.originAllowsRpId(clean, rpId)) {
                throw Refused("This page ($host) is not allowed to use a passkey for $rpId.")
            }
            return Caller(clean, null, rpId)
        }

        val rpId = requestedRpId ?: throw Refused("The app did not say which website the passkey is for.")
        val certificate = info.signingInfo.apkContentsSigners?.firstOrNull()
            ?: throw Refused("This app's signature could not be read.")
        if (!DigitalAssetLinks(context.applicationContext).verify(rpId, info.packageName)) {
            throw Refused("$rpId does not list this app as its own, so LisaVault will not use a passkey for it here.")
        }
        return Caller(WebAuthn.appOrigin(WebAuthn.sha256(certificate.toByteArray())), info.packageName, rpId)
    }
}

/** Opens Android's screen where the person switches LisaVault on as a passkey provider. */
object PasskeySettings {
    fun open(context: Context) {
        val specific = Intent("android.settings.CREDENTIAL_PROVIDER")
            .setData(android.net.Uri.parse("package:${context.packageName}"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        // Some phones do not answer the direct screen; the general settings always open.
        runCatching { context.startActivity(specific) }
            .onFailure { runCatching { context.startActivity(Intent(android.provider.Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } }
    }
}
