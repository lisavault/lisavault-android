package com.lisavault.app.passkey

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.lisavault.app.LisaVaultApplication
import com.lisavault.app.R
import com.lisavault.app.data.SessionStatus
import com.lisavault.app.vault.DecryptedCipher
import java.util.concurrent.atomic.AtomicInteger

/**
 * LisaVault as a passkey provider (Android 14+).
 *
 * Android calls this service in two rounds, and this file is only the first:
 *
 *  1. **begin** — "what could you offer?" We answer with rows for the system's sheet.
 *     Nothing secret is produced here.
 *  2. The person taps a row, which opens [PasskeyActivity]. That screen unlocks the
 *     vault, checks who is asking, verifies the person, and only then creates or uses a
 *     passkey.
 *
 * While the vault is locked we cannot know which passkeys exist (they are inside the
 * encrypted items), so a sign-in request gets one "Unlock LisaVault" row. After the
 * unlock the same list is built by [entries] and handed back.
 *
 * Passwords are not offered here; they stay with the autofill service.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class LisaVaultCredentialService : CredentialProviderService() {

    private val vault get() = (application as LisaVaultApplication).container.vault

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (request !is BeginCreatePublicKeyCredentialRequest || vault.status.value == SessionStatus.SIGNED_OUT) {
            callback.onError(CreateCredentialUnknownException("LisaVault cannot save this."))
            return
        }
        val account = vault.profile.value?.email?.takeIf { it.isNotBlank() } ?: getString(R.string.app_name)
        val entry = CreateEntry.Builder(account, pendingIntent(this, PasskeyActivity.ACTION_CREATE))
            .setDescription("Kept in your encrypted LisaVault vault and available on your other devices.")
            .build()
        callback.onResult(BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val response = BeginGetCredentialResponse.Builder()
        val wantsPasskey = request.beginGetCredentialOptions.any { it is BeginGetPublicKeyCredentialOption }

        when {
            !wantsPasskey || vault.status.value == SessionStatus.SIGNED_OUT -> Unit // nothing to offer

            vault.status.value == SessionStatus.UNLOCKED -> {
                runCatching { if (vault.ciphers.value.isEmpty()) vault.loadFromCache() }
                entries(this, request, vault.ciphers.value).forEach(response::addCredentialEntry)
            }

            // Locked (or the process has only just started): one row that unlocks first.
            else -> response.addAuthenticationAction(
                AuthenticationAction(getString(R.string.app_name), pendingIntent(this, PasskeyActivity.ACTION_UNLOCK)),
            )
        }
        callback.onResult(response.build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // An app signed its user out. We keep no per-app sign-in state, so there is nothing to clear.
        callback.onResult(null)
    }

    companion object {
        private val requestCodes = AtomicInteger(1)

        /**
         * A PendingIntent for [PasskeyActivity]. Mutable because the system adds the request
         * to it; explicit (our own class), so nothing else can receive it. Every one gets
         * its own request code, or two rows would share one intent and its extras.
         */
        fun pendingIntent(context: Context, action: String, cipherId: String? = null, credentialId: String? = null): PendingIntent {
            val intent = Intent(context, PasskeyActivity::class.java).setAction(action)
            if (cipherId != null) intent.putExtra(PasskeyActivity.EXTRA_CIPHER_ID, cipherId)
            if (credentialId != null) intent.putExtra(PasskeyActivity.EXTRA_CREDENTIAL_ID, credentialId)
            return PendingIntent.getActivity(
                context,
                requestCodes.getAndIncrement(),
                intent,
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        }

        /** The sign-in rows for an unlocked vault: one per stored passkey that fits the request. */
        fun entries(context: Context, request: BeginGetCredentialRequest, ciphers: List<DecryptedCipher>): List<PublicKeyCredentialEntry> =
            request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>().flatMap { option ->
                val parsed = runCatching { WebAuthn.parseGet(option.requestJson) }.getOrNull() ?: return@flatMap emptyList()
                val rpId = parsed.rpId ?: return@flatMap emptyList()
                PasskeyStore.forRequest(ciphers, rpId, parsed.allowIds).map { stored ->
                    PublicKeyCredentialEntry.Builder(
                        context,
                        PasskeyStore.label(stored.credential),
                        pendingIntent(context, PasskeyActivity.ACTION_GET, stored.cipher.id, stored.credential.credentialId),
                        option,
                    ).setDisplayName(stored.cipher.data.name.ifBlank { stored.credential.rpId }).build()
                }
            }
    }
}
