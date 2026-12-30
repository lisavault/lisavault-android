package com.lisavault.app.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import com.lisavault.app.LisaVaultApplication
import com.lisavault.app.R
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.primaryHost
import com.lisavault.app.vault.webUris
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Autofill — the main reason to install a native password manager.
 *
 * ── the locked-vault problem, and how this handles it ───────────
 * Autofill fires whenever a login screen appears, and the vault is usually **locked** at
 * that moment. The service cannot read any credential, and must not pretend otherwise.
 *
 * So the response is built one of two ways:
 *
 *   LOCKED   → a single **authenticated** FillResponse. Android shows one entry
 *              ("Unlock LisaVault"); tapping it launches [AutofillUnlockActivity], which
 *              unlocks and hands back a real response. No vault data is touched until
 *              the master password or a biometric has been presented.
 *
 *   UNLOCKED → real datasets, filtered to items matching the calling app or web domain.
 *
 * ── what is deliberately NOT done ───────────────────────────────
 * Datasets are never built for items that don't match the target. Offering every
 * credential to every app would turn a mistyped package name into a credential-harvesting
 * opportunity.
 *
 * ── native apps are VERIFIED, not assumed ──────────────────────
 * A package name proves nothing on its own — an app calling itself `com.hdfcbank.fake`
 * looks identical to the real one from here. So a credential is offered to a native app
 * only when one of these holds:
 *
 *   1. the item explicitly stores `androidapp://<package>` (the user said so), or
 *   2. **Digital Asset Links** verification passes: the domain publishes
 *      `/.well-known/assetlinks.json` naming this package AND its signing-certificate
 *      fingerprint.
 *
 * Verification is cached and never blocks a fill request. When the answer isn't known
 * yet we **refuse to fill** and warm the cache in the background — a delayed suggestion
 * is a minor annoyance; filling a password into an impostor is unrecoverable.
 */
@RequiresApi(Build.VERSION_CODES.O)
class LisaVaultAutofillService : AutofillService() {

    private val vault get() = (application as LisaVaultApplication).container.vault
    private val assetLinks by lazy { DigitalAssetLinks(applicationContext) }

    // Background verification only — never on the fill path, which has a time budget.
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = AutofillParser.parse(structure)
        // Never offer to fill or save inside LisaVault itself — the master password box
        // is a password field like any other, and it must not end up as a vault item.
        if (!parsed.isUsable || parsed.packageName == packageName) {
            // Nothing here looks like a credential field. Say so rather than guessing.
            callback.onSuccess(null)
            return
        }

        val autofillIds = listOfNotNull(parsed.usernameId, parsed.passwordId).toTypedArray()

        if (!vault.isUnlocked) {
            callback.onSuccess(buildLockedResponse(parsed, autofillIds))
            return
        }

        val matches = matchingItems(parsed)
        if (matches.isEmpty()) {
            // Still offer Save, so a new credential typed here can be captured. A response
            // must carry something, so with no password box there is nothing to return.
            val save = saveInfo(parsed)
            callback.onSuccess(save?.let { FillResponse.Builder().setSaveInfo(it).build() })
            return
        }

        val response = FillResponse.Builder()
        matches.take(MAX_DATASETS).forEach { cipher ->
            dataset(cipher, parsed)?.let(response::addDataset)
        }
        saveInfo(parsed)?.let(response::setSaveInfo)
        callback.onSuccess(response.build())
    }

    /**
     * Android asks this after the user has typed a login somewhere and accepted its
     * "Save to LisaVault?" prompt.
     *
     * Nothing is written here. The login is handed to [AutofillSaveActivity], where the
     * user unlocks if needed, sees what will be saved and confirms — Android offers
     * whatever sat in the password box when the screen closed, mistyped passwords
     * included, so a silent write would fill the vault with wrong entries.
     *
     * The login travels through [PendingAutofillSave] in memory, never in the Intent.
     */
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val captured = AutofillParser.capture(request.fillContexts.map { it.structure })

        if (captured == null || !AutofillSave.isWorthSaving(captured) || captured.packageName == packageName) {
            callback.onSuccess()
            return
        }

        PendingAutofillSave.put(captured)
        val intent = Intent(this, AutofillSaveActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            // Android starts the screen itself, on top of the app the login was typed in.
            val pending = PendingIntent.getActivity(
                this,
                REQUEST_SAVE,
                intent,
                PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            callback.onSuccess(pending.intentSender)
        } else {
            startActivity(intent)
            callback.onSuccess()
        }
    }

    // ── response building ───────────────────────────────────────

    /** One entry that launches the unlock screen. Reveals nothing about the vault. */
    private fun buildLockedResponse(
        parsed: ParsedStructure,
        autofillIds: Array<AutofillId>,
    ): FillResponse {
        val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, "Unlock LisaVault")
            setTextViewText(R.id.autofill_subtitle, "Your vault is locked")
        }

        val intent = Intent(this, AutofillUnlockActivity::class.java)
        val pending = PendingIntent.getActivity(
            this,
            REQUEST_UNLOCK,
            intent,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE,
        )

        val response = FillResponse.Builder()
            .setAuthentication(autofillIds, pending.intentSender, presentation)
        saveInfo(parsed)?.let(response::setSaveInfo)
        return response.build()
    }

    private fun dataset(cipher: DecryptedCipher, parsed: ParsedStructure): Dataset? {
        val login = cipher.data.login ?: return null

        val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, cipher.data.name.ifBlank { "Untitled" })
            setTextViewText(
                R.id.autofill_subtitle,
                login.username.ifBlank { cipher.primaryHost().orEmpty() },
            )
        }

        val builder = Dataset.Builder(presentation)
        var filled = false

        parsed.usernameId?.let {
            builder.setValue(it, AutofillValue.forText(login.username))
            filled = true
        }
        parsed.passwordId?.let {
            builder.setValue(it, AutofillValue.forText(login.password))
            filled = true
        }

        return if (filled) builder.build() else null
    }

    /**
     * Ask Android to offer Save for this form. Only when there is a password box: the
     * password is required, the username is optional (a form can be saved even when the
     * username was already filled in and never touched).
     */
    private fun saveInfo(parsed: ParsedStructure): SaveInfo? {
        val passwordId = parsed.passwordId ?: return null
        val type = if (parsed.usernameId != null) {
            SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
        } else {
            SaveInfo.SAVE_DATA_TYPE_PASSWORD
        }
        val builder = SaveInfo.Builder(type, arrayOf(passwordId))
            // Many apps swap the form out without closing the screen; without this flag
            // Android never notices the sign-in happened.
            .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
        parsed.usernameId?.let { builder.setOptionalIds(arrayOf(it)) }
        return builder.build()
    }

    /** Items whose stored URI matches the calling domain, or the package name. */
    private fun matchingItems(parsed: ParsedStructure): List<DecryptedCipher> {
        val target = parsed.matchTarget ?: return emptyList()

        return vault.ciphers.value.filter { cipher ->
            cipher.deletedAt == null &&
                cipher.type == CipherType.LOGIN &&
                cipher.data.login?.password?.isNotBlank() == true &&
                matches(cipher, target, parsed.webDomain != null)
        }
    }

    private fun matches(cipher: DecryptedCipher, target: String, isWeb: Boolean): Boolean {
        val uris = cipher.data.login?.uris.orEmpty().mapNotNull { it.uri.takeIf(String::isNotBlank) }

        if (isWeb) return AutofillParser.webMatches(cipher, target)

        // ── native app ──────────────────────────────────────────
        // 1. An explicit androidapp:// URI is the user stating the association outright.
        if (uris.any { it.startsWith("androidapp://") && it.removePrefix("androidapp://").equals(target, true) }) {
            return true
        }

        // 2. Otherwise the domain must vouch for this package via Digital Asset Links.
        val hosts = cipher.webUris().mapNotNull { AutofillParser.normalizeDomain(it).takeIf(String::isNotEmpty) }

        for (host in hosts) {
            if (assetLinks.isVerifiedCached(host, target)) return true
        }

        // Not yet known: fail closed and warm the cache so the next request can succeed.
        // NOTE the deliberate absence of any "looks similar" fallback — a reversed-package
        // heuristic (com.hdfc.bank ↔ hdfc.com) is exactly what an impostor would satisfy.
        hosts.filterNot { assetLinks.isKnown(it, target) }.forEach { host ->
            scope.launch { assetLinks.verify(host, target) }
        }
        return false
    }

    private companion object {
        // Enough to be useful; the picker becomes unusable past this.
        const val MAX_DATASETS = 8
        const val REQUEST_UNLOCK = 1001
        const val REQUEST_SAVE = 1002
    }
}
