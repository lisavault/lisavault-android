package com.lisavault.app.autofill

import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import com.lisavault.app.vault.PasswordHistoryEntry
import com.lisavault.app.vault.isWebAddress

/**
 * Saving a login the user has just typed into another app or a website.
 *
 * Everything here is pure — no Android, no network — so the decisions can be tested:
 * what counts as worth saving, whether it is a new login or a changed password, and
 * exactly what gets written.
 *
 * Nothing is ever written without the user confirming it on [AutofillSaveActivity].
 * Android offers to save whatever sat in a password box when a screen closed, including
 * a mistyped password; a silent write would fill the vault with wrong entries.
 */

/** What was typed, and where. Held in memory only — never in an Intent, never on disk. */
data class CapturedLogin(
    val username: String,
    val password: String,
    /** Set when the login was typed on a website in a browser. */
    val webDomain: String?,
    /** The app that showed the form (the browser itself, for a website). */
    val packageName: String?,
)

sealed interface SavePlan {
    /** Nothing in the vault matches — a new login. */
    data object Create : SavePlan

    /** The same site and username are already saved with a different password. */
    data class Update(val existing: DecryptedCipher) : SavePlan

    /** Already saved with this exact password — nothing to do. */
    data class AlreadySaved(val existing: DecryptedCipher) : SavePlan
}

object AutofillSave {

    /** A form with an empty password box is not a login. */
    fun isWorthSaving(captured: CapturedLogin): Boolean =
        captured.password.isNotBlank() && target(captured) != null

    private fun target(captured: CapturedLogin): String? =
        captured.webDomain?.takeIf { it.isNotBlank() } ?: captured.packageName?.takeIf { it.isNotBlank() }

    /**
     * The address stored on the item. A website is saved by its domain; an app is saved
     * as `androidapp://<package>`, which is the explicit association the fill path
     * already trusts.
     */
    fun uriFor(captured: CapturedLogin): String {
        val domain = captured.webDomain?.takeIf { it.isNotBlank() }
        if (domain != null) return "https://" + AutofillParser.normalizeDomain(domain)
        return captured.packageName?.takeIf { it.isNotBlank() }?.let { "androidapp://$it" }.orEmpty()
    }

    /** The name offered on the confirm screen; the user can change it. */
    fun suggestedName(captured: CapturedLogin, appLabel: String? = null): String {
        val domain = captured.webDomain?.takeIf { it.isNotBlank() }
        if (domain != null) return AutofillParser.normalizeDomain(domain)
        return appLabel?.takeIf { it.isNotBlank() } ?: captured.packageName.orEmpty()
    }

    /**
     * New login, changed password, or nothing to do.
     *
     * An existing item is only ever matched on the same place AND the same username.
     * With no username captured, it matches only when exactly one login is saved for
     * that place — two accounts on one site and no username means we cannot know which
     * one changed, so it is offered as a new login instead of overwriting a guess.
     */
    fun plan(captured: CapturedLogin, ciphers: List<DecryptedCipher>): SavePlan {
        val candidates = ciphers.filter { it.deletedAt == null && it.type == CipherType.LOGIN && samePlace(it, captured) }
        val username = captured.username.trim()

        val match = if (username.isEmpty()) {
            candidates.singleOrNull()
        } else {
            candidates.firstOrNull { it.data.login?.username?.trim().equals(username, ignoreCase = true) }
        } ?: return SavePlan.Create

        return if (match.data.login?.password == captured.password) {
            SavePlan.AlreadySaved(match)
        } else {
            SavePlan.Update(match)
        }
    }

    private fun samePlace(cipher: DecryptedCipher, captured: CapturedLogin): Boolean {
        val uris = cipher.data.login?.uris.orEmpty().map { it.uri }.filter { it.isNotBlank() }
        val domain = captured.webDomain?.takeIf { it.isNotBlank() }

        if (domain != null) {
            return uris.any { uri ->
                isWebAddress(uri) && AutofillParser.domainsMatch(uri, domain)
            }
        }
        val pkg = captured.packageName ?: return false
        return uris.any { it.startsWith("androidapp://") && it.removePrefix("androidapp://").equals(pkg, true) }
    }

    /** The item written for a new login. */
    fun newItem(captured: CapturedLogin, name: String, username: String, now: String): CipherData =
        CipherData(
            name = name.trim().ifBlank { suggestedName(captured) },
            login = LoginData(
                username = username.trim(),
                password = captured.password,
                uris = listOf(LoginUri(uriFor(captured))),
                passwordUpdatedAt = now,
            ),
        )

    /**
     * The item written when a saved login's password has changed. Same rule as the
     * editor: the old password goes to the top of the history (ten kept), everything
     * else on the item is left exactly as it was.
     */
    fun changedPassword(existing: DecryptedCipher, captured: CapturedLogin, now: String): CipherData {
        val login = existing.data.login ?: LoginData()
        val history = if (login.password.isNotBlank()) {
            listOf(PasswordHistoryEntry(login.password, now)) + (login.passwordHistory ?: emptyList()).take(9)
        } else {
            login.passwordHistory
        }
        return existing.data.copy(
            login = login.copy(
                username = login.username.ifBlank { captured.username.trim() },
                password = captured.password,
                passwordHistory = history,
                passwordUpdatedAt = now,
            ),
        )
    }
}

/**
 * The login waiting for the user to confirm it.
 *
 * Kept in this process's memory and nowhere else: a password in an Intent extra is
 * copied into the system's own records of the activity launch. The service and the
 * confirm screen run in the same process, so a plain holder is enough. If the process
 * dies before the user answers, the offer is simply lost.
 */
object PendingAutofillSave {
    @Volatile private var captured: CapturedLogin? = null

    fun put(value: CapturedLogin) { captured = value }
    fun peek(): CapturedLogin? = captured
    fun clear() { captured = null }
}
