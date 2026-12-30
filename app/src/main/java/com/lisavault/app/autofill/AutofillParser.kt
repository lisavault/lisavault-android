package com.lisavault.app.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import androidx.annotation.RequiresApi
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.webUris

/**
 * Works out which fields on the screen are a username and a password.
 *
 * There is no reliable single signal for this, so the parser layers three, strongest
 * first:
 *
 *   1. **`autofillHints`** — what a well-behaved app or website declares. Trustworthy
 *      when present, and absent more often than not.
 *   2. **`inputType`** — a password variation is a strong, hard-to-fake signal.
 *   3. **Identifier and hint text** — "email", "user", "login". A last resort, because
 *      it is language-dependent and guesses wrong on unusual layouts.
 *
 * Deliberately conservative: when nothing looks like a password field, we return no
 * candidate rather than guessing. Offering to fill a credential into the wrong box is
 * worse than not offering at all.
 */
@RequiresApi(Build.VERSION_CODES.O)
data class ParsedStructure(
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    /** The web domain when filling in a browser; null for a native app. */
    val webDomain: String?,
    /** The package being filled, e.g. com.example.bank. */
    val packageName: String?,
) {
    val isUsable: Boolean get() = passwordId != null || usernameId != null

    /**
     * What to match vault items against: the site's domain in a browser, otherwise the
     * app's package name.
     */
    val matchTarget: String? get() = webDomain ?: packageName
}

@RequiresApi(Build.VERSION_CODES.O)
object AutofillParser {

    private val USERNAME_KEYWORDS = listOf("email", "e-mail", "username", "user_name", "userid", "user_id", "login", "phone", "mobile")
    private val PASSWORD_KEYWORDS = listOf("password", "passwd", "pwd", "pin", "passphrase")

    fun parse(structure: AssistStructure): ParsedStructure {
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var webDomain: String? = null

        // Weaker guesses, kept only if nothing stronger turns up.
        var fallbackUsernameId: AutofillId? = null

        fun visit(node: AssistStructure.ViewNode) {
            node.webDomain?.takeIf { it.isNotBlank() }?.let { if (webDomain == null) webDomain = it }

            val autofillId = node.autofillId
            if (autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {

                val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
                val descriptors = listOfNotNull(
                    node.idEntry,
                    node.hint,
                    node.contentDescription?.toString(),
                ).joinToString(" ").lowercase()

                val isPasswordInput = isPasswordInputType(node.inputType)

                when {
                    // 1. Declared hints — the strongest signal.
                    hints.any { it.contains(View.AUTOFILL_HINT_PASSWORD) } ->
                        passwordId = passwordId ?: autofillId

                    hints.any {
                        it.contains(View.AUTOFILL_HINT_USERNAME) ||
                            it.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS)
                    } -> usernameId = usernameId ?: autofillId

                    // 2. Input type.
                    isPasswordInput -> passwordId = passwordId ?: autofillId

                    // 3. Identifier / hint text.
                    PASSWORD_KEYWORDS.any { descriptors.contains(it) } ->
                        passwordId = passwordId ?: autofillId

                    USERNAME_KEYWORDS.any { descriptors.contains(it) } ->
                        usernameId = usernameId ?: autofillId

                    // A bare editable text field directly before a password field is
                    // very often the username, so remember the last one seen.
                    node.isFocusable -> fallbackUsernameId = autofillId
                }
            }

            for (i in 0 until node.childCount) visit(node.getChildAt(i))
        }

        for (i in 0 until structure.windowNodeCount) {
            visit(structure.getWindowNodeAt(i).rootViewNode)
        }

        return ParsedStructure(
            // Only fall back to the guessed field when there is a password field to pair
            // it with — otherwise we'd offer to fill a search box.
            usernameId = usernameId ?: fallbackUsernameId.takeIf { passwordId != null },
            passwordId = passwordId,
            webDomain = webDomain?.let { normalizeDomain(it) },
            packageName = structure.activityComponent?.packageName,
        )
    }

    /**
     * What was typed, read back when Android asks us to save.
     *
     * [structures] are the screens of one autofill session, oldest first. The password
     * comes from the newest screen that has one; the username from that same screen, or
     * failing that from an earlier one — sign-ins that ask for the email first and the
     * password on the next step would otherwise lose it.
     */
    fun capture(structures: List<AssistStructure>): CapturedLogin? {
        var password: String? = null
        var username: String? = null
        var webDomain: String? = null
        var packageName: String? = null

        for (structure in structures.asReversed()) {
            val parsed = parse(structure)
            if (password == null) {
                val typed = parsed.passwordId?.let { textOf(structure, it) }.orEmpty()
                if (typed.isEmpty()) continue
                password = typed
                webDomain = parsed.webDomain
                packageName = parsed.packageName
            }
            if (username == null) {
                username = parsed.usernameId?.let { textOf(structure, it) }?.takeIf { it.isNotBlank() }
            }
            if (username != null) break
        }

        return CapturedLogin(
            username = username.orEmpty(),
            password = password ?: return null,
            webDomain = webDomain,
            packageName = packageName,
        )
    }

    private fun textOf(structure: AssistStructure, id: AutofillId): String? {
        fun find(node: AssistStructure.ViewNode): String? {
            if (node.autofillId == id) {
                val value = node.autofillValue
                return (if (value != null && value.isText) value.textValue else node.text)?.toString()
            }
            for (i in 0 until node.childCount) find(node.getChildAt(i))?.let { return it }
            return null
        }
        for (i in 0 until structure.windowNodeCount) {
            find(structure.getWindowNodeAt(i).rootViewNode)?.let { return it }
        }
        return null
    }

    private fun isPasswordInputType(inputType: Int): Boolean {
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        val klass = inputType and InputType.TYPE_MASK_CLASS
        return (klass == InputType.TYPE_CLASS_TEXT && (
            variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
            )) ||
            (klass == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD)
    }

    /**
     * Whether a saved login belongs to the website [target]: one of its WEBSITE addresses
     * matches (same domain, or across a dot). App addresses never match a website — see
     * [isWebAddress].
     */
    fun webMatches(cipher: DecryptedCipher, target: String): Boolean =
        cipher.webUris().any { domainsMatch(it, target) }

    fun normalizeDomain(raw: String): String =
        raw.removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')
            .removePrefix("www.")
            .lowercase()

    /**
     * Whether a stored item belongs to what is being filled.
     *
     * Matching is on the **registrable domain** (`accounts.google.com` matches an item
     * saved for `google.com`), which is the behaviour people expect from a password
     * manager. It is intentionally not looser than that: a suffix match alone would let
     * `evil-google.com` collect credentials saved for `google.com`.
     */
    fun domainsMatch(itemHost: String, target: String): Boolean {
        val a = normalizeDomain(itemHost)
        val b = normalizeDomain(target)
        if (a.isEmpty() || b.isEmpty()) return false
        if (a == b) return true
        // Only match across a dot boundary, so "notgoogle.com" never matches "google.com".
        return a.endsWith(".$b") || b.endsWith(".$a")
    }
}
