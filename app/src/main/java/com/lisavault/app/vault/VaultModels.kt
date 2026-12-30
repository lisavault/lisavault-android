package com.lisavault.app.vault

import com.lisavault.app.crypto.KdfParams
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * The vault's data model — the Kotlin mirror of the web client's `src/types/vault.ts`.
 *
 * The wire contract is shared, so these must stay in step with that file and with the
 * server's `apps/bitsaver/constants.js`. `CipherData` in particular is the JSON that
 * gets encrypted into a single blob: add a field on one platform without the other and
 * the other silently drops it on the next save.
 */

object CipherType {
    const val LOGIN = 1
    const val NOTE = 2
    const val CARD = 3
    const val IDENTITY = 4

    fun label(type: Int): String = when (type) {
        LOGIN -> "Login"
        NOTE -> "Secure note"
        CARD -> "Card"
        IDENTITY -> "Identity"
        else -> "Item"
    }
}

// ── the encrypted payload's inner shape ─────────────────────────

@Serializable
data class LoginUri(
    val uri: String = "",
    val match: String? = null,
)

@Serializable
data class PasswordHistoryEntry(
    val password: String = "",
    val changedAt: String = "",
)

/**
 * A passkey (WebAuthn credential) kept inside a login item, so it is encrypted and synced
 * with the rest of the vault.
 *
 * 🔴 The field names follow Bitwarden's `fido2Credentials` export shape on purpose, so a
 * later import / export needs no translation. They are a stored format: never rename one.
 * Binary values are base64url without padding.
 */
@Serializable
data class Fido2Credential(
    val credentialId: String = "",
    val keyType: String = "public-key",
    val keyAlgorithm: String = "ECDSA",
    val keyCurve: String = "P-256",
    /** The private key, PKCS#8. Never shown, never shared, never copied. */
    val keyValue: String = "",
    val rpId: String = "",
    val rpName: String = "",
    val userHandle: String = "",
    val userName: String = "",
    val userDisplayName: String = "",
    /** Always 0: a synced passkey cannot keep one counter across devices. */
    val counter: Int = 0,
    val discoverable: Boolean = true,
    val creationDate: String = "",
)

@Serializable
data class LoginData(
    val username: String = "",
    val password: String = "",
    /** base32 secret or a full otpauth:// URI. */
    val totp: String? = null,
    val uris: List<LoginUri> = emptyList(),
    val passwordHistory: List<PasswordHistoryEntry>? = null,
    val passwordUpdatedAt: String? = null,
    /** Passkeys for this login. Null (not an empty list) when there are none, so old items re-save unchanged. */
    val fido2Credentials: List<Fido2Credential>? = null,
)

@Serializable
data class CardData(
    val cardholderName: String = "",
    val brand: String = "",
    val number: String = "",
    val expMonth: String = "",
    val expYear: String = "",
    val code: String = "",
)

@Serializable
data class IdentityData(
    val title: String = "",
    val firstName: String = "",
    val lastName: String = "",
    val email: String = "",
    val phone: String = "",
    // India-first: the documents people actually need to keep.
    val panNumber: String = "",
    val aadhaarNumber: String = "",
    val passportNumber: String = "",
    val licenseNumber: String = "",
    val address1: String = "",
    val address2: String = "",
    val city: String = "",
    val state: String = "",
    val postalCode: String = "",
    val country: String = "India",
    val company: String = "",
)

@Serializable
data class CustomField(
    val name: String = "",
    val value: String = "",
    /** "text" | "hidden" | "boolean" */
    val type: String = "text",
)

/**
 * The decrypted item body — everything inside the single encrypted blob, including the
 * name. The server therefore cannot see what anything is called.
 */
@Serializable
data class CipherData(
    val name: String = "",
    val notes: String = "",
    val fields: List<CustomField> = emptyList(),
    val login: LoginData? = null,
    val card: CardData? = null,
    val identity: IdentityData? = null,
)

// ── as stored / transferred ─────────────────────────────────────

@Serializable
data class EncryptedCipher(
    val id: String,
    val type: Int,
    val folderId: String? = null,
    val favorite: Boolean = false,
    /** The whole CipherData, encrypted. Opaque. */
    val data: String,
    val deletedAt: String? = null,
    val revisionDate: String = "",
    val createdAt: String = "",
    /** Shared folder id, or null for a personal item. Part of a v2 item's seal (its "place"). */
    val collectionId: String? = null,
)

@Serializable
data class EncryptedFolder(
    val id: String,
    val name: String,
    val revisionDate: String = "",
    val createdAt: String = "",
)

// ── as held in memory after unlock ──────────────────────────────

data class DecryptedCipher(
    val id: String,
    val type: Int,
    val folderId: String?,
    val favorite: Boolean,
    val data: CipherData,
    val deletedAt: String?,
    val revisionDate: String,
    val createdAt: String,
    /** Set when the blob won't decrypt, so one bad row can't blank the whole vault. */
    val decryptError: String? = null,
    /** v2 items: the authenticated id + revision inside the blob; null for v1. */
    val seal: com.lisavault.app.crypto.ItemSeal.Seal? = null,
    val collectionId: String? = null,
    /** v2 items: this copy looks copied or rolled back — shown, never hidden. */
    val integrity: ItemIntegrity.Issue? = null,
)

data class DecryptedFolder(
    val id: String,
    val name: String,
    val revisionDate: String = "",
)

// ── account ─────────────────────────────────────────────────────

@Serializable
data class PlanInfo(
    val tier: String = "free",
    val status: String = "active",
    val currentPeriodEnd: String? = null,
)

@Serializable
data class UserPrefs(
    val theme: String = "system",
    val autoLockMinutes: Int = 30,
    val lockOnHide: Boolean = false,
    val clipboardClearSeconds: Int = 30,
    val showBreachWarnings: Boolean = true,
)

@Serializable
data class Profile(
    val id: String = "",
    val email: String = "",
    val name: String = "",
    val emailVerified: Boolean = false,
    val masterPasswordHint: String = "",
    val kdf: KdfParams = KdfParams(),
    val plan: PlanInfo = PlanInfo(),
    val twoFactorEnabled: Boolean = false,
    val hasRecoveryKit: Boolean = false,
    val prefs: UserPrefs = UserPrefs(),
    val createdAt: String = "",
    val revisionDate: String = "",
)

@Serializable
data class KeyBundle(
    val protectedSymmetricKey: String = "",
    val protectedPrivateKey: String? = null,
    val publicKey: String? = null,
    /** Post-quantum (X-Wing) pair; null until the account has one. */
    val pqPublicKey: String? = null,
    val protectedPqPrivateKey: String? = null,
)

// ── helpers (mirrors of the web's cipherSubtitle / primaryHost) ─

fun emptyCipherData(type: Int): CipherData = when (type) {
    CipherType.LOGIN -> CipherData(login = LoginData(uris = listOf(LoginUri())))
    CipherType.CARD -> CipherData(card = CardData())
    CipherType.IDENTITY -> CipherData(identity = IdentityData())
    else -> CipherData()
}

/** The subtitle under an item's name — whatever identifies it at a glance. */
fun DecryptedCipher.subtitle(): String = when (type) {
    CipherType.LOGIN -> data.login?.username.orEmpty()
    CipherType.CARD -> data.card?.number?.replace(" ", "")
        ?.takeIf { it.isNotEmpty() }
        ?.let { "•••• ${it.takeLast(4)}" }
        ?: data.card?.brand.orEmpty()
    CipherType.IDENTITY -> listOfNotNull(
        data.identity?.firstName?.takeIf { it.isNotBlank() },
        data.identity?.lastName?.takeIf { it.isNotBlank() },
    ).joinToString(" ")
    else -> "Secure note"
}

/**
 * A website address: http(s), or no scheme at all ("example.com/login").
 *
 * 🔴 Never an app address. `androidapp://com.hdfcbank.mobile` parsed as a URI has the host
 * `com.hdfcbank.mobile`, and the dot-boundary rule then offers that login on a website
 * called `hdfcbank.mobile` — anyone can register one. The same goes for the iPhone app's
 * `iosapp:<App ID>` and any other scheme.
 */
fun isWebAddress(uri: String): Boolean {
    val text = uri.trim().lowercase()
    if (text.isEmpty() || text.startsWith("androidapp://") || text.startsWith("iosapp:")) return false
    val schemeEnd = text.indexOf("://")
    return schemeEnd < 0 || text.substring(0, schemeEnd) in setOf("http", "https")
}

/** The item's website addresses, in order (app addresses and other schemes left out). */
fun DecryptedCipher.webUris(): List<String> =
    data.login?.uris.orEmpty().map { it.uri }.filter { it.isNotBlank() && isWebAddress(it) }

/**
 * The hostname of the item's first WEBSITE — used for icons, grouping and autofill
 * matching. Null when the item has no website (an app-only login).
 */
fun DecryptedCipher.primaryHost(): String? {
    val uri = webUris().firstOrNull() ?: return null
    return runCatching {
        val withScheme = if (uri.contains("://")) uri else "https://$uri"
        java.net.URI(withScheme).host?.removePrefix("www.")
    }.getOrNull()
}
