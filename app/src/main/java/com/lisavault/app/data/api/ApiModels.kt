package com.lisavault.app.data.api

import com.lisavault.app.crypto.KdfParams
import com.lisavault.app.vault.EncryptedCipher
import com.lisavault.app.vault.EncryptedFolder
import com.lisavault.app.vault.KeyBundle
import com.lisavault.app.vault.Profile
import com.lisavault.app.vault.UserPrefs
import kotlinx.serialization.Serializable

/**
 * Wire DTOs for the `/api/v1/bitsaver/` routes.
 *
 * Kept a faithful mirror of the web client's `lib/api/endpoints.ts` and the server's
 * route modules. Field names are the contract — rename one here and the request silently
 * loses that value rather than failing loudly.
 */

// ── auth ────────────────────────────────────────────────────────

@Serializable
data class PreloginRequest(val email: String)

@Serializable
data class PreloginResponse(val kdf: KdfParams = KdfParams())

@Serializable
data class RegisterStartRequest(val email: String)

@Serializable
data class RegisterStartResponse(
    val sent: Boolean = false,
    /** "degraded" means the server could not actually send the mail (dev only). */
    val emailDelivery: String? = null,
)

@Serializable
data class RegisterVerifyRequest(val email: String, val code: String)

@Serializable
data class RegisterVerifyResponse(val registrationToken: String)

@Serializable
data class RegisterCompleteRequest(
    val registrationToken: String,
    val authHash: String,
    val kdf: KdfParams,
    val protectedSymmetricKey: String,
    val protectedSymmetricKeyRecovery: String,
    val recoveryVerifier: String,
    val publicKey: String,
    val protectedPrivateKey: String,
    val pqPublicKey: String? = null,
    val protectedPqPrivateKey: String? = null,
    val masterPasswordHint: String = "",
    val name: String = "",
    /** A friend's invite code. Null is left out of the request; a wrong one is ignored by the server. */
    val referralCode: String? = null,
)

@Serializable
data class LoginRequest(
    val email: String,
    val authHash: String,
    val totpCode: String? = null,
    val deviceName: String? = null,
)

/**
 * The login endpoint returns EITHER a session OR `{ twoFactorRequired: true }`, so every
 * field is optional and the caller checks [twoFactorRequired] first.
 */
@Serializable
data class SessionResponse(
    val accessToken: String? = null,
    val refreshToken: String? = null,
    val profile: Profile? = null,
    val keys: KeyBundle? = null,
    val twoFactorRequired: Boolean = false,
)

@Serializable
data class RefreshRequest(val refreshToken: String)

@Serializable
data class LogoutRequest(val refreshToken: String)

@Serializable
data class HintRequest(val email: String)

@Serializable
data class SimpleSent(val sent: Boolean = false, val emailDelivery: String? = null)

// ── recovery ────────────────────────────────────────────────────

@Serializable
data class RecoverStartRequest(val email: String)

@Serializable
data class RecoverVerifyRequest(
    val email: String,
    val code: String,
    val recoveryVerifier: String,
)

@Serializable
data class RecoverVerifyResponse(
    val recoveryToken: String,
    val protectedSymmetricKeyRecovery: String,
    val kdf: KdfParams = KdfParams(),
)

@Serializable
data class RecoverCompleteRequest(
    val recoveryToken: String,
    val authHash: String,
    val kdf: KdfParams,
    val protectedSymmetricKey: String,
    val protectedSymmetricKeyRecovery: String,
    val recoveryVerifier: String,
    val masterPasswordHint: String = "",
)

// ── vault ───────────────────────────────────────────────────────

@Serializable
data class SyncResponse(
    val profile: Profile = Profile(),
    val folders: List<EncryptedFolder> = emptyList(),
    val ciphers: List<EncryptedCipher> = emptyList(),
    val syncedAt: String = "",
    val delta: Boolean = false,
)

@Serializable
data class CreateCipherRequest(
    val type: Int,
    val data: String,
    val folderId: String? = null,
    val favorite: Boolean = false,
)

@Serializable
data class UpdateCipherRequest(
    val data: String? = null,
    val type: Int? = null,
    val folderId: String? = null,
    val favorite: Boolean? = null,
)

@Serializable
data class CipherResponse(val cipher: EncryptedCipher)

@Serializable
data class CipherListResponse(val ciphers: List<EncryptedCipher> = emptyList())

@Serializable
data class FolderResponse(val folder: EncryptedFolder)

@Serializable
data class FolderListResponse(val folders: List<EncryptedFolder> = emptyList())

@Serializable
data class CreateFolderRequest(val name: String)

@Serializable
data class SuccessResponse(val success: Boolean = false, val purged: Int = 0)

@Serializable
data class EmptyTrashRequest(val expiredOnly: Boolean = false)

// ── account ─────────────────────────────────────────────────────

@Serializable
data class ProfileResponse(val profile: Profile, val keys: KeyBundle = KeyBundle())

/** PUT account/keys/pq — give an older account its post-quantum key pair (master password proof). */
@Serializable
data class AddPqKeysRequest(val authHash: String, val pqPublicKey: String, val protectedPqPrivateKey: String)

@Serializable
data class PqKeysResponse(val pqPublicKey: String? = null, val protectedPqPrivateKey: String? = null)

@Serializable
data class ChangePasswordRequest(
    val currentAuthHash: String,
    val newAuthHash: String,
    val kdf: KdfParams,
    val protectedSymmetricKey: String,
    val protectedSymmetricKeyRecovery: String? = null,
    val recoveryVerifier: String? = null,
    val masterPasswordHint: String? = null,
)

@Serializable
data class ChangePasswordResponse(
    val accessToken: String,
    val refreshToken: String,
    val profile: Profile,
)

@Serializable
data class RotateRecoveryRequest(
    val authHash: String,
    val protectedSymmetricKeyRecovery: String,
    val recoveryVerifier: String,
)

@Serializable
data class DeviceSession(
    val id: String = "",
    val deviceName: String = "",
    val userAgent: String = "",
    val ip: String = "",
    val lastUsedAt: String? = null,
    val createdAt: String? = null,
)

@Serializable
data class SessionListResponse(val sessions: List<DeviceSession> = emptyList())

@Serializable
data class UpdateProfileRequest(
    val name: String? = null,
    val prefs: UserPrefs? = null,
)

@Serializable
data class DeleteAccountRequest(val authHash: String, val code: String)

/** The server's error shape: `{ message: "..." }`. */
@Serializable
data class ErrorResponse(val message: String = "Something went wrong.")

// ── Send (encrypted text by link) ── mirrors the web's sendApi; see crypto/SendCrypto.kt

@Serializable
data class SendSummary(
    val id: String = "",
    val accessId: String = "",
    val name: String? = null,
    val key: String = "",
    val hasPassword: Boolean = false,
    val maxViews: Int? = null,
    val viewCount: Int = 0,
    val viewsLeft: Int? = null,
    val expiresAt: String = "",
    val createdAt: String = "",
)

@Serializable
data class CreateSendRequest(
    val data: String,
    val key: String,
    val name: String? = null,
    val passwordHash: String? = null,
    val expiresInHours: Int,
    val maxViews: Int? = null,
)

@Serializable data class SendResponse(val send: SendSummary)
@Serializable data class SendListResponse(val sends: List<SendSummary> = emptyList())
