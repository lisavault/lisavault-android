package com.lisavault.app.data.api

import com.lisavault.app.vault.SubscriptionState

/**
 * Typed endpoints — one function per route, named after the flow it belongs to.
 *
 * The server contract lives in the server's `apps/bitsaver/routes` directory;
 * the web's equivalent is `lib/api/endpoints.ts`. Keep all three in step.
 */
class LisaVaultApi(private val client: ApiClient) {

    // ── auth ────────────────────────────────────────────────────

    /** KDF parameters for an email — needed before the client can derive anything. */
    suspend fun prelogin(email: String): PreloginResponse =
        client.post("auth/prelogin", PreloginRequest(email), authenticated = false)

    suspend fun registerStart(email: String): RegisterStartResponse =
        client.post("auth/register/start", RegisterStartRequest(email), authenticated = false)

    suspend fun registerVerify(email: String, code: String): RegisterVerifyResponse =
        client.post("auth/register/verify", RegisterVerifyRequest(email, code), authenticated = false)

    suspend fun registerComplete(request: RegisterCompleteRequest): SessionResponse =
        client.post("auth/register/complete", request, authenticated = false)

    /** Returns `twoFactorRequired = true` instead of a session when 2FA is on. */
    suspend fun login(request: LoginRequest): SessionResponse =
        client.post("auth/login", request, authenticated = false)

    suspend fun logout(refreshToken: String): SuccessResponse =
        client.post("auth/logout", LogoutRequest(refreshToken), authenticated = false)

    suspend fun sendHint(email: String): SimpleSent =
        client.post("auth/hint", HintRequest(email), authenticated = false)

    // ── recovery ────────────────────────────────────────────────

    suspend fun recoverStart(email: String): SimpleSent =
        client.post("auth/recover/start", RecoverStartRequest(email), authenticated = false)

    suspend fun recoverVerify(request: RecoverVerifyRequest): RecoverVerifyResponse =
        client.post("auth/recover/verify", request, authenticated = false)

    suspend fun recoverComplete(request: RecoverCompleteRequest): SessionResponse =
        client.post("auth/recover/complete", request, authenticated = false)

    // ── vault ───────────────────────────────────────────────────

    suspend fun sync(since: String? = null): SyncResponse =
        client.get("vault/sync" + (since?.let { "?since=$it" } ?: ""))

    suspend fun createCipher(request: CreateCipherRequest): CipherResponse =
        client.post("vault/ciphers", request)

    suspend fun updateCipher(id: String, request: UpdateCipherRequest): CipherResponse =
        client.put("vault/ciphers/$id", request)

    /** Soft delete → Trash. */
    suspend fun deleteCipher(id: String): SuccessResponse =
        client.delete<Unit, SuccessResponse>("vault/ciphers/$id")

    suspend fun restoreCipher(id: String): CipherResponse =
        client.post("vault/ciphers/$id/restore")

    suspend fun purgeCipher(id: String): SuccessResponse =
        client.delete<Unit, SuccessResponse>("vault/ciphers/$id/permanent")

    suspend fun emptyTrash(expiredOnly: Boolean): SuccessResponse =
        client.delete("vault/trash", EmptyTrashRequest(expiredOnly))

    // ── folders ─────────────────────────────────────────────────

    suspend fun listFolders(): FolderListResponse = client.get("vault/folders")

    suspend fun createFolder(encryptedName: String): FolderResponse =
        client.post("vault/folders", CreateFolderRequest(encryptedName))

    suspend fun updateFolder(id: String, encryptedName: String): FolderResponse =
        client.put("vault/folders/$id", CreateFolderRequest(encryptedName))

    suspend fun deleteFolder(id: String): SuccessResponse =
        client.delete<Unit, SuccessResponse>("vault/folders/$id")

    // ── account ─────────────────────────────────────────────────

    suspend fun profile(): ProfileResponse = client.get("account/profile")

    /**
     * Fallback for the breach check when the device can't reach HIBP directly.
     *
     * Our server sees a 5-hex-character prefix and nothing else — not the password, not
     * the full hash, not which item it belongs to.
     */
    suspend fun hibpRange(prefix: String): String = client.getText("vault/hibp/$prefix")

    // ── billing (READ ONLY on this platform) ────────────────────
    // ⚠️ There is deliberately no checkout, no cancel and no plan catalogue here.
    // Payment is web-only: this app reads which plan the account is on so it can say so
    // honestly, and does nothing else. A purchase path here would require Play Billing,
    // and one that linked out instead would put the listing at risk.

    suspend fun subscription(): SubscriptionState = client.get("billing/subscription")

    /** Invite friends: this account's code, progress and reward. Read-only. */
    suspend fun referral(): com.lisavault.app.vault.ReferralStatus = client.get("account/referral")

    // ── devices ─────────────────────────────────────────────────
    // Losing a phone is the realistic threat to a password manager, so revoking a device
    // has to be possible from whatever device the user still has.

    suspend fun listSessions(): SessionListResponse = client.get("account/sessions")

    // ── Send ── (free on every plan; opening a Send happens in any browser, not here)
    suspend fun listSends(): SendListResponse = client.get("sends")
    suspend fun createSend(request: CreateSendRequest): SendResponse = client.post("sends", request)
    suspend fun deleteSend(id: String): SuccessResponse = client.delete<Unit, SuccessResponse>("sends/$id", null)

    suspend fun revokeSession(id: String): SuccessResponse =
        client.delete("account/sessions/$id", Unit)

    suspend fun revokeAllSessions(): SuccessResponse = client.post("account/sessions/revoke-all")

    suspend fun updateProfile(request: UpdateProfileRequest): ProfileResponse =
        client.put("account/profile", request)

    suspend fun addPqKeys(request: AddPqKeysRequest): PqKeysResponse =
        client.put("account/keys/pq", request)

    suspend fun changePassword(request: ChangePasswordRequest): ChangePasswordResponse =
        client.post("account/password", request)

    suspend fun rotateRecovery(request: RotateRecoveryRequest): SuccessResponse =
        client.post("account/recovery/rotate", request)

    // ── account deletion ────────────────────────────────────────
    // Google Play requires an in-app path to delete an account. Two steps, matching the
    // web: an emailed code, then master password + code.

    suspend fun deleteAccountStart(): SimpleSent = client.post("account/delete/start")

    suspend fun deleteAccountConfirm(authHash: String, code: String): SuccessResponse =
        client.post("account/delete/confirm", DeleteAccountRequest(authHash, code))
}
