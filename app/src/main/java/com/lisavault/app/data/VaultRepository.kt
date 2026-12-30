package com.lisavault.app.data

import com.lisavault.app.crypto.Encoding
import com.lisavault.app.crypto.KdfParams
import com.lisavault.app.crypto.VaultKeys
import com.lisavault.app.crypto.PqWrap
import com.lisavault.app.data.api.AddPqKeysRequest
import com.lisavault.app.data.api.ApiClient
import com.lisavault.app.data.api.LisaVaultApi
import com.lisavault.app.data.api.ChangePasswordRequest
import com.lisavault.app.data.api.CreateCipherRequest
import com.lisavault.app.data.api.RotateRecoveryRequest
import com.lisavault.app.data.api.DeviceSession
import com.lisavault.app.data.api.LoginRequest
import com.lisavault.app.data.api.SessionResponse
import com.lisavault.app.crypto.AccountKdf
import com.lisavault.app.crypto.KdfPin
import com.lisavault.app.data.api.TokenStore
import com.lisavault.app.data.api.UpdateCipherRequest
import com.lisavault.app.data.api.UpdateProfileRequest
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.DecryptedFolder
import com.lisavault.app.vault.KeyBundle
import com.lisavault.app.vault.Profile
import com.lisavault.app.vault.SubscriptionState
import com.lisavault.app.vault.VaultImporter
import com.lisavault.app.vault.UserPrefs
import com.lisavault.app.vault.ItemIntegrity
import com.lisavault.app.vault.VaultCrypto
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Session and vault state — the Android counterpart of the web's `stores/session.ts` and
 * `stores/vault.ts`, collapsed into one repository because the two are inseparable here.
 *
 * Three states, and the middle one is what makes this a password manager:
 *
 *   SIGNED_OUT  no session at all
 *   LOCKED      valid session, but NO vault key in memory → unlock screen
 *   UNLOCKED    vault key held in memory → the app
 *
 * Being signed in is not enough to read anything. The key that decrypts the vault exists
 * only in [vaultKey], only while unlocked, and is wiped on lock. Nothing persisted can
 * bring it back — only the master password, or an explicit biometric opt-in.
 *
 * ⚠️  Never persist [vaultKey] or any [DecryptedCipher]. The offline cache stores
 *     ciphertext only.
 */
enum class SessionStatus { LOADING, SIGNED_OUT, LOCKED, UNLOCKED }

enum class LockReason { IDLE, MANUAL, BACKGROUND }

class VaultRepository(
    private val api: LisaVaultApi,
    private val client: ApiClient,
    private val tokenStore: TokenStore,
    private val cache: VaultCache,
) {

    private val _status = MutableStateFlow(SessionStatus.LOADING)
    val status: StateFlow<SessionStatus> = _status.asStateFlow()

    private val _profile = MutableStateFlow<Profile?>(null)
    val profile: StateFlow<Profile?> = _profile.asStateFlow()

    private val _ciphers = MutableStateFlow<List<DecryptedCipher>>(emptyList())
    val ciphers: StateFlow<List<DecryptedCipher>> = _ciphers.asStateFlow()

    private val _folders = MutableStateFlow<List<DecryptedFolder>>(emptyList())
    val folders: StateFlow<List<DecryptedFolder>> = _folders.asStateFlow()

    private val _lockReason = MutableStateFlow<LockReason?>(null)
    val lockReason: StateFlow<LockReason?> = _lockReason.asStateFlow()

    /** In memory only, for as long as the vault is unlocked. */
    @Volatile
    private var vaultKey: ByteArray? = null

    private var keys: KeyBundle? = null

    fun requireVaultKey(): ByteArray =
        vaultKey ?: throw IllegalStateException("The vault is locked.")

    val isUnlocked: Boolean get() = vaultKey != null

    // ── startup ─────────────────────────────────────────────────

    /**
     * Restores the session from the stored refresh token. Lands on LOCKED, never
     * UNLOCKED — the vault key cannot be recovered without the master password (or
     * biometric unlock, which the UI performs separately).
     */
    suspend fun bootstrap() {
        if (!client.hasSession()) {
            _status.value = SessionStatus.SIGNED_OUT
            return
        }
        try {
            // Any authenticated call triggers the client's silent refresh.
            val response = api.profile()
            _profile.value = response.profile
            keys = response.keys
            tokenStore.email = response.profile.email
            _status.value = SessionStatus.LOCKED
        } catch (error: Exception) {
            // Offline: keep the session and let the user unlock against the cache.
            if (tokenStore.email != null && cache.hasData()) {
                _status.value = SessionStatus.LOCKED
            } else {
                signOutLocally()
            }
        }
    }

    // ── auth ────────────────────────────────────────────────────

    suspend fun login(email: String, masterPassword: String, totpCode: String? = null): LoginOutcome {
        val kdf = api.prelogin(email).kdf

        // 🔴 `auth/prelogin` is unauthenticated, so `kdf` is an UNTRUSTED input to a
        // computation about to run on the master password — and authHash goes out before
        // the wrapped key comes back, so a downgrade cannot be caught by the unwrap
        // failing. AccountKdf.resolve() uses the compiled-in constant and refuses anything
        // else, before the password touches a derivation.

        // The expensive bit — Argon2id, entirely on-device.
        val authHash = VaultKeys.computeAuthHash(email, masterPassword, AccountKdf.resolve(kdf))

        val response = api.login(LoginRequest(email, authHash, totpCode))
        if (response.twoFactorRequired) return LoginOutcome.TwoFactorRequired

        val session = response
        val profile = session.profile ?: error("Malformed session response")
        val bundle = session.keys ?: error("Malformed session response")

        // 🔴 Before any state is applied. The pre-auth and post-auth assertions must agree;
        // on a device with no pin this is the only evidence of a downgrade there is, and
        // without it the attack is completely silent — the unwrap below would succeed using
        // the honest parameters here while authHash already went out under the weak ones.
        KdfPin.assertConsistent(kdf, profile.kdf)

        // Unwrapping proves the password locally. ⚠️ It does NOT mean a lying server learned
        // nothing: that only holds once the two checks above have passed, because the cost of
        // cracking authHash is set entirely by parameters the server chose.
        val key = VaultKeys.unlockVaultKey(
            email, masterPassword, bundle.protectedSymmetricKey, AccountKdf.resolve(profile.kdf),
        )

        applySession(session, key)
        ensurePqKeys(authHash, key)
        return LoginOutcome.Success
    }

    /**
     * An account made before post-quantum keys existed (or on an older app) gets its pair now,
     * while the master-password proof is in hand — the server requires it, so a stolen session
     * cannot plant one. Never fails the sign-in: without it the account keeps receiving RSA wraps.
     */
    private suspend fun ensurePqKeys(authHash: String, vaultKey: ByteArray) {
        val current = keys ?: return
        if (current.pqPublicKey != null) return
        try {
            val pair = PqWrap.generateKeyPair(vaultKey)
            val saved = api.addPqKeys(AddPqKeysRequest(authHash, pair.pqPublicKey, pair.protectedPqPrivateKey))
            keys = (keys ?: current).copy(
                pqPublicKey = saved.pqPublicKey ?: pair.pqPublicKey,
                protectedPqPrivateKey = saved.protectedPqPrivateKey ?: pair.protectedPqPrivateKey,
            )
        } catch (_: Exception) {
            // Next sign-in tries again.
        }
    }

    fun applySession(session: SessionResponse, key: ByteArray) {
        client.applySession(session.accessToken, session.refreshToken)
        _profile.value = session.profile
        keys = session.keys
        session.profile?.email?.let { tokenStore.email = it }
        vaultKey = key
        _status.value = SessionStatus.UNLOCKED
        _lockReason.value = null
    }

    /** Unlock an existing session with the master password. Entirely local. */
    fun unlock(masterPassword: String): ByteArray {
        val profile = _profile.value ?: error("No session to unlock.")
        val bundle = keys ?: error("No key material available.")

        val key = VaultKeys.unlockVaultKey(
            profile.email, masterPassword, bundle.protectedSymmetricKey, AccountKdf.resolve(profile.kdf),
        )
        vaultKey = key
        _status.value = SessionStatus.UNLOCKED
        _lockReason.value = null
        return key
    }

    /**
     * Is this the account's master password? For re-confirming the person holding an
     * already unlocked phone before showing something that cannot be taken back (an
     * authenticator key as a QR code). Entirely local, changes no state, and slow on
     * purpose (Argon2id) — call it off the main thread.
     */
    fun verifyMasterPassword(masterPassword: String): Boolean {
        val profile = _profile.value ?: return false
        val bundle = keys ?: return false
        return try {
            VaultKeys.unlockVaultKey(
                profile.email, masterPassword, bundle.protectedSymmetricKey, AccountKdf.resolve(profile.kdf),
            ).fill(0)
            true
        } catch (_: com.lisavault.app.crypto.EncString.DecryptionException) {
            false
        }
    }

    /** Unlock with a key recovered from the Keystore after a biometric prompt. */
    fun unlockWithKey(key: ByteArray) {
        vaultKey = key
        _status.value = SessionStatus.UNLOCKED
        _lockReason.value = null
    }

    /** The wrapped key, so biometric enrolment can verify before storing anything. */
    fun protectedSymmetricKey(): String? = keys?.protectedSymmetricKey

    fun currentKdf(): KdfParams = _profile.value?.kdf ?: KdfParams()

    // ── lock / sign out ─────────────────────────────────────────

    /** Drops the key and every decrypted item. The session itself survives. */
    fun lock(reason: LockReason = LockReason.MANUAL) {
        vaultKey?.let { Encoding.wipe(it) }
        vaultKey = null
        _ciphers.value = emptyList()
        _folders.value = emptyList()
        _lockReason.value = reason
        if (_status.value != SessionStatus.SIGNED_OUT) _status.value = SessionStatus.LOCKED
    }

    suspend fun signOut() {
        tokenStore.refreshToken?.let { runCatching { api.logout(it) } }
        signOutLocally()
    }

    private fun signOutLocally() {
        lock()
        cache.clear()
        client.clearTokens()
        tokenStore.clear()
        _profile.value = null
        keys = null
        _status.value = SessionStatus.SIGNED_OUT
    }

    // ── master password / Recovery Kit ───────────────────────────

    /**
     * Change the master password.
     *
     * The vault key is unchanged — only its 32-byte wrapper is re-encrypted — so **not one
     * stored item is touched**, however large the vault.
     *
     * Two things here are easy to get wrong and both lock the user out:
     *
     *  1. The server rotates the account's `securityStamp` and revokes every other session,
     *     so the **fresh token pair it returns must be applied**. Miss it and the next
     *     request 401s with a refresh token that no longer exists.
     *  2. `keys.protectedSymmetricKey` must be replaced locally. It is what a later
     *     lock → unlock decrypts against; leaving the old wrapper in memory means the new
     *     password appears to be wrong.
     *
     * Matching the web, this also mints a **replacement Recovery Kit**. The returned code
     * is the only copy — the caller MUST show it before letting the user move on.
     */
    suspend fun changeMasterPassword(currentPassword: String, newPassword: String): String {
        val profile = _profile.value ?: error("Not signed in.")
        val bundle = keys ?: error("No key material available.")

        val (result, currentAuthHash) = VaultKeys.changeMasterPassword(
            email = profile.email,
            currentPassword = currentPassword,
            newPassword = newPassword,
            protectedSymmetricKey = bundle.protectedSymmetricKey,
            currentKdf = AccountKdf.resolve(profile.kdf),
        )

        val response = api.changePassword(
            ChangePasswordRequest(
                currentAuthHash = currentAuthHash,
                newAuthHash = result.authHash,
                kdf = result.kdf,
                protectedSymmetricKey = result.protectedSymmetricKey,
                protectedSymmetricKeyRecovery = result.protectedSymmetricKeyRecovery,
                recoveryVerifier = result.recoveryVerifier,
            ),
        )

        client.applySession(response.accessToken, response.refreshToken)
        _profile.value = response.profile
        keys = bundle.copy(
            protectedSymmetricKey = result.protectedSymmetricKey,
        )
        // Same vault key as before, so the unlocked session stays valid.
        return result.recoveryCode
    }

    /**
     * Mint a new Recovery Kit without changing the master password.
     *
     * Requires the current password, because whoever holds a kit can later reset that
     * password — so issuing one must cost the same proof as using one.
     *
     * The returned code is the only copy; show it before dismissing.
     */
    suspend fun rotateRecoveryKit(masterPassword: String): String {
        val profile = _profile.value ?: error("Not signed in.")
        val bundle = keys ?: error("No key material available.")

        val rotated = VaultKeys.rotateRecoveryKit(
            email = profile.email,
            masterPassword = masterPassword,
            protectedSymmetricKey = bundle.protectedSymmetricKey,
            kdf = AccountKdf.resolve(profile.kdf),
        )

        api.rotateRecovery(
            RotateRecoveryRequest(
                authHash = rotated.authHash,
                protectedSymmetricKeyRecovery = rotated.protectedSymmetricKeyRecovery,
                recoveryVerifier = rotated.recoveryVerifier,
            ),
        )
        return rotated.recoveryCode
    }

    // ── devices ─────────────────────────────────────────────────

    /**
     * The account's plan, as the SERVER resolves it.
     *
     * Read-only, and fetched rather than read off `profile.plan` on purpose: the profile
     * carries the tier that was BOUGHT, while this returns `entitlements.effectiveTier`,
     * which accounts for a cancelled plan still running and a lapsed one being worth
     * nothing. Computing that here would be a second copy of a rule the server enforces —
     * and the copy that drifts is the one that tells a customer the wrong thing.
     *
     * Returns null on failure. Callers must render that as "unknown", never as "Free".
     */
    suspend fun subscription(): SubscriptionState? =
        runCatching { api.subscription() }.getOrNull()

    /** Invite friends. Null on failure — the screen must say so, never show "0 friends". */
    suspend fun referral(): com.lisavault.app.vault.ReferralStatus? =
        runCatching { api.referral() }.getOrNull()

    suspend fun listSessions(): List<DeviceSession> = api.listSessions().sessions

    // ── Send ────────────────────────────────────────────────────
    // The text is encrypted here under a key derived from a random link secret; the secret
    // travels only in the link's #fragment (see crypto/SendCrypto.kt). The vault key wraps
    // the secret and the label so the sender can see and re-copy their own Sends.

    data class SendRow(val summary: com.lisavault.app.data.api.SendSummary, val label: String)

    /** Creates a Send and returns its full link. */
    suspend fun createSend(text: String, password: String?, label: String?, expiresInHours: Int, maxViews: Int?): String {
        val prepared = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
            com.lisavault.app.crypto.SendCrypto.prepare(text, password, label, requireVaultKey())
        }
        val created = api.createSend(
            com.lisavault.app.data.api.CreateSendRequest(
                data = prepared.data, key = prepared.key, name = prepared.name,
                passwordHash = prepared.passwordHash, expiresInHours = expiresInHours, maxViews = maxViews,
            ),
        ).send
        return com.lisavault.app.crypto.SendCrypto.link(com.lisavault.app.BuildConfig.WEB_BASE, created.accessId, prepared.secret)
    }

    suspend fun listSends(): List<SendRow> {
        val key = requireVaultKey()
        return api.listSends().sends.map { s ->
            val label = s.name?.let { runCatching { com.lisavault.app.crypto.EncString.decryptText(it, key) }.getOrNull() } ?: "Untitled Send"
            SendRow(s, label)
        }
    }

    /** Rebuilds a Send's link from the secret wrapped under the vault key. */
    fun sendLink(row: SendRow): String {
        val secret = com.lisavault.app.crypto.EncString.decryptText(row.summary.key, requireVaultKey())
        return com.lisavault.app.crypto.SendCrypto.link(com.lisavault.app.BuildConfig.WEB_BASE, row.summary.accessId, secret)
    }

    suspend fun deleteSend(id: String) { api.deleteSend(id) }

    suspend fun revokeSession(id: String) { api.revokeSession(id) }

    /**
     * Revokes every refresh token, including this device's.
     *
     * The server also rotates the account's `securityStamp`, which invalidates live access
     * tokens immediately rather than letting them run out their remaining minutes — so a
     * stolen phone loses access at once, not eventually. This device is signed out locally
     * because its own token is among those killed.
     */
    suspend fun signOutEverywhere() {
        api.revokeAllSessions()
        signOutLocally()
    }

    // ── preferences ─────────────────────────────────────────────

    /**
     * Preferences live on the account, so a change made on the phone shows up on the web.
     * They are ordinary metadata, not vault contents — the server already stores them.
     *
     * Applied locally first: auto-lock and theme should respond to the switch immediately,
     * and a failed round trip is corrected by the next sync.
     */
    suspend fun updatePrefs(transform: (UserPrefs) -> UserPrefs) {
        val current = _profile.value ?: return
        val next = transform(current.prefs)
        _profile.value = current.copy(prefs = next)
        try {
            api.updateProfile(UpdateProfileRequest(prefs = next))
        } catch (error: Exception) {
            _profile.value = current
            throw error
        }
    }

    // ── account deletion ────────────────────────────────────────

    /** Emails a confirmation code. */
    suspend fun startAccountDeletion() { api.deleteAccountStart() }

    /**
     * Deletes the account and everything in it, then signs out locally.
     *
     * Three gates, matching the web: a valid session, the master password (re-derived
     * here, never stored), and a code from the registered mailbox. Irreversible — the
     * vault is encrypted with a key the server never held, so there is no readable copy
     * to restore from.
     */
    suspend fun deleteAccount(masterPassword: String, code: String) {
        val profile = _profile.value ?: error("Not signed in.")
        val authHash = VaultKeys.computeAuthHash(profile.email, masterPassword, AccountKdf.resolve(profile.kdf))
        api.deleteAccountConfirm(authHash, code)
        signOutLocally()
    }

    // ── sync ────────────────────────────────────────────────────

    /**
     * Pull the vault and decrypt it into memory.
     *
     * The ciphertext is cached first, so a later launch can unlock and read the vault
     * with no network. Decryption happens after caching, and never the other way round —
     * the cache must only ever hold encrypted data.
     */
    suspend fun sync() {
        val key = requireVaultKey()

        val response = try {
            api.sync().also { cache.replaceAll(it.ciphers, it.folders) }
        } catch (error: Exception) {
            // Offline: fall back to whatever ciphertext we already hold.
            val cached = cache.read() ?: throw error
            cached
        }

        _ciphers.value = withIntegrity(response.ciphers.map { VaultCrypto.decryptItem(it, key) })
        _folders.value = response.folders.map { VaultCrypto.decryptFolder(it, key) }
        response.profile.email.takeIf { it.isNotBlank() }?.let { _profile.value = response.profile }

        // Housekeeping: drop trash past the retention window. Best-effort.
        runCatching { api.emptyTrash(expiredOnly = true) }
    }

    /** Decrypt the cached ciphertext without touching the network. */
    fun loadFromCache() {
        val key = requireVaultKey()
        val cached = cache.read() ?: return
        _ciphers.value = withIntegrity(cached.ciphers.map { VaultCrypto.decryptItem(it, key) })
        _folders.value = cached.folders.map { VaultCrypto.decryptFolder(it, key) }
    }

    /** Copy / rollback check for v2 items against what this phone has seen (ItemIntegrity). */
    private fun withIntegrity(items: List<DecryptedCipher>): List<DecryptedCipher> {
        val userId = _profile.value?.id?.takeIf { it.isNotBlank() } ?: return items
        val result = ItemIntegrity.check(
            items.map { ItemIntegrity.Row(it.id, if (it.decryptError == null) it.seal else null) },
            cache.readSeenRevisions(userId),
        )
        cache.writeSeenRevisions(userId, result.seen)
        return items.map { item -> result.issues[item.id]?.let { item.copy(integrity = it) } ?: item }
    }

    // ── item CRUD ───────────────────────────────────────────────

    suspend fun createCipher(type: Int, data: CipherData, folderId: String? = null): DecryptedCipher {
        val key = requireVaultKey()
        val response = api.createCipher(
            CreateCipherRequest(type, VaultCrypto.encryptItem(data, key, type = type), folderId),
        )
        val decrypted = VaultCrypto.decryptItem(response.cipher, key)
        _ciphers.value = listOf(decrypted) + _ciphers.value
        cache.upsert(response.cipher)
        return decrypted
    }

    suspend fun updateCipher(id: String, data: CipherData, folderId: String? = null) {
        val key = requireVaultKey()
        val current = _ciphers.value.firstOrNull { it.id == id } ?: error("Item not found.")
        // Keeps the item's id and raises its revision once item format v2 is written.
        val encrypted = VaultCrypto.encryptItem(data, key, type = current.type, collectionId = current.collectionId, previous = current.seal)
        val response = api.updateCipher(id, UpdateCipherRequest(data = encrypted, folderId = folderId))
        val decrypted = VaultCrypto.decryptItem(response.cipher, key)
        _ciphers.value = _ciphers.value.map { if (it.id == id) decrypted else it }
        cache.upsert(response.cipher)
    }

    suspend fun toggleFavorite(id: String) {
        val current = _ciphers.value.firstOrNull { it.id == id } ?: return
        val next = !current.favorite
        // Optimistic — trivially reversible and the UI shouldn't stutter on a round trip.
        _ciphers.value = _ciphers.value.map { if (it.id == id) it.copy(favorite = next) else it }
        try {
            api.updateCipher(id, UpdateCipherRequest(favorite = next))
        } catch (error: Exception) {
            _ciphers.value = _ciphers.value.map { if (it.id == id) it.copy(favorite = !next) else it }
            throw error
        }
    }

    suspend fun deleteCipher(id: String) {
        api.deleteCipher(id)
        val now = java.time.Instant.now().toString()
        _ciphers.value = _ciphers.value.map { if (it.id == id) it.copy(deletedAt = now) else it }
    }

    suspend fun restoreCipher(id: String) {
        api.restoreCipher(id)
        _ciphers.value = _ciphers.value.map { if (it.id == id) it.copy(deletedAt = null) else it }
    }

    suspend fun purgeCipher(id: String) {
        api.purgeCipher(id)
        _ciphers.value = _ciphers.value.filterNot { it.id == id }
        cache.remove(id)
    }

    // ── folders ─────────────────────────────────────────────────

    /**
     * Writes an imported vault in, creating any folders it references first.
     *
     * Sequential rather than parallel on purpose: a phone importing 400 items over a
     * mobile connection is better off finishing slowly than hammering the API and having
     * half the batch rejected. `onProgress` exists so the UI can say how far along it is
     * — a silent two-minute spinner on somebody's whole password vault is not acceptable.
     *
     * 🔴 Imports always land in the PERSONAL vault. Silently pushing hundreds of items
     * into a shared collection several people can read would be a spectacular way to leak
     * something, which is the same rule the web follows.
     *
     * Returns the number written. A failure part-way leaves what already succeeded — the
     * caller reports the count rather than pretending it was all-or-nothing, because the
     * items really are there and re-importing would duplicate them.
     */
    suspend fun importItems(
        parsed: VaultImporter.Parsed,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
    ): Int {
        val existing = _folders.value.associate { it.name to it.id }.toMutableMap()

        // Only folders the items actually reference — an import should not litter the
        // vault with empty folders from the source app.
        parsed.items.mapNotNull { it.folderName }.distinct().forEach { name ->
            if (!existing.containsKey(name)) {
                runCatching { createFolder(name) }.getOrNull()?.let { existing[name] = it.id }
            }
        }

        var written = 0
        parsed.items.forEachIndexed { index, item ->
            runCatching {
                createCipher(item.type, item.data, item.folderName?.let { existing[it] })
            }.onSuccess { written++ }
            onProgress(index + 1, parsed.items.size)
        }
        return written
    }

    suspend fun createFolder(name: String): DecryptedFolder {
        val key = requireVaultKey()
        val response = api.createFolder(VaultCrypto.encryptFolderName(name, key))
        val decrypted = VaultCrypto.decryptFolder(response.folder, key)
        _folders.value = _folders.value + decrypted
        return decrypted
    }

    suspend fun renameFolder(id: String, name: String) {
        val key = requireVaultKey()
        api.updateFolder(id, VaultCrypto.encryptFolderName(name, key))
        _folders.value = _folders.value.map { if (it.id == id) it.copy(name = name) else it }
    }

    /** Items inside are unfiled, not deleted — the server does the same. */
    suspend fun deleteFolder(id: String) {
        api.deleteFolder(id)
        _folders.value = _folders.value.filterNot { it.id == id }
        _ciphers.value = _ciphers.value.map { if (it.folderId == id) it.copy(folderId = null) else it }
    }

    sealed interface LoginOutcome {
        data object Success : LoginOutcome
        data object TwoFactorRequired : LoginOutcome
    }
}
