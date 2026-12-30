package com.lisavault.app.crypto

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.spec.PKCS8EncodedKeySpec

/**
 * The key lifecycle — the Kotlin mirror of the web client's `lib/crypto/keys.ts`.
 *
 *   masterPassword ──KDF──► masterKey ──HKDF──► stretchedMasterKey
 *                                │
 *                                └──PBKDF2(1)──► authHash ──► server (bcrypted again)
 *
 *   vaultKey (32 random bytes) encrypts every item, and is stored ONLY wrapped:
 *       AES-GCM(vaultKey, stretchedMasterKey)   ← opened by the master password
 *       AES-GCM(vaultKey, recoveryKey)          ← opened by the Recovery Kit
 *
 * Wrapping a random key, rather than encrypting items under the master password
 * directly, is what makes recovery and password changes cheap: only 32 bytes are ever
 * re-wrapped, never the vault.
 *
 * ── on holding raw key bytes ────────────────────────────────────
 * The JVM has no non-extractable CryptoKey equivalent, so the vault key here is a
 * ByteArray. It lives in memory only, is wiped on lock, and is never written anywhere
 * except wrapped. Operations needing the raw bytes (re-wrapping under a new password)
 * re-derive from the credential the user just typed rather than reusing a long-lived
 * copy — same discipline as the web.
 */
object VaultKeys {

    data class AccountCreation(
        val authHash: String,
        val kdf: KdfParams,
        val protectedSymmetricKey: String,
        val protectedSymmetricKeyRecovery: String,
        val recoveryVerifier: String,
        val publicKey: String,
        val protectedPrivateKey: String,
        /** Post-quantum (X-Wing) pair — see PqWrap. */
        val pqPublicKey: String,
        val protectedPqPrivateKey: String,
        /** Shown to the user exactly once. Never sent anywhere. */
        val recoveryCode: String,
        val vaultKey: ByteArray,
    )

    data class RewrapResult(
        val authHash: String,
        val kdf: KdfParams,
        val protectedSymmetricKey: String,
        val protectedSymmetricKeyRecovery: String,
        val recoveryVerifier: String,
        val recoveryCode: String,
        val vaultKey: ByteArray,
    )

    /** Derive the wrapping key for a password. One place to get the derivation wrong. */
    private fun stretchedKeyFor(
        email: String,
        masterPassword: String,
        kdf: KdfParams,
    ): Pair<ByteArray, String> {
        val masterKey = Kdf.deriveMasterKey(masterPassword, email, kdf)
        val authHash = Kdf.deriveAuthHash(masterKey, masterPassword)
        val stretched = Kdf.deriveStretchedMasterKey(masterKey)
        Encoding.wipe(masterKey)
        return stretched to authHash
    }

    /** Wrap raw vault-key bytes under a password plus a brand-new Recovery Kit. */
    private fun wrapForPassword(
        email: String,
        masterPassword: String,
        vaultKeyBytes: ByteArray,
        kdf: KdfParams,
    ): RewrapResult {
        val (stretched, authHash) = stretchedKeyFor(email, masterPassword, kdf)

        val recoveryCode = Recovery.generateCode()
        val recovery = Recovery.deriveMaterial(recoveryCode)

        val result = RewrapResult(
            authHash = authHash,
            kdf = kdf,
            protectedSymmetricKey = EncString.encrypt(vaultKeyBytes, stretched),
            protectedSymmetricKeyRecovery = EncString.encrypt(vaultKeyBytes, recovery.recoveryKey),
            recoveryVerifier = recovery.recoveryVerifier,
            recoveryCode = recoveryCode,
            vaultKey = vaultKeyBytes.copyOf(),
        )
        Encoding.wipe(stretched)
        Encoding.wipe(recovery.recoveryKey)
        return result
    }

    /**
     * Everything a new account needs, computed on the device. The caller posts the
     * result to register/complete and shows the user their Recovery Kit.
     */
    fun createAccountKeys(
        email: String,
        masterPassword: String,
        kdf: KdfParams = KdfParams.ARGON2_DEFAULT,
    ): AccountCreation {
        // The vault key: random, never derived from anything the user chose.
        val vaultKeyBytes = Encoding.randomBytes(32)
        val wrapped = wrapForPassword(email, masterPassword, vaultKeyBytes, kdf)

        // RSA-OAEP-2048, generated day one so item sharing can land later without a
        // migration. Java's encoded forms match WebCrypto's exports: public = X.509
        // SubjectPublicKeyInfo (spki), private = PKCS#8.
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val pkcs8 = pair.private.encoded
        val protectedPrivateKey = EncString.encrypt(pkcs8, vaultKeyBytes)
        Encoding.wipe(pkcs8)
        val pq = PqWrap.generateKeyPair(vaultKeyBytes)

        return AccountCreation(
            authHash = wrapped.authHash,
            kdf = wrapped.kdf,
            protectedSymmetricKey = wrapped.protectedSymmetricKey,
            protectedSymmetricKeyRecovery = wrapped.protectedSymmetricKeyRecovery,
            recoveryVerifier = wrapped.recoveryVerifier,
            publicKey = Encoding.toBase64(pair.public.encoded),
            protectedPrivateKey = protectedPrivateKey,
            pqPublicKey = pq.pqPublicKey,
            protectedPqPrivateKey = pq.protectedPqPrivateKey,
            recoveryCode = wrapped.recoveryCode,
            vaultKey = vaultKeyBytes,
        )
    }

    /** The credential to send at login. Derives, hashes, and forgets the master key. */
    fun computeAuthHash(email: String, masterPassword: String, kdf: KdfParams): String {
        val masterKey = Kdf.deriveMasterKey(masterPassword, email, kdf)
        val authHash = Kdf.deriveAuthHash(masterKey, masterPassword)
        Encoding.wipe(masterKey)
        return authHash
    }

    /**
     * Unlock: master password + the server's wrapped key → a usable vault key.
     * Throws if the password is wrong — GCM authentication fails, and there is nothing
     * further to check. No round trip, so nobody can rate-limit-probe a server for
     * guesses; the cost of a guess is the KDF itself.
     */
    fun unlockVaultKey(
        email: String,
        masterPassword: String,
        protectedSymmetricKey: String,
        kdf: KdfParams,
    ): ByteArray {
        val (stretched, _) = stretchedKeyFor(email, masterPassword, kdf)
        return try {
            EncString.decrypt(protectedSymmetricKey, stretched)
        } finally {
            Encoding.wipe(stretched)
        }
    }

    /**
     * Change the master password.
     *
     * Re-derives the vault key from the CURRENT password — which the user has just
     * proven they know — rather than reusing the in-memory copy, then re-wraps those
     * same bytes under the new one.
     *
     * Note what is absent: any re-encryption of items. The vault key is unchanged, so
     * every stored ciphertext stays byte-for-byte as it was.
     *
     * `newKdf` defaults to the account's CURRENT parameters. An account on PBKDF2 is
     * there because Argon2id's 64 MiB was too much for that device; silently upgrading
     * it during a password change would leave the user unable to unlock on the very
     * device they use.
     */
    fun changeMasterPassword(
        email: String,
        currentPassword: String,
        newPassword: String,
        protectedSymmetricKey: String,
        currentKdf: KdfParams,
        newKdf: KdfParams = currentKdf,
    ): Pair<RewrapResult, String> {
        val (stretched, currentAuthHash) = stretchedKeyFor(email, currentPassword, currentKdf)
        val vaultKeyBytes = try {
            EncString.decrypt(protectedSymmetricKey, stretched)
        } finally {
            Encoding.wipe(stretched)
        }

        val result = wrapForPassword(email, newPassword, vaultKeyBytes, newKdf)
        Encoding.wipe(vaultKeyBytes)
        return result to currentAuthHash
    }

    /**
     * Finish recovery: open the vault with the Recovery Kit, then re-wrap under a freshly
     * chosen master password (and a new kit — the one just used is now spent).
     */
    fun completeRecovery(
        email: String,
        recoveryCode: String,
        protectedSymmetricKeyRecovery: String,
        newPassword: String,
        kdf: KdfParams = KdfParams.ARGON2_DEFAULT,
    ): RewrapResult {
        val recovery = Recovery.deriveMaterial(recoveryCode)
        val vaultKeyBytes = try {
            EncString.decrypt(protectedSymmetricKeyRecovery, recovery.recoveryKey)
        } finally {
            Encoding.wipe(recovery.recoveryKey)
        }

        val result = wrapForPassword(email, newPassword, vaultKeyBytes, kdf)
        Encoding.wipe(vaultKeyBytes)
        return result
    }

    /**
     * Mint a new Recovery Kit without changing the master password. Requires the current
     * password: whoever holds a kit can later reset the password.
     */
    data class RotatedKit(
        val authHash: String,
        val protectedSymmetricKeyRecovery: String,
        val recoveryVerifier: String,
        /** Shown to the user once. Deliberately returned, never stashed in a field. */
        val recoveryCode: String,
    )

    fun rotateRecoveryKit(
        email: String,
        masterPassword: String,
        protectedSymmetricKey: String,
        kdf: KdfParams,
    ): RotatedKit {
        val (stretched, authHash) = stretchedKeyFor(email, masterPassword, kdf)
        val vaultKeyBytes = try {
            EncString.decrypt(protectedSymmetricKey, stretched)
        } finally {
            Encoding.wipe(stretched)
        }

        val recoveryCode = Recovery.generateCode()
        val recovery = Recovery.deriveMaterial(recoveryCode)
        val wrapped = EncString.encrypt(vaultKeyBytes, recovery.recoveryKey)
        Encoding.wipe(vaultKeyBytes)
        Encoding.wipe(recovery.recoveryKey)

        return RotatedKit(authHash, wrapped, recovery.recoveryVerifier, recoveryCode)
    }

    /** Unwrap the RSA private key. Unused until sharing ships; here so the format is fixed. */
    fun unwrapPrivateKey(protectedPrivateKey: String, vaultKey: ByteArray): java.security.PrivateKey {
        val pkcs8 = EncString.decrypt(protectedPrivateKey, vaultKey)
        return try {
            KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
        } finally {
            Encoding.wipe(pkcs8)
        }
    }
}
