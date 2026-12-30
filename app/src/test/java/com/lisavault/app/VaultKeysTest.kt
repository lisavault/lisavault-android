package com.lisavault.app

import com.lisavault.app.crypto.EncString
import com.lisavault.app.crypto.Encoding
import com.lisavault.app.crypto.KdfParams
import com.lisavault.app.crypto.Recovery
import com.lisavault.app.crypto.VaultKeys
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.EncryptedCipher
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import com.lisavault.app.vault.VaultCrypto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The key lifecycle — the Android counterpart of the web's `crypto.test.ts` account
 * lifecycle block.
 *
 * `CryptoParityTest` proves Android agrees with the web on the primitives. This proves
 * the *flows* built on them hold the properties the product depends on:
 *
 *   1. A wrong master password fails — it never returns wrong plaintext.
 *   2. The Recovery Kit opens the same vault the master password opens.
 *   3. A password change re-wraps 32 bytes and leaves stored ciphertext untouched.
 *
 * Uses reduced Argon2 parameters throughout; the derivation path is identical, and the
 * real cost is already covered by the parity suite.
 */
class VaultKeysTest {

    // The WEAKEST parameters KdfBounds permits — the same floor the server enforces at
    // registration — rather than arbitrarily cheap ones. Was iterations=1, which the
    // downgrade defence now correctly refuses to derive under.
    private val fast = KdfParams("argon2id", 2, 16384, 1)
    private val email = "aditi@example.in"
    private val password = "correct horse battery staple 42"

    @Test
    fun `creates an account whose vault key round-trips items`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)

        assertTrue(account.protectedSymmetricKey.startsWith("v1."))
        assertTrue(account.protectedSymmetricKeyRecovery.startsWith("v1."))
        assertTrue(account.recoveryCode.startsWith("BS1-"))
        assertTrue(account.publicKey.isNotBlank())

        val blob = EncString.encryptText("my banking password", account.vaultKey)
        assertEquals("my banking password", EncString.decryptText(blob, account.vaultKey))
    }

    @Test
    fun `every account gets a different vault key`() {
        val a = VaultKeys.createAccountKeys(email, password, fast)
        val b = VaultKeys.createAccountKeys(email, password, fast)
        // Same email, same password — but the vault key is random, not derived.
        assertNotEquals(a.protectedSymmetricKey, b.protectedSymmetricKey)
    }

    @Test
    fun `unlocks with the correct master password`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val blob = EncString.encryptText("secret", account.vaultKey)

        val unlocked = VaultKeys.unlockVaultKey(email, password, account.protectedSymmetricKey, fast)
        assertEquals("secret", EncString.decryptText(blob, unlocked))
    }

    @Test(expected = EncString.DecryptionException::class)
    fun `refuses to unlock with the wrong master password`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        VaultKeys.unlockVaultKey(email, "not the password", account.protectedSymmetricKey, fast)
    }

    @Test
    fun `login authHash matches the one stored at signup`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        assertEquals(account.authHash, VaultKeys.computeAuthHash(email, password, fast))
    }

    @Test
    fun `unwraps the RSA private key with the vault key`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val privateKey = VaultKeys.unwrapPrivateKey(account.protectedPrivateKey, account.vaultKey)
        assertEquals("RSA", privateKey.algorithm)
    }

    // ── Recovery Kit ────────────────────────────────────────────

    @Test
    fun `recovery kit opens the same vault the master password opens`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val stored = EncString.encryptText("vault item", account.vaultKey)

        val recovered = VaultKeys.completeRecovery(
            email,
            account.recoveryCode,
            account.protectedSymmetricKeyRecovery,
            "a brand new master password",
            fast,
        )

        // The item encrypted before recovery still decrypts after it.
        assertEquals("vault item", EncString.decryptText(stored, recovered.vaultKey))
    }

    @Test(expected = EncString.DecryptionException::class)
    fun `will not open a vault with the wrong recovery code`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        VaultKeys.completeRecovery(
            email,
            Recovery.generateCode(),
            account.protectedSymmetricKeyRecovery,
            "new password",
            fast,
        )
    }

    @Test
    fun `rotating the kit invalidates the old one`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val rotated = VaultKeys.rotateRecoveryKit(email, password, account.protectedSymmetricKey, fast)

        assertNotEquals(account.recoveryCode, rotated.recoveryCode)

        // The new kit opens the vault...
        val viaNew = VaultKeys.completeRecovery(
            email, rotated.recoveryCode, rotated.protectedSymmetricKeyRecovery, "newer password", fast,
        )
        assertNotNull(viaNew.vaultKey)

        // ...and the old code cannot open the new blob.
        try {
            VaultKeys.completeRecovery(
                email, account.recoveryCode, rotated.protectedSymmetricKeyRecovery, "newer password", fast,
            )
            throw AssertionError("the retired recovery code should not have worked")
        } catch (expected: EncString.DecryptionException) {
            // correct
        }
    }

    // ── recovery leaves a WORKING account ───────────────────────
    // The screen uploads what completeRecovery returns and then walks away. If any of
    // these fail, the user recovers, sees their vault once, and is locked out at the next
    // sign-in — with a retired kit and no way back.

    @Test
    fun `after recovery the NEW master password unlocks the uploaded wrapper`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val newPassword = "a brand new master password"

        val recovered = VaultKeys.completeRecovery(
            email, account.recoveryCode, account.protectedSymmetricKeyRecovery, newPassword, fast,
        )

        // Exactly what LoginScreen does on the next sign-in.
        val unlocked = VaultKeys.unlockVaultKey(
            email, newPassword, recovered.protectedSymmetricKey, recovered.kdf,
        )
        assertTrue(unlocked.contentEquals(recovered.vaultKey))
    }

    @Test(expected = EncString.DecryptionException::class)
    fun `after recovery the OLD master password no longer unlocks`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val recovered = VaultKeys.completeRecovery(
            email, account.recoveryCode, account.protectedSymmetricKeyRecovery, "new password", fast,
        )
        VaultKeys.unlockVaultKey(email, password, recovered.protectedSymmetricKey, recovered.kdf)
    }

    @Test
    fun `recovery mints a REPLACEMENT kit and retires the old one`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val recovered = VaultKeys.completeRecovery(
            email, account.recoveryCode, account.protectedSymmetricKeyRecovery, "new password", fast,
        )

        // A fresh kit — this is why the screen must show it before applying the session.
        assertNotEquals(account.recoveryCode, recovered.recoveryCode)

        // The new one works...
        val again = VaultKeys.completeRecovery(
            email, recovered.recoveryCode, recovered.protectedSymmetricKeyRecovery, "third password", fast,
        )
        assertTrue(again.vaultKey.contentEquals(recovered.vaultKey))

        // ...and the kit the user recovered WITH is now spent.
        try {
            VaultKeys.completeRecovery(
                email, account.recoveryCode, recovered.protectedSymmetricKeyRecovery, "third password", fast,
            )
            throw AssertionError("the spent recovery code should not have worked")
        } catch (expected: EncString.DecryptionException) {
            // correct
        }
    }

    @Test
    fun `recovery does not re-encrypt the vault — the key survives untouched`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val stored = EncString.encryptText("unchanged ciphertext", account.vaultKey)

        val recovered = VaultKeys.completeRecovery(
            email, account.recoveryCode, account.protectedSymmetricKeyRecovery, "new password", fast,
        )

        // Same vault key, so every stored blob stays valid as-is. This is the entire
        // reason a random vault key is wrapped rather than items being encrypted under
        // the master password directly.
        assertTrue(account.vaultKey.contentEquals(recovered.vaultKey))
        assertEquals("unchanged ciphertext", EncString.decryptText(stored, recovered.vaultKey))
    }

    // ── changing the master password ────────────────────────────

    @Test
    fun `password change keeps stored ciphertext byte-identical`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)

        // Encrypt under the original vault key and keep the exact ciphertext.
        val item = EncString.encryptText("bank password", account.vaultKey)

        val (changed, currentAuthHash) = VaultKeys.changeMasterPassword(
            email, password, "an entirely different master password",
            account.protectedSymmetricKey, fast,
        )

        // Proves the caller really did know the old password.
        assertEquals(account.authHash, currentAuthHash)

        // THE property: the vault key is unchanged, so untouched ciphertext still opens.
        assertEquals("bank password", EncString.decryptText(item, changed.vaultKey))
        // Only the 32-byte wrapper changed.
        assertNotEquals(account.protectedSymmetricKey, changed.protectedSymmetricKey)
    }

    @Test
    fun `new password unlocks and the old one no longer does`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val next = "the second master password"

        val (changed, _) = VaultKeys.changeMasterPassword(
            email, password, next, account.protectedSymmetricKey, fast,
        )

        // New password works.
        VaultKeys.unlockVaultKey(email, next, changed.protectedSymmetricKey, fast)

        // Old one does not.
        try {
            VaultKeys.unlockVaultKey(email, password, changed.protectedSymmetricKey, fast)
            throw AssertionError("the old master password should not have unlocked the vault")
        } catch (expected: EncString.DecryptionException) {
            // correct
        }
    }

    @Test
    fun `password change preserves the account's KDF rather than upgrading it`() {
        // An account on PBKDF2 is there because Argon2id's memory cost was too much for
        // that device. Silently "upgrading" it would lock the user out of their own phone.
        // 300k, the floor KdfBounds permits — 10,000 is now correctly refused.
        val pbkdf2 = KdfParams("pbkdf2", 300_000, 0, 0)
        val account = VaultKeys.createAccountKeys(email, password, pbkdf2)

        val (changed, _) = VaultKeys.changeMasterPassword(
            email, password, "next password", account.protectedSymmetricKey, pbkdf2,
        )

        assertEquals("pbkdf2", changed.kdf.type)
        assertEquals(300_000, changed.kdf.iterations)
    }

    // ── item-level crypto ───────────────────────────────────────

    // ── what the Settings screens depend on ─────────────────────

    @Test
    fun `password change REPLACES the Recovery Kit and retires the old one`() {
        // This is why the change-password screen must show the new kit before dismissing:
        // by the time it returns, the kit the user has written down is already dead.
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val (changed, _) = VaultKeys.changeMasterPassword(
            email, password, "a different master password", account.protectedSymmetricKey, fast,
        )

        assertNotEquals(account.recoveryCode, changed.recoveryCode)

        // The new kit opens the new recovery wrapper...
        val viaNew = VaultKeys.completeRecovery(
            email, changed.recoveryCode, changed.protectedSymmetricKeyRecovery, "third password", fast,
        )
        assertTrue(viaNew.vaultKey.contentEquals(account.vaultKey))

        // ...and the retired one does not.
        try {
            VaultKeys.completeRecovery(
                email, account.recoveryCode, changed.protectedSymmetricKeyRecovery, "third password", fast,
            )
            throw AssertionError("the retired recovery code should not have worked")
        } catch (expected: EncString.DecryptionException) {
            // correct
        }
    }

    @Test
    fun `password change keeps the SAME vault key, so an unlocked session stays valid`() {
        // The repository does not re-derive or re-apply the vault key after a change — it
        // relies on this. If the key changed, every decrypted item in memory would go
        // stale and the vault would appear corrupt immediately after a password change.
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val (changed, _) = VaultKeys.changeMasterPassword(
            email, password, "a different master password", account.protectedSymmetricKey, fast,
        )
        assertTrue(account.vaultKey.contentEquals(changed.vaultKey))
    }

    @Test
    fun `rotating the kit leaves the master password untouched`() {
        // Rotation returns no new password wrapper, and the screen applies no session, so
        // the original wrapper must keep working. Otherwise asking for a fresh kit would
        // silently lock the user out.
        val account = VaultKeys.createAccountKeys(email, password, fast)
        VaultKeys.rotateRecoveryKit(email, password, account.protectedSymmetricKey, fast)

        val unlocked = VaultKeys.unlockVaultKey(email, password, account.protectedSymmetricKey, fast)
        assertTrue(unlocked.contentEquals(account.vaultKey))
    }

    @Test
    fun `vault items round-trip through encryption`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)

        val data = CipherData(
            name = "HDFC NetBanking",
            notes = "joint account",
            login = LoginData(
                username = "aditi.sharma",
                password = "S3cr3t-Bank-Pass!",
                totp = "JBSWY3DPEHPK3PXP",
                uris = listOf(LoginUri("https://netbanking.hdfcbank.com")),
            ),
        )

        val encrypted = VaultCrypto.encryptItem(data, account.vaultKey, type = 1)

        // Nothing readable leaks into the blob.
        assertTrue(encrypted.startsWith("v1."))
        assertTrue(!encrypted.contains("HDFC"))
        assertTrue(!encrypted.contains("aditi"))
        assertTrue(!encrypted.contains("S3cr3t"))

        val decrypted = VaultCrypto.decryptItem(
            EncryptedCipher(id = "1", type = CipherType.LOGIN, data = encrypted),
            account.vaultKey,
        )
        assertNull(decrypted.decryptError)
        assertEquals("HDFC NetBanking", decrypted.data.name)
        assertEquals("S3cr3t-Bank-Pass!", decrypted.data.login?.password)
        assertEquals("JBSWY3DPEHPK3PXP", decrypted.data.login?.totp)
        assertEquals("https://netbanking.hdfcbank.com", decrypted.data.login?.uris?.first()?.uri)
    }

    @Test
    fun `a corrupt item is reported, not thrown, so the rest of the vault survives`() {
        val account = VaultKeys.createAccountKeys(email, password, fast)
        val other = Encoding.randomBytes(32)
        val encrypted = VaultCrypto.encryptItem(CipherData(name = "x"), other, type = 1)

        val decrypted = VaultCrypto.decryptItem(
            EncryptedCipher(id = "1", type = CipherType.LOGIN, data = encrypted),
            account.vaultKey,
        )
        assertNotNull(decrypted.decryptError)
        assertEquals("Could not decrypt", decrypted.data.name)
        // The row is still present, so the UI can show that something is wrong.
        assertEquals("1", decrypted.id)
    }
}
