package com.lisavault.app

import com.lisavault.app.crypto.AccountKdf
import com.lisavault.app.crypto.Kdf
import com.lisavault.app.crypto.KdfBounds
import com.lisavault.app.crypto.KdfDowngradeException
import com.lisavault.app.crypto.KdfMismatchException
import com.lisavault.app.crypto.KdfParams
import com.lisavault.app.crypto.KdfPin
import com.lisavault.app.crypto.KdfAssertionException
import com.lisavault.app.crypto.KdfRejectedException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression tests for the KDF-downgrade attack on the login path.
 *
 * Reported publicly 2026-09-08. `auth/prelogin` is unauthenticated and states which KDF
 * an account uses; the client must ask, because the choice is per-account and preserved
 * across password changes. authHash is then computed under those parameters and SENT,
 * before the wrapped vault key comes back — so the unwrap failing afterwards is far too
 * late. A hostile server has already harvested a password-derived value at a cost of its
 * own choosing.
 *
 * This matters more on Android than on the web: the app is delivered signed by Play, so a
 * compromised API server cannot swap its code. Without these checks the server would get
 * to pick the cracking cost of every user's master password.
 *
 * These mirror the web's `lib/crypto/kdf-downgrade.test.ts` case for case. If you change
 * one, change both — the rules are a contract between the clients.
 */
class KdfDowngradeTest {

    private val email = "aditi@example.in"
    private val password = "correct horse battery staple 42"
    private val argon = KdfParams.ARGON2_DEFAULT
    private val pbkdf2 = KdfParams.PBKDF2_DEFAULT

    // ── the bounds check: what a fresh install refuses outright ──────────────

    /**
     * The catastrophic case, and not the PBKDF2-600k the report assumed: nothing clamped
     * the iteration count, so a server could ask for ONE pass and receive a salted single
     * SHA-256 of the master password.
     */
    @Test(expected = KdfRejectedException::class)
    fun `refuses PBKDF2 with a single iteration`() {
        Kdf.deriveMasterKey(password, email, KdfParams("pbkdf2", 1, 0, 0))
    }

    @Test(expected = KdfRejectedException::class)
    fun `refuses Argon2id stripped of its memory cost`() {
        Kdf.deriveMasterKey(password, email, KdfParams("argon2id", 1, 8, 1))
    }

    /** An absurd cost is a denial of service against the user's own device. */
    @Test(expected = KdfRejectedException::class)
    fun `refuses parameters too expensive to run`() {
        Kdf.deriveMasterKey(password, email, KdfParams("argon2id", 3, 4194304, 4))
    }

    @Test(expected = KdfRejectedException::class)
    fun `refuses an unrecognised KDF`() {
        Kdf.deriveMasterKey(password, email, KdfParams("md5", 3, 65536, 4))
    }

    /**
     * The bound must never be tighter than what the server accepted at registration, or
     * this "fix" locks legitimately-registered accounts out of their own vaults — which
     * would be worse than the hole it closes.
     */
    @Test
    fun `still accepts the weakest legitimate configurations`() {
        KdfBounds.assertWithinBounds(
            KdfParams(
                "argon2id",
                KdfBounds.ARGON2_MIN_ITERATIONS,
                KdfBounds.ARGON2_MIN_MEMORY,
                KdfBounds.ARGON2_MIN_PARALLELISM,
            ),
        )
        KdfBounds.assertWithinBounds(KdfParams("pbkdf2", KdfBounds.PBKDF2_MIN_ITERATIONS, 0, 0))
        KdfBounds.assertWithinBounds(argon)
        KdfBounds.assertWithinBounds(pbkdf2)
    }

    // ── pinning: what a device that has seen the account refuses ─────────────

    /**
     * The case the bounds check CANNOT catch, and the reason pinning has to exist: both
     * configurations are legitimate, so only history distinguishes them.
     */
    @Test
    fun `refuses Argon2id to PBKDF2 even at a permitted iteration count`() {
        assertTrue(KdfPin.isDowngrade(argon, pbkdf2))
        try {
            KdfPin.assertNotDowngrade(argon, pbkdf2)
            throw AssertionError("should have refused the downgrade")
        } catch (expected: KdfDowngradeException) {
            assertTrue(expected.message!!.contains("has NOT been sent"))
        }
    }

    @Test
    fun `refuses a quietly reduced memory cost`() {
        assertTrue(KdfPin.isDowngrade(argon, argon.copy(memory = 16384)))
    }

    @Test
    fun `refuses fewer PBKDF2 iterations for a PBKDF2 account`() {
        assertTrue(KdfPin.isDowngrade(pbkdf2, pbkdf2.copy(iterations = 300_000)))
    }

    @Test
    fun `allows the identical parameters back`() {
        assertFalse(KdfPin.isDowngrade(argon, argon))
        KdfPin.assertNotDowngrade(argon, argon)
    }

    /**
     * A pin that refused legitimate upgrades would be a lockout waiting to happen — when
     * we raise the defaults, or when an account moves off the low-memory fallback.
     */
    @Test
    fun `allows an upgrade`() {
        assertFalse(KdfPin.isDowngrade(argon, argon.copy(memory = 131072)))
        assertFalse(KdfPin.isDowngrade(pbkdf2, argon))
    }

    @Test
    fun `does nothing on a device with no pin - trust on first use`() {
        KdfPin.assertNotDowngrade(null, pbkdf2)
    }

    // ── the tripwire, which is all a fresh device has ────────────────────────

    @Test
    fun `spots prelogin and the session response disagreeing`() {
        assertTrue(KdfPin.matches(argon, argon))
        assertFalse(KdfPin.matches(argon, pbkdf2))
        try {
            KdfPin.assertConsistent(argon, pbkdf2)
            throw AssertionError("should have refused the mismatch")
        } catch (expected: KdfMismatchException) {
            // The user cannot un-send the hash, so the message has to tell them to rotate.
            assertTrue(expected.message!!.contains("CHANGE YOUR MASTER PASSWORD"))
        }
    }

    // ── the rules are a cross-platform contract ──────────────────────────────

    /**
     * These numbers must equal `KDF_BOUNDS` in the web client's `lib/crypto/kdf.ts`,
     * which in turn mirrors `normalizeKdf` in the server's `utils/validate.js`. Three
     * copies of a rule is three chances to drift; this is the cheapest place to catch it.
     */
    @Test
    fun `bounds match the web client and the server`() {
        assertEquals(2, KdfBounds.ARGON2_MIN_ITERATIONS)
        assertEquals(10, KdfBounds.ARGON2_MAX_ITERATIONS)
        assertEquals(16384, KdfBounds.ARGON2_MIN_MEMORY)
        assertEquals(1048576, KdfBounds.ARGON2_MAX_MEMORY)
        assertEquals(1, KdfBounds.ARGON2_MIN_PARALLELISM)
        assertEquals(16, KdfBounds.ARGON2_MAX_PARALLELISM)
        assertEquals(300_000, KdfBounds.PBKDF2_MIN_ITERATIONS)
        assertEquals(5_000_000, KdfBounds.PBKDF2_MAX_ITERATIONS)
    }

    // ── the structural fix: the KDF is a constant ────────────────────────────

    @Test
    fun `resolves to the account constant when the server says nothing`() {
        assertEquals(AccountKdf.ACCOUNT_KDF, AccountKdf.resolve())
        assertEquals(AccountKdf.ACCOUNT_KDF, AccountKdf.resolve(null))
    }

    @Test
    fun `returns the constant when the server agrees`() {
        assertEquals(AccountKdf.ACCOUNT_KDF, AccountKdf.resolve(argon))
    }

    @Test(expected = KdfAssertionException::class)
    fun `refuses a cross-type substitution outright`() {
        AccountKdf.resolve(pbkdf2)
    }

    @Test(expected = KdfAssertionException::class)
    fun `refuses a quietly weakened cost`() {
        AccountKdf.resolve(argon.copy(memory = 16384))
    }

    /**
     * 🔴 THE RESIDUAL PINNING COULD NOT CLOSE.
     *
     * With the KDF per-account, an install that had never seen the account had nothing to
     * compare against and the downgrade went through silently. A constant closes it: with
     * no stored state at all, it is refused before the password reaches a derivation.
     */
    @Test
    fun `closes the first-use hole that pinning cannot`() {
        KdfPin.assertNotDowngrade(null, pbkdf2) // pinning has nothing to say...
        try {
            AccountKdf.resolve(pbkdf2) // ...the constant does
            throw AssertionError("should have refused")
        } catch (expected: KdfAssertionException) {
            assertTrue(expected.message!!.contains("has NOT been sent"))
        }
    }

    /** A downgrade the BOUNDS would allow, because PBKDF2-300k is a legitimate config. */
    @Test(expected = KdfAssertionException::class)
    fun `refuses a downgrade that would pass the bounds check`() {
        val legitButWrong = KdfParams("pbkdf2", 300_000, 0, 0)
        KdfBounds.assertWithinBounds(legitButWrong) // allowed by the bounds...
        AccountKdf.resolve(legitButWrong)           // ...but not what this account uses
    }

    /** The two clients must agree on the constant, or a vault opens on one and not the other. */
    @Test
    fun `account constant matches the web client`() {
        assertEquals("argon2id", AccountKdf.ACCOUNT_KDF.type)
        assertEquals(3, AccountKdf.ACCOUNT_KDF.iterations)
        assertEquals(65536, AccountKdf.ACCOUNT_KDF.memory)
        assertEquals(4, AccountKdf.ACCOUNT_KDF.parallelism)
    }
}
