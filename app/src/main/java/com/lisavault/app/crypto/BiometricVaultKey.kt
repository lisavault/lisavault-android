package com.lisavault.app.crypto

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.suspendCancellableCoroutine
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume

/**
 * Biometric unlock.
 *
 * The vault key is encrypted under an **Android Keystore** key that is
 * `setUserAuthenticationRequired(true)`, so the hardware refuses to use it until a
 * fingerprint or face has been presented. The wrapped bytes sit in ordinary prefs; they
 * are meaningless without the Keystore key, which cannot be exported off the device.
 *
 * ── what this does and does not change ──────────────────────────
 * It does NOT weaken the zero-knowledge model: the server still never sees a key, and
 * the wrapped copy never leaves the phone. It DOES mean anyone who can satisfy the
 * device's biometric can open the vault without knowing the master password — which is
 * the whole point, and why it is opt-in and why the master password always remains a
 * valid alternative.
 *
 * `setInvalidatedByBiometricEnrolment(true)` is deliberate: enrolling a new fingerprint
 * destroys the key, so someone who adds their own biometric to an unlocked phone cannot
 * thereby gain access to the vault. The user simply unlocks with the master password and
 * re-enables it.
 */
class BiometricVaultKey(private val context: Context) {

    private val prefs = context.getSharedPreferences("bitsaver.biometric", Context.MODE_PRIVATE)

    enum class Availability { AVAILABLE, NO_HARDWARE, NOT_ENROLLED, UNAVAILABLE }

    fun availability(): Availability =
        when (BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> Availability.AVAILABLE
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> Availability.NO_HARDWARE
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Availability.NOT_ENROLLED
            else -> Availability.UNAVAILABLE
        }

    fun isEnabled(): Boolean = prefs.contains(KEY_WRAPPED) && keystoreKey() != null

    /** Forget the wrapped key and destroy the Keystore entry. */
    fun disable() {
        prefs.edit().clear().apply()
        runCatching {
            KeyStore.getInstance(KEYSTORE).apply { load(null) }.deleteEntry(KEY_ALIAS)
        }
    }

    /**
     * Enable biometric unlock for the currently-open vault.
     *
     * Requires a successful biometric prompt up front, because the Keystore key cannot
     * be used to encrypt without one either.
     */
    suspend fun enable(activity: FragmentActivity, vaultKey: ByteArray): Boolean {
        val secretKey = createKeystoreKey()
        val cipher = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, secretKey) }

        val outcome = prompt(
            activity,
            cipher,
            title = "Enable biometric unlock",
            subtitle = "Confirm to protect your vault key with this device's biometrics",
        )
        val authenticated = (outcome as? PromptResult.Success)?.cipher ?: return false

        val wrapped = authenticated.doFinal(vaultKey)
        prefs.edit()
            .putString(KEY_WRAPPED, Encoding.toBase64(wrapped))
            .putString(KEY_IV, Encoding.toBase64(authenticated.iv))
            .apply()
        return true
    }

    /**
     * What happened when we asked for a biometric.
     *
     * The caller has to tell these apart, which is why this is not a nullable ByteArray
     * any more. **[Dismissed] must not be treated as a refusal**: the system takes the
     * prompt away whenever the app leaves the foreground, and if that is read as "the
     * user said no" they come back to a screen that will never offer biometrics again.
     * [Declined] is the opposite — the user chose the master password, and re-showing the
     * sheet at them would be a trap.
     */
    sealed interface UnlockOutcome {
        /** Authenticated. The vault key is in the clear, in memory. */
        class Success(val key: ByteArray) : UnlockOutcome

        /** The user cancelled or chose "Use master password". Do not re-offer. */
        data object Declined : UnlockOutcome

        /** The system withdrew the prompt (app backgrounded). Safe to offer again. */
        data object Dismissed : UnlockOutcome

        /** Nothing enrolled, no hardware, or nothing wrapped on this device. */
        data object Unavailable : UnlockOutcome

        /** Anything else — lockout, hardware error. Carries a message worth showing. */
        class Failed(val message: String) : UnlockOutcome
    }

    /**
     * Recover the vault key after a biometric prompt.
     *
     * Throws [KeyInvalidatedException] when the Keystore key is gone — biometrics were
     * re-enrolled, or the screen lock was removed — which is a legitimate state, not an
     * error: the user falls back to the master password.
     */
    suspend fun unlock(activity: FragmentActivity): UnlockOutcome {
        val wrapped = prefs.getString(KEY_WRAPPED, null) ?: return UnlockOutcome.Unavailable
        val iv = prefs.getString(KEY_IV, null) ?: return UnlockOutcome.Unavailable
        val secretKey = keystoreKey() ?: throw KeyInvalidatedException()

        val cipher = try {
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, Encoding.fromBase64(iv)))
            }
        } catch (error: Exception) {
            // KeyPermanentlyInvalidatedException and friends.
            disable()
            throw KeyInvalidatedException()
        }

        return when (val outcome = prompt(
            activity,
            cipher,
            title = "Unlock your vault",
            subtitle = "Use your fingerprint or face to unlock",
        )) {
            is PromptResult.Success -> {
                val authenticated = outcome.cipher ?: return UnlockOutcome.Failed(
                    "The device did not return an authenticated key.",
                )
                UnlockOutcome.Success(authenticated.doFinal(Encoding.fromBase64(wrapped)))
            }
            is PromptResult.Ended -> outcome.outcome
        }
    }

    class KeyInvalidatedException : Exception(
        "Biometric unlock was reset because this device's biometrics changed. " +
            "Unlock with your master password and turn it on again.",
    )

    // ── plumbing ────────────────────────────────────────────────

    private sealed interface PromptResult {
        class Success(val cipher: Cipher?) : PromptResult
        class Ended(val outcome: UnlockOutcome) : PromptResult
    }

    /**
     * Show the system sheet and suspend until it resolves.
     *
     * Three things here are load-bearing, and all three were missing before:
     *
     * 1. **`suspendCancellableCoroutine`, not `suspendCoroutine`.** The caller runs this
     *    from a scope tied to a screen. When that scope is cancelled — the screen leaves,
     *    the activity is recreated, the app is backgrounded — a plain `suspendCoroutine`
     *    hangs forever, and every bit of UI state the caller set for the duration of the
     *    prompt (a spinner, a disabled field) stays set for the life of the process.
     * 2. **The prompt is cancelled with it**, so no orphaned system sheet outlives the
     *    screen that asked for it.
     * 3. **Resume exactly once.** `onAuthenticationError` can follow other callbacks;
     *    resuming a continuation twice throws `IllegalStateException` inside a system
     *    callback, which is a crash, not an error message.
     */
    private suspend fun prompt(
        activity: FragmentActivity,
        cipher: Cipher,
        title: String,
        subtitle: String,
    ): PromptResult = suspendCancellableCoroutine { continuation ->
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Use master password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setConfirmationRequired(false)
            .build()

        val settled = AtomicBoolean(false)
        fun settle(result: PromptResult) {
            if (settled.compareAndSet(false, true) && continuation.isActive) {
                continuation.resume(result)
            }
        }

        val prompt = BiometricPrompt(
            activity,
            androidx.core.content.ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    settle(PromptResult.Success(result.cryptoObject?.cipher))
                }

                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    settle(PromptResult.Ended(outcomeForError(code, message.toString())))
                }
                // onAuthenticationFailed is deliberately NOT overridden: a finger that
                // doesn't match is not terminal, and the sheet asks again by itself.
            },
        )

        continuation.invokeOnCancellation {
            settled.set(true)
            runCatching { prompt.cancelAuthentication() }
        }

        // authenticate() on a stopped or destroyed activity never calls back at all —
        // this is exactly the lock-on-hide case — so treat a throw as a dismissal the
        // caller can retry rather than letting it surface as a hang.
        runCatching { prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher)) }
            .onFailure { settle(PromptResult.Ended(UnlockOutcome.Dismissed)) }
    }

    private fun createKeystoreKey(): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                // Adding a new fingerprint destroys this key, so someone enrolling their
                // own biometric on an unlocked phone cannot thereby open the vault.
                .setInvalidatedByBiometricEnrollment(true)
                .build(),
        )
        return generator.generateKey()
    }

    private fun keystoreKey(): SecretKey? = runCatching {
        KeyStore.getInstance(KEYSTORE).apply { load(null) }.getKey(KEY_ALIAS, null) as? SecretKey
    }.getOrNull()

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "bitsaver.vault-key"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_WRAPPED = "wrapped_vault_key"
        const val KEY_IV = "iv"
    }
}

/**
 * Which biometric error means what, kept pure and top-level so it is testable on the JVM
 * (the error codes are compile-time constants, so nothing Android has to load).
 *
 * The distinction that matters is `ERROR_CANCELED` — *the system* took the prompt away,
 * almost always because the app went to the background — versus the user-driven
 * cancellations. Conflating them is what leaves someone unable to use biometrics for the
 * rest of the session, or trapped in a sheet they keep dismissing.
 */
internal fun outcomeForError(code: Int, message: String): BiometricVaultKey.UnlockOutcome =
    when (code) {
        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
        BiometricPrompt.ERROR_USER_CANCELED -> BiometricVaultKey.UnlockOutcome.Declined

        BiometricPrompt.ERROR_CANCELED -> BiometricVaultKey.UnlockOutcome.Dismissed

        BiometricPrompt.ERROR_NO_BIOMETRICS,
        BiometricPrompt.ERROR_HW_NOT_PRESENT,
        BiometricPrompt.ERROR_HW_UNAVAILABLE -> BiometricVaultKey.UnlockOutcome.Unavailable

        BiometricPrompt.ERROR_LOCKOUT,
        BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> BiometricVaultKey.UnlockOutcome.Failed(
            "Too many biometric attempts. Unlock with your master password.",
        )

        else -> BiometricVaultKey.UnlockOutcome.Failed(
            message.ifBlank { "Biometric unlock is unavailable right now." },
        )
    }
