package com.lisavault.app

import androidx.biometric.BiometricPrompt
import com.lisavault.app.crypto.BiometricVaultKey
import com.lisavault.app.crypto.outcomeForError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * What each biometric error means.
 *
 * These exist because of a real bug: the lock screen showed a spinner on its Unlock
 * button, permanently, from the moment it appeared. The screen auto-offered biometrics
 * and shared one `busy` flag with the master-password form, and the prompt's callback
 * never arrived — so nothing ever cleared it and the password field stayed disabled.
 *
 * The mapping below is the half of the fix that can be tested off-device. The
 * distinction that matters is ERROR_CANCELED (the *system* withdrew the sheet, almost
 * always because the app went to the background) versus the user-driven cancellations.
 * Read a system cancellation as a refusal and biometrics go dead for the rest of the
 * session; read a refusal as a system cancellation and the user is trapped in a sheet
 * they keep dismissing.
 */
class BiometricOutcomeTest {

    @Test
    fun `user cancelling is a decline, and we stop offering`() {
        assertEquals(
            BiometricVaultKey.UnlockOutcome.Declined,
            outcomeForError(BiometricPrompt.ERROR_USER_CANCELED, "cancelled"),
        )
        assertEquals(
            BiometricVaultKey.UnlockOutcome.Declined,
            outcomeForError(BiometricPrompt.ERROR_NEGATIVE_BUTTON, "Use master password"),
        )
    }

    @Test
    fun `the system withdrawing the sheet is NOT a decline`() {
        // The app was backgrounded. Coming back must offer biometrics again.
        assertEquals(
            BiometricVaultKey.UnlockOutcome.Dismissed,
            outcomeForError(BiometricPrompt.ERROR_CANCELED, "canceled"),
        )
    }

    @Test
    fun `missing hardware or enrolment is unavailable, not a failure to report`() {
        listOf(
            BiometricPrompt.ERROR_NO_BIOMETRICS,
            BiometricPrompt.ERROR_HW_NOT_PRESENT,
            BiometricPrompt.ERROR_HW_UNAVAILABLE,
        ).forEach { code ->
            assertEquals(
                "code $code",
                BiometricVaultKey.UnlockOutcome.Unavailable,
                outcomeForError(code, "n/a"),
            )
        }
    }

    @Test
    fun `lockout tells the user to use the master password`() {
        listOf(BiometricPrompt.ERROR_LOCKOUT, BiometricPrompt.ERROR_LOCKOUT_PERMANENT)
            .forEach { code ->
                val outcome = outcomeForError(code, "")
                assertTrue(outcome is BiometricVaultKey.UnlockOutcome.Failed)
                assertTrue(
                    (outcome as BiometricVaultKey.UnlockOutcome.Failed).message
                        .contains("master password"),
                )
            }
    }

    @Test
    fun `an unknown error keeps the device's own message, and never falls back to blank`() {
        val known = outcomeForError(BiometricPrompt.ERROR_VENDOR, "Sensor is dirty")
        assertEquals("Sensor is dirty", (known as BiometricVaultKey.UnlockOutcome.Failed).message)

        val blank = outcomeForError(BiometricPrompt.ERROR_VENDOR, "   ")
        assertTrue((blank as BiometricVaultKey.UnlockOutcome.Failed).message.isNotBlank())
    }
}
