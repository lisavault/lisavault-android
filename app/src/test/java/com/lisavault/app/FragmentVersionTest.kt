package com.lisavault.app

import org.junit.Assert.assertNotNull
import org.junit.Test

/**
 * MainActivity is a FragmentActivity (BiometricPrompt needs one). The fragment library that
 * biometric brings in by itself (1.2.5) rejects every request code the Activity Result API
 * uses — "Can only use lower 16 bits for requestCode" — so asking for the camera, the photo
 * picker and the import / export file pickers all crash the app. Shipped in 1.11.0.
 *
 * FragmentStrictMode exists only from fragment 1.4.0, so this fails if the explicit
 * androidx.fragment dependency is ever dropped and the old one comes back.
 */
class FragmentVersionTest {
    @Test
    fun `fragment library is new enough for permission and picker launchers`() {
        assertNotNull(Class.forName("androidx.fragment.app.strictmode.FragmentStrictMode"))
    }
}
