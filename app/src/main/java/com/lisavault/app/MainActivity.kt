package com.lisavault.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.collectAsState
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import com.lisavault.app.ui.AppNavigation
import com.lisavault.app.ui.theme.LisaVaultTheme

// FragmentActivity, not ComponentActivity: BiometricPrompt requires it.
class MainActivity : androidx.fragment.app.FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // FLAG_SECURE: keeps the vault out of the recent-apps thumbnail and blocks
        // screenshots and screen recording. Standard for a password manager, and the
        // cheapest protection against the most ordinary threat — someone glancing at,
        // or casually recording, the screen.
        // Off ONLY in the `screenshots` build type, used to capture store screenshots.
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }

        enableEdgeToEdge()
        val container = (application as LisaVaultApplication).container

        setContent {
            // The theme preference is stored on the account, so it follows the user
            // between the web app and the phone.
            val profile by container.vault.profile.collectAsState()
            val dark = when (profile?.prefs?.theme) {
                "light" -> false
                "dark" -> true
                else -> isSystemInDarkTheme()
            }
            LisaVaultTheme(darkTheme = dark) {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    AppNavigation(container)
                }
            }
        }
    }

    /**
     * Lock when the app leaves the foreground, if the user asked for that. The idle
     * timeout is handled in the nav host, which knows when the vault is open.
     */
    override fun onStop() {
        super.onStop()
        val container = (application as LisaVaultApplication).container
        if (container.vault.profile.value?.prefs?.lockOnHide == true) {
            container.vault.lock(com.lisavault.app.data.LockReason.BACKGROUND)
        }
    }
}
