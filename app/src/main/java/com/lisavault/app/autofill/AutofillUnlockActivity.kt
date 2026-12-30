package com.lisavault.app.autofill

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import com.lisavault.app.LisaVaultApplication
import com.lisavault.app.R
import com.lisavault.app.data.SessionStatus
import com.lisavault.app.ui.auth.UnlockScreen
import com.lisavault.app.ui.theme.LisaVaultTheme
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.primaryHost

/**
 * The unlock step of an autofill request.
 *
 * Autofill fires when a login screen appears, which is almost always while the vault is
 * locked. [LisaVaultAutofillService] therefore returns an *authenticated* response whose
 * single entry launches this activity. Here the user unlocks — master password or
 * biometrics, the same screen as the app — and we hand Android a real [FillResponse]
 * built from the now-decrypted vault.
 *
 * The vault key is never passed through an Intent; it stays in the shared repository in
 * the app's own process, and only the resulting datasets cross the boundary.
 */
@RequiresApi(Build.VERSION_CODES.O)
class AutofillUnlockActivity : FragmentActivity() {

    private lateinit var parsed: ParsedStructure

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Same protection as the main activity: no screenshots, no recents preview.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)

        // Same window mode as MainActivity. Android 15+ draws edge-to-edge whatever we do;
        // this makes Android 14 and below match, so the unlock screen looks the same everywhere.
        enableEdgeToEdge()

        val container = (application as LisaVaultApplication).container

        // Android hands us the structure that triggered the request, so we can rebuild
        // the same field mapping the service worked out.
        val structure: AssistStructure? =
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)

        if (structure == null) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }

        parsed = AutofillParser.parse(structure)

        setContent {
            LisaVaultTheme {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    val status by container.vault.status.collectAsState()

                    // Already unlocked (the app is open elsewhere) — answer immediately.
                    LaunchedEffect(status) {
                        if (status == SessionStatus.UNLOCKED) {
                            container.vault.loadFromCache()
                            respondWithDatasets(container.vault.ciphers.value)
                        }
                    }

                    if (status != SessionStatus.UNLOCKED) {
                        UnlockScreen(
                            vault = container.vault,
                            biometrics = container.biometrics,
                            activity = this@AutofillUnlockActivity,
                            onSignOut = {
                                setResult(Activity.RESULT_CANCELED)
                                finish()
                            },
                        )
                    }
                }
            }
        }
    }

    private fun respondWithDatasets(ciphers: List<DecryptedCipher>) {
        val target = parsed.matchTarget

        val matches = ciphers.filter { cipher ->
            cipher.deletedAt == null &&
                cipher.type == CipherType.LOGIN &&
                cipher.data.login?.password?.isNotBlank() == true &&
                (target == null || matchesTarget(cipher, target))
        }.take(8)

        val response = FillResponse.Builder()
        var added = 0

        matches.forEach { cipher ->
            val login = cipher.data.login ?: return@forEach

            val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
                setTextViewText(R.id.autofill_title, cipher.data.name.ifBlank { "Untitled" })
                setTextViewText(
                    R.id.autofill_subtitle,
                    login.username.ifBlank { cipher.primaryHost().orEmpty() },
                )
            }

            val dataset = Dataset.Builder(presentation)
            var filled = false
            parsed.usernameId?.let {
                dataset.setValue(it, AutofillValue.forText(login.username)); filled = true
            }
            parsed.passwordId?.let {
                dataset.setValue(it, AutofillValue.forText(login.password)); filled = true
            }
            if (filled) { response.addDataset(dataset.build()); added++ }
        }

        if (added == 0) {
            // Unlocked, but nothing here belongs to this app or site. Cancelling is
            // honest — an empty picker would look broken.
            setResult(Activity.RESULT_CANCELED)
        } else {
            setResult(
                Activity.RESULT_OK,
                Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response.build()),
            )
        }
        finish()
    }

    private fun matchesTarget(cipher: DecryptedCipher, target: String): Boolean {
        val host = cipher.primaryHost() ?: return false
        return AutofillParser.domainsMatch(host, target)
    }
}
