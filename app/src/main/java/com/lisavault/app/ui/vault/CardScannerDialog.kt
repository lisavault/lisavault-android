package com.lisavault.app.ui.vault

import androidx.annotation.OptIn
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageProxy
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.RadioButtonUnchecked
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import com.lisavault.app.security.CardScan
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.LvTheme
import com.lisavault.app.ui.theme.lvPrimaryButtonColors
import com.lisavault.app.ui.tools.ScannerDialog
import java.time.Year

/**
 * Scan a payment card to fill the card form.
 *
 * The camera's frames are read on this phone by Google's ML Kit text reader (fetched once by Play services); the rules for
 * what counts as a number, an expiry, a name and a security code are in [CardScan]. No
 * picture is saved and no frame leaves the phone.
 *
 * Cards come in two kinds — everything on one side, or split over front and back — so the
 * screen keeps scanning while the card is turned over and ticks off each detail as it is
 * found. It closes by itself when all four are in, or on "Use these details" with whatever
 * was found; the form stays editable either way.
 */
@Composable
fun CardScannerDialog(onResult: (CardScan.Reading) -> Unit, onDismiss: () -> Unit) {
    val session = remember { CardScan.Session(Year.now().value) }
    var found by remember { mutableStateOf(CardScan.Reading()) }
    var notReady by remember { mutableStateOf(false) }
    val deliver by rememberUpdatedState(onResult)
    val recognizer = remember { TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS) }
    DisposableEffect(Unit) { onDispose { recognizer.close() } }

    ScannerDialog(
        title = "Scan the card",
        cameraReason = "LisaVault uses the camera only on this screen, to read the card. Nothing is recorded or sent anywhere.",
        cameraOff = "The camera is switched off for LisaVault. Allow it in your phone's settings, or close this and type the card details.",
        onDismiss = onDismiss,
        analyze = remember {
            var done = false
            @OptIn(ExperimentalGetImage::class) { frame: ImageProxy ->
                val media = frame.image
                if (media == null || done) {
                    frame.close()
                } else {
                    recognizer.process(InputImage.fromMediaImage(media, frame.imageInfo.rotationDegrees))
                        .addOnSuccessListener { text ->
                            // Main thread. The session is only ever touched here.
                            if (done) return@addOnSuccessListener
                            notReady = false
                            found = session.add(text.textBlocks.flatMap { block -> block.lines.map { it.text } })
                            if (session.complete()) { done = true; deliver(found) }
                        }
                        // Usually: Play services has not finished fetching the reader yet.
                        .addOnFailureListener { notReady = true }
                        .addOnCompleteListener { frame.close() }
                }
            }
        },
    ) {
        Text(
            when {
                notReady && found.number == null ->
                    "The card reader is still being set up on this phone. Stay online and try again in a minute, or close this and type the details."
                found.number == null -> "Hold the card flat and steady, in good light. Start with the side that shows the card number."
                else -> "Now turn the card over if the rest is printed on the other side."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Found("Card number", found.number?.let { "•••• ${it.takeLast(4)}" })
        Found("Expiry", if (found.expMonth != null) "${found.expMonth}/${found.expYear}" else null)
        Found("Name on card", found.name)
        Found("Security code", found.code?.let { "•".repeat(it.length) })
        Button(
            colors = lvPrimaryButtonColors(), shape = ControlShape,
            enabled = found.number != null,
            onClick = { onResult(found) },
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Use these details") }
    }
}

/** One line of the checklist. A tick and a word — never colour alone. */
@Composable
private fun Found(label: String, value: String?) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Icon(
            if (value != null) Icons.Filled.CheckCircle else Icons.Filled.RadioButtonUnchecked,
            contentDescription = if (value != null) "Found" else "Not found yet",
            tint = if (value != null) LvTheme.colors.success else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp),
        )
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(start = 8.dp).weight(1f))
        Text(
            value ?: "Not found yet",
            style = MaterialTheme.typography.bodyMedium,
            color = if (value != null) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
