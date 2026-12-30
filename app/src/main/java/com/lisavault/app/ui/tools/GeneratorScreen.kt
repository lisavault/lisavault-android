package com.lisavault.app.ui.tools

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AssistChip
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.lisavault.app.security.Generator
import com.lisavault.app.security.PassphraseOptions
import com.lisavault.app.security.PasswordOptions

/**
 * The generator.
 *
 * Passphrase is the first tab, deliberately — same reasoning as the web. Random
 * character strings are stronger per character, but on a phone people have to *type*
 * them, and a five-word passphrase at ~64 bits is already past anything brute force will
 * touch. Defaulting to the usable option is how people actually stop reusing passwords.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GeneratorScreen(
    onCopy: (String) -> Unit,
    onBack: () -> Unit,
    navigationIcon: @Composable () -> Unit = {},
) {
    val context = LocalContext.current
    val generator = remember { Generator.fromResources(context) }

    var passphraseMode by remember { mutableStateOf(true) }
    var value by remember { mutableStateOf("") }

    var words by remember { mutableStateOf(5f) }
    var length by remember { mutableStateOf(20f) }
    var symbols by remember { mutableStateOf(true) }
    var numbers by remember { mutableStateOf(true) }
    var avoidAmbiguous by remember { mutableStateOf(false) }

    val passphraseOptions = PassphraseOptions(words = words.toInt())
    val passwordOptions = PasswordOptions(
        length = length.toInt(),
        numbers = numbers,
        symbols = symbols,
        avoidAmbiguous = avoidAmbiguous,
    )

    fun regenerate() {
        value = if (passphraseMode) generator.passphrase(passphraseOptions)
        else generator.password(passwordOptions)
    }

    LaunchedEffect(passphraseMode, words, length, symbols, numbers, avoidAmbiguous) { regenerate() }

    val entropy = if (passphraseMode) generator.passphraseEntropy(passphraseOptions)
    else generator.passwordEntropy(passwordOptions)

    Scaffold(
        topBar = { TopAppBar(title = { Text("Generator") }, navigationIcon = navigationIcon) },
    ) { padding ->
        Column(modifier = Modifier.padding(padding).fillMaxSize().padding(16.dp)) {

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surfaceVariant,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(14.dp)) {
                    Text(
                        value.ifBlank { "—" },
                        style = MaterialTheme.typography.titleMedium.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = { regenerate() }) {
                        Icon(Icons.Filled.Refresh, contentDescription = "Generate another")
                    }
                    IconButton(onClick = { onCopy(value) }) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = "Copy")
                    }
                }
            }

            Spacer(Modifier.height(10.dp))
            AssistChip(onClick = {}, label = { Text("$entropy bits of entropy") })

            Spacer(Modifier.height(18.dp))
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = passphraseMode,
                    onClick = { passphraseMode = true },
                    shape = SegmentedButtonDefaults.itemShape(0, 2),
                ) { Text("Passphrase") }
                SegmentedButton(
                    selected = !passphraseMode,
                    onClick = { passphraseMode = false },
                    shape = SegmentedButtonDefaults.itemShape(1, 2),
                ) { Text("Password") }
            }

            Spacer(Modifier.height(18.dp))

            if (passphraseMode) {
                Text("Words: ${words.toInt()}", style = MaterialTheme.typography.bodyMedium)
                Slider(value = words, onValueChange = { words = it }, valueRange = 3f..10f, steps = 6)
                Text(
                    "Drawn from the 7,776-word EFF list — 12.9 bits each, and every word " +
                        "is easy to read aloud.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                Text("Length: ${length.toInt()}", style = MaterialTheme.typography.bodyMedium)
                Slider(value = length, onValueChange = { length = it }, valueRange = 8f..64f)
                ToggleRow("Numbers", numbers) { numbers = it }
                ToggleRow("Symbols", symbols) { symbols = it }
                ToggleRow("Avoid look-alike characters (l, I, 1, O, 0)", avoidAmbiguous) { avoidAmbiguous = it }
            }
        }
    }
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
