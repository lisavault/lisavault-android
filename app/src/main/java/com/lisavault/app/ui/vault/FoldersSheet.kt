package com.lisavault.app.ui.vault

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.ui.theme.ControlShape
import com.lisavault.app.ui.theme.LvTheme
import com.lisavault.app.vault.DecryptedCipher
import kotlinx.coroutines.launch

/** How many live (not binned) items sit in each folder. Pure; `VaultFilterTest` pins it. */
fun folderCounts(ciphers: List<DecryptedCipher>): Map<String, Int> =
    ciphers.filter { it.deletedAt == null && it.folderId != null }.groupingBy { it.folderId!! }.eachCount()

fun itemCountLabel(count: Int): String = when (count) {
    0 -> "Empty"
    1 -> "1 item"
    else -> "$count items"
}

/**
 * Folders, as a sheet that slides up from the bottom of the vault.
 *
 * Tap a folder to see what is in it; the ⋮ on a row renames or deletes it; "New folder" is
 * the last row. One sheet for both using and managing folders — there are rarely more than
 * a handful, and a separate "manage" screen would be a second place to learn.
 *
 * Deleting a folder unfiles its items rather than deleting them — the server does the same,
 * and the alternative (silently binning a folder's worth of passwords) is unforgivable.
 * The confirm says so, with the number of items it concerns.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FoldersSheet(
    vault: VaultRepository,
    ciphers: List<DecryptedCipher>,
    selectedFolderId: String?,
    onShowAll: () -> Unit,
    onOpenFolder: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val folders by vault.folders.collectAsState()
    val counts = remember(ciphers) { folderCounts(ciphers) }
    val total = remember(ciphers) { ciphers.count { it.deletedAt == null } }

    /** null = closed, "" = new folder, otherwise the id being renamed. */
    var naming by remember { mutableStateOf<String?>(null) }
    var deleting by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    fun run(block: suspend () -> Unit) {
        busy = true; error = null
        scope.launch {
            try { block() } catch (e: Exception) { error = e.message ?: "That didn't work. Check your connection and try again." }
            busy = false
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surface,
    ) {
        Column(Modifier.fillMaxWidth().navigationBarsPadding().padding(bottom = 12.dp)) {
            Column(Modifier.padding(horizontal = 20.dp)) {
                Text("Folders", style = MaterialTheme.typography.titleLarge)
                Text(
                    "Tap a folder to see what is in it. Folder names are encrypted like everything else.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(10.dp))

            Column(Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState())) {
                SheetRow(
                    icon = Icons.Filled.Apps, title = "All items", detail = itemCountLabel(total),
                    selected = selectedFolderId == null, onClick = onShowAll,
                )
                folders.forEach { folder ->
                    var menu by remember(folder.id) { mutableStateOf(false) }
                    SheetRow(
                        icon = Icons.Filled.Folder,
                        title = folder.name.ifBlank { "Untitled" },
                        detail = itemCountLabel(counts[folder.id] ?: 0),
                        selected = selectedFolderId == folder.id,
                        onClick = { onOpenFolder(folder.id) },
                    ) {
                        Box {
                            IconButton(onClick = { menu = true }, enabled = !busy) {
                                Icon(Icons.Filled.MoreVert, contentDescription = "Rename or delete ${folder.name}")
                            }
                            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                                DropdownMenuItem(
                                    text = { Text("Rename") },
                                    leadingIcon = { Icon(Icons.Filled.Edit, null) },
                                    onClick = { menu = false; naming = folder.id },
                                )
                                DropdownMenuItem(
                                    text = { Text("Delete", color = MaterialTheme.colorScheme.error) },
                                    leadingIcon = { Icon(Icons.Filled.Delete, null, tint = MaterialTheme.colorScheme.error) },
                                    onClick = { menu = false; deleting = folder.id },
                                )
                            }
                        }
                    }
                }
                SheetRow(
                    icon = Icons.Filled.Add, title = "New folder",
                    detail = if (folders.isEmpty()) "Group your items, for example Work, Family or Banking" else null,
                    selected = false, accent = true, onClick = { if (!busy) naming = "" },
                )
            }

            error?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp))
            }
        }
    }

    naming?.let { id ->
        val current = folders.firstOrNull { it.id == id }
        FolderNameDialog(
            title = if (current == null) "New folder" else "Rename folder",
            initial = current?.name.orEmpty(),
            confirm = if (current == null) "Create" else "Save",
            taken = { name -> folders.any { it.id != id && it.name.trim().equals(name, ignoreCase = true) } },
            onConfirm = { name ->
                naming = null
                run { if (current == null) vault.createFolder(name) else vault.renameFolder(current.id, name) }
            },
            onDismiss = { naming = null },
        )
    }

    deleting?.let { id ->
        val folder = folders.firstOrNull { it.id == id }
        val inside = counts[id] ?: 0
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete “${folder?.name?.ifBlank { "Untitled" } ?: "this folder"}”?") },
            text = {
                Text(
                    when (inside) {
                        0 -> "This folder is empty."
                        1 -> "The 1 item in it is kept. It just won't be in a folder any more."
                        else -> "The $inside items in it are kept. They just won't be in a folder any more."
                    },
                )
            },
            confirmButton = {
                TextButton(onClick = { deleting = null; run { vault.deleteFolder(id) } }) {
                    Text("Delete folder", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Keep it") } },
        )
    }
}

@Composable
private fun SheetRow(
    icon: ImageVector,
    title: String,
    detail: String?,
    selected: Boolean,
    onClick: () -> Unit,
    accent: Boolean = false,
    trailing: @Composable () -> Unit = {},
) {
    Row(
        Modifier.fillMaxWidth()
            .background(if (selected) LvTheme.colors.brandSoft else MaterialTheme.colorScheme.surface)
            .clickable(onClick = onClick)
            .heightIn(min = 64.dp)
            .padding(start = 20.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier.size(40.dp).background(if (selected) MaterialTheme.colorScheme.surface else LvTheme.colors.brandSoft, ControlShape),
            contentAlignment = Alignment.Center,
        ) { Icon(icon, contentDescription = null, tint = LvTheme.colors.brandOnSoft) }
        Column(Modifier.weight(1f).padding(horizontal = 14.dp)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                color = if (accent) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
            if (detail != null) {
                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        // A tick and the tinted row: never colour alone.
        if (selected) Icon(Icons.Filled.Check, contentDescription = "Showing now", tint = LvTheme.colors.brandOnSoft, modifier = Modifier.padding(end = 4.dp))
        trailing()
    }
}

@Composable
private fun FolderNameDialog(
    title: String,
    initial: String,
    confirm: String,
    taken: (String) -> Boolean,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var name by remember { mutableStateOf(initial) }
    val focus = remember { FocusRequester() }
    val clean = name.trim()
    val duplicate = clean.isNotEmpty() && taken(clean)
    val ok = clean.isNotEmpty() && !duplicate
    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it.take(60) },
                label = { Text("Folder name") },
                singleLine = true,
                isError = duplicate,
                supportingText = { if (duplicate) Text("You already have a folder with this name.") },
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { if (ok) onConfirm(clean) }),
                shape = ControlShape,
                modifier = Modifier.fillMaxWidth().focusRequester(focus),
            )
        },
        confirmButton = { TextButton(enabled = ok, onClick = { onConfirm(clean) }) { Text(confirm) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
