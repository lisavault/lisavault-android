package com.lisavault.app.ui.vault

import com.lisavault.app.ui.theme.LvTheme
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.outlined.StarBorder
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.primaryHost
import com.lisavault.app.vault.subtitle
import kotlinx.coroutines.launch
import kotlin.math.absoluteValue

/**
 * The vault list.
 *
 * Search and filtering both run over the already-decrypted, in-memory vault — nothing typed
 * here reaches a server. That is a real privacy difference, not just a speed one: a
 * server-side search would reveal which accounts someone looks up and when. The same is
 * true of folders: the server stores folder *names* encrypted and never learns which items
 * a user browses.
 */
sealed interface VaultFilter {
    data object All : VaultFilter
    data object Favourites : VaultFilter
    data class Type(val type: Int) : VaultFilter
    data class InFolder(val id: String) : VaultFilter
    data object Trash : VaultFilter
}

/**
 * Filter + search, as a pure function so it can be tested.
 *
 * The invariant that matters: **only [VaultFilter.Trash] ever returns deleted items**, and it
 * returns nothing else. A deleted item leaking into a normal view would invite someone to
 * carry on using a credential they believe they have removed.
 */
fun applyVaultFilter(
    ciphers: List<DecryptedCipher>,
    filter: VaultFilter,
    query: String,
): List<DecryptedCipher> {
    val term = query.trim().lowercase()
    return ciphers
        .filter { cipher ->
            when (filter) {
                VaultFilter.Trash -> cipher.deletedAt != null
                VaultFilter.All -> cipher.deletedAt == null
                VaultFilter.Favourites -> cipher.deletedAt == null && cipher.favorite
                is VaultFilter.Type -> cipher.deletedAt == null && cipher.type == filter.type
                is VaultFilter.InFolder -> cipher.deletedAt == null && cipher.folderId == filter.id
            }
        }
        .filter { cipher ->
            term.isEmpty() || listOfNotNull(
                cipher.data.name,
                cipher.subtitle(),
                cipher.primaryHost(),
                cipher.data.notes,
            ).any { it.lowercase().contains(term) }
        }
        // Favourites first, then newest first (2026-12-08): what was just saved — by
        // hand, by the save prompt or as a passkey — is at the top, not lost in A–Z.
        // createdAt is an ISO instant from the server, so text order is time order.
        .sortedWith(
            compareByDescending<DecryptedCipher> { it.favorite }
                .thenByDescending { it.createdAt }
                .thenBy { it.data.name.lowercase() },
        )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultListScreen(
    vault: VaultRepository,
    onOpenItem: (DecryptedCipher) -> Unit,
    onOpenSecurity: () -> Unit = {},
    navigationIcon: @Composable () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    val ciphers by vault.ciphers.collectAsState()
    val folders by vault.folders.collectAsState()
    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf<VaultFilter>(VaultFilter.All) }
    var syncing by remember { mutableStateOf(false) }
    var manageFolders by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    // A folder that gets deleted while selected would otherwise leave an empty view with
    // no way back.
    if (filter is VaultFilter.InFolder && folders.none { it.id == (filter as VaultFilter.InFolder).id }) {
        filter = VaultFilter.All
    }

    val inTrash = filter == VaultFilter.Trash

    val visible = remember(ciphers, query, filter) { applyVaultFilter(ciphers, filter, query) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Vault") },
                navigationIcon = navigationIcon,
                actions = {
                    IconButton(onClick = { manageFolders = true }) {
                        Icon(Icons.Filled.Folder, contentDescription = "Folders")
                    }
                    IconButton(onClick = { vault.lock() }) {
                        Icon(Icons.Filled.Lock, contentDescription = "Lock vault")
                    }
                },
            )
        },
    ) { padding ->
        Column(modifier = Modifier.padding(padding).fillMaxSize()) {

            GetStartedCard(vault = vault, onOpenSecurity = onOpenSecurity)

            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Search your vault") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp),
            )

            FilterBar(
                filter = filter,
                folders = folders.map { it.id to it.name },
                trashCount = ciphers.count { it.deletedAt != null },
                onSelect = { filter = it },
            )

            error?.let {
                Text(
                    it,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }

            when {
                syncing && ciphers.isEmpty() -> CenteredMessage { CircularProgressIndicator() }

                visible.isEmpty() && query.isNotBlank() -> CenteredMessage {
                    EmptyText("Nothing matched", "No items match “$query”.")
                }

                visible.isEmpty() -> CenteredMessage {
                    when (filter) {
                        VaultFilter.Trash -> EmptyText(
                            "Trash is empty",
                            "Deleted items appear here for 30 days, then go for good.",
                        )
                        VaultFilter.Favourites -> EmptyText(
                            "No favourites yet",
                            "Tap the star on an item to keep it at the top of your list.",
                        )
                        VaultFilter.All -> EmptyText(
                            "Your vault is empty",
                            "Tap + to add your first item.",
                        )
                        else -> EmptyText("Nothing here", "No items match this filter.")
                    }
                }

                else -> LazyColumn(modifier = Modifier.fillMaxSize()) {
                    items(visible, key = { it.id }) { cipher ->
                        ItemRow(
                            cipher = cipher,
                            inTrash = inTrash,
                            onClick = { if (!inTrash) onOpenItem(cipher) },
                            onToggleFavourite = {
                                scope.launch {
                                    runCatching { vault.toggleFavorite(cipher.id) }
                                        .onFailure { error = "Could not update that item." }
                                }
                            },
                            onRestore = {
                                scope.launch {
                                    runCatching { vault.restoreCipher(cipher.id) }
                                        .onFailure { error = "Could not restore that item." }
                                }
                            },
                            onPurge = {
                                scope.launch {
                                    runCatching { vault.purgeCipher(cipher.id) }
                                        .onFailure { error = "Could not delete that item." }
                                }
                            },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    }
                }
            }
        }
    }

    if (manageFolders) {
        FoldersSheet(
            vault = vault,
            ciphers = ciphers,
            selectedFolderId = (filter as? VaultFilter.InFolder)?.id,
            onShowAll = { filter = VaultFilter.All; manageFolders = false },
            onOpenFolder = { filter = VaultFilter.InFolder(it); manageFolders = false },
            onDismiss = { manageFolders = false },
        )
    }

    // First load: show cached ciphertext immediately, then refresh from the network.
    androidx.compose.runtime.LaunchedEffect(Unit) {
        syncing = true
        vault.loadFromCache()
        scope.launch {
            runCatching { vault.sync() }
            syncing = false
        }
    }
}

/** All / Favourites / by type / by folder / Trash. Mirrors the web's sidebar. */
@Composable
private fun FilterBar(
    filter: VaultFilter,
    folders: List<Pair<String, String>>,
    trashCount: Int,
    onSelect: (VaultFilter) -> Unit,
) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 4.dp),
    ) {
        Chip("All", filter == VaultFilter.All) { onSelect(VaultFilter.All) }
        Chip("Favourites", filter == VaultFilter.Favourites) { onSelect(VaultFilter.Favourites) }
        Chip("Logins", filter == VaultFilter.Type(CipherType.LOGIN)) {
            onSelect(VaultFilter.Type(CipherType.LOGIN))
        }
        Chip("Notes", filter == VaultFilter.Type(CipherType.NOTE)) {
            onSelect(VaultFilter.Type(CipherType.NOTE))
        }
        Chip("Cards", filter == VaultFilter.Type(CipherType.CARD)) {
            onSelect(VaultFilter.Type(CipherType.CARD))
        }
        Chip("Identities", filter == VaultFilter.Type(CipherType.IDENTITY)) {
            onSelect(VaultFilter.Type(CipherType.IDENTITY))
        }

        folders.forEach { (id, name) ->
            Chip(name.ifBlank { "Folder" }, filter == VaultFilter.InFolder(id)) {
                onSelect(VaultFilter.InFolder(id))
            }
        }

        // Only offered when there is something in it — an always-visible empty Trash is noise.
        if (trashCount > 0) {
            Chip("Trash ($trashCount)", filter == VaultFilter.Trash) { onSelect(VaultFilter.Trash) }
        }
    }
}

@Composable
private fun Chip(label: String, selected: Boolean, onClick: () -> Unit) {
    FilterChip(selected = selected, onClick = onClick, label = { Text(label) })
}

@Composable
private fun ItemRow(
    cipher: DecryptedCipher,
    inTrash: Boolean,
    onClick: () -> Unit,
    onToggleFavourite: () -> Unit,
    onRestore: () -> Unit,
    onPurge: () -> Unit,
) {
    var menuOpen by remember { mutableStateOf(false) }
    var confirmPurge by remember { mutableStateOf(false) }

    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = !inTrash, onClick = onClick)
            .padding(start = 16.dp, end = 4.dp, top = 12.dp, bottom = 12.dp),
    ) {
        ItemAvatar(cipher)
        Spacer(Modifier.size(12.dp))

        Column(modifier = Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    cipher.data.name.ifBlank { "Untitled" },
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    // fill = false: a short name keeps the mark beside it; a long one gives it room.
                    modifier = Modifier.weight(1f, fill = false),
                )
                // A word, not only an icon or a colour: the mark must read on its own.
                if (!cipher.data.login?.fido2Credentials.isNullOrEmpty()) {
                    Spacer(Modifier.size(8.dp))
                    androidx.compose.material3.Surface(
                        shape = androidx.compose.foundation.shape.RoundedCornerShape(6.dp),
                        color = com.lisavault.app.ui.theme.LvTheme.colors.brandSoft,
                    ) {
                        Text(
                            "Passkey",
                            style = MaterialTheme.typography.labelSmall,
                            color = com.lisavault.app.ui.theme.LvTheme.colors.brandOnSoft,
                            maxLines = 1,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }
            }
            val sub = cipher.subtitle()
            if (sub.isNotBlank()) {
                Text(
                    sub,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        if (inTrash) {
            Box {
                IconButton(onClick = { menuOpen = true }) {
                    Icon(Icons.Filled.MoreVert, contentDescription = "Options")
                }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    DropdownMenuItem(
                        text = { Text("Restore") },
                        leadingIcon = { Icon(Icons.Filled.Restore, contentDescription = null) },
                        onClick = { menuOpen = false; onRestore() },
                    )
                    DropdownMenuItem(
                        text = { Text("Delete permanently") },
                        leadingIcon = { Icon(Icons.Filled.DeleteForever, contentDescription = null) },
                        onClick = { menuOpen = false; confirmPurge = true },
                    )
                }
            }
        } else {
            IconButton(onClick = onToggleFavourite) {
                Icon(
                    if (cipher.favorite) Icons.Filled.Star else Icons.Outlined.StarBorder,
                    contentDescription = if (cipher.favorite) "Remove from favourites" else "Add to favourites",
                    tint = if (cipher.favorite) {
                        LvTheme.colors.warning
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
            }
        }
    }

    // Permanent deletion is the one action here with no undo, so it asks.
    if (confirmPurge) {
        AlertDialog(
            onDismissRequest = { confirmPurge = false },
            icon = { Icon(Icons.Filled.Delete, contentDescription = null) },
            title = { Text("Delete permanently?") },
            text = {
                Text(
                    "“${cipher.data.name.ifBlank { "This item" }}” will be gone for good. " +
                        "We hold only an encrypted copy, so there is nothing to restore it from.",
                )
            },
            confirmButton = {
                TextButton(onClick = { confirmPurge = false; onPurge() }) {
                    Text("Delete", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmPurge = false }) { Text("Cancel") }
            },
        )
    }
}

/**
 * A deterministic coloured monogram.
 *
 * Deliberately NOT a favicon fetched from the site: that would broadcast the user's
 * entire vault to every one of those hosts. The web falls back to exactly this.
 */
@Composable
private fun ItemAvatar(cipher: DecryptedCipher) {
    val label = (cipher.primaryHost() ?: cipher.data.name.ifBlank { "?" })
        .take(2)
        .uppercase()

    val hue = (cipher.data.name.hashCode().absoluteValue % 360).toFloat()
    val color = Color.hsv(hue, 0.55f, 0.75f)

    Surface(shape = RoundedCornerShape(8.dp), color = color, modifier = Modifier.size(38.dp)) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                label,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                color = Color.White,
            )
        }
    }
}

@Composable
private fun CenteredMessage(content: @Composable () -> Unit) {
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { content() }
}

@Composable
private fun EmptyText(title: String, body: String) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.padding(32.dp),
    ) {
        Text(title, style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(6.dp))
        Text(
            body,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}
