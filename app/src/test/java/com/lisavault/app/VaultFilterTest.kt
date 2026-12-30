package com.lisavault.app

import com.lisavault.app.ui.vault.VaultFilter
import com.lisavault.app.ui.vault.applyVaultFilter
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Vault list filtering.
 *
 * The load-bearing case is the trash: an item the user deleted must not reappear in any
 * ordinary view. Someone who deletes a credential and still sees it listed will assume it
 * is still valid — or worse, assume the deletion failed and stop trusting the app.
 */
class VaultFilterTest {

    private fun item(
        id: String,
        name: String,
        type: Int = CipherType.LOGIN,
        favorite: Boolean = false,
        folderId: String? = null,
        deletedAt: String? = null,
        username: String = "",
        uri: String = "",
        notes: String = "",
    ) = DecryptedCipher(
        id = id,
        type = type,
        favorite = favorite,
        folderId = folderId,
        deletedAt = deletedAt,
        revisionDate = "",
        createdAt = "",
        data = CipherData(
            name = name,
            notes = notes,
            login = if (type == CipherType.LOGIN) {
                LoginData(
                    username = username,
                    password = "x",
                    uris = if (uri.isBlank()) emptyList() else listOf(LoginUri(uri)),
                )
            } else null,
        ),
    )

    private val vault = listOf(
        item("1", "Gmail", username = "me@gmail.com", uri = "https://mail.google.com"),
        item("2", "Bank", favorite = true, folderId = "work"),
        item("3", "Netflix", deletedAt = "2026-08-01T00:00:00Z"),
        item("4", "Passport", type = CipherType.IDENTITY, folderId = "work"),
        item("5", "Visa", type = CipherType.CARD, favorite = true),
        item("6", "Wifi code", type = CipherType.NOTE, notes = "guest network"),
    )

    private fun ids(filter: VaultFilter, query: String = "") =
        applyVaultFilter(vault, filter, query).map { it.id }

    // ── the invariant ───────────────────────────────────────────

    @Test
    fun `a deleted item appears in NO ordinary view`() {
        val ordinary = listOf(
            VaultFilter.All,
            VaultFilter.Favourites,
            VaultFilter.Type(CipherType.LOGIN),
            VaultFilter.InFolder("work"),
        )
        ordinary.forEach { filter ->
            assertTrue("$filter leaked a deleted item", "3" !in ids(filter))
        }
    }

    @Test
    fun `a deleted item is not surfaced by searching for it either`() {
        // Search must not be a back door around the filter.
        assertTrue("3" !in ids(VaultFilter.All, "netflix"))
        assertEquals(listOf("3"), ids(VaultFilter.Trash, "netflix"))
    }

    @Test
    fun `trash shows ONLY deleted items`() {
        assertEquals(listOf("3"), ids(VaultFilter.Trash))
    }

    // ── ordinary filtering ──────────────────────────────────────

    @Test
    fun `all excludes trash and includes everything else`() {
        assertEquals(setOf("1", "2", "4", "5", "6"), ids(VaultFilter.All).toSet())
    }

    @Test
    fun `favourites returns only starred, live items`() {
        assertEquals(setOf("2", "5"), ids(VaultFilter.Favourites).toSet())
    }

    @Test
    fun `type filters split the vault`() {
        assertEquals(setOf("1", "2"), ids(VaultFilter.Type(CipherType.LOGIN)).toSet())
        assertEquals(listOf("5"), ids(VaultFilter.Type(CipherType.CARD)))
        assertEquals(listOf("4"), ids(VaultFilter.Type(CipherType.IDENTITY)))
        assertEquals(listOf("6"), ids(VaultFilter.Type(CipherType.NOTE)))
    }

    @Test
    fun `folder filter returns only that folder`() {
        assertEquals(setOf("2", "4"), ids(VaultFilter.InFolder("work")).toSet())
        assertTrue(ids(VaultFilter.InFolder("nonexistent")).isEmpty())
    }

    // ── search ──────────────────────────────────────────────────

    @Test
    fun `search matches name, username, host and notes`() {
        assertEquals(listOf("1"), ids(VaultFilter.All, "gmail"))       // name
        assertEquals(listOf("1"), ids(VaultFilter.All, "me@gmail"))    // username
        assertEquals(listOf("1"), ids(VaultFilter.All, "mail.google")) // host
        assertEquals(listOf("6"), ids(VaultFilter.All, "guest"))       // notes
    }

    @Test
    fun `search is case and whitespace insensitive`() {
        assertEquals(listOf("2"), ids(VaultFilter.All, "  BANK  "))
    }

    @Test
    fun `search composes with the active filter rather than replacing it`() {
        // "Bank" exists, but it is not a card — a card-filtered search must not find it.
        assertTrue(ids(VaultFilter.Type(CipherType.CARD), "bank").isEmpty())
    }

    // ── ordering ────────────────────────────────────────────────

    @Test
    fun `favourites sort first, and items saved at the same moment are alphabetical`() {
        assertEquals(listOf("2", "5", "1", "4", "6"), ids(VaultFilter.All))
    }

    @Test
    fun `the newest item is at the top, below favourites only`() {
        val list = listOf(
            item("old", "Alpha").copy(createdAt = "2026-01-01T00:00:00.000Z"),
            item("fav", "Zulu", favorite = true).copy(createdAt = "2025-01-01T00:00:00.000Z"),
            item("new", "Zebra").copy(createdAt = "2026-12-08T00:00:00.000Z"),
            item("mid", "Mango").copy(createdAt = "2026-06-01T00:00:00.000Z"),
        )
        assertEquals(listOf("fav", "new", "mid", "old"), applyVaultFilter(list, VaultFilter.All, "").map { it.id })
    }

    @Test
    fun `folder counts leave out the trash and unfiled items`() {
        val counts = com.lisavault.app.ui.vault.folderCounts(
            listOf(
                item("1", "a", folderId = "work"),
                item("2", "b", folderId = "work"),
                item("3", "c", folderId = "work", deletedAt = "2026-01-01T00:00:00Z"),
                item("4", "d", folderId = "home"),
                item("5", "e"),
            ),
        )
        assertEquals(mapOf("work" to 2, "home" to 1), counts)
        assertEquals("Empty", com.lisavault.app.ui.vault.itemCountLabel(0))
        assertEquals("1 item", com.lisavault.app.ui.vault.itemCountLabel(1))
        assertEquals("12 items", com.lisavault.app.ui.vault.itemCountLabel(12))
    }
}
