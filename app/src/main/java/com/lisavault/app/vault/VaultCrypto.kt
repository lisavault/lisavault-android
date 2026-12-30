package com.lisavault.app.vault

import com.lisavault.app.crypto.EncString
import com.lisavault.app.crypto.ItemSeal
import kotlinx.serialization.json.Json

/**
 * Item-level encryption: the bridge between vault models and the raw crypto.
 *
 * Each item is ONE encrypted blob, not field-by-field — so the server cannot see item
 * names, usernames or URLs. That mirrors the web exactly; encrypting per-field on one
 * platform would make items unreadable on the other.
 *
 * A decryption failure is returned on the item rather than thrown: one corrupt row must
 * never blank an entire vault, and the user needs to see that something is wrong rather
 * than silently lose an entry.
 */
object VaultCrypto {

    /**
     * `encodeDefaults` matters: the web writes every field of its object literals, so
     * omitting defaults here would produce different JSON and a needless diff on every
     * round trip. `ignoreUnknownKeys` lets a newer web build add a field without this
     * app failing to read existing items.
     */
    val json = Json {
        encodeDefaults = true
        ignoreUnknownKeys = true
        explicitNulls = false
    }

    /**
     * 🔴 Writing item format v2 is OFF — every app must READ v2 before any app WRITES it
     * (mirrors `WRITE_ITEM_V2` in the web's lib/vault/item-format.ts; flip them together).
     */
    const val WRITE_ITEM_V2 = false

    fun placeOf(collectionId: String?): String = collectionId ?: ItemSeal.PERSONAL

    /** The seal the next write carries: same id for the item's life, revision + 1. */
    fun nextSeal(previous: ItemSeal.Seal?): ItemSeal.Seal =
        ItemSeal.Seal(previous?.id ?: ItemSeal.newItemId(), (previous?.revision ?: 0L) + 1)

    fun encryptItem(
        data: CipherData,
        vaultKey: ByteArray,
        type: Int,
        collectionId: String? = null,
        previous: ItemSeal.Seal? = null,
        writeV2: Boolean = WRITE_ITEM_V2,
    ): String {
        val plain = json.encodeToString(CipherData.serializer(), data)
        if (!writeV2) return EncString.encryptText(plain, vaultKey)
        return ItemSeal.seal(plain, vaultKey, ItemSeal.Binding(type, placeOf(collectionId)), nextSeal(previous))
    }

    fun decryptItem(cipher: EncryptedCipher, vaultKey: ByteArray): DecryptedCipher = try {
        // v1 or v2; a v2 item must match its row's type and place or it fails here.
        val opened = ItemSeal.open(cipher.data, vaultKey, ItemSeal.Binding(cipher.type, placeOf(cipher.collectionId)))
        val data = json.decodeFromString(CipherData.serializer(), opened.plaintext)
        DecryptedCipher(
            id = cipher.id,
            type = cipher.type,
            folderId = cipher.folderId,
            favorite = cipher.favorite,
            data = data,
            deletedAt = cipher.deletedAt,
            revisionDate = cipher.revisionDate,
            createdAt = cipher.createdAt,
            seal = opened.seal,
            collectionId = cipher.collectionId,
        )
    } catch (error: Exception) {
        DecryptedCipher(
            id = cipher.id,
            type = cipher.type,
            folderId = cipher.folderId,
            favorite = cipher.favorite,
            data = CipherData(name = "Could not decrypt"),
            deletedAt = cipher.deletedAt,
            revisionDate = cipher.revisionDate,
            createdAt = cipher.createdAt,
            decryptError = error.message,
            collectionId = cipher.collectionId,
        )
    }

    fun encryptFolderName(name: String, vaultKey: ByteArray): String =
        EncString.encryptText(name, vaultKey)

    fun decryptFolder(folder: EncryptedFolder, vaultKey: ByteArray): DecryptedFolder =
        DecryptedFolder(
            id = folder.id,
            name = runCatching { EncString.decryptText(folder.name, vaultKey) }
                .getOrElse { "Could not decrypt" },
            revisionDate = folder.revisionDate,
        )
}
