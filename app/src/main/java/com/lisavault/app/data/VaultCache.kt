package com.lisavault.app.data

import android.content.Context
import com.lisavault.app.data.api.SyncResponse
import com.lisavault.app.vault.EncryptedCipher
import com.lisavault.app.vault.EncryptedFolder
import com.lisavault.app.vault.Profile
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

/**
 * Offline cache of the vault.
 *
 * ⚠️  **CIPHERTEXT ONLY.** Every value stored here is exactly what the server holds — an
 *     opaque `v1.<iv>.<ct>` blob. Nothing in this file is ever decrypted, and no
 *     decrypted item may ever be written to it. That is what lets the cache live in
 *     ordinary app storage: without the vault key (which exists only in memory, only
 *     while unlocked) it is as useless to an attacker as the server's own database.
 *
 * A plain JSON file rather than Room: the data is a flat list of opaque blobs with no
 * queries to run against it — the whole vault is decrypted into memory on unlock and
 * filtered there. Room would add a schema, a compiler and migrations for no benefit.
 * Revisit if vaults get large enough to want partial loading.
 */
class VaultCache(context: Context) {

    private val file = File(context.filesDir, "vault-cache.json")

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }

    fun hasData(): Boolean = file.exists() && file.length() > 0

    /**
     * Item format v2: the highest revision this phone has accepted per item id, per account.
     * Random ids and numbers only — no item content. Kept across lock and restarts, deleted by
     * [clear] on sign-out. Mirrors the web's lib/storage/item-revisions.ts.
     */
    private fun revisionsFile(userId: String) = File(file.parentFile, "item-revisions-${userId.filter { it.isLetterOrDigit() }}.json")

    fun readSeenRevisions(userId: String): Map<String, Long> = runCatching {
        val f = revisionsFile(userId)
        if (!f.exists()) emptyMap() else json.decodeFromString<Map<String, Long>>(f.readText())
    }.getOrDefault(emptyMap())

    fun writeSeenRevisions(userId: String, seen: Map<String, Long>) {
        runCatching { revisionsFile(userId).writeText(json.encodeToString(seen)) }
    }

    fun read(): SyncResponse? = runCatching {
        if (!hasData()) return null
        json.decodeFromString<SyncResponse>(file.readText())
    }.getOrNull()

    fun replaceAll(ciphers: List<EncryptedCipher>, folders: List<EncryptedFolder>) {
        val existing = read()
        write(
            SyncResponse(
                profile = existing?.profile ?: Profile(),
                ciphers = ciphers,
                folders = folders,
                syncedAt = java.time.Instant.now().toString(),
            ),
        )
    }

    fun upsert(cipher: EncryptedCipher) {
        val current = read() ?: return
        val updated = current.ciphers.filterNot { it.id == cipher.id } + cipher
        write(current.copy(ciphers = updated))
    }

    fun remove(id: String) {
        val current = read() ?: return
        write(current.copy(ciphers = current.ciphers.filterNot { it.id == id }))
    }

    fun clear() {
        runCatching { file.delete() }
        // Sign-out leaves nothing behind — the item-revision memory included (kept across lock only).
        runCatching { file.parentFile?.listFiles { f -> f.name.startsWith("item-revisions-") }?.forEach { it.delete() } }
    }

    private fun write(response: SyncResponse) {
        runCatching {
            // Written atomically so an interrupted write can't leave a truncated cache
            // that fails to parse on next launch.
            val temp = File(file.parentFile, "${file.name}.tmp")
            temp.writeText(json.encodeToString(response))
            temp.renameTo(file)
        }
    }
}
