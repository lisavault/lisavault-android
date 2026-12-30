package com.lisavault.app.crypto

import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Item format v2 — mirrors the web client's `lib/crypto/item-seal.ts` exactly.
 *
 *     v2.<item-id>.<revision>.<iv-base64>.<ciphertext-base64>
 *
 * AES-256-GCM with ASSOCIATED DATA binding the blob to its item id, revision, type and
 * place ("personal" or the shared folder's id). Shown with a different type or place, or
 * with an edited id or revision, it fails exactly like a wrong key.
 *
 * Associated data = UTF-8 of these lines joined by '\n':
 *     lisavault-item-v2 · item-id · revision · type · place
 *
 * 🔴 Label, field order and separator are protocol constants shared with web and iOS,
 * pinned by `ItemSealTest` against the web-generated crypto-vectors.json.
 */
object ItemSeal {

    const val LABEL = "lisavault-item-v2"
    const val PERSONAL = "personal"

    private const val IV_BYTES = 12
    private const val ID_BYTES = 16
    private const val TAG_BITS = 128
    private const val MAX_REVISION = Int.MAX_VALUE.toLong()
    private val ID_RE = Regex("^[A-Za-z0-9_-]{22}$")
    private val PLACE_RE = Regex("^[A-Za-z0-9_-]{1,64}$")
    private val REVISION_RE = Regex("^\\d{1,10}$")

    data class Seal(val id: String, val revision: Long)
    data class Binding(val type: Int, val place: String)
    data class Opened(val plaintext: String, val seal: Seal?)

    /** A fresh item id: 128 random bits, base64url without padding (22 characters). */
    fun newItemId(): String =
        Encoding.toBase64(Encoding.randomBytes(ID_BYTES)).replace('+', '-').replace('/', '_').trimEnd('=')

    fun associatedData(seal: Seal, binding: Binding): ByteArray =
        Encoding.utf8(listOf(LABEL, seal.id, seal.revision.toString(), binding.type.toString(), binding.place).joinToString("\n"))

    private fun check(binding: Binding) {
        require(binding.type in 0..255) { "Invalid item type for sealing" }
        require(PLACE_RE.matches(binding.place)) { "Invalid item place for sealing" }
    }

    private fun check(seal: Seal) {
        require(ID_RE.matches(seal.id)) { "Invalid item id for sealing" }
        require(seal.revision in 1..MAX_REVISION) { "Invalid item revision for sealing" }
    }

    fun seal(plaintext: String, key: ByteArray, binding: Binding, seal: Seal): String {
        require(key.size == 32) { "AES key must be 32 bytes" }
        check(binding)
        check(seal)
        val iv = Encoding.randomBytes(IV_BYTES)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
            updateAAD(associatedData(seal, binding))
        }
        val ciphertext = cipher.doFinal(Encoding.utf8(plaintext))
        return "v2.${seal.id}.${seal.revision}.${Encoding.toBase64(iv)}.${Encoding.toBase64(ciphertext)}"
    }

    /** Opens v1 (no seal) or v2 (must match [binding]). */
    fun open(value: String, key: ByteArray, binding: Binding): Opened {
        if (value.startsWith("v1.")) return Opened(EncString.decryptText(value, key), null)
        val parts = value.split(".")
        if (parts.size != 5 || parts[0] != "v2" || !REVISION_RE.matches(parts[2])) {
            throw EncString.DecryptionException("Unrecognised encrypted value")
        }
        val seal = Seal(parts[1], parts[2].toLong())
        try {
            check(seal)
            check(binding)
        } catch (error: IllegalArgumentException) {
            throw EncString.DecryptionException("Unrecognised encrypted value")
        }
        return try {
            val plain = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, Encoding.fromBase64(parts[3])))
                updateAAD(associatedData(seal, binding))
                doFinal(Encoding.fromBase64(parts[4]))
            }
            Opened(Encoding.fromUtf8(plain), seal)
        } catch (error: Exception) {
            throw EncString.DecryptionException("Could not decrypt — wrong key, corrupted data, or the item is not where it belongs")
        }
    }

    /** The seal inside a blob, read without decrypting (null for v1). Untrusted until opened. */
    fun peek(value: String): Seal? {
        val parts = value.split(".")
        if (parts.size != 5 || parts[0] != "v2" || !REVISION_RE.matches(parts[2])) return null
        return Seal(parts[1], parts[2].toLong())
    }
}
