package com.lisavault.app

import com.lisavault.app.crypto.EncString
import com.lisavault.app.crypto.Encoding
import com.lisavault.app.crypto.ItemSeal
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.EncryptedCipher
import com.lisavault.app.vault.ItemIntegrity
import com.lisavault.app.vault.VaultCrypto
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.long
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Item format v2 (2026-12-28). The web SEALS items in crypto-vectors.json; this app must
 * OPEN every one and REFUSE every mismatch — the same file iOS is held to.
 */
class ItemSealTest {

    private val vectors: JsonObject by lazy {
        val stream = javaClass.classLoader!!.getResourceAsStream("crypto-vectors.json")!!
        Json.parseToJsonElement(stream.bufferedReader().readText()).jsonObject
    }
    private val block get() = vectors["itemSeal"]!!.jsonObject
    private val key get() = Encoding.fromHex(block["keyHex"]!!.jsonPrimitive.content)

    @Test fun `label and associated data match the web byte for byte`() {
        assertEquals("lisavault-item-v2", ItemSeal.LABEL)
        assertEquals(block["label"]!!.jsonPrimitive.content, ItemSeal.LABEL)
        val example = block["associatedDataExample"]!!.jsonObject
        val seal = example["seal"]!!.jsonObject
        val binding = example["binding"]!!.jsonObject
        val ad = ItemSeal.associatedData(
            ItemSeal.Seal(seal["id"]!!.jsonPrimitive.content, seal["revision"]!!.jsonPrimitive.long),
            ItemSeal.Binding(binding["type"]!!.jsonPrimitive.int, binding["place"]!!.jsonPrimitive.content),
        )
        assertEquals(example["utf8"]!!.jsonPrimitive.content, Encoding.fromUtf8(ad))
    }

    @Test fun `opens every item the web sealed, with its seal`() {
        val cases = block["openCases"]!!.jsonArray
        assertTrue(cases.size >= 2)
        for (case in cases) {
            val c = case.jsonObject
            val opened = ItemSeal.open(
                c["encString"]!!.jsonPrimitive.content, key,
                ItemSeal.Binding(c["type"]!!.jsonPrimitive.int, c["place"]!!.jsonPrimitive.content),
            )
            assertEquals(c["plaintext"]!!.jsonPrimitive.content, opened.plaintext)
            val seal = c["seal"]!!.jsonObject
            assertEquals(ItemSeal.Seal(seal["id"]!!.jsonPrimitive.content, seal["revision"]!!.jsonPrimitive.long), opened.seal)
        }
    }

    @Test fun `refuses every mismatch the web listed - type, place, revision`() {
        for (case in block["refuseCases"]!!.jsonArray) {
            val c = case.jsonObject
            assertThrows(c["why"]!!.jsonPrimitive.content, EncString.DecryptionException::class.java) {
                ItemSeal.open(
                    c["encString"]!!.jsonPrimitive.content, key,
                    ItemSeal.Binding(c["type"]!!.jsonPrimitive.int, c["place"]!!.jsonPrimitive.content),
                )
            }
        }
    }

    @Test fun `what this app seals, it opens - and the web vectors show the format is shared`() {
        val seal = ItemSeal.Seal(ItemSeal.newItemId(), 4)
        val blob = ItemSeal.seal("""{"name":"x"}""", key, ItemSeal.Binding(1, "personal"), seal)
        assertTrue(blob.startsWith("v2.${seal.id}.4."))
        assertEquals(seal, ItemSeal.open(blob, key, ItemSeal.Binding(1, "personal")).seal)
        assertEquals(seal, ItemSeal.peek(blob))
        assertThrows(EncString.DecryptionException::class.java) { ItemSeal.open(blob, key, ItemSeal.Binding(2, "personal")) }
    }

    @Test fun `v1 items still open, with no seal`() {
        val v1 = EncString.encryptText("""{"name":"old"}""", key)
        assertNull(ItemSeal.open(v1, key, ItemSeal.Binding(1, "personal")).seal)
        assertNull(ItemSeal.peek(v1))
    }

    @Test fun `new item ids are 22 base64url characters`() {
        val id = ItemSeal.newItemId()
        assertTrue(Regex("^[A-Za-z0-9_-]{22}$").matches(id))
    }

    @Test fun `🔴 writing v2 is OFF until every app reads it, and writes stay v1`() {
        assertFalse(VaultCrypto.WRITE_ITEM_V2)
        assertTrue(VaultCrypto.encryptItem(CipherData(name = "x"), key, type = 1).startsWith("v1."))
    }

    @Test fun `with writing on, a change keeps the id and raises the revision, and VaultCrypto reads it back`() {
        val first = VaultCrypto.encryptItem(CipherData(name = "a"), key, type = 1, writeV2 = true)
        val seal = ItemSeal.peek(first)!!
        assertEquals(1L, seal.revision)
        val second = VaultCrypto.encryptItem(CipherData(name = "b"), key, type = 1, previous = seal, writeV2 = true)
        assertEquals(ItemSeal.Seal(seal.id, 2), ItemSeal.peek(second))
        val read = VaultCrypto.decryptItem(EncryptedCipher(id = "r", type = 1, data = second), key)
        assertEquals("b", read.data.name)
        assertEquals(ItemSeal.Seal(seal.id, 2), read.seal)
        // Shown as a shared-folder item, the personal blob is refused (reported on the row, not thrown).
        assertNotNull(VaultCrypto.decryptItem(EncryptedCipher(id = "r", type = 1, data = second, collectionId = "65f0c0ffee0000000000abcd"), key).decryptError)
    }
}

/** Same cases as the web's item-integrity.test.ts. */
class ItemIntegrityTest {
    private fun s(id: String, revision: Long) = ItemSeal.Seal(id.padEnd(22, 'A'), revision)
    private val x = s("x", 0).id

    @Test fun `a fresh device accepts and remembers`() {
        val r = ItemIntegrity.check(listOf(ItemIntegrity.Row("r1", s("x", 2))), emptyMap())
        assertTrue(r.issues.isEmpty())
        assertEquals(2L, r.seen[x])
    }

    @Test fun `a lower revision is a rollback and never lowers the memory`() {
        val r = ItemIntegrity.check(listOf(ItemIntegrity.Row("r1", s("x", 2))), mapOf(x to 4L))
        assertEquals(ItemIntegrity.Issue.ROLLED_BACK, r.issues["r1"])
        assertEquals(4L, r.seen[x])
    }

    @Test fun `same revision is fine, higher moves forward`() {
        assertTrue(ItemIntegrity.check(listOf(ItemIntegrity.Row("r1", s("x", 4))), mapOf(x to 4L)).issues.isEmpty())
        assertEquals(6L, ItemIntegrity.check(listOf(ItemIntegrity.Row("r1", s("x", 6))), mapOf(x to 4L)).seen[x])
    }

    @Test fun `two rows with one id are both copied and teach nothing`() {
        val r = ItemIntegrity.check(listOf(ItemIntegrity.Row("r1", s("x", 3)), ItemIntegrity.Row("r2", s("x", 3))), emptyMap())
        assertEquals(mapOf("r1" to ItemIntegrity.Issue.COPIED, "r2" to ItemIntegrity.Issue.COPIED), r.issues)
        assertTrue(r.seen.isEmpty())
    }

    @Test fun `v1 rows are left alone`() {
        val r = ItemIntegrity.check(listOf(ItemIntegrity.Row("r1", null)), mapOf("foo" to 9L))
        assertTrue(r.issues.isEmpty())
        assertEquals(mapOf("foo" to 9L), r.seen)
    }
}
