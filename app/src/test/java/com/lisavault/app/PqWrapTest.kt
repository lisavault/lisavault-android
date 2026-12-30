package com.lisavault.app

import com.lisavault.app.crypto.EncString
import com.lisavault.app.crypto.Encoding
import com.lisavault.app.crypto.PqWrap
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Post-quantum wrapping parity with the web (`crypto-vectors.json` → `pqWrap`).
 *
 * The vector's wraps were made by the WEB (`@noble/post-quantum`, X-Wing draft 10). If this
 * phone derives a different public key from the same seed, or cannot open those wraps, then a
 * shared folder wrapped on the web would not open here — so these are the tests that matter.
 */
class PqWrapTest {

    private val v: JsonObject by lazy {
        val text = javaClass.classLoader!!.getResourceAsStream("crypto-vectors.json")!!.bufferedReader().readText()
        Json.parseToJsonElement(text).jsonObject["pqWrap"]!!.jsonObject
    }
    private val seed get() = Encoding.fromHex(v["seedHex"]!!.jsonPrimitive.content)
    private val key get() = Encoding.fromHex(v["keyHex"]!!.jsonPrimitive.content)

    @Test fun `same public key from the same seed as the web`() {
        assertEquals(v["publicKeyB64"]!!.jsonPrimitive.content, Encoding.toBase64(PqWrap.publicKeyFor(seed)))
    }

    @Test fun `opens the web's wraps for both purposes, and not crosswise`() {
        val vaultKey = Encoding.randomBytes(32)
        val protectedSeed = EncString.encrypt(seed, vaultKey)
        val cases = v["cases"]!!.jsonArray.map { it.jsonObject }
        for (c in cases) {
            val purpose = c["purpose"]!!.jsonPrimitive.content
            assertArrayEquals(key, PqWrap.unwrap(c["wrapped"]!!.jsonPrimitive.content, protectedSeed, vaultKey, purpose))
        }
        val collectionWrap = cases.first { it["purpose"]!!.jsonPrimitive.content == "collection" }["wrapped"]!!.jsonPrimitive.content
        assertThrows(Exception::class.java) { PqWrap.unwrap(collectionWrap, protectedSeed, vaultKey, PqWrap.PURPOSE_EMERGENCY) }
    }

    @Test fun `a wrap made here opens here, has the published sizes, and only for its recipient`() {
        val vaultKey = Encoding.randomBytes(32)
        val me = PqWrap.generateKeyPair(vaultKey)
        val other = PqWrap.generateKeyPair(vaultKey)
        assertEquals(PqWrap.PUBLIC_KEY_BYTES, Encoding.fromBase64(me.pqPublicKey).size)
        val raw = Encoding.randomBytes(32)
        val wrapped = PqWrap.wrap(raw, me.pqPublicKey, PqWrap.PURPOSE_COLLECTION)
        assertTrue(PqWrap.isPqWrap(wrapped))
        assertEquals(PqWrap.CIPHERTEXT_BYTES, Encoding.fromBase64(wrapped.split(".")[1]).size)
        assertArrayEquals(raw, PqWrap.unwrap(wrapped, me.protectedPqPrivateKey, vaultKey, PqWrap.PURPOSE_COLLECTION))
        assertThrows(Exception::class.java) { PqWrap.unwrap(wrapped, other.protectedPqPrivateKey, vaultKey, PqWrap.PURPOSE_COLLECTION) }
        assertNotEquals(wrapped, PqWrap.wrap(raw, me.pqPublicKey, PqWrap.PURPOSE_COLLECTION))
    }

    @Test fun `a changed byte is refused`() {
        val vaultKey = Encoding.randomBytes(32)
        val me = PqWrap.generateKeyPair(vaultKey)
        val parts = PqWrap.wrap(Encoding.randomBytes(32), me.pqPublicKey, PqWrap.PURPOSE_EMERGENCY).split(".")
        val ct = Encoding.fromBase64(parts[1]).also { it[1100] = (it[1100].toInt() xor 1).toByte() }
        val tampered = listOf(parts[0], Encoding.toBase64(ct), parts[2], parts[3]).joinToString(".")
        assertThrows(Exception::class.java) { PqWrap.unwrap(tampered, me.protectedPqPrivateKey, vaultKey, PqWrap.PURPOSE_EMERGENCY) }
    }
}
