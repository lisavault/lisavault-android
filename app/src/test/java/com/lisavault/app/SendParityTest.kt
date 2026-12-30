package com.lisavault.app

import com.lisavault.app.crypto.Encoding
import com.lisavault.app.crypto.EncString
import com.lisavault.app.crypto.SendCrypto
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Send parity with the web. The vectors are REAL web output (scripts/emit-crypto-vectors);
 * if Android can't open them, a link made on one platform won't open on the other.
 */
class SendParityTest {
    private val v = Json.parseToJsonElement(javaClass.getResource("/crypto-vectors.json")!!.readText()).jsonObject["send"]!!.jsonObject
    private fun s(k: String) = v[k]!!.jsonPrimitive.content
    private val secret = SendCrypto.parseSecret(s("secretB64u"))!!

    @Test fun `opens a web-made Send WITHOUT a password`() {
        assertEquals(s("text"), SendCrypto.open(s("dataNoPassword"), secret, null))
    }

    @Test fun `opens a web-made Send WITH a password (emoji + Devanagari, NFKC)`() {
        assertEquals(s("text"), SendCrypto.open(s("dataWithPassword"), secret, s("password")))
    }

    @Test fun `computes the same server check value as the web, byte for byte`() {
        assertEquals(s("passwordHash"), SendCrypto.deriveKeys(secret, s("password")).passwordHash)
    }

    @Test fun `wrong or missing password does not open it`() {
        assertTrue(runCatching { SendCrypto.open(s("dataWithPassword"), secret, "lion") }.isFailure)
        assertTrue(runCatching { SendCrypto.open(s("dataWithPassword"), secret, null) }.isFailure)
    }

    @Test fun `a Send made on Android round-trips, and nothing sent to the server is readable`() {
        val vaultKey = Encoding.randomBytes(32)
        val p = SendCrypto.prepare("HDFC: Ravi@2026!", "tiger", "Ravi bank", vaultKey)
        assertEquals("HDFC: Ravi@2026!", SendCrypto.open(p.data, SendCrypto.parseSecret(p.secret)!!, "tiger"))
        assertEquals(p.secret, EncString.decryptText(p.key, vaultKey))
        val wire = listOf(p.data, p.key, p.name, p.passwordHash).joinToString()
        listOf("HDFC", "Ravi", "tiger", p.secret).forEach { assertFalse(it, wire.contains(it)) }
    }

    @Test fun `link puts the secret in the fragment`() {
        assertEquals("https://lisavault.com/send/AbC#SEC", SendCrypto.link("https://lisavault.com/", "AbC", "SEC"))
        assertNull(SendCrypto.parseSecret("too-short"))
    }
}
