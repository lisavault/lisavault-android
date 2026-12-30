package com.lisavault.app

import com.lisavault.app.crypto.EncString
import com.lisavault.app.crypto.Encoding
import com.lisavault.app.crypto.Kdf
import com.lisavault.app.crypto.KdfParams
import com.lisavault.app.crypto.Recovery
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Cross-platform crypto parity.
 *
 * Every value here was produced by the **web** implementation
 * (bitsaver-webfrontend/scripts/emit-crypto-vectors.test.ts) and committed to
 * app/src/test/resources/crypto-vectors.json. Android must reproduce all of it byte for
 * byte.
 *
 * This is the most important test in the Android app. If it fails, a vault created on the
 * web cannot be opened on a phone — and the symptom is "wrong master password", which
 * sends the user chasing a credential that was never wrong. Nothing else in the app
 * matters if this is broken.
 *
 * These run on the JVM, so no emulator is needed:  ./gradlew :app:testDebugUnitTest
 */
class CryptoParityTest {

    private val vectors: JsonObject by lazy {
        val stream = javaClass.classLoader!!.getResourceAsStream("crypto-vectors.json")
            ?: error(
                "crypto-vectors.json missing. Regenerate with: " +
                    "cd bitsaver-webfrontend && npx vitest run scripts/emit-crypto-vectors.test.ts",
            )
        Json.parseToJsonElement(stream.bufferedReader().readText()).jsonObject
    }

    private val email get() = vectors["input"]!!.jsonObject["email"]!!.jsonPrimitive.content
    private val masterPassword get() = vectors["input"]!!.jsonObject["masterPassword"]!!.jsonPrimitive.content

    private fun kdfCase(name: String) = vectors["kdf"]!!.jsonObject[name]!!.jsonObject

    private fun paramsOf(case: JsonObject): KdfParams {
        val kdf = case["kdf"]!!.jsonObject
        return KdfParams(
            type = kdf["type"]!!.jsonPrimitive.content,
            iterations = kdf["iterations"]!!.jsonPrimitive.content.toInt(),
            memory = kdf["memory"]!!.jsonPrimitive.content.toInt(),
            parallelism = kdf["parallelism"]!!.jsonPrimitive.content.toInt(),
        )
    }

    // ── salt ────────────────────────────────────────────────────

    @Test
    fun `salt derivation matches the web, including email normalisation`() {
        val expected = vectors["saltUtf8"]!!.jsonPrimitive.content
        val actual = Encoding.fromUtf8(Kdf.saltForEmail(email))
        // The input email is deliberately mixed-case with a plus tag; if trim/lowercase
        // differ from the web, every derived key on this platform is wrong.
        assertEquals(expected, actual)
        assertEquals(
            vectors["saltHex"]!!.jsonPrimitive.content,
            Encoding.toHex(Kdf.saltForEmail(email)),
        )
    }

    // ── Argon2id ────────────────────────────────────────────────

    @Test
    fun `argon2id master key matches the web`() {
        val case = kdfCase("argon2idFast")
        val masterKey = Kdf.deriveMasterKey(masterPassword, email, paramsOf(case))
        assertEquals(
            case["masterKeyHex"]!!.jsonPrimitive.content,
            Encoding.toHex(masterKey),
        )
    }

    @Test
    fun `argon2id auth hash matches the web`() {
        val case = kdfCase("argon2idFast")
        val masterKey = Kdf.deriveMasterKey(masterPassword, email, paramsOf(case))
        assertEquals(
            case["authHashBase64"]!!.jsonPrimitive.content,
            Kdf.deriveAuthHash(masterKey, masterPassword),
        )
    }

    @Test
    fun `argon2id stretched master key matches the web`() {
        val case = kdfCase("argon2idFast")
        val masterKey = Kdf.deriveMasterKey(masterPassword, email, paramsOf(case))
        assertEquals(
            case["stretchedMasterKeyHex"]!!.jsonPrimitive.content,
            Encoding.toHex(Kdf.deriveStretchedMasterKey(masterKey)),
        )
    }

    @Test
    fun `argon2id at the REAL production parameters matches the web`() {
        // 64 MiB / t=3 / p=4 — what real accounts actually use. Slower, and the one that
        // genuinely has to be right.
        val case = kdfCase("argon2idReal")
        val started = System.currentTimeMillis()
        val masterKey = Kdf.deriveMasterKey(masterPassword, email, paramsOf(case))
        val elapsed = System.currentTimeMillis() - started

        assertEquals(case["masterKeyHex"]!!.jsonPrimitive.content, Encoding.toHex(masterKey))
        assertEquals(
            case["authHashBase64"]!!.jsonPrimitive.content,
            Kdf.deriveAuthHash(masterKey, masterPassword),
        )
        println("  argon2id @ 64MiB/t3/p4 took ${elapsed}ms on this JVM")
    }

    // ── PBKDF2 fallback ─────────────────────────────────────────

    @Test
    fun `pbkdf2 fallback matches the web`() {
        val case = kdfCase("pbkdf2")
        val masterKey = Kdf.deriveMasterKey(masterPassword, email, paramsOf(case))
        assertEquals(case["masterKeyHex"]!!.jsonPrimitive.content, Encoding.toHex(masterKey))
        assertEquals(
            case["authHashBase64"]!!.jsonPrimitive.content,
            Kdf.deriveAuthHash(masterKey, masterPassword),
        )
    }

    // ── HKDF ────────────────────────────────────────────────────

    @Test
    fun `hkdf matches the web for every info label`() {
        val hkdf = vectors["hkdf"]!!.jsonObject
        val ikm = Encoding.fromHex(hkdf["ikmHex"]!!.jsonPrimitive.content)

        for (case in hkdf["cases"]!!.jsonArray) {
            val info = case.jsonObject["info"]!!.jsonPrimitive.content
            assertEquals(
                "HKDF mismatch for info=$info",
                case.jsonObject["outputHex"]!!.jsonPrimitive.content,
                Encoding.toHex(Kdf.hkdf(ikm, info, 32)),
            )
        }
    }

    @Test
    fun `hkdf labels produce independent outputs`() {
        val ikm = Encoding.fromHex(vectors["hkdf"]!!.jsonObject["ikmHex"]!!.jsonPrimitive.content)
        // The property the Recovery Kit's safety rests on.
        assertNotEquals(
            Encoding.toHex(Kdf.hkdf(ikm, "bitsaver-recovery-key-v1", 32)),
            Encoding.toHex(Kdf.hkdf(ikm, "bitsaver-recovery-auth-v1", 32)),
        )
    }

    // ── AES-256-GCM / EncString ─────────────────────────────────

    @Test
    fun `decrypts EncStrings produced by the web`() {
        val aes = vectors["aesGcm"]!!.jsonObject
        val key = Encoding.fromHex(aes["keyHex"]!!.jsonPrimitive.content)

        val cases = aes["decryptCases"]!!.jsonArray
        // Case 0 is plain text, including non-ASCII and an emoji.
        val first = cases[0].jsonObject
        assertEquals(
            first["plaintext"]!!.jsonPrimitive.content,
            EncString.decryptText(first["encString"]!!.jsonPrimitive.content, key),
        )

        // Case 1 is a JSON item blob — the shape every vault item actually uses.
        val second = cases[1].jsonObject
        val decrypted = EncString.decryptText(second["encString"]!!.jsonPrimitive.content, key)
        val parsed = Json.parseToJsonElement(decrypted).jsonObject
        assertEquals("HDFC NetBanking", parsed["name"]!!.jsonPrimitive.content)
        assertEquals(
            "S3cr3t!",
            parsed["login"]!!.jsonObject["password"]!!.jsonPrimitive.content,
        )
    }

    @Test
    fun `encrypts in a format the web can read back`() {
        val key = Encoding.fromHex(
            vectors["aesGcm"]!!.jsonObject["keyHex"]!!.jsonPrimitive.content,
        )
        val encrypted = EncString.encryptText("round trip ॐ", key)

        assertTrue("wrong wire format: $encrypted", EncString.isEncString(encrypted))
        assertTrue(encrypted.startsWith("v1."))
        assertEquals("round trip ॐ", EncString.decryptText(encrypted, key))

        // A fresh IV every time, or identical plaintexts would be linkable on the server.
        assertNotEquals(encrypted, EncString.encryptText("round trip ॐ", key))
    }

    @Test(expected = EncString.DecryptionException::class)
    fun `rejects a tampered ciphertext`() {
        val key = Encoding.fromHex(
            vectors["aesGcm"]!!.jsonObject["keyHex"]!!.jsonPrimitive.content,
        )
        val encrypted = EncString.encryptText("secret", key)
        val parts = encrypted.split(".")
        val bytes = Encoding.fromBase64(parts[2])
        bytes[0] = (bytes[0].toInt() xor 1).toByte()
        EncString.decrypt("${parts[0]}.${parts[1]}.${Encoding.toBase64(bytes)}", key)
    }

    // ── Recovery Kit ────────────────────────────────────────────

    @Test
    fun `recovery kit derivation matches the web`() {
        val kit = vectors["recoveryKit"]!!.jsonObject
        val code = kit["code"]!!.jsonPrimitive.content

        val material = Recovery.deriveMaterial(code)

        // The verifier is the only half that ever leaves the device.
        assertEquals(
            kit["verifierBase64"]!!.jsonPrimitive.content,
            material.recoveryVerifier,
        )

        // And the key must open something the web encrypted under it.
        assertEquals(
            kit["plaintext"]!!.jsonPrimitive.content,
            EncString.decryptText(
                kit["encStringUnderRecoveryKey"]!!.jsonPrimitive.content,
                material.recoveryKey,
            ),
        )
    }

    @Test
    fun `recovery codes generated here are valid and round-trip`() {
        val code = Recovery.generateCode()
        assertTrue("unexpected format: $code", Regex("^BS1(-[0-9A-HJKMNP-TV-Z]{8}){4}$").matches(code))
        assertEquals(32, Recovery.normalize(code).length) // 160 bits
        assertTrue(Recovery.isValidFormat(code))
        // However the user retypes it.
        assertTrue(Recovery.isValidFormat(code.lowercase().replace("-", " ")))
    }

    // ── encodings ───────────────────────────────────────────────

    @Test
    fun `crockford base32 matches the web, including lookalike mapping`() {
        val cases = vectors["crockfordBase32"]!!.jsonObject["cases"]!!.jsonArray

        val roundTrip = cases[0].jsonObject
        val bytes = Encoding.fromHex(roundTrip["bytesHex"]!!.jsonPrimitive.content)
        assertEquals(roundTrip["encoded"]!!.jsonPrimitive.content, Encoding.toBase32(bytes))
        assertTrue(Encoding.fromBase32(Encoding.toBase32(bytes)).contentEquals(bytes))

        // O→0 and I/L→1: what makes a printed kit survive being retyped.
        for (i in 1 until cases.size) {
            val case = cases[i].jsonObject
            val input = case["input"]!!.jsonPrimitive.content
            val equivalent = case["equivalentTo"]!!.jsonPrimitive.content
            assertTrue(
                "$input should decode identically to $equivalent",
                Encoding.fromBase32(input).contentEquals(Encoding.fromBase32(equivalent)),
            )
        }
    }

    @Test
    fun `base64 matches the web`() {
        val aes = vectors["aesGcm"]!!.jsonObject
        val bytes = Encoding.fromHex(aes["keyHex"]!!.jsonPrimitive.content)
        assertEquals(aes["keyBase64"]!!.jsonPrimitive.content, Encoding.toBase64(bytes))
        assertTrue(Encoding.fromBase64(Encoding.toBase64(bytes)).contentEquals(bytes))

        // Padding edge cases — lengths that land on each remainder.
        for (size in 1..8) {
            val sample = ByteArray(size) { it.toByte() }
            assertTrue(
                "base64 round trip failed at $size bytes",
                Encoding.fromBase64(Encoding.toBase64(sample)).contentEquals(sample),
            )
        }
    }
}
