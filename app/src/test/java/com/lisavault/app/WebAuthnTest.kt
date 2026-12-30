package com.lisavault.app

import com.lisavault.app.passkey.Cbor
import com.lisavault.app.passkey.WebAuthn
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.Fido2Credential
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.VaultCrypto
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.math.BigInteger

/**
 * The passkey authenticator, checked the way a website checks it: parse what we emit,
 * rebuild the public key from the bytes we sent, and verify our own signature with it.
 */
class WebAuthnTest {

    private val createJson = """
        {"rp":{"id":"example.com","name":"Example"},
         "user":{"id":"dXNlci0x","name":"asha@example.com","displayName":"Asha"},
         "challenge":"Y2hhbGxlbmdlLTE","pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],
         "excludeCredentials":[{"type":"public-key","id":"AQID"}]}
    """.trimIndent()

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private fun register(verified: Boolean = true) = WebAuthn.register(
        request = WebAuthn.parseCreate(createJson),
        rpId = "example.com",
        origin = "https://example.com",
        packageName = null,
        clientDataHash = null,
        userVerified = verified,
        now = "2026-12-07T18:00:00Z",
    )

    private fun response(json: String) = Json.parseToJsonElement(json).jsonObject["response"]!!.jsonObject

    // ── CBOR: RFC 8949 appendix A examples ───────────────────────

    @Test
    fun `cbor matches the published examples`() {
        assertEquals("00", hex(Cbor.encode(0L)))
        assertEquals("17", hex(Cbor.encode(23L)))
        assertEquals("1818", hex(Cbor.encode(24L)))
        assertEquals("1903e8", hex(Cbor.encode(1000L)))
        assertEquals("20", hex(Cbor.encode(-1L)))
        assertEquals("26", hex(Cbor.encode(-7L)))
        assertEquals("3863", hex(Cbor.encode(-100L)))
        assertEquals("4401020304", hex(Cbor.encode(byteArrayOf(1, 2, 3, 4))))
        assertEquals("6449455446", hex(Cbor.encode("IETF")))
        assertEquals("a0", hex(Cbor.map()))
        assertEquals("a201020304", hex(Cbor.map(1L to 2L, 3L to 4L)))
    }

    // ── requests ─────────────────────────────────────────────────

    @Test
    fun `reads a create request`() {
        val r = WebAuthn.parseCreate(createJson)
        assertEquals("example.com", r.rpId)
        assertEquals("Example", r.rpName)
        assertEquals("asha@example.com", r.userName)
        assertEquals("dXNlci0x", r.userId)
        assertTrue(r.supportsEs256)
        assertEquals(listOf("AQID"), r.excludeIds)
    }

    @Test
    fun `a site that accepts only RSA is refused, not given a key it cannot use`() {
        val rsaOnly = createJson.replace("""{"type":"public-key","alg":-7},""", "")
        assertFalse(WebAuthn.parseCreate(rsaOnly).supportsEs256)
        assertThrows(WebAuthn.RequestException::class.java) {
            WebAuthn.register(WebAuthn.parseCreate(rsaOnly), "example.com", "https://example.com", null, null, true, "now")
        }
    }

    @Test
    fun `a broken request is an error, never a crash`() {
        assertThrows(WebAuthn.RequestException::class.java) { WebAuthn.parseCreate("not json") }
        assertThrows(WebAuthn.RequestException::class.java) { WebAuthn.parseCreate("""{"rp":{"id":"a.com"}}""") }
        assertThrows(WebAuthn.RequestException::class.java) { WebAuthn.parseGet("""{"rpId":"a.com"}""") }
    }

    @Test
    fun `reads a get request, with padded and plain base64 ids`() {
        val r = WebAuthn.parseGet("""{"rpId":"Example.com","challenge":"YWJj","allowCredentials":[{"id":"+/8="},{"id":"AQID"}]}""")
        assertEquals("example.com", r.rpId)
        assertEquals(listOf("-_8", "AQID"), r.allowIds)
    }

    // ── which page may use which passkey ─────────────────────────

    @Test
    fun `a page may use its own host or a parent, across a dot only`() {
        assertTrue(WebAuthn.originAllowsRpId("https://example.com", "example.com"))
        assertTrue(WebAuthn.originAllowsRpId("https://accounts.example.com:8443", "example.com"))
        assertTrue(WebAuthn.originAllowsRpId("https://EXAMPLE.com", "example.com"))
    }

    @Test
    fun `look-alike hosts, plain http, bare suffixes and child ids are refused`() {
        assertFalse(WebAuthn.originAllowsRpId("https://evil-example.com", "example.com"))
        assertFalse(WebAuthn.originAllowsRpId("https://example.com.evil.io", "example.com"))
        assertFalse(WebAuthn.originAllowsRpId("http://example.com", "example.com"))
        assertFalse(WebAuthn.originAllowsRpId("https://example.com", "com"))
        assertFalse(WebAuthn.originAllowsRpId("https://example.com", "accounts.example.com"))
        assertFalse(WebAuthn.originAllowsRpId("https://example.com", ""))
        assertFalse(WebAuthn.originAllowsRpId("android:apk-key-hash:abc", "example.com"))
        assertNull(WebAuthn.webOriginHost("not a url"))
    }

    @Test
    fun `only passkeys for the same site are offered, and the allow list narrows them`() {
        val a = Fido2Credential(credentialId = "AAA", rpId = "example.com")
        val b = Fido2Credential(credentialId = "BBB", rpId = "example.com")
        val other = Fido2Credential(credentialId = "CCC", rpId = "evil-example.com")
        assertEquals(listOf(a, b), WebAuthn.matching(listOf(a, b, other), "example.com", emptyList()))
        assertEquals(listOf(b), WebAuthn.matching(listOf(a, b, other), "example.com", listOf("BBB", "CCC")))
        assertEquals(emptyList<Fido2Credential>(), WebAuthn.matching(listOf(other), "example.com", emptyList()))
    }

    // ── register ─────────────────────────────────────────────────

    @Test
    fun `registration data has the layout a website parses`() {
        val reg = register()
        val r = response(reg.responseJson)
        val authData = WebAuthn.fromB64url(r["authenticatorData"]!!.jsonPrimitive.content)

        assertArrayEquals(WebAuthn.sha256("example.com".toByteArray()), authData.copyOfRange(0, 32))
        // present + verified + backup eligible + backed up + attested data
        assertEquals(0x5D, authData[32].toInt() and 0xFF)
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), authData.copyOfRange(33, 37))
        assertArrayEquals(WebAuthn.aaguidBytes(), authData.copyOfRange(37, 53))
        assertEquals(16, WebAuthn.aaguidBytes().size)
        val idLength = ((authData[53].toInt() and 0xFF) shl 8) or (authData[54].toInt() and 0xFF)
        assertEquals(32, idLength)
        val credentialId = authData.copyOfRange(55, 55 + idLength)
        assertEquals(reg.credential.credentialId, WebAuthn.b64url(credentialId))

        // COSE key: {1:2, 3:-7, -1:1, -2:x(32), -3:y(32)}
        val cose = authData.copyOfRange(55 + idLength, authData.size)
        assertEquals("a5010203262001215820", hex(cose.copyOfRange(0, 10)))
        assertEquals("225820", hex(cose.copyOfRange(42, 45)))
        assertEquals(77, cose.size)

        // The attestation object wraps exactly that authData, with "none" attestation.
        val att = WebAuthn.fromB64url(r["attestationObject"]!!.jsonPrimitive.content)
        assertEquals("a363666d74646e6f6e656761747453746d74a0686175746844617461", hex(att.copyOfRange(0, 28)))
        assertArrayEquals(authData, att.copyOfRange(att.size - authData.size, att.size))
    }

    @Test
    fun `the user-verified flag is set only when the person was verified`() {
        val authData = WebAuthn.fromB64url(response(register(verified = false).responseJson)["authenticatorData"]!!.jsonPrimitive.content)
        assertEquals(0x59, authData[32].toInt() and 0xFF)
    }

    @Test
    fun `every passkey has its own id and key`() {
        val a = register().credential
        val b = register().credential
        assertFalse(a.credentialId == b.credentialId)
        assertFalse(a.keyValue == b.keyValue)
        assertEquals("example.com", a.rpId)
        assertEquals("dXNlci0x", a.userHandle)
        assertEquals(0, a.counter)
    }

    // ── sign in ──────────────────────────────────────────────────

    /** Rebuild the public key from the COSE bytes sent at registration — what a server keeps. */
    private fun publicKeyFromCose(authData: ByteArray): java.security.PublicKey {
        val cose = authData.copyOfRange(87, authData.size)
        val x = BigInteger(1, cose.copyOfRange(10, 42))
        val y = BigInteger(1, cose.copyOfRange(45, 77))
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), params))
    }

    @Test
    fun `a website can verify our signature with the key it stored (native app)`() {
        val reg = register()
        val regAuthData = WebAuthn.fromB64url(response(reg.responseJson)["authenticatorData"]!!.jsonPrimitive.content)
        val key = publicKeyFromCose(regAuthData)

        val origin = WebAuthn.appOrigin(ByteArray(32) { 7 })
        val json = WebAuthn.assert(reg.credential, "bmV3LWNoYWxsZW5nZQ", origin, "com.example.app", null, userVerified = true)
        val r = response(json)
        val authData = WebAuthn.fromB64url(r["authenticatorData"]!!.jsonPrimitive.content)
        val clientData = WebAuthn.fromB64url(r["clientDataJSON"]!!.jsonPrimitive.content)
        val signature = WebAuthn.fromB64url(r["signature"]!!.jsonPrimitive.content)

        assertEquals(37, authData.size)
        assertEquals(0x1D, authData[32].toInt() and 0xFF)
        assertEquals("dXNlci0x", r["userHandle"]!!.jsonPrimitive.content)

        val client = Json.parseToJsonElement(String(clientData)).jsonObject
        assertEquals("webauthn.get", client["type"]!!.jsonPrimitive.content)
        assertEquals("bmV3LWNoYWxsZW5nZQ", client["challenge"]!!.jsonPrimitive.content)
        assertEquals(origin, client["origin"]!!.jsonPrimitive.content)
        assertEquals("com.example.app", client["androidPackageName"]!!.jsonPrimitive.content)
        assertFalse(client["crossOrigin"]!!.jsonPrimitive.boolean)

        val verifier = Signature.getInstance("SHA256withECDSA").apply {
            initVerify(key); update(authData); update(WebAuthn.sha256(clientData))
        }
        assertTrue(verifier.verify(signature))
    }

    @Test
    fun `with a browser we sign the browser's own hash`() {
        val reg = register()
        val spki = WebAuthn.fromB64url(response(reg.responseJson)["publicKey"]!!.jsonPrimitive.content)
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
        val browserHash = WebAuthn.sha256("what the browser built".toByteArray())

        val r = response(WebAuthn.assert(reg.credential, "YWJj", "https://example.com", null, browserHash, userVerified = false))
        val authData = WebAuthn.fromB64url(r["authenticatorData"]!!.jsonPrimitive.content)
        assertEquals(0x19, authData[32].toInt() and 0xFF)

        val verifier = Signature.getInstance("SHA256withECDSA").apply { initVerify(key); update(authData); update(browserHash) }
        assertTrue(verifier.verify(WebAuthn.fromB64url(r["signature"]!!.jsonPrimitive.content)))
    }

    @Test
    fun `the public key sent two ways is the same key`() {
        val r = response(register().responseJson)
        val fromCose = publicKeyFromCose(WebAuthn.fromB64url(r["authenticatorData"]!!.jsonPrimitive.content))
        assertArrayEquals(WebAuthn.fromB64url(r["publicKey"]!!.jsonPrimitive.content), fromCose.encoded)
    }

    @Test
    fun `app origin is the certificate hash in the form Android defines`() {
        assertEquals("android:apk-key-hash:AAAA", WebAuthn.appOrigin(byteArrayOf(0, 0, 0)))
    }

    // ── storage ──────────────────────────────────────────────────

    @Test
    fun `a passkey survives the item's encrypt and decrypt, and old items re-save unchanged`() {
        val cred = register().credential
        val data = CipherData(name = "Example", login = LoginData(username = "asha", fido2Credentials = listOf(cred)))
        val text = VaultCrypto.json.encodeToString(CipherData.serializer(), data)
        assertEquals(data, VaultCrypto.json.decodeFromString(CipherData.serializer(), text))

        // A login with no passkey must not gain a "fido2Credentials" key: the web would see a needless change.
        val plain = VaultCrypto.json.encodeToString(CipherData.serializer(), CipherData(login = LoginData(username = "a")))
        assertFalse(plain.contains("fido2Credentials"))
    }

    @Test
    fun `the stored field names are the ones other password managers export`() {
        val text = VaultCrypto.json.encodeToString(Fido2Credential.serializer(), register().credential)
        listOf("credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId", "rpName", "userHandle",
            "userName", "userDisplayName", "counter", "discoverable", "creationDate").forEach {
            assertTrue("missing $it", text.contains("\"$it\""))
        }
        assertEquals("ddb6f8cb-87c9-40c5-b38a-8a97a081c8a3", WebAuthn.AAGUID)
    }
}
