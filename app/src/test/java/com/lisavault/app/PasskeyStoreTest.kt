package com.lisavault.app

import com.lisavault.app.passkey.PasskeyStore
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.Fido2Credential
import com.lisavault.app.vault.ItemShare
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import com.lisavault.app.vault.PasswordHistoryEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PasskeyStoreTest {

    private fun passkey(id: String, rpId: String = "example.com", user: String = "u1") =
        Fido2Credential(credentialId = id, keyValue = "KEY-$id", rpId = rpId, rpName = "Example", userHandle = user, userName = "asha@example.com")

    private fun login(
        id: String,
        uri: String = "https://example.com/login",
        username: String = "asha@example.com",
        passkeys: List<Fido2Credential>? = null,
        deleted: Boolean = false,
        type: Int = CipherType.LOGIN,
    ) = DecryptedCipher(
        id = id, type = type, folderId = null, favorite = false,
        data = CipherData(name = "Item $id", login = LoginData(username = username, password = "pw", uris = listOf(LoginUri(uri)), fido2Credentials = passkeys)),
        deletedAt = if (deleted) "2026-12-01T00:00:00Z" else null, revisionDate = "", createdAt = "",
    )

    @Test
    fun `passkeys in the trash, in unreadable items and half-written ones are never offered`() {
        val broken = login("x", passkeys = listOf(passkey("X"))).copy(decryptError = "bad")
        val ciphers = listOf(
            login("a", passkeys = listOf(passkey("A"))),
            login("t", passkeys = listOf(passkey("T")), deleted = true),
            broken,
            login("h", passkeys = listOf(Fido2Credential(credentialId = "H", rpId = "example.com"))), // no key
        )
        assertEquals(listOf("A"), PasskeyStore.all(ciphers).map { it.credential.credentialId })
    }

    @Test
    fun `a sign-in request sees only its own website's passkeys`() {
        val ciphers = listOf(
            login("a", passkeys = listOf(passkey("A"), passkey("B", rpId = "other.com"))),
            login("c", passkeys = listOf(passkey("C", rpId = "evil-example.com"))),
        )
        assertEquals(listOf("A"), PasskeyStore.forRequest(ciphers, "example.com", emptyList()).map { it.credential.credentialId })
        assertTrue(PasskeyStore.forRequest(ciphers, "example.com", listOf("B", "C")).isEmpty())
        assertNull(PasskeyStore.find(ciphers, "a", "C"))
        assertEquals("A", PasskeyStore.find(ciphers, "a", "A")!!.credential.credentialId)
    }

    @Test
    fun `an excluded passkey that is already here blocks a second registration`() {
        val ciphers = listOf(login("a", passkeys = listOf(passkey("A"))))
        assertTrue(PasskeyStore.alreadyRegistered(ciphers, "example.com", listOf("A")))
        assertFalse(PasskeyStore.alreadyRegistered(ciphers, "example.com", listOf("Z")))
        assertFalse(PasskeyStore.alreadyRegistered(ciphers, "example.com", emptyList()))
    }

    @Test
    fun `only logins for the same website are offered as a place to keep it`() {
        val ciphers = listOf(
            login("same", uri = "https://accounts.example.com"),
            login("other-user", username = "ravi@example.com"),
            login("lookalike", uri = "https://evil-example.com"),
            login("trash", deleted = true),
        )
        val candidates = PasskeyStore.candidates(ciphers, "example.com", "asha@example.com")
        assertEquals(setOf("same", "other-user"), candidates.map { it.id }.toSet())
        assertEquals("same", candidates.first().id)
        assertEquals("same", PasskeyStore.preselected(candidates, "ASHA@example.com")!!.id)
        // No login with that username: a new login, never somebody else's.
        assertNull(PasskeyStore.preselected(candidates, "meera@example.com"))
        assertNull(PasskeyStore.preselected(candidates, ""))
    }

    @Test
    fun `adding a passkey changes nothing else in the login`() {
        val before = login("a").data.let {
            it.copy(notes = "keep", login = it.login!!.copy(totp = "SECRET", passwordHistory = listOf(PasswordHistoryEntry("old", "then"))))
        }
        val after = PasskeyStore.withPasskey(before, passkey("A"))
        assertEquals(before, after.copy(login = after.login!!.copy(fido2Credentials = null)))
        assertEquals(listOf("A"), after.login!!.fido2Credentials!!.map { it.credentialId })
    }

    @Test
    fun `registering again for the same account replaces, another account is added`() {
        var data = PasskeyStore.withPasskey(login("a").data, passkey("A", user = "u1"))
        data = PasskeyStore.withPasskey(data, passkey("B", user = "u2"))
        data = PasskeyStore.withPasskey(data, passkey("C", user = "u1"))
        assertEquals(listOf("B", "C"), data.login!!.fido2Credentials!!.map { it.credentialId })
    }

    @Test
    fun `removing a passkey keeps the login, and the last one leaves no empty list behind`() {
        val data = PasskeyStore.withPasskey(PasskeyStore.withPasskey(login("a").data, passkey("A", user = "u1")), passkey("B", user = "u2"))
        val one = PasskeyStore.withoutPasskey(data, "A")
        assertEquals(listOf("B"), one.login!!.fido2Credentials!!.map { it.credentialId })
        val none = PasskeyStore.withoutPasskey(one, "B")
        assertNull(none.login!!.fido2Credentials)
        assertEquals("pw", none.login!!.password)
        assertEquals(login("a").data, none)
    }

    @Test
    fun `a new login made for a passkey is named after the website and points at it`() {
        val data = PasskeyStore.newLogin(passkey("A"))
        assertEquals("Example", data.name)
        assertEquals("asha@example.com", data.login!!.username)
        assertEquals("https://example.com", data.login!!.uris.single().uri)
        assertEquals("", data.login!!.password)
        assertEquals("example.com", PasskeyStore.newLogin(passkey("A").copy(rpName = "")).name)
    }

    @Test
    fun `sharing an item as a link can never carry the passkey's private key`() {
        val cipher = login("a", passkeys = listOf(passkey("A")))
        val everything = ItemShare.fields(cipher)
        val text = ItemShare.text(cipher.data.name, everything, everything.map { it.id }.toSet())
        assertFalse(text.contains("KEY-A"))
        assertFalse(everything.any { it.value.contains("KEY-A") })
    }
}
