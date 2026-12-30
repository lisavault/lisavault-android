package com.lisavault.app

import com.lisavault.app.vault.CardData
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.CustomField
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.IdentityData
import com.lisavault.app.vault.ItemShare
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * 🔴 The expected strings here are repeated, character for character, from the web's
 * `lib/vault/share.test.ts`. An item shared from either app must read the same.
 */
class ItemShareTest {
    private fun item(type: Int, data: CipherData) = DecryptedCipher(
        id = "x", type = type, folderId = null, favorite = false, data = data,
        deletedAt = null, revisionDate = "", createdAt = "",
    )

    private val netflix = item(
        CipherType.LOGIN,
        CipherData(
            name = "Netflix", notes = "Profile PIN 4321",
            fields = listOf(CustomField("Plan", "Premium", "text")),
            login = LoginData(
                username = "me@example.com", password = "p@ss word", totp = "JBSWY3DPEHPK3PXP",
                uris = listOf(LoginUri("https://netflix.com"), LoginUri("")),
            ),
        ),
    )

    @Test fun `ticks what is needed to sign in, and nothing else`() {
        val fields = ItemShare.fields(netflix)
        assertEquals(
            listOf(
                Triple("username", "Username", true), Triple("password", "Password", true),
                Triple("uri-0", "Website", true), Triple("totp", "Authenticator key", false),
                Triple("field-0", "Plan", false), Triple("notes", "Notes", false),
            ),
            fields.map { Triple(it.id, it.label, it.on) },
        )
        assertEquals(
            "Netflix\nUsername: me@example.com\nPassword: p@ss word\nWebsite: https://netflix.com",
            ItemShare.text(netflix.data.name, fields, ItemShare.defaultChosen(fields)),
        )
    }

    @Test fun `writes everything when everything is ticked`() {
        val fields = ItemShare.fields(netflix)
        assertEquals(
            "Netflix\nUsername: me@example.com\nPassword: p@ss word\nWebsite: https://netflix.com\n" +
                "Authenticator key: JBSWY3DPEHPK3PXP\nPlan: Premium\nNotes: Profile PIN 4321",
            ItemShare.text(netflix.data.name, fields, fields.map { it.id }.toSet()),
        )
    }

    @Test fun `a card`() {
        val card = item(
            CipherType.CARD,
            CipherData(name = "HDFC debit", card = CardData("A Kumar", "Visa", "4111 1111 1111 1111", "08", "29", "123")),
        )
        val fields = ItemShare.fields(card)
        assertEquals(
            "HDFC debit\nCardholder: A Kumar\nCard number: 4111 1111 1111 1111\nExpires: 08/29\nSecurity code: 123",
            ItemShare.text(card.data.name, fields, ItemShare.defaultChosen(fields)),
        )
    }

    @Test fun `a secure note sends its text, on its own lines when it has several`() {
        val note = item(CipherType.NOTE, CipherData(name = "Wi-Fi", notes = "Name: Home\nPassword: abc"))
        val fields = ItemShare.fields(note)
        assertEquals(
            "Wi-Fi\nNotes:\nName: Home\nPassword: abc",
            ItemShare.text(note.data.name, fields, ItemShare.defaultChosen(fields)),
        )
    }

    @Test fun `an identity leaves out what is empty`() {
        val who = item(
            CipherType.IDENTITY,
            CipherData(name = "Me", identity = IdentityData(firstName = "Asha", lastName = "Rao", panNumber = "ABCDE1234F", city = "Haridwar")),
        )
        val fields = ItemShare.fields(who)
        assertEquals(
            "Me\nName: Asha Rao\nPAN: ABCDE1234F\nAddress: Haridwar, India",
            ItemShare.text(who.data.name, fields, ItemShare.defaultChosen(fields)),
        )
    }
}
