package com.lisavault.app

import com.lisavault.app.security.OtpBatch
import com.lisavault.app.security.OtpEntry
import com.lisavault.app.security.OtpImport
import com.lisavault.app.security.OtpTarget
import com.lisavault.app.security.Totp
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.LoginData
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * 🔴 The inputs and expected values here are repeated, character for character, from the
 * web's `lib/vault/otp-import.test.ts`. Change one side and change the other: a code
 * imported on one platform must produce the same digits on the other.
 */
class OtpImportTest {
    private val googleExport =
        "otpauth-migration://offline?data=Ci4KCkhlbGxvId6tvu8SEWFsaWNlQGV4YW1wbGUuY29tGgdFeGFtcGxlIAEoATACCjUKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEhVXb3JrIE1haWw6Ym9iQGNvcnAuaW4aACACKAIwAgomChFjb3VudGVyYmFzZWQxMjM0NRIDb2xkGgZMZWdhY3kgASgBMAEQARgCIAAowMQH"

    private fun login(id: String, name: String, totp: String = "", deleted: Boolean = false) = DecryptedCipher(
        id = id, type = CipherType.LOGIN, folderId = null, favorite = false,
        data = CipherData(name = name, login = LoginData(password = "x", totp = totp)),
        deletedAt = if (deleted) "2026-01-01T00:00:00Z" else null, revisionDate = "", createdAt = "",
    )

    @Test fun `reads an ordinary website QR`() {
        val r = OtpImport.parse("otpauth://totp/Netflix:me%40example.com?secret=jbsw%20y3dp-ehpk3pxp&issuer=Netflix")!!
        assertEquals(listOf(OtpEntry("Netflix", "me@example.com", "JBSWY3DPEHPK3PXP", 6, 30, "SHA-1")), r.entries)
        assertEquals("JBSWY3DPEHPK3PXP", OtpImport.storageValue(r.entries[0]))
        assertEquals("Netflix", OtpImport.itemName(r.entries[0]))
    }

    @Test fun `survives a label with raw spaces, a plus and a stray percent`() {
        val e = OtpImport.parse("otpauth://totp/My Bank:me+tag@x.in 100%?secret=JBSWY3DPEHPK3PXP====&issuer=My+Bank")!!.entries[0]
        assertEquals("My Bank", e.issuer)
        assertEquals("me+tag@x.in 100%", e.account)
        assertEquals("JBSWY3DPEHPK3PXP", e.secret)
    }

    @Test fun `keeps digits, period and algorithm by storing a full link`() {
        val e = OtpImport.parse("otpauth://totp/Corp%20VPN:bob?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60")!!.entries[0]
        assertEquals(OtpEntry("Corp VPN", "bob", "GEZDGNBVGY3TQOJQ", 8, 60, "SHA-256"), e)
        val stored = OtpImport.storageValue(e)
        assertEquals(
            "otpauth://totp/Corp%20VPN%3Abob?secret=GEZDGNBVGY3TQOJQ&issuer=Corp%20VPN&algorithm=SHA256&digits=8&period=60",
            stored,
        )
        assertEquals(e, OtpImport.parse(stored)!!.entries[0])
        // …and the code generator reads that stored link the same way.
        val config = Totp.parse(stored)!!
        assertEquals(8, config.digits); assertEquals(60, config.period); assertEquals("SHA-256", config.algorithm)
    }

    @Test fun `a counter code is skipped and anything else is not a code`() {
        val hotp = OtpImport.parse("otpauth://hotp/X:y?secret=JBSWY3DPEHPK3PXP&counter=1")!!
        assertEquals(0, hotp.entries.size); assertEquals(1, hotp.skipped); assertNull(hotp.batch)
        assertNull(OtpImport.parse("https://example.com"))
        assertNull(OtpImport.parse("otpauth://totp/X?secret=not!base32"))
        assertNull(OtpImport.parse("WIFI:S:home;T:WPA;P:pw;;"))
    }

    @Test fun `reads a Google Authenticator export`() {
        val r = OtpImport.parse(googleExport)!!
        assertEquals(
            listOf(
                OtpEntry("Example", "alice@example.com", "JBSWY3DPEHPK3PXP", 6, 30, "SHA-1"),
                OtpEntry("Work Mail", "bob@corp.in", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 8, 30, "SHA-256"),
            ),
            r.entries,
        )
        assertEquals(1, r.skipped)
        assertEquals(OtpBatch(1, 2), r.batch)
        assertEquals(
            "otpauth://totp/Work%20Mail%3Abob%40corp.in?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Work%20Mail&algorithm=SHA256&digits=8&period=30",
            OtpImport.storageValue(r.entries[1]),
        )
    }

    @Test fun `refuses a damaged export rather than importing half of it`() {
        assertNull(OtpImport.parse(googleExport.take(80)))
        assertNull(OtpImport.parse("otpauth-migration://offline?data=%%%"))
    }

    @Test fun `joins the one login with the same name, never guesses, ignores the trash`() {
        val entries = OtpImport.parse(googleExport)!!.entries
        val plan = OtpImport.plan(entries, listOf(login("a", "example"), login("b", "Something else")))
        assertEquals(OtpTarget.Existing("a", "example"), plan[0].target)
        assertEquals(OtpTarget.New, plan[1].target)
        assertEquals(OtpTarget.New, OtpImport.plan(entries, listOf(login("a", "Example"), login("b", "Example")))[0].target)
        assertEquals(OtpTarget.New, OtpImport.plan(entries, listOf(login("a", "Example", deleted = true)))[0].target)
    }

    @Test fun `marks a key the vault already holds, and one repeated in the same scan`() {
        val entries = OtpImport.parse(googleExport)!!.entries
        assertEquals(
            OtpTarget.Duplicate("Old name"),
            OtpImport.plan(entries, listOf(login("a", "Old name", "jbsw y3dp ehpk 3pxp")))[0].target,
        )
        val twice = OtpImport.plan(listOf(entries[0], entries[0]), emptyList())
        assertEquals(OtpTarget.New, twice[0].target)
        assertEquals(OtpTarget.Duplicate("Example"), twice[1].target)
    }

    @Test fun `a new item made from a scan shows a code`() {
        val data = OtpImport.newItemData(OtpImport.parse(googleExport)!!.entries[0])
        assertEquals("Example", data.name)
        assertEquals("alice@example.com", data.login!!.username)
        assertNotNull(Totp.parse(data.login!!.totp!!))
    }
}
