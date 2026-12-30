package com.lisavault.app

import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.VaultImporter
import com.lisavault.app.vault.VaultImporter.Format
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The 12+-source importer, ported from the web (2026-11-13). Cases mirror
 * bitsaver-webfrontend/src/lib/vault/importer.test.ts so both platforms read a file the same way.
 */
class ImporterSourcesTest {
    private fun parse(f: Format, s: String) = VaultImporter.parse(f, s)

    @Test fun `Apple Passwords — commas and quotes in the password, TOTP kept`() {
        val r = parse(Format.APPLE, "Title,URL,Username,Password,Notes,OTPAuth\nSwiggy,https://swiggy.com,+919876543210,\"s,w\"\"iggy\",,otpauth://totp/Swiggy?secret=JBSWY3DPEHPK3PXP\n")
        val d = r.items.single().data
        assertEquals("Swiggy", d.name)
        assertEquals("s,w\"iggy", d.login?.password)
        assertTrue(d.login?.totp!!.startsWith("otpauth://"))
    }

    @Test fun `Firefox — the site becomes the name`() {
        val r = parse(Format.FIREFOX, "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n\"https://irctc.co.in\",\"priya\",\"Tr@in123\",,\"https://irctc.co.in\",\"{a}\"\n")
        assertEquals("https://irctc.co.in", r.items.single().data.name)
    }

    @Test fun `Zoho Vault — credentials read out of SecretData, custom fields and folder kept`() {
        val csv = "\"Password Name\",\"Description\",\"Password URL\",\"SecretData\",\"Notes\",\"CustomData\",\"Folder Name\"\n" +
            "\"Office VPN\",\"Main office\",\"https://vpn.example.in\",\"User Name:priya.s\nPassword:V,pn\"\"2026!\",\"Rotate quarterly\",\"Domain:CORP\",\"Work\"\n"
        val r = parse(Format.ZOHO, csv)
        val d = r.items.single().data
        assertEquals("priya.s", d.login?.username)
        assertEquals("V,pn\"2026!", d.login?.password)
        assertEquals("CORP", d.fields.single().value)
        assertEquals(listOf("Work"), r.folders)
    }

    @Test fun `Keeper — no header row`() {
        val r = parse(Format.KEEPER, "Banking,ICICI,priya,\"ic,ici\"\"pass\",https://icicibank.com,branch: Noida\nPersonal,Netflix,priya@x.in,N3tfl!x,https://netflix.com,\n")
        assertEquals(2, r.items.size)
        assertEquals("ic,ici\"pass", r.items[0].data.login?.password)
        assertEquals(listOf("Banking", "Personal"), r.folders)
    }

    @Test fun `NordPass — a card row becomes a card`() {
        val csv = "name,url,username,password,note,cardholdername,cardnumber,cvc,expirydate,folder\n" +
            "Amazon,https://amazon.in,priya,Am@z0n,,,,,,Shopping\n" +
            "HDFC Credit,,,,,PRIYA SHARMA,4111 1111 1111 1111,123,08/28,Cards\n"
        val r = parse(Format.NORDPASS, csv)
        assertEquals(CipherType.CARD, r.items[1].type)
        val c = r.items[1].data.card!!
        assertEquals("4111111111111111", c.number); assertEquals("08", c.expMonth); assertEquals("2028", c.expYear)
    }

    @Test fun `Proton Pass — email as username, notes stay notes`() {
        val csv = "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n" +
            "login,Gmail,https://mail.google.com,priya@gmail.com,,G!mail,,,1,2,Personal\n" +
            "note,Wi-Fi,,,,,\"SSID Home / pass 1234\",,1,2,Personal\n"
        val r = parse(Format.PROTONPASS, csv)
        assertEquals("priya@gmail.com", r.items[0].data.login?.username)
        assertEquals(CipherType.NOTE, r.items[1].type)
    }

    @Test fun `KeePass — Root stripped from the group`() {
        val r = parse(Format.KEEPASS, "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\"Root/Banking\",\"SBI\",\"priya\",\"Sb!2026\",\"https://onlinesbi.sbi\",\"\",\"\",\"0\",\"x\",\"y\"\n")
        assertEquals(listOf("Banking"), r.folders)
    }

    @Test fun `any CSV — unusual column names`() {
        val d = parse(Format.CSV, "Account,Login Email,Secret,Website\nUPI app,priya@upi,1234-5678,https://upi.example\n").items.single().data
        assertEquals("priya@upi", d.login?.username); assertEquals("1234-5678", d.login?.password)
    }

    @Test(expected = VaultImporter.ImportException::class)
    fun `any CSV — no usable columns is a clear error`() {
        parse(Format.CSV, "foo,bar\n1,2\n")
    }

    @Test fun `detectFormat — picking the wrong app is forgiven`() {
        val cases = mapOf(
            "url,username,password,totp,extra,name,grouping,fav" to Format.LASTPASS,
            "\"Password Name\",\"Description\",\"Password URL\",\"SecretData\"" to Format.ZOHO,
            "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\"" to Format.FIREFOX,
            "username,username2,username3,title,password,note,url,category,otpSecret" to Format.DASHLANE,
            "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault" to Format.PROTONPASS,
            "name,url,username,password,note,cardholdername,cardnumber,cvc,expirydate" to Format.NORDPASS,
            "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"" to Format.KEEPASS,
            "Title,URL,Username,Password,Notes,OTPAuth" to Format.APPLE,
            "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes" to Format.ONEPASSWORD,
            "name,url,username,password,note" to Format.CHROME,
            "Banking,ICICI,priya,secret,https://icicibank.com,notes" to Format.KEEPER,
            "{\"items\":[]}" to Format.BITWARDEN,
        )
        cases.forEach { (header, expected) -> assertEquals(header, expected, VaultImporter.detectFormat("$header\n")) }
        assertNull(VaultImporter.detectFormat("hello world"))
    }
}
