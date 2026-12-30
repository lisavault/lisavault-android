package com.lisavault.app

import com.lisavault.app.security.OtpEntry
import com.lisavault.app.security.OtpImport
import com.lisavault.app.security.QrDecode
import com.lisavault.app.security.QrEncode
import com.lisavault.app.security.Totp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * "Show QR code" on the Codes tab: the link another authenticator app scans. If it drops a
 * setting or names the wrong secret, the other app shows codes that are simply wrong — and
 * the person finds out when a website refuses them.
 */
class CodeExportTest {
    private fun entryOf(link: String): OtpEntry = (OtpImport.parseOtpauth(link) as OtpImport.Single.Totp).entry

    @Test
    fun `a bare secret gets the item's name and username`() {
        val link = OtpImport.exportLink("JBSWY3DPEHPK3PXP", "GitHub", "asha@example.com")!!
        assertEquals(
            "otpauth://totp/GitHub%3Aasha%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30",
            link,
        )
        val entry = entryOf(link)
        assertEquals("GitHub", entry.issuer)
        assertEquals("asha@example.com", entry.account)
    }

    @Test
    fun `digits, period and algorithm survive`() {
        val stored = OtpImport.storageValue(OtpEntry("Bank", "me", "JBSWY3DPEHPK3PXP", digits = 8, period = 60, algorithm = "SHA-256"))
        val entry = entryOf(OtpImport.exportLink(stored, "Something else", "someone")!!)
        assertEquals(OtpEntry("Bank", "me", "JBSWY3DPEHPK3PXP", 8, 60, "SHA-256"), entry)
    }

    @Test
    fun `the other app makes the same codes`() {
        val stored = "jbsw y3dp ehpk 3pxp"
        val there = Totp.parse(OtpImport.exportLink(stored, "Site: one", "")!!)!!
        val here = Totp.parse(stored)!!
        assertEquals(Totp.generate(here, 1_700_000_000_000).code, Totp.generate(there, 1_700_000_000_000).code)
        // The name survives whole; its colon is not read as the issuer / account divider.
        assertEquals("Site: one", there.issuer)
    }

    @Test
    fun `nothing usable gives no link`() {
        assertNull(OtpImport.exportLink("", "x", "y"))
        assertNull(OtpImport.exportLink("not a key!", "x", "y"))
    }

    @Test
    fun `the drawn QR reads back as the same link`() {
        val link = OtpImport.exportLink("JBSWY3DPEHPK3PXP", "GitHub", "asha@example.com")!!
        val matrix = QrEncode.matrix(link)
        // Render 6 pixels per square, dark on white, and read it with the scanner's own decoder.
        val scale = 6
        val side = matrix.size * scale
        val pixels = IntArray(side * side) { i ->
            val x = (i % side) / scale
            val y = (i / side) / scale
            if (matrix[y][x]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        assertNotNull(matrix)
        assertEquals(link, QrDecode.fromArgb(pixels, side, side))
    }
}
