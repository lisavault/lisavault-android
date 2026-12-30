package com.lisavault.app

import com.lisavault.app.security.CardScan
import com.lisavault.app.security.OtpImport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Reading a card from camera text. A future iOS app must pass the same cases. */
class CardScanTest {
    private val year = 2026

    @Test fun `luhn accepts real test numbers and refuses a changed digit`() {
        assertTrue(CardScan.luhn("4111111111111111"))
        assertTrue(CardScan.luhn("378282246310005"))
        assertFalse(CardScan.luhn("4111111111111112"))
        assertFalse(CardScan.luhn("411111"))
    }

    @Test fun `brand comes from the first digits and is never guessed`() {
        assertEquals("Visa", CardScan.brand("4111 1111 1111 1111"))
        assertEquals("Mastercard", CardScan.brand("5555555555554444"))
        assertEquals("Mastercard", CardScan.brand("2223000048400011"))
        assertEquals("American Express", CardScan.brand("378282246310005"))
        assertEquals("RuPay", CardScan.brand("6521111111111117"))
        assertEquals("", CardScan.brand("9999999999999995"))
    }

    @Test fun `a card with everything on one side is read in one go`() {
        val r = CardScan.read(
            listOf("STATE BANK OF INDIA", "4111 1111 1111 1111", "VALID FROM 08/24  VALID THRU 08/29", "PRIYA SHARMA", "CVV 123", "VISA"),
            year,
        )
        assertEquals(CardScan.Reading("4111111111111111", "08", "2029", "PRIYA SHARMA", "123"), r)
    }

    @Test fun `the later date is the expiry, not valid-from`() {
        val r = CardScan.read(listOf("12/23", "11/2028"), year)
        assertEquals("11" to "2028", r.expMonth to r.expYear)
    }

    @Test fun `a number printed in rows of four is joined`() {
        val r = CardScan.read(listOf("5555", "5555", "5555", "4444", "A KUMAR"), year)
        assertEquals("5555555555554444", r.number)
        // The rows are not mistaken for a security code.
        assertNull(r.code)
    }

    @Test fun `letters the camera reads for digits are corrected only on a digit line`() {
        assertEquals("4111111111111111", CardScan.read(listOf("4111 1I11 1111 11l1"), year).number)
        assertNull(CardScan.read(listOf("BOSS BOSS BOSS BOSS"), year).number)
    }

    @Test fun `a number that fails the checksum is not offered`() {
        assertNull(CardScan.read(listOf("4111 1111 1111 1112"), year).number)
    }

    @Test fun `bank print is not taken for the name`() {
        val r = CardScan.read(listOf("HDFC BANK", "PLATINUM DEBIT CARD", "RAHUL VERMA", "VALID THRU"), year)
        assertEquals("RAHUL VERMA", r.name)
        assertNull(CardScan.read(listOf("INTERNATIONAL DEBIT CARD", "Not transferable"), year).name)
    }

    @Test fun `an unlabelled security code is taken only when it is the one short number`() {
        assertEquals("737", CardScan.read(listOf("AUTHORIZED SIGNATURE", "737"), year).code)
        assertNull(CardScan.read(listOf("737", "812"), year).code)
        // American Express prints four digits.
        assertEquals("1234", CardScan.read(listOf("1234"), year, knownNumber = "378282246310005").code)
        assertNull(CardScan.read(listOf("1234"), year, knownNumber = "4111111111111111").code)
    }

    @Test fun `front then back - each detail needs two matching reads`() {
        val s = CardScan.Session(year)
        val front = listOf("4111 1111 1111 1111", "08/29", "PRIYA SHARMA")
        assertNull(s.add(front).number) // once is not enough
        // A blurred frame with a different, checksum-valid number does not win.
        s.add(listOf("5555 5555 5555 4444"))
        val afterFront = s.add(front)
        assertEquals("4111111111111111", afterFront.number)
        assertEquals("PRIYA SHARMA", afterFront.name)
        assertFalse(s.complete())

        val back = listOf("AUTHORIZED SIGNATURE", "123", "For customer care call 1800 000 000")
        s.add(back)
        val done = s.add(back)
        assertEquals(CardScan.Reading("4111111111111111", "08", "2029", "PRIYA SHARMA", "123"), done)
        assertTrue(s.complete())
    }

    @Test fun `a typed setup key is cleaned, and rubbish is refused`() {
        val entry = OtpImport.fromSetupKey(" GitHub ", "a@b.in", "jbsw y3dp-ehpk 3pxp")
        assertNotNull(entry)
        assertEquals("JBSWY3DPEHPK3PXP", entry!!.secret)
        assertEquals("GitHub", entry.issuer)
        assertEquals("JBSWY3DPEHPK3PXP", OtpImport.storageValue(entry))
        assertNull(OtpImport.fromSetupKey("x", "y", "not a key!"))
        assertNull(OtpImport.fromSetupKey("x", "y", "ABCD"))
    }

    @Test fun `a passkey sign-in QR is recognised and is not an authenticator code`() {
        assertTrue(OtpImport.isPasskeyQr("FIDO:/13086400838107303667332719012595115747821895775708323189557153075146383351399743589971313508078026948312026786722471666005727649643501784024544726574771401798171307406596245"))
        assertFalse(OtpImport.isPasskeyQr("otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP"))
        assertNull(OtpImport.parse("FIDO:/123"))
    }
}
