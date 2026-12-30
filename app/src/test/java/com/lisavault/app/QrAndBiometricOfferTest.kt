package com.lisavault.app

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.lisavault.app.security.OtpImport
import com.lisavault.app.security.QrDecode
import com.lisavault.app.ui.BiometricOffer
import com.lisavault.app.vault.Profile
import com.lisavault.app.vault.UserPrefs
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QrAndBiometricOfferTest {
    private val text = "otpauth://totp/Netflix:me%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Netflix"

    /** Draw a real QR code, as a camera would see it and as a picture would hold it. */
    private fun render(inverted: Boolean): Triple<IntArray, ByteArray, Int> {
        val size = 320
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
        val argb = IntArray(size * size)
        val luma = ByteArray(size * size)
        for (y in 0 until size) for (x in 0 until size) {
            val dark = matrix.get(x, y) != inverted
            argb[y * size + x] = if (dark) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
            luma[y * size + x] = if (dark) 0 else 0xFF.toByte()
        }
        return Triple(argb, luma, size)
    }

    @Test fun `a QR is read from a camera frame and from a picture, then becomes a code`() {
        val (argb, luma, size) = render(inverted = false)
        assertEquals(text, QrDecode.fromLuminance(luma, size, size))
        assertEquals(text, QrDecode.fromArgb(argb, size, size))
        assertEquals("Netflix", OtpImport.parse(QrDecode.fromArgb(argb, size, size)!!)!!.entries[0].issuer)
    }

    @Test fun `a white-on-black QR from a dark-mode screen is read too`() {
        val (argb, luma, size) = render(inverted = true)
        assertEquals(text, QrDecode.fromLuminance(luma, size, size))
        assertEquals(text, QrDecode.fromArgb(argb, size, size))
    }

    @Test fun `a frame with no QR in it reads as nothing`() {
        assertNull(QrDecode.fromLuminance(ByteArray(200 * 200) { (it % 7).toByte() }, 200, 200))
    }

    @Test fun `biometric unlock is offered once, and only when it can work`() {
        assertTrue(BiometricOffer.shouldOffer(available = true, enabled = false, alreadyAsked = false, userId = "u1"))
        // No fingerprint enrolled / no hardware: asking would lead nowhere.
        assertFalse(BiometricOffer.shouldOffer(available = false, enabled = false, alreadyAsked = false, userId = "u1"))
        // Already on.
        assertFalse(BiometricOffer.shouldOffer(available = true, enabled = true, alreadyAsked = false, userId = "u1"))
        // "Not now" is an answer. Never nag.
        assertFalse(BiometricOffer.shouldOffer(available = true, enabled = false, alreadyAsked = true, userId = "u1"))
        // No account loaded yet: nothing to remember the answer against.
        assertFalse(BiometricOffer.shouldOffer(available = true, enabled = false, alreadyAsked = false, userId = null))
    }

    /** Decided 2026-12-05: a new account follows the phone's light/dark setting. */
    @Test fun `the theme follows the system unless the user chose one`() {
        val json = Json { ignoreUnknownKeys = true }
        assertEquals("system", UserPrefs().theme)
        assertEquals("system", json.decodeFromString<Profile>("""{"id":"u1"}""").prefs.theme)
        assertEquals("system", json.decodeFromString<Profile>("""{"id":"u1","prefs":{"autoLockMinutes":15}}""").prefs.theme)
    }
}
