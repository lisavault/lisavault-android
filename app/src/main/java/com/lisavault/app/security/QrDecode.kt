package com.lisavault.app.security

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * Reading a QR code, on this phone, with ZXing (pure Java — no Google Play services, and
 * nothing leaves the process). Kept free of Android types so it runs in JVM tests.
 *
 * Each source is tried as it is and inverted: dark-mode apps show white-on-black codes.
 */
/** Drawing a QR code. `true` is a dark square; a quiet border is included. */
object QrEncode {
    fun matrix(text: String): Array<BooleanArray> {
        val bits = com.google.zxing.qrcode.QRCodeWriter().encode(
            text, BarcodeFormat.QR_CODE, 0, 0,
            mapOf(
                com.google.zxing.EncodeHintType.MARGIN to 3,
                com.google.zxing.EncodeHintType.CHARACTER_SET to "UTF-8",
                com.google.zxing.EncodeHintType.ERROR_CORRECTION to com.google.zxing.qrcode.decoder.ErrorCorrectionLevel.M,
            ),
        )
        return Array(bits.height) { y -> BooleanArray(bits.width) { x -> bits.get(x, y) } }
    }
}

object QrDecode {
    private val HINTS = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.CHARACTER_SET to "UTF-8",
    )

    private fun read(source: LuminanceSource): String? {
        for (candidate in listOf(source, source.invert())) {
            val text = runCatching {
                QRCodeReader().decode(BinaryBitmap(HybridBinarizer(candidate)), HINTS).text
            }.getOrNull()
            if (!text.isNullOrEmpty()) return text
        }
        return null
    }

    /** A camera frame: the Y (brightness) plane, `width` bytes per row, no padding. */
    fun fromLuminance(y: ByteArray, width: Int, height: Int): String? =
        read(PlanarYUVLuminanceSource(y, width, height, 0, 0, width, height, false))

    /** A picture, as ARGB pixels. */
    fun fromArgb(pixels: IntArray, width: Int, height: Int): String? =
        read(RGBLuminanceSource(width, height, pixels))
}
