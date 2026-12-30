package com.lisavault.app

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import com.lisavault.app.ui.theme.DarkPalette
import com.lisavault.app.ui.theme.LightPalette
import com.lisavault.app.ui.theme.LvPalette
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.pow
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * The Android palette IS the web palette.
 *
 * Re-derives every token from `bitsaver-webfrontend/src/index.css` (oklch → sRGB, the same
 * maths the browser runs) and compares with the generated `Palette.kt`. The previous
 * hand-converted Theme.kt stayed violet for two months after the web went navy + gold;
 * this is what stops that happening again. On failure: `node scripts/sync-theme.mjs`.
 */
class ThemeParityTest {
    private val css: String by lazy {
        val f = listOf("../../bitsaver-webfrontend/src/index.css", "../bitsaver-webfrontend/src/index.css")
            .map(::File).firstOrNull { it.exists() }
            ?: error("web stylesheet not found — run tests from bitsaver-android with the web app beside it")
        f.readText()
    }

    private fun block(selector: String): Map<String, Int> {
        val raw = Regex("$selector\\s*\\{([\\s\\S]*?)\\n\\}").find(css)?.groupValues?.get(1)
            ?: error("no $selector block")
        val body = raw.replace(Regex("/\\*[\\s\\S]*?\\*/"), "")
        return Regex("--([\\w-]+):\\s*oklch\\(\\s*([\\d.]+)\\s+([\\d.]+)\\s+([\\d.]+)\\s*\\);").findAll(body)
            .associate { m -> m.groupValues[1] to oklch(m.groupValues[2].toDouble(), m.groupValues[3].toDouble(), m.groupValues[4].toDouble()) }
    }

    private fun oklch(l: Double, c: Double, hDeg: Double): Int {
        val h = hDeg * PI / 180
        val a = c * cos(h); val b = c * sin(h)
        val l3 = (l + 0.3963377774 * a + 0.2158037573 * b).pow(3)
        val m3 = (l - 0.1055613458 * a - 0.0638541728 * b).pow(3)
        val s3 = (l - 0.0894841775 * a - 1.291485548 * b).pow(3)
        val rgb = doubleArrayOf(
            4.0767416621 * l3 - 3.3077115913 * m3 + 0.2309699292 * s3,
            -1.2684380046 * l3 + 2.6097574011 * m3 - 0.3413193965 * s3,
            -0.0041960863 * l3 - 0.7034186147 * m3 + 1.707614701 * s3,
        ).map { v ->
            val g = if (v <= 0.0031308) 12.92 * v else 1.055 * maxOf(v, 0.0).pow(1 / 2.4) - 0.055
            (g * 255).roundToInt().coerceIn(0, 255)
        }
        return (0xFF shl 24) or (rgb[0] shl 16) or (rgb[1] shl 8) or rgb[2]
    }

    private fun tokens(p: LvPalette) = mapOf(
        "canvas" to p.canvas, "surface" to p.surface, "raised" to p.raised, "sunken" to p.sunken,
        "border" to p.border, "border-strong" to p.borderStrong,
        "fg" to p.fg, "muted" to p.muted, "subtle" to p.subtle,
        "brand" to p.brand, "brand-hover" to p.brandHover, "brand-solid" to p.brandSolid,
        "brand-solid-hover" to p.brandSolidHover, "brand-fg" to p.brandFg, "brand-soft" to p.brandSoft,
        "brand-on-soft" to p.brandOnSoft, "accent" to p.accent, "accent-soft" to p.accentSoft,
        "success" to p.success, "success-soft" to p.successSoft, "warning" to p.warning,
        "warning-soft" to p.warningSoft, "danger" to p.danger, "danger-soft" to p.dangerSoft,
    )

    private fun hex(argb: Int) = "#%06X".format(argb and 0xFFFFFF)

    private fun assertMatches(mode: String, web: Map<String, Int>, p: LvPalette) {
        for ((name, color) in tokens(p)) {
            val want = web[name] ?: error("--$name missing from the web's $mode block")
            assertEquals(
                "$mode --$name drifted from the web — run `node scripts/sync-theme.mjs`",
                hex(want), hex(color.toArgb()),
            )
        }
    }

    @Test fun `light palette matches the web`() = assertMatches("light", block(":root"), LightPalette)

    @Test fun `dark palette matches the web`() = assertMatches("dark", block("\\.dark"), DarkPalette)

    @Test fun `window background xml matches the canvas in both themes`() {
        fun xml(dir: String) = Regex("#([0-9A-Fa-f]{6})").find(File("src/main/res/$dir/colors.xml").readText())!!.groupValues[1].uppercase()
        assertEquals(hex(LightPalette.canvas.toArgb()).drop(1), xml("values"))
        assertEquals(hex(DarkPalette.canvas.toArgb()).drop(1), xml("values-night"))
    }

    private fun lum(c: Color): Double {
        fun f(v: Float) = if (v <= 0.03928f) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)
        return 0.2126 * f(c.red) + 0.7152 * f(c.green) + 0.0722 * f(c.blue)
    }
    private fun ratio(a: Color, b: Color): Double {
        val (hi, lo) = listOf(lum(a), lum(b)).sortedDescending()
        return (hi + 0.05) / (lo + 0.05)
    }

    @Test fun `the pairings the app paints pass AA in both themes`() {
        for ((mode, p) in listOf("light" to LightPalette, "dark" to DarkPalette)) {
            val pairs = listOf(
                "fg/canvas" to ratio(p.fg, p.canvas),
                "muted/surface" to ratio(p.muted, p.surface),
                "muted/raised" to ratio(p.muted, p.raised),
                // primary (text buttons, links) is --brand: brass in light, never gold.
                "brand/canvas" to ratio(p.brand, p.canvas),
                "brand-fg/brand-solid" to ratio(p.brandFg, p.brandSolid),
                "brand-on-soft/brand-soft" to ratio(p.brandOnSoft, p.brandSoft),
                "danger/canvas" to ratio(p.danger, p.canvas),
                "success/success-soft" to ratio(p.success, p.successSoft),
                "warning/warning-soft" to ratio(p.warning, p.warningSoft),
                "danger/danger-soft" to ratio(p.danger, p.dangerSoft),
            )
            for ((name, r) in pairs) assertTrue("$mode $name is ${"%.2f".format(r)}:1", r >= 4.5)
        }
        // The rule the brass/gold split exists for: gold as light-mode text would fail.
        assertTrue(ratio(LightPalette.brandSolid, LightPalette.canvas) < 4.5)
    }

    @Test fun `nothing violet survives`() {
        val violet = listOf("7C5CFF", "6A46F5", "5B3DF5")
        val sources = File("src/main/java").walkTopDown().filter { it.extension == "kt" } +
            File("src/main/res").walkTopDown().filter { it.extension == "xml" }
        for (f in sources) for (v in violet) {
            assertTrue("${f.path} still carries violet #$v", !f.readText().contains(v, ignoreCase = true))
        }
    }

    @Test fun `no hand-written hex colour outside the generated palette`() {
        val offenders = File("src/main/java").walkTopDown()
            .filter { it.extension == "kt" && it.name != "Palette.kt" }
            .filter { Regex("Color\\(0x[0-9A-Fa-f]{8}\\)").containsMatchIn(it.readText()) }
            .map { it.name }.toList()
        assertTrue("hex colours outside Palette.kt: $offenders", offenders.isEmpty())
    }

}
