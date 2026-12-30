package com.lisavault.app.ui.theme

import android.app.Activity
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonColors
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import com.lisavault.app.R

/**
 * The design system — the WEB app's, not a lookalike.
 *
 * Colours come from [LvPalette], which is GENERATED from `bitsaver-webfrontend/src/index.css`
 * by `scripts/sync-theme.mjs` and checked by `ThemeParityTest`. Never write a hex here: the
 * last hand-converted copy stayed violet for two months after the web went navy + gold.
 *
 * 🔴 Two rules carried over from the web, enforced by where each token is mapped:
 *  1. GOLD IS NEVER TEXT IN LIGHT MODE (1.8:1 on the canvas). `primary` — which Material
 *     uses for text buttons, links and progress — is `--brand` (brass in light, gold in
 *     dark). Gold FILLS use `--brand-solid` + the near-black `--brand-fg`, via
 *     [lvPrimaryButtonColors] and the FAB. A gold fill reached through `primary` is a bug.
 *  2. GOLD MEANS BRAND, NEVER STATE. Success/warning/danger come from [LvTheme.colors];
 *     nothing signals a condition with the brand ramp.
 *
 * Deliberately NOT dynamic colour (Material You): a vault that repaints itself to match the
 * wallpaper reads as less serious, and the two platforms must look like one product.
 */

private fun scheme(p: LvPalette, dark: Boolean): ColorScheme {
    val base = if (dark) darkColorScheme() else lightColorScheme()
    return base.copy(
        primary = p.brand,
        onPrimary = if (dark) p.brandFg else Color.White, // white on brass 5:1; navy on gold 10.6:1
        // Containers are the web's SOFT surfaces (brand-soft + brand-on-soft, AA in both
        // themes) — banners, the kit card, icon tiles. Gold slabs are opt-in, not ambient.
        primaryContainer = p.brandSoft,
        onPrimaryContainer = p.brandOnSoft,
        inversePrimary = p.brandSolid,
        secondary = p.accent,
        onSecondary = if (dark) p.brandFg else Color.White,
        // Selected nav item / chip = the web sidebar's active row.
        secondaryContainer = p.brandSoft,
        onSecondaryContainer = p.brandOnSoft,
        tertiary = p.success,
        onTertiary = if (dark) p.brandFg else Color.White,
        tertiaryContainer = p.successSoft,
        onTertiaryContainer = p.success,
        error = p.danger,
        onError = if (dark) p.brandFg else Color.White,
        errorContainer = p.dangerSoft,
        onErrorContainer = p.danger,
        // The page is --canvas; the top bar sits on it like the web header.
        background = p.canvas,
        onBackground = p.fg,
        surface = p.canvas,
        onSurface = p.fg,
        surfaceVariant = p.raised,
        onSurfaceVariant = p.muted,
        surfaceTint = p.canvas, // no Material elevation tint — the web has none
        surfaceDim = p.sunken,
        surfaceBright = p.raised,
        // Panels (bottom bar, drawer, dialogs, menus) are --surface, as on the web.
        surfaceContainerLowest = p.surface,
        surfaceContainerLow = p.surface,
        surfaceContainer = p.surface,
        surfaceContainerHigh = p.surface,
        surfaceContainerHighest = p.raised,
        outline = p.borderStrong,
        outlineVariant = p.border,
        inverseSurface = p.fg,
        inverseOnSurface = p.canvas,
    )
}

/** The tokens Material has no slot for — status colours above all. */
private val LocalLvPalette = staticCompositionLocalOf { DarkPalette }

object LvTheme {
    val colors: LvPalette
        @Composable @ReadOnlyComposable get() = LocalLvPalette.current
}

/** Archivo, the web's face — static instances of the same variable font the web bundles. */
val Archivo = FontFamily(
    Font(R.font.archivo_regular, FontWeight.Normal),
    Font(R.font.archivo_medium, FontWeight.Medium),
    Font(R.font.archivo_semibold, FontWeight.SemiBold),
    Font(R.font.archivo_bold, FontWeight.Bold),
)

/** Passwords are read character by character — 0/O and 1/l must stay distinguishable. */
val MonoStyle = TextStyle(fontFamily = FontFamily.Monospace, letterSpacing = 0.5.sp)

/**
 * The web's scale: caption 14 · secondary 15 · body 16 · lead 18 (raised a step on
 * 2026-11-13). Material's 12/14 body sizes are the "cramped next to Bitwarden" sizes the
 * web moved away from. Archivo carries its own spacing, so Material's tracking is zeroed.
 */
private val AppTypography = Typography().let { b ->
    fun TextStyle.lv(size: Int? = null, weight: FontWeight? = null, track: Double = 0.0) = copy(
        fontFamily = Archivo,
        fontSize = size?.sp ?: fontSize,
        lineHeight = if (size != null) (size * 1.45).sp else lineHeight,
        fontWeight = weight ?: fontWeight,
        letterSpacing = track.em,
    )
    Typography(
        displayLarge = b.displayLarge.lv(weight = FontWeight.SemiBold, track = -0.02),
        displayMedium = b.displayMedium.lv(weight = FontWeight.SemiBold, track = -0.02),
        displaySmall = b.displaySmall.lv(weight = FontWeight.SemiBold, track = -0.02),
        headlineLarge = b.headlineLarge.lv(weight = FontWeight.SemiBold, track = -0.015),
        headlineMedium = b.headlineMedium.lv(weight = FontWeight.SemiBold, track = -0.015),
        headlineSmall = b.headlineSmall.lv(weight = FontWeight.SemiBold, track = -0.01),
        titleLarge = b.titleLarge.lv(size = 22, weight = FontWeight.SemiBold, track = -0.01),
        titleMedium = b.titleMedium.lv(size = 17, weight = FontWeight.Medium), // nav rows (web 17)
        titleSmall = b.titleSmall.lv(size = 16, weight = FontWeight.SemiBold),
        bodyLarge = b.bodyLarge.lv(size = 16),   // body
        bodyMedium = b.bodyMedium.lv(size = 15), // secondary
        bodySmall = b.bodySmall.lv(size = 14),   // caption
        labelLarge = b.labelLarge.lv(size = 15, weight = FontWeight.Medium),
        labelMedium = b.labelMedium.lv(size = 14, weight = FontWeight.Medium),
        labelSmall = b.labelSmall.lv(size = 13, weight = FontWeight.Medium),
    )
}

/** Controls (buttons, fields) are 12dp like the web's `rounded-xl`; cards are `--radius-card`, 8dp. */
val ControlShape = RoundedCornerShape(12.dp)
val CardShape = RoundedCornerShape(8.dp)

private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(6.dp),
    medium = CardShape,
    large = CardShape,
    extraLarge = ControlShape,
)

/** The web's primary button: gold fill, near-black label, in both themes. */
@Composable
fun lvPrimaryButtonColors(): ButtonColors {
    val p = LvTheme.colors
    return ButtonDefaults.buttonColors(
        containerColor = p.brandSolid,
        contentColor = p.brandFg,
        disabledContainerColor = p.brandSolid.copy(alpha = 0.5f),
        disabledContentColor = p.brandFg.copy(alpha = 0.6f),
    )
}

/** The web's `outline` button: strong border, body-colour label. */
@Composable
fun lvOutlineButtonColors(): ButtonColors =
    ButtonDefaults.outlinedButtonColors(contentColor = LvTheme.colors.fg)

@Composable
fun lvOutlineBorder(): BorderStroke = BorderStroke(1.dp, LvTheme.colors.borderStrong)

@Composable
fun LisaVaultTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val palette = if (darkTheme) DarkPalette else LightPalette
    val view = LocalView.current

    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as Activity).window
            WindowCompat.getInsetsController(window, view).apply {
                isAppearanceLightStatusBars = !darkTheme
                isAppearanceLightNavigationBars = !darkTheme
            }
        }
    }

    CompositionLocalProvider(LocalLvPalette provides palette) {
        MaterialTheme(
            colorScheme = scheme(palette, darkTheme),
            typography = AppTypography,
            shapes = AppShapes,
            content = content,
        )
    }
}
