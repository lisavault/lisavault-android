package com.lisavault.app.ui.tools

import android.content.Context

/**
 * "What's new" — Settings → About opens the web release notes, Android tab.
 *
 * 🔴 Always `embed=1`. The normal /releases page carries the site nav, which links to
 * Pricing, and Play policy forbids steering users from the app toward buying outside Play.
 * Embed mode renders the notes and nothing else. `WhatsNewTest` pins this.
 *
 * The notes themselves live in bitsaver-webfrontend/src/config/releases.json, and a release
 * build refuses to run if this app's versionName has no entry there (verifyReleaseNotes).
 */
object WhatsNew {
    private const val PREFS = "lisavault.ui"
    private const val SEEN_KEY = "releases.seen"

    fun url(webBase: String): String = "${webBase.trimEnd('/')}/releases?platform=android&embed=1"

    /** True until the user has opened the notes for this version. Stores only a version string. */
    fun isUnseen(context: Context, versionName: String): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(SEEN_KEY, null) != versionName

    fun markSeen(context: Context, versionName: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(SEEN_KEY, versionName).apply()
    }
}
