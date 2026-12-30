import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ksp)
}

android {
    namespace = "com.lisavault.app"
    compileSdk = 36

    signingConfigs {
        /**
         * Release signing.
         *
         * Reads from `keystore.properties` (gitignored) or environment variables, so the
         * keystore and its passwords are NEVER in the repository — a committed upload key
         * lets anyone publish an update to your app, and Play offers no way to undo that.
         *
         * Create one with:
         *   keytool -genkey -v -keystore bitsaver-upload.jks -keyalg RSA \
         *     -keysize 4096 -validity 10000 -alias upload
         *
         * Then either write app/keystore.properties:
         *   storeFile=/absolute/path/bitsaver-upload.jks
         *   storePassword=...
         *   keyAlias=upload
         *   keyPassword=...
         *
         * or export BITSAVER_STORE_FILE / BITSAVER_STORE_PASSWORD / BITSAVER_KEY_ALIAS /
         * BITSAVER_KEY_PASSWORD in CI.
         *
         * Falls back to the debug key when neither is present, so the minified release
         * build stays installable and testable locally. That fallback is fine for testing
         * and MUST NOT be used for a Play upload — `verifyReleaseSigning` below fails the
         * build if you try.
         */
        create("release") {
            val propsFile = rootProject.file("app/keystore.properties")
            val props = Properties().apply {
                if (propsFile.exists()) propsFile.inputStream().use { load(it) }
            }

            val store = props.getProperty("storeFile") ?: System.getenv("BITSAVER_STORE_FILE")
            val storePass = props.getProperty("storePassword") ?: System.getenv("BITSAVER_STORE_PASSWORD")
            val alias = props.getProperty("keyAlias") ?: System.getenv("BITSAVER_KEY_ALIAS")
            val keyPass = props.getProperty("keyPassword") ?: System.getenv("BITSAVER_KEY_PASSWORD")

            if (store != null && storePass != null && alias != null && keyPass != null) {
                storeFile = file(store)
                storePassword = storePass
                keyAlias = alias
                keyPassword = keyPass
            } else {
                // Local testing only — see the note above.
                val debugStore = File(System.getProperty("user.home"), ".android/debug.keystore")
                if (debugStore.exists()) {
                    storeFile = debugStore
                    storePassword = "android"
                    keyAlias = "androiddebugkey"
                    keyPassword = "android"
                }
            }
        }
    }

    defaultConfig {
        // The Play Store id. NOT the same as `namespace` above (the Kotlin package, still
        // com.lisavault.app) — com.lisavault.app was already claimed by an earlier Play
        // developer account, so the listing under the current account uses this id.
        // Permanent once the first bundle is uploaded.
        applicationId = "com.lisavaultt.app"
        // 24 matches the other apps here and still covers ~97% of devices. The crypto
        // needs nothing newer; biometric unlock degrades gracefully below API 28.
        minSdk = 24
        targetSdk = 36
        versionCode = 12
        versionName = "1.16.1"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // FLAG_SECURE stays ON in every build except `screenshots` below.
        buildConfigField("boolean", "ALLOW_SCREENSHOTS", "false")
    }

    buildTypes {
        debug {
            // Points at a local development server. Use `adb reverse tcp:3088 tcp:3088`
            // to reach a dev machine's server from a physical device.
            buildConfigField("String", "API_BASE", "\"http://localhost:3088/api/v1/bitsaver/\"")
            // The LIVE site, on purpose: Send / share links must open on another phone, and
            // "localhost" only exists on the dev machine. The local server uses the live
            // database, so a link made here opens on lisavault.com.
            buildConfigField("String", "WEB_BASE", "\"https://lisavault.com\"")
            isDebuggable = true
            // Own id, so the local build installs BESIDE the Play Store app instead of
            // fighting it (same id + a different signing key = "app not installed").
            // The launcher name and icon differ too: see src/debug/res.
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
        release {
            // See signingConfigs.release — real key from keystore.properties/env.
            signingConfig = signingConfigs.getByName("release")
            buildConfigField("String", "API_BASE", "\"https://trakkzy.com/api/v1/bitsaver/\"")
            // The public site. The API still lives on the shared trakkzy server; only
            // the marketing/recovery site is on the product's own domain.
            buildConfigField("String", "WEB_BASE", "\"https://lisavault.com\"")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        /**
         * Store screenshots ONLY. The release build against production, but with FLAG_SECURE
         * off so the screen can be captured. Own application id (installs beside the real
         * app, can never be mistaken for it), debug-signed, never uploaded:
         *   ./gradlew :app:assembleScreenshots
         * 🔴 Never ship this. FLAG_SECURE is what keeps the vault out of screenshots, screen
         * recordings and the recent-apps thumbnail.
         */
        create("screenshots") {
            initWith(getByName("release"))
            signingConfig = signingConfigs.getByName("debug")
            applicationIdSuffix = ".screenshots"
            versionNameSuffix = "-screenshots"
            buildConfigField("boolean", "ALLOW_SCREENSHOTS", "true")
            matchingFallbacks += listOf("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        // Argon2id and the vault model use APIs the desugaring library backfills on
        // older devices (java.time in particular).
        isCoreLibraryDesugaringEnabled = true
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    testOptions {
        unitTests {
            // The crypto parity suite reads crypto-vectors.json from test resources.
            isIncludeAndroidResources = true
            isReturnDefaultValues = true
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.androidx.material.icons.extended)
    implementation(libs.androidx.navigation.compose)

    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.okhttp)
    implementation(libs.okhttp.logging)

    implementation(libs.androidx.datastore.preferences)
    implementation(libs.androidx.security.crypto)
    implementation(libs.androidx.biometric)
    // Lifts the fragment 1.2.5 that biometric brings in — see libs.versions.toml.
    implementation(libs.androidx.fragment)
    // Passkey provider (Android 14+). See passkey/LisaVaultCredentialService.kt.
    implementation(libs.androidx.credentials)
    // Reads the invite code Google Play passes to the app on first open (see vault/InviteCode.kt).
    implementation("com.android.installreferrer:installreferrer:2.2")

    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)

    // Argon2id. Pure Java on purpose — see gradle/libs.versions.toml.
    implementation(libs.bouncycastle)

    // QR scanning for authenticator codes (decoded on-device by ZXing — see libs.versions.toml).
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)
    implementation(libs.mlkit.text.recognition)

    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.3")

    debugImplementation(libs.androidx.ui.tooling)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.serialization.json)
    testImplementation(libs.bouncycastle)
    testImplementation(libs.zxing.core)
}

/**
 * Refuses to produce a Play upload artefact signed with the debug key.
 *
 * The debug-key fallback above exists so the minified build stays testable. Without this
 * guard it would be entirely possible to build a bundle, upload it, and only discover the
 * problem when Play rejects it — or worse, to publish an app signed with a key that is on
 * every developer machine on earth.
 */
tasks.register("verifyReleaseSigning") {
    doLast {
        val propsFile = rootProject.file("app/keystore.properties")
        val hasEnv = System.getenv("BITSAVER_STORE_FILE") != null
        if (!propsFile.exists() && !hasEnv) {
            throw GradleException(
                "\n  Release signing is falling back to the DEBUG key.\n" +
                    "  Create app/keystore.properties (or set BITSAVER_STORE_FILE and friends)\n" +
                    "  before building a Play upload. See signingConfigs.release.\n",
            )
        }
    }
}

// bundleRelease is what produces the .aab uploaded to Play.
tasks.matching { it.name == "bundleRelease" }.configureEach {
    dependsOn("verifyReleaseSigning")
}

/**
 * A release build REFUSES to run when this versionName has no release notes in
 * bitsaver-webfrontend/src/config/releases.json — the same file that drives
 * lisavault.com/releases and the in-app "What's new". Bump versionName without notes and the
 * build goes red; the fix is `node scripts/release.ts ship android` in bitsaver-webfrontend,
 * which also bumps versionName/versionCode here. Debug builds are not checked.
 *
 * The full rule set (Play-policy words, dates, order) runs in the web tests and the release
 * script; Gradle cannot run that TypeScript, so this checks the one thing a Play upload
 * needs: an entry exists for exactly this version, and it is not still marked unreleased.
 */
tasks.register("verifyReleaseNotes") {
    val notesFile = rootProject.file("../bitsaver-webfrontend/src/config/releases.json")
    val version = android.defaultConfig.versionName
    doLast {
        if (!notesFile.exists()) {
            throw GradleException("\n  Release notes not found at ${notesFile.path}.\n")
        }
        @Suppress("UNCHECKED_CAST")
        val doc = groovy.json.JsonSlurper().parse(notesFile) as Map<String, Any?>
        @Suppress("UNCHECKED_CAST")
        val releases = doc["releases"] as List<Map<String, Any?>>
        val entry = releases.firstOrNull { it["platform"] == "android" && it["version"] == version }
        if (entry == null || entry["status"] == "unreleased") {
            throw GradleException(
                "\n  Android $version has no released notes in releases.json.\n" +
                    "  Run `node scripts/release.ts ship android --apply` in bitsaver-webfrontend first.\n",
            )
        }
    }
}

tasks.matching { it.name == "assembleRelease" || it.name == "bundleRelease" }.configureEach {
    dependsOn("verifyReleaseNotes")
}
