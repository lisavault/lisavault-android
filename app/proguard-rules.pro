# ── Bouncy Castle ───────────────────────────────────────────────
# Supplies Argon2id. R8 must not strip its providers, or key derivation fails at
# runtime in release builds ONLY — the worst kind of bug, since debug looks fine.
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**

# ── Tink / androidx.security-crypto ─────────────────────────────
# EncryptedSharedPreferences pulls in Tink, which references ErrorProne annotations
# that are compile-time only and absent at runtime. Without these, R8 fails the whole
# release build ("Missing class com.google.errorprone.annotations.*").
-dontwarn com.google.errorprone.annotations.**
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.crypto.tink.**

# ── kotlinx.serialization ───────────────────────────────────────
# Generated serializers are looked up reflectively; losing them turns every API
# response into a runtime failure.
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.**
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclasseswithmembers class kotlinx.serialization.json.** { kotlinx.serialization.KSerializer serializer(...); }
-keep,includedescriptorclasses class com.lisavault.app.**$$serializer { *; }
-keepclassmembers class com.lisavault.app.** { *** Companion; }
-keepclasseswithmembers class com.lisavault.app.** { kotlinx.serialization.KSerializer serializer(...); }

# ── OkHttp ──────────────────────────────────────────────────────
-dontwarn okhttp3.**
-dontwarn okio.**

# Keep our own crypto classes intact — nothing here should be renamed or inlined in a
# way that could change behaviour between debug and release.
-keep class com.lisavault.app.crypto.** { *; }
