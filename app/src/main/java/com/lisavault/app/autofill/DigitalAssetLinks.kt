package com.lisavault.app.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Digital Asset Links — proving a native app really belongs to a domain.
 *
 * ── the attack this closes ──────────────────────────────────────
 * Autofill hands us a package name and nothing else. Package names are not vetted at
 * install time from our perspective, so an app calling itself `com.hdfcbank.fake` could
 * ask the system to fill a credential and we would have no way to tell it apart from the
 * real bank's app. Matching on package name alone is therefore a credential-harvesting
 * hole — the one this file exists to close, and the one Bitwarden and 1Password both
 * solve the same way.
 *
 * ── how verification works ──────────────────────────────────────
 * 1. Take the SHA-256 fingerprint of the calling app's **signing certificate**. This
 *    cannot be forged: it is checked by the OS at install time, and changing it means
 *    the app can no longer update the real one.
 * 2. Fetch `https://<domain>/.well-known/assetlinks.json`, which the domain owner
 *    publishes.
 * 3. Only offer the credential if that file names **this exact package with this exact
 *    fingerprint**.
 *
 * ── failing closed ──────────────────────────────────────────────
 * Autofill runs on a tight budget and cannot wait on the network, so verification is
 * cached and never blocks a fill request. When the answer is not already known we
 * **refuse to fill** and warm the cache in the background, so it works the next time.
 * Refusing is the only safe default: a delayed suggestion is a minor annoyance, whereas
 * filling a password into an impostor is unrecoverable.
 */
class DigitalAssetLinks(private val context: Context) {

    /** domain|package → verified. Absent means "not yet known", which is not a pass. */
    private val cache = ConcurrentHashMap<String, Boolean>()

    private val json = Json { ignoreUnknownKeys = true }

    /** The standard relation for password managers. */
    private companion object {
        const val RELATION_LOGIN_CREDS = "delegate_permission/common.get_login_creds"
        const val RELATION_ALL_URLS = "delegate_permission/common.handle_all_urls"
        const val TIMEOUT_MS = 4000
        const val MAX_BODY = 256 * 1024
    }

    private fun key(domain: String, packageName: String) = "$domain|$packageName"

    /**
     * Whether [packageName] is a verified handler for [domain], **using only the cache**.
     * Never performs I/O, so it is safe on the autofill path.
     */
    fun isVerifiedCached(domain: String, packageName: String): Boolean =
        cache[key(domain, packageName)] == true

    fun isKnown(domain: String, packageName: String): Boolean =
        cache.containsKey(key(domain, packageName))

    /**
     * Fetch and verify. Blocking — call from a background context only.
     * Result is cached either way, so a failed lookup is not retried on every keystroke.
     */
    fun verify(domain: String, packageName: String): Boolean {
        val cacheKey = key(domain, packageName)
        cache[cacheKey]?.let { return it }

        val fingerprints = signingFingerprints(packageName)
        if (fingerprints.isEmpty()) {
            cache[cacheKey] = false
            return false
        }

        val verified = runCatching { fetchAndMatch(domain, packageName, fingerprints) }
            .getOrDefault(false)

        cache[cacheKey] = verified
        return verified
    }

    /**
     * SHA-256 of the calling app's signing certificate(s).
     *
     * Includes the full signing history when a key has been rotated, otherwise a
     * legitimately re-signed app would silently stop matching.
     */
    fun signingFingerprints(packageName: String): List<String> = runCatching {
        val pm = context.packageManager

        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            val signing = info.signingInfo ?: return emptyList()
            if (signing.hasMultipleSigners()) {
                signing.apkContentsSigners.toList()
            } else {
                signing.signingCertificateHistory.toList()
            }
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures?.toList().orEmpty()
        }

        signatures.mapNotNull { signature ->
            runCatching {
                MessageDigest.getInstance("SHA-256")
                    .digest(signature.toByteArray())
                    .joinToString(":") { "%02X".format(it) }
            }.getOrNull()
        }
    }.getOrDefault(emptyList())

    private fun fetchAndMatch(
        domain: String,
        packageName: String,
        fingerprints: List<String>,
    ): Boolean {
        // HTTPS only. An assetlinks.json fetched over plain HTTP proves nothing, since
        // anyone on the path could have written it.
        val url = URL("https://${AutofillParser.normalizeDomain(domain)}/.well-known/assetlinks.json")

        val connection = (url.openConnection() as HttpURLConnection).apply {
            connectTimeout = TIMEOUT_MS
            readTimeout = TIMEOUT_MS
            instanceFollowRedirects = false // a redirect could point off-domain
            requestMethod = "GET"
            setRequestProperty("User-Agent", "lisavault")
        }

        return connection.use { body ->
            val statements = json.parseToJsonElement(body).jsonArray

            statements.any { element ->
                val statement = element.jsonObject

                val relations = statement["relation"]?.jsonArray
                    ?.map { it.jsonPrimitive.content }
                    .orEmpty()
                if (relations.none { it == RELATION_LOGIN_CREDS || it == RELATION_ALL_URLS }) {
                    return@any false
                }

                val target = statement["target"]?.jsonObject ?: return@any false
                if (target["namespace"]?.jsonPrimitive?.content != "android_app") return@any false
                if (target["package_name"]?.jsonPrimitive?.content != packageName) return@any false

                val declared = target["sha256_cert_fingerprints"]?.jsonArray
                    ?.map { it.jsonPrimitive.content.uppercase().replace(" ", "") }
                    .orEmpty()

                declared.any { it in fingerprints }
            }
        }
    }

    private inline fun <T> HttpURLConnection.use(block: (String) -> T): T = try {
        if (responseCode != 200) throw IllegalStateException("assetlinks HTTP $responseCode")
        val text = inputStream.bufferedReader().use { reader ->
            val buffer = CharArray(MAX_BODY)
            val read = reader.read(buffer)
            if (read <= 0) "" else String(buffer, 0, read)
        }
        block(text)
    } finally {
        disconnect()
    }
}
