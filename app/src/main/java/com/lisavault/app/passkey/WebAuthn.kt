package com.lisavault.app.passkey

import com.lisavault.app.vault.Fido2Credential
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.URI
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/**
 * The passkey authenticator: everything WebAuthn asks of us, as pure functions.
 *
 * No Android class is used here, so the whole of it runs in the JVM tests — which matters,
 * because a wrong byte in this file does not fail loudly. The website simply refuses the
 * passkey, on a real phone, in front of the user.
 *
 * What it does:
 *  - **register**: makes an ES256 (P-256) key pair, and the attestation object the website
 *    stores ("none" attestation: we assert nothing about the device).
 *  - **assert**: signs `authenticatorData || SHA-256(clientDataJSON)` with the stored key.
 *
 * 🔴 Fixed for ever once a passkey exists in anybody's vault: [AAGUID] and the stored key
 * format (PKCS#8, base64url). Changing either does not break old passkeys, but websites
 * show the AAGUID's name beside the passkey, so it must stay one value.
 */
object WebAuthn {

    /** LisaVault's authenticator id. Random, generated once (2026-12-07). Never change it. */
    const val AAGUID = "ddb6f8cb-87c9-40c5-b38a-8a97a081c8a3"

    private const val FLAG_USER_PRESENT = 0x01
    private const val FLAG_USER_VERIFIED = 0x04
    /** Backup eligible + backed up: the passkey is synced, and we say so. */
    private const val FLAG_BACKUP_ELIGIBLE = 0x08
    private const val FLAG_BACKED_UP = 0x10
    private const val FLAG_ATTESTED_DATA = 0x40

    private const val ES256 = -7

    private val json = Json { ignoreUnknownKeys = true }
    private val random = SecureRandom()

    // ── base64url ────────────────────────────────────────────────

    fun b64url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Accepts base64url with or without padding, and plain base64 (some sites send it). */
    fun fromB64url(text: String): ByteArray =
        Base64.getUrlDecoder().decode(text.trim().replace('+', '-').replace('/', '_').trimEnd('='))

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    // ── requests ─────────────────────────────────────────────────

    class RequestException(message: String) : Exception(message)

    data class CreateRequest(
        val rpId: String?,
        val rpName: String,
        val userId: String,
        val userName: String,
        val userDisplayName: String,
        val challenge: String,
        val supportsEs256: Boolean,
        val excludeIds: List<String>,
    )

    data class GetRequest(
        val rpId: String?,
        val challenge: String,
        val allowIds: List<String>,
    )

    private fun JsonObject.text(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull

    private fun credentialIds(list: JsonArray?): List<String> =
        list.orEmpty().mapNotNull { (it as? JsonObject)?.text("id") }.map { b64url(fromB64url(it)) }

    fun parseCreate(requestJson: String): CreateRequest {
        val root = runCatching { json.parseToJsonElement(requestJson).jsonObject }
            .getOrElse { throw RequestException("The website's passkey request could not be read.") }
        val rp = root["rp"] as? JsonObject ?: throw RequestException("The request names no website.")
        val user = root["user"] as? JsonObject ?: throw RequestException("The request names no account.")
        val userId = user.text("id")?.takeIf { it.isNotBlank() } ?: throw RequestException("The request names no account.")
        val challenge = root.text("challenge")?.takeIf { it.isNotBlank() }
            ?: throw RequestException("The request has no challenge.")
        val algorithms = (root["pubKeyCredParams"] as? JsonArray).orEmpty().mapNotNull {
            runCatching { it.jsonObject["alg"]!!.jsonPrimitive.int }.getOrNull()
        }
        return CreateRequest(
            rpId = rp.text("id")?.lowercase()?.takeIf { it.isNotBlank() },
            rpName = rp.text("name").orEmpty(),
            userId = b64url(fromB64url(userId)),
            userName = user.text("name").orEmpty(),
            userDisplayName = user.text("displayName").orEmpty(),
            challenge = b64url(fromB64url(challenge)),
            // No list at all means "anything"; ES256 is the one algorithm every site accepts.
            supportsEs256 = algorithms.isEmpty() || ES256 in algorithms,
            excludeIds = credentialIds(root["excludeCredentials"] as? JsonArray),
        )
    }

    fun parseGet(requestJson: String): GetRequest {
        val root = runCatching { json.parseToJsonElement(requestJson).jsonObject }
            .getOrElse { throw RequestException("The website's passkey request could not be read.") }
        val challenge = root.text("challenge")?.takeIf { it.isNotBlank() }
            ?: throw RequestException("The request has no challenge.")
        return GetRequest(
            rpId = root.text("rpId")?.lowercase()?.takeIf { it.isNotBlank() },
            challenge = b64url(fromB64url(challenge)),
            allowIds = credentialIds(root["allowCredentials"] as? JsonArray),
        )
    }

    // ── who is asking ────────────────────────────────────────────

    /** The origin Android defines for a native app: a hash of its signing certificate. */
    fun appOrigin(certificateSha256: ByteArray): String = "android:apk-key-hash:${b64url(certificateSha256)}"

    /** The host of a web origin ("https://accounts.example.com" → "accounts.example.com"), or null. */
    fun webOriginHost(origin: String): String? = runCatching {
        val uri = URI(origin.trim())
        if (!uri.scheme.equals("https", ignoreCase = true)) return null
        uri.host?.lowercase()?.trimEnd('.')?.takeIf { it.isNotEmpty() }
    }.getOrNull()

    /**
     * Whether a page at [origin] may use passkeys for [rpId].
     *
     * The rule is WebAuthn's: the rpId is the page's own host or a parent of it, across a
     * dot. "evil-example.com" is not "example.com", and a bare suffix ("com") is nobody's.
     * HTTPS only.
     */
    fun originAllowsRpId(origin: String, rpId: String): Boolean {
        val host = webOriginHost(origin) ?: return false
        val id = rpId.lowercase().trimEnd('.')
        if (id.isEmpty() || !id.contains('.')) return false
        return host == id || host.endsWith(".$id")
    }

    /** Stored passkeys a get request may use: same rpId, and in the allow list when the site sent one. */
    fun matching(credentials: List<Fido2Credential>, rpId: String, allowIds: List<String>): List<Fido2Credential> =
        credentials.filter { it.rpId.equals(rpId, ignoreCase = true) && (allowIds.isEmpty() || it.credentialId in allowIds) }

    // ── client data ──────────────────────────────────────────────

    /**
     * The clientDataJSON for a native app. A browser builds its own and hands us only the
     * hash; then this text is returned for shape and the browser substitutes its own.
     */
    fun clientDataJson(type: String, challenge: String, origin: String, packageName: String?): String =
        buildJsonObject {
            put("type", type)
            put("challenge", challenge)
            put("origin", origin)
            put("crossOrigin", false)
            if (packageName != null) put("androidPackageName", packageName)
        }.toString()

    // ── register ─────────────────────────────────────────────────

    data class Registration(val credential: Fido2Credential, val responseJson: String)

    /**
     * Make a new passkey.
     *
     * @param clientDataHash the browser's hash; null for a native app (then we build the client data).
     * @param userVerified true only when the person really proved who they are just now.
     */
    fun register(
        request: CreateRequest,
        rpId: String,
        origin: String,
        packageName: String?,
        clientDataHash: ByteArray?,
        userVerified: Boolean,
        now: String,
    ): Registration {
        if (!request.supportsEs256) throw RequestException("This website does not accept the kind of passkey LisaVault makes.")

        val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1"), random) }
        val pair = generator.generateKeyPair()
        val publicKey = pair.public as ECPublicKey
        val credentialId = ByteArray(32).also(random::nextBytes)

        val coseKey = Cbor.map(
            1L to 2L, // kty: EC2
            3L to ES256.toLong(),
            -1L to 1L, // crv: P-256
            -2L to coordinate(publicKey.w.affineX),
            -3L to coordinate(publicKey.w.affineY),
        )

        val authData = ByteArrayOutputStream().apply {
            write(sha256(rpId.toByteArray(Charsets.UTF_8)))
            write(flags(userVerified) or FLAG_ATTESTED_DATA)
            write(byteArrayOf(0, 0, 0, 0)) // signature counter, always 0
            write(aaguidBytes())
            write(byteArrayOf((credentialId.size shr 8).toByte(), credentialId.size.toByte()))
            write(credentialId)
            write(coseKey)
        }.toByteArray()

        val attestationObject = Cbor.map("fmt" to "none", "attStmt" to Cbor.Raw(Cbor.map()), "authData" to authData)
        val clientData = clientDataJson("webauthn.create", request.challenge, origin, packageName)
        // Nothing is signed at registration with "none" attestation; the hash is unused here.
        @Suppress("UNUSED_VARIABLE") val unused = clientDataHash

        val id = b64url(credentialId)
        val response = buildJsonObject {
            put("id", id)
            put("rawId", id)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            put("response", buildJsonObject {
                put("clientDataJSON", b64url(clientData.toByteArray(Charsets.UTF_8)))
                put("attestationObject", b64url(attestationObject))
                put("authenticatorData", b64url(authData))
                put("publicKey", b64url(publicKey.encoded))
                put("publicKeyAlgorithm", ES256)
                put("transports", buildJsonArray { add(JsonPrimitive("internal")); add(JsonPrimitive("hybrid")) })
            })
            put("clientExtensionResults", buildJsonObject { put("credProps", buildJsonObject { put("rk", true) }) })
        }

        val credential = Fido2Credential(
            credentialId = id,
            keyValue = b64url(pair.private.encoded),
            rpId = rpId,
            rpName = request.rpName,
            userHandle = request.userId,
            userName = request.userName,
            userDisplayName = request.userDisplayName,
            creationDate = now,
        )
        return Registration(credential, response.toString())
    }

    // ── assert (sign in) ─────────────────────────────────────────

    fun assert(
        credential: Fido2Credential,
        challenge: String,
        origin: String,
        packageName: String?,
        clientDataHash: ByteArray?,
        userVerified: Boolean,
    ): String {
        val authData = ByteArrayOutputStream().apply {
            write(sha256(credential.rpId.toByteArray(Charsets.UTF_8)))
            write(flags(userVerified))
            write(byteArrayOf(0, 0, 0, 0))
        }.toByteArray()

        val clientData = clientDataJson("webauthn.get", challenge, origin, packageName)
        val hash = clientDataHash ?: sha256(clientData.toByteArray(Charsets.UTF_8))

        val privateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(fromB64url(credential.keyValue)))
        // ES256 in WebAuthn is the ASN.1 DER form, which is what the JDK and Android emit.
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey, random)
            update(authData)
            update(hash)
            sign()
        }

        return buildJsonObject {
            put("id", credential.credentialId)
            put("rawId", credential.credentialId)
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            put("response", buildJsonObject {
                put("clientDataJSON", b64url(clientData.toByteArray(Charsets.UTF_8)))
                put("authenticatorData", b64url(authData))
                put("signature", b64url(signature))
                put("userHandle", credential.userHandle)
            })
            put("clientExtensionResults", buildJsonObject { })
        }.toString()
    }

    // ── pieces ───────────────────────────────────────────────────

    private fun flags(userVerified: Boolean): Int =
        FLAG_USER_PRESENT or FLAG_BACKUP_ELIGIBLE or FLAG_BACKED_UP or (if (userVerified) FLAG_USER_VERIFIED else 0)

    fun aaguidBytes(): ByteArray = AAGUID.replace("-", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    /** A curve coordinate as exactly 32 unsigned big-endian bytes. */
    private fun coordinate(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size) // a leading sign byte
            else -> ByteArray(32 - raw.size) + raw
        }
    }
}

/**
 * The small part of CBOR that WebAuthn needs: integers, byte strings, text and maps.
 * Hand-written so the app carries no CBOR library for four data types.
 */
object Cbor {
    /** Already-encoded CBOR, to nest one map inside another. */
    class Raw(val bytes: ByteArray)

    fun map(vararg entries: Pair<Any, Any>): ByteArray = ByteArrayOutputStream().apply {
        write(head(5, entries.size.toLong()))
        entries.forEach { (key, value) -> write(encode(key)); write(encode(value)) }
    }.toByteArray()

    fun encode(value: Any): ByteArray = when (value) {
        is Raw -> value.bytes
        is Long -> if (value >= 0) head(0, value) else head(1, -1 - value)
        is Int -> encode(value.toLong())
        is ByteArray -> head(2, value.size.toLong()) + value
        is String -> value.toByteArray(Charsets.UTF_8).let { head(3, it.size.toLong()) + it }
        else -> throw IllegalArgumentException("CBOR: unsupported ${value::class.simpleName}")
    }

    private fun head(major: Int, n: Long): ByteArray {
        val m = major shl 5
        return when {
            n < 24 -> byteArrayOf((m or n.toInt()).toByte())
            n < 0x100 -> byteArrayOf((m or 24).toByte(), n.toByte())
            n < 0x10000 -> byteArrayOf((m or 25).toByte(), (n shr 8).toByte(), n.toByte())
            else -> byteArrayOf((m or 26).toByte(), (n shr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
        }
    }
}
