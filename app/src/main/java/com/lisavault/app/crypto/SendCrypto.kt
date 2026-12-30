package com.lisavault.app.crypto

import java.text.Normalizer

/**
 * Send — encrypted text shared by link. A line-by-line mirror of the web's
 * `lib/crypto/send.ts`; `SendParityTest` decrypts real web-made Sends from
 * crypto-vectors.json, so the two cannot drift.
 *
 *   link     = <web>/send/<accessId>#<linkSecret>      (fragment never sent to any server)
 *   pw       = PBKDF2-SHA256(NFKC(password) as UTF-8, salt = linkSecret, 200k)
 *   key      = HKDF(linkSecret ‖ pw, "lisavault-send-key-v1")   — or HKDF(linkSecret, …) with no password
 *   authHash = HKDF(pw, "lisavault-send-auth-v1")               — what the server bcrypts
 *
 * ⚠️ The two labels are PROTOCOL CONSTANTS: change one and every Send in someone's inbox
 * stops opening — on both platforms.
 */
object SendCrypto {
    private const val KEY_LABEL = "lisavault-send-key-v1"
    private const val AUTH_LABEL = "lisavault-send-auth-v1"
    private const val PASSWORD_ITERATIONS = 200_000
    const val SECRET_BYTES = 32

    fun toBase64Url(bytes: ByteArray): String =
        Encoding.toBase64(bytes).replace('+', '-').replace('/', '_').trimEnd('=')

    fun fromBase64Url(value: String): ByteArray {
        val b64 = value.replace('-', '+').replace('_', '/')
        return Encoding.fromBase64(b64 + "=".repeat((4 - b64.length % 4) % 4))
    }

    /** The fragment of a Send link, validated (43 base64url chars → 32 bytes), or null. */
    fun parseSecret(fragment: String): ByteArray? {
        val v = fragment.removePrefix("#").trim()
        if (!Regex("^[A-Za-z0-9_-]{43}$").matches(v)) return null
        return runCatching { fromBase64Url(v) }.getOrNull()?.takeIf { it.size == SECRET_BYTES }
    }

    private fun passwordMaterial(password: String, secret: ByteArray): ByteArray =
        Kdf.pbkdf2Raw(Encoding.utf8(Normalizer.normalize(password, Normalizer.Form.NFKC)), secret, PASSWORD_ITERATIONS, 32)

    data class Keys(val key: ByteArray, val passwordHash: String?)

    fun deriveKeys(secret: ByteArray, password: String?): Keys {
        val pw = password?.takeIf { it.isNotEmpty() }?.let { passwordMaterial(it, secret) }
        val ikm = if (pw != null) secret + pw else secret
        val key = Kdf.hkdf(ikm, KEY_LABEL, 32)
        val hash = pw?.let { Encoding.toBase64(Kdf.hkdf(it, AUTH_LABEL, 32)).also { _ -> Encoding.wipe(pw) } }
        if (pw != null) Encoding.wipe(ikm)
        return Keys(key, hash)
    }

    data class Prepared(
        val data: String,
        /** The link secret wrapped under the vault key, so the sender can copy the link again. */
        val key: String,
        val name: String?,
        val passwordHash: String?,
        /** The #fragment. Never sent anywhere except inside the link the user shares. */
        val secret: String,
    )

    fun prepare(text: String, password: String?, label: String?, vaultKey: ByteArray): Prepared {
        val secretBytes = Encoding.randomBytes(SECRET_BYTES)
        val secret = toBase64Url(secretBytes)
        val keys = deriveKeys(secretBytes, password)
        val prepared = Prepared(
            data = EncString.encryptText(text, keys.key),
            key = EncString.encryptText(secret, vaultKey),
            name = label?.trim()?.takeIf { it.isNotEmpty() }?.let { EncString.encryptText(it, vaultKey) },
            passwordHash = keys.passwordHash,
            secret = secret,
        )
        Encoding.wipe(keys.key)
        Encoding.wipe(secretBytes)
        return prepared
    }

    /** Decrypt a Send. Throws if the link or password is wrong. */
    fun open(data: String, secret: ByteArray, password: String?): String {
        val keys = deriveKeys(secret, password)
        return try { EncString.decryptText(data, keys.key) } finally { Encoding.wipe(keys.key) }
    }

    fun link(webBase: String, accessId: String, secret: String): String =
        "${webBase.trimEnd('/')}/send/$accessId#$secret"
}
