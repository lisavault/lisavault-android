package com.lisavault.app.security

import com.lisavault.app.crypto.Encoding
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/**
 * Bring authenticator codes in from a QR code.
 *
 * Two kinds of QR exist:
 *   otpauth://totp/Issuer:account?secret=…      what a website shows when you turn on
 *                                               two-step login — one code
 *   otpauth-migration://offline?data=…          Google Authenticator's "Transfer accounts"
 *                                               export — many codes, as a protobuf
 *
 * Everything here is pure text → data; the camera is someone else's job (`QrScannerDialog`).
 *
 * 🔴 The Kotlin mirror of the web's `lib/vault/otp-import.ts`. `OtpImportTest` pins the same
 * inputs and the same expected output as the web's test, including the exact string stored
 * on the item — a code imported on one platform must generate the same digits on the other.
 * iOS must match both.
 *
 * Deliberately lenient about the label: real QR codes carry raw spaces, `+`, and `%` that
 * is not an escape. `java.net.URI` turns those into "not a valid code".
 */
data class OtpEntry(
    val issuer: String,
    val account: String,
    /** Base32, upper case, no padding or spaces. */
    val secret: String,
    val digits: Int = 6,
    val period: Int = 30,
    /** "SHA-1" | "SHA-256" | "SHA-512" */
    val algorithm: String = "SHA-1",
)

data class OtpBatch(val index: Int, val size: Int)

data class OtpImportResult(
    val entries: List<OtpEntry>,
    /** Counter-based (HOTP) or unreadable entries — we only do time-based codes. */
    val skipped: Int,
    /** Google splits a big export over several QR codes: "2 of 3". Null otherwise. */
    val batch: OtpBatch?,
)

sealed interface OtpTarget {
    /** Goes onto a login you already have (same name, no code yet). */
    data class Existing(val cipherId: String, val name: String) : OtpTarget
    data object New : OtpTarget
    /** This exact key is already in the vault. Offered unticked. */
    data class Duplicate(val name: String) : OtpTarget
}

data class OtpPlanRow(val entry: OtpEntry, val target: OtpTarget)

object OtpImport {

    /** What `parseOtpauth` found: a time-based code, a counter code, or not a code at all. */
    sealed interface Single {
        data class Totp(val entry: OtpEntry) : Single
        data object Hotp : Single
    }

    private val OTPAUTH = Regex("^otpauth://([a-z]+)/([^?#]*)(?:\\?([^#]*))?", RegexOption.IGNORE_CASE)
    private val MIGRATION = Regex("^otpauth-migration://offline/?\\?(.*)$", RegexOption.IGNORE_CASE)
    private val SECRET = Regex("^[A-Z2-7]{8,}$")
    private const val B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /** `decodeURIComponent`, except a malformed escape leaves the text as it is. */
    internal fun safeDecode(value: String): String {
        if (!value.contains('%')) return value
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < value.length) {
            val c = value[i]
            if (c == '%') {
                val hex = value.substring(i + 1, minOf(i + 3, value.length))
                val byte = if (hex.length == 2) hex.toIntOrNull(16) else null
                if (byte == null || !hex.all { it.isLetterOrDigit() }) return value
                out.write(byte)
                i += 3
            } else {
                out.write(c.toString().toByteArray(Charsets.UTF_8))
                i++
            }
        }
        return runCatching {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(out.toByteArray()))
                .toString()
        }.getOrDefault(value)
    }

    /** `encodeURIComponent`: everything but `A-Z a-z 0-9 - _ . ! ~ * ' ( )` is escaped. */
    internal fun encode(value: String): String = buildString {
        for (b in value.toByteArray(Charsets.UTF_8)) {
            val c = (b.toInt() and 0xff).toChar()
            if (c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c in "-_.!~*'()") append(c)
            else append('%').append("%02X".format(b.toInt() and 0xff))
        }
    }

    private fun cleanSecret(value: String): String? {
        val secret = value.replace(Regex("[\\s-]"), "").trimEnd('=').uppercase()
        return secret.takeIf { SECRET.matches(it) }
    }

    /**
     * A setup key typed by hand ("Enter a setup key"): the key a website shows under its
     * QR code. Spaces, dashes and lower case are accepted. Null when it is not a key.
     */
    fun fromSetupKey(name: String, account: String, key: String): OtpEntry? {
        val secret = cleanSecret(key)?.takeIf { it.length >= 16 } ?: return null
        return OtpEntry(issuer = name.trim(), account = account.trim(), secret = secret)
    }

    /**
     * A passkey sign-in QR (the one a laptop shows for "use a phone"). It is not a code we
     * can store: Android itself runs that link, then offers the passkeys LisaVault holds.
     */
    fun isPasskeyQr(text: String): Boolean = text.trim().startsWith("FIDO:/", ignoreCase = true)

    /** "Issuer:account" → both halves. A label with no colon is all account. */
    private fun splitLabel(label: String): Pair<String, String> {
        val at = label.indexOf(':')
        return if (at < 0) "" to label.trim() else label.take(at).trim() to label.drop(at + 1).trim()
    }

    /** One `otpauth://` link. Null when it is not a code at all. */
    fun parseOtpauth(text: String): Single? {
        val match = OTPAUTH.find(text.trim()) ?: return null
        when (match.groupValues[1].lowercase()) {
            "hotp" -> return Single.Hotp
            "totp" -> Unit
            else -> return null
        }

        val params = HashMap<String, String>()
        for (pair in match.groupValues[3].split("&")) {
            val eq = pair.indexOf('=')
            if (eq <= 0) continue
            params[pair.take(eq).lowercase()] = safeDecode(pair.drop(eq + 1).replace('+', ' '))
        }

        val secret = cleanSecret(params["secret"].orEmpty()) ?: return null
        val (labelIssuer, account) = splitLabel(safeDecode(match.groupValues[2]))
        val digits = params["digits"]?.trim()?.toIntOrNull()
        val period = params["period"]?.trim()?.toIntOrNull()

        return Single.Totp(
            OtpEntry(
                issuer = params["issuer"].orEmpty().trim().ifEmpty { labelIssuer },
                account = account,
                secret = secret,
                digits = digits?.takeIf { it in 6..8 } ?: 6,
                period = period?.takeIf { it in 1..300 } ?: 30,
                algorithm = when (params["algorithm"].orEmpty().uppercase()) {
                    "SHA256", "SHA-256" -> "SHA-256"
                    "SHA512", "SHA-512" -> "SHA-512"
                    else -> "SHA-1"
                },
            ),
        )
    }

    // ── Google Authenticator export (protobuf, read by hand) ────────────────────

    fun bytesToBase32(bytes: ByteArray): String = buildString {
        var bits = 0
        var value = 0
        for (b in bytes) {
            value = ((value shl 8) or (b.toInt() and 0xff)) and 0xffff
            bits += 8
            while (bits >= 5) {
                append(B32[(value ushr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) append(B32[(value shl (5 - bits)) and 31])
    }

    private class ProtoField(val no: Int, val wire: Int, val int: Long, val bytes: ByteArray)

    private fun readProto(buf: ByteArray): List<ProtoField> {
        val out = ArrayList<ProtoField>()
        var pos = 0
        fun varint(): Long {
            var result = 0L
            var shift = 0
            while (true) {
                if (pos >= buf.size) throw IllegalArgumentException("truncated")
                val byte = buf[pos++].toInt() and 0xff
                if (shift < 49) result += (byte and 0x7f).toLong() shl shift
                shift += 7
                if (byte and 0x80 == 0) return result
            }
        }
        while (pos < buf.size) {
            val tag = varint()
            val no = (tag / 8).toInt()
            val wire = (tag and 7).toInt()
            var int = 0L
            var bytes = ByteArray(0)
            when (wire) {
                0 -> int = varint()
                1 -> pos += 8
                5 -> pos += 4
                2 -> {
                    val length = varint().toInt()
                    if (length < 0 || pos + length > buf.size) throw IllegalArgumentException("truncated")
                    bytes = buf.copyOfRange(pos, pos + length)
                    pos += length
                }
                else -> throw IllegalArgumentException("unsupported")
            }
            out.add(ProtoField(no, wire, int, bytes))
        }
        return out
    }

    private fun parseMigration(text: String): OtpImportResult? {
        val match = MIGRATION.find(text.trim()) ?: return null
        val raw = match.groupValues[1].split("&")
            .firstOrNull { it.lowercase().startsWith("data=") }?.drop(5)
            ?.takeIf { it.isNotEmpty() } ?: return null

        return runCatching {
            // A `+` in base64 arrives either escaped (%2B) or as itself; never as a space we want.
            val b64 = safeDecode(raw).replace(' ', '+').replace('-', '+').replace('_', '/')
            require(Regex("^[A-Za-z0-9+/]*={0,2}$").matches(b64))
            val bytes = Encoding.fromBase64(b64)

            val entries = ArrayList<OtpEntry>()
            var skipped = 0
            var batchSize = 0
            var batchIndex = 0
            for (field in readProto(bytes)) {
                if (field.no == 3 && field.wire == 0) batchSize = field.int.toInt()
                if (field.no == 4 && field.wire == 0) batchIndex = field.int.toInt()
                if (field.no != 1 || field.wire != 2) continue

                var secret = ""
                var name = ""
                var issuer = ""
                var algorithm = 0
                var digits = 0
                var type = 0
                for (f in readProto(field.bytes)) {
                    if (f.no == 1 && f.wire == 2) secret = bytesToBase32(f.bytes)
                    if (f.no == 2 && f.wire == 2) name = String(f.bytes, Charsets.UTF_8)
                    if (f.no == 3 && f.wire == 2) issuer = String(f.bytes, Charsets.UTF_8)
                    if (f.no == 4 && f.wire == 0) algorithm = f.int.toInt()
                    if (f.no == 5 && f.wire == 0) digits = f.int.toInt()
                    if (f.no == 6 && f.wire == 0) type = f.int.toInt()
                }
                // type 1 = HOTP. algorithm 4 = MD5, which nothing here generates.
                if (type == 1 || algorithm == 4 || cleanSecret(secret) == null) {
                    skipped++
                    continue
                }
                val (labelIssuer, account) = splitLabel(name)
                entries.add(
                    OtpEntry(
                        issuer = issuer.trim().ifEmpty { labelIssuer },
                        account = account,
                        secret = secret,
                        digits = if (digits == 2) 8 else 6,
                        period = 30,
                        algorithm = when (algorithm) { 2 -> "SHA-256"; 3 -> "SHA-512"; else -> "SHA-1" },
                    ),
                )
            }
            OtpImportResult(entries, skipped, if (batchSize > 1) OtpBatch(batchIndex + 1, batchSize) else null)
        }.getOrNull()
    }

    /** Whatever a QR code said. Null when it is not an authenticator code at all. */
    fun parse(text: String): OtpImportResult? {
        if (MIGRATION.containsMatchIn(text.trim())) return parseMigration(text)
        return when (val single = parseOtpauth(text)) {
            null -> null
            Single.Hotp -> OtpImportResult(emptyList(), 1, null)
            is Single.Totp -> OtpImportResult(listOf(single.entry), 0, null)
        }
    }

    /**
     * What goes in the item's "Authenticator key" field. The bare secret when the code is
     * the ordinary kind (6 digits, 30 seconds, SHA-1) — otherwise a full link, because
     * digits, period and algorithm would be lost and the codes would simply be wrong.
     */
    fun storageValue(entry: OtpEntry): String {
        if (entry.digits == 6 && entry.period == 30 && entry.algorithm == "SHA-1") return entry.secret
        val label = if (entry.issuer.isNotEmpty()) "${entry.issuer}:${entry.account}" else entry.account
        val query = listOfNotNull(
            "secret=${entry.secret}",
            if (entry.issuer.isNotEmpty()) "issuer=${encode(entry.issuer)}" else null,
            "algorithm=${entry.algorithm.replace("-", "")}",
            "digits=${entry.digits}",
            "period=${entry.period}",
        )
        return "otpauth://totp/${encode(label)}?${query.joinToString("&")}"
    }

    /**
     * The link to show as a QR code so a stored code can be scanned into another app or
     * phone. Always a full `otpauth://` link, with a name on it: a stored bare secret has
     * none, so the item's name and username stand in — otherwise the other app lists a
     * nameless code. Null when the stored value is not a usable code.
     *
     * 🔴 Whoever scans this can make the login's codes for ever. The screen that shows it
     * asks for the master password or a fingerprint first.
     */
    fun exportLink(storedTotp: String, itemName: String, username: String): String? {
        val config = Totp.parse(storedTotp) ?: return null
        val secret = cleanSecret(config.secret) ?: return null
        val issuer = config.issuer.orEmpty().trim().ifEmpty { itemName.trim() }
        val account = config.account.orEmpty().trim().ifEmpty { username.trim() }
        // A colon separates issuer from account in the label, so neither half may hold one.
        val label = listOf(issuer, account).filter { it.isNotEmpty() }.joinToString(":") { it.replace(":", " ") }
        val query = listOfNotNull(
            "secret=$secret",
            if (issuer.isNotEmpty()) "issuer=${encode(issuer)}" else null,
            "algorithm=${config.algorithm.replace("-", "")}",
            "digits=${config.digits}",
            "period=${config.period}",
        )
        return "otpauth://totp/${encode(label.ifEmpty { "LisaVault" })}?${query.joinToString("&")}"
    }

    fun itemName(entry: OtpEntry): String =
        entry.issuer.ifEmpty { entry.account.ifEmpty { "Authenticator code" } }

    private fun storedSecret(totp: String?): String? =
        totp?.takeIf { it.isNotBlank() }?.let { Totp.parse(it) }?.let { cleanSecret(it.secret) }

    /**
     * A code joins an existing login only when exactly one live login has the issuer's name
     * and no code of its own. Two "Google" logins → a new item, never a guess.
     */
    fun plan(entries: List<OtpEntry>, ciphers: List<DecryptedCipher>): List<OtpPlanRow> {
        val logins = ciphers.filter {
            it.deletedAt == null && it.type == CipherType.LOGIN && it.data.login != null && it.decryptError == null
        }
        val taken = HashSet<String>()
        val seen = HashSet<String>()

        return entries.map { entry ->
            val holder = logins.firstOrNull { storedSecret(it.data.login?.totp) == entry.secret }
            if (holder != null) {
                return@map OtpPlanRow(entry, OtpTarget.Duplicate(holder.data.name.ifEmpty { "Untitled" }))
            }
            if (!seen.add(entry.secret)) return@map OtpPlanRow(entry, OtpTarget.Duplicate(itemName(entry)))

            val wanted = entry.issuer.trim().lowercase()
            val matches = if (wanted.isEmpty()) emptyList() else logins.filter {
                it.id !in taken && it.data.login?.totp.isNullOrBlank() && it.data.name.trim().lowercase() == wanted
            }
            if (matches.size == 1) {
                taken.add(matches[0].id)
                OtpPlanRow(entry, OtpTarget.Existing(matches[0].id, matches[0].data.name))
            } else {
                OtpPlanRow(entry, OtpTarget.New)
            }
        }
    }

    /** The body of a new login made from a scanned code. */
    fun newItemData(entry: OtpEntry): CipherData = CipherData(
        name = itemName(entry),
        login = LoginData(username = entry.account, totp = storageValue(entry), uris = listOf(LoginUri())),
    )
}
