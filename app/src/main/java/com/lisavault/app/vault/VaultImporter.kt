package com.lisavault.app.vault

import com.lisavault.app.crypto.EncString
import com.lisavault.app.crypto.Kdf
import com.lisavault.app.crypto.KdfParams
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Reading a vault in from somewhere else.
 *
 * Free on every plan, like export — a manager you cannot move INTO is as bad as one you
 * cannot move out of. Everything here is parsing; nothing touches the network, and the
 * items produced are encrypted by the caller before they go anywhere.
 *
 * Mirrors the web's `lib/vault/importer.ts` format for format. Where the two disagree,
 * the web is the reference, because it is what users have been importing with.
 *
 * 🔴 **Nothing is silently dropped.** A row this cannot understand increments `skipped`
 * and the reason lands in `warnings`. Quietly losing 30 of somebody's 200 passwords
 * during a migration is the worst possible outcome — they will not notice until they
 * need the one that vanished.
 */
object VaultImporter {

    enum class Format {
        LISAVAULT, BITWARDEN, LASTPASS, CHROME, ONEPASSWORD,
        // Ported from the web importer (2026-11-13) — same column-name reader, same quirks.
        APPLE, FIREFOX, ZOHO, DASHLANE, KEEPER, NORDPASS, PROTONPASS, KEEPASS, CSV,
    }

    /** Label + where-to-find-the-export hint, mirroring the web's IMPORT_FORMATS. */
    val SOURCES: List<Triple<Format, String, String>> = listOf(
        Triple(Format.BITWARDEN, "Bitwarden", "Tools → Export vault → .json (unencrypted)"),
        Triple(Format.LASTPASS, "LastPass", "Advanced Options → Export → .csv"),
        Triple(Format.CHROME, "Chrome, Edge, Brave or Opera", "Settings → Autofill → Passwords → Export"),
        Triple(Format.APPLE, "Apple Passwords / iCloud / Safari", "On a Mac: Passwords app → File → Export All Passwords → .csv"),
        Triple(Format.FIREFOX, "Firefox", "Settings → Passwords → ⋯ → Export passwords → .csv"),
        Triple(Format.ONEPASSWORD, "1Password", "File → Export → .csv"),
        Triple(Format.ZOHO, "Zoho Vault", "Tools → Export → CSV"),
        Triple(Format.DASHLANE, "Dashlane", "Settings → Export data → CSV (use credentials.csv)"),
        Triple(Format.KEEPER, "Keeper", "Settings → Export → .csv"),
        Triple(Format.NORDPASS, "NordPass", "Settings → Export items → .csv"),
        Triple(Format.PROTONPASS, "Proton Pass", "Settings → Export → CSV"),
        Triple(Format.KEEPASS, "KeePass / KeePassXC", "Database → Export → CSV file"),
        Triple(Format.CSV, "Another app (any CSV)", "Any CSV with name, url, username/email, password, notes columns"),
        Triple(Format.LISAVAULT, "LisaVault backup", "A LisaVault export (.json)"),
    )

    data class ParsedItem(
        val type: Int,
        val data: CipherData,
        val folderName: String? = null,
    )

    data class Parsed(
        val items: List<ParsedItem> = emptyList(),
        val folders: List<String> = emptyList(),
        val skipped: Int = 0,
        val warnings: List<String> = emptyList(),
    )

    /** Thrown when the file cannot be read at all, as distinct from rows being skipped. */
    class ImportException(message: String) : Exception(message)

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    // ── CSV ─────────────────────────────────────────────────────

    /**
     * RFC 4180, including quoted fields containing commas, newlines and escaped quotes.
     *
     * Hand-rolled rather than split(",") because passwords contain commas constantly, and
     * a naive split shifts every column after one — producing an import that succeeds and
     * is quietly wrong, which is worse than one that fails.
     */
    internal fun parseCsv(contents: String): List<Map<String, String>> {
        val nonEmpty = parseCsvRaw(contents)
        if (nonEmpty.isEmpty()) return emptyList()
        val header = nonEmpty.first().map { it.trim().lowercase() }
        return nonEmpty.drop(1).map { r ->
            header.mapIndexed { idx, key -> key to (r.getOrNull(idx) ?: "") }.toMap()
        }
    }

    /** Rows as raw cells — no header assumed (Keeper exports have none). BOM stripped. */
    internal fun parseCsvRaw(contents: String): List<List<String>> {
        val rows = mutableListOf<List<String>>()
        var row = mutableListOf<String>()
        val cell = StringBuilder()
        var inQuotes = false
        var i = 0
        val text = contents.removePrefix("\uFEFF").replace("\r\n", "\n").replace('\r', '\n')

        while (i < text.length) {
            val c = text[i]
            when {
                inQuotes && c == '"' && i + 1 < text.length && text[i + 1] == '"' -> {
                    cell.append('"'); i++
                }
                c == '"' -> inQuotes = !inQuotes
                c == ',' && !inQuotes -> { row.add(cell.toString()); cell.clear() }
                c == '\n' && !inQuotes -> {
                    row.add(cell.toString()); cell.clear()
                    rows.add(row); row = mutableListOf()
                }
                else -> cell.append(c)
            }
            i++
        }
        if (cell.isNotEmpty() || row.isNotEmpty()) { row.add(cell.toString()); rows.add(row) }

        return rows.filter { r -> r.any { it.isNotBlank() } }
    }

    private fun Map<String, String>.pick(vararg keys: String): String =
        keys.firstNotNullOfOrNull { k -> this[k]?.takeIf { it.isNotBlank() } } ?: ""

    private fun login(
        name: String,
        username: String,
        password: String,
        uri: String,
        totp: String = "",
        notes: String = "",
        folder: String? = null,
    ) = ParsedItem(
        type = CipherType.LOGIN,
        data = CipherData(
            name = name,
            notes = notes,
            fields = emptyList(),
            login = LoginData(
                username = username,
                password = password,
                totp = totp.ifBlank { null },
                uris = if (uri.isBlank()) emptyList() else listOf(LoginUri(uri = uri)),
            ),
        ),
        folderName = folder?.takeIf { it.isNotBlank() },
    )

    // ── formats ─────────────────────────────────────────────────

    private fun parseBitwardenJson(contents: String): Parsed {
        val root = runCatching { json.parseToJsonElement(contents).jsonObject }
            .getOrElse { throw ImportException("That file is not valid JSON.") }

        val warnings = mutableListOf<String>()
        var skipped = 0

        val folderNames = (root["folders"] as? JsonArray).orEmpty().mapNotNull {
            it.jsonObject["name"]?.jsonPrimitive?.contentOrNull
        }
        val folderById = (root["folders"] as? JsonArray).orEmpty().mapNotNull { f ->
            val o = f.jsonObject
            val id = o["id"]?.jsonPrimitive?.contentOrNull
            val name = o["name"]?.jsonPrimitive?.contentOrNull
            if (id != null && name != null) id to name else null
        }.toMap()

        val items = (root["items"] as? JsonArray).orEmpty().mapNotNull { element ->
            val o = element as? JsonObject ?: run { skipped++; return@mapNotNull null }
            val name = o["name"]?.jsonPrimitive?.contentOrNull
            if (name.isNullOrBlank()) { skipped++; return@mapNotNull null }

            val notes = o["notes"]?.jsonPrimitive?.contentOrNull.orEmpty()
            val folder = o["folder"]?.jsonPrimitive?.contentOrNull
                ?: o["folderId"]?.jsonPrimitive?.contentOrNull?.let { folderById[it] }

            val loginObj = o["login"] as? JsonObject
            if (loginObj != null) {
                val uris = (loginObj["uris"] as? JsonArray).orEmpty().mapNotNull {
                    (it as? JsonObject)?.get("uri")?.jsonPrimitive?.contentOrNull
                        ?: (it as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
                }
                ParsedItem(
                    type = CipherType.LOGIN,
                    data = CipherData(
                        name = name,
                        notes = notes,
                        fields = emptyList(),
                        login = LoginData(
                            username = loginObj["username"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                            password = loginObj["password"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                            totp = loginObj["totp"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() },
                            uris = uris.filter { it.isNotBlank() }.map { LoginUri(uri = it) },
                        ),
                    ),
                    folderName = folder,
                )
            } else {
                // A secure note, or a card/identity we cannot map cleanly. Keep the name
                // and notes rather than dropping the row — a partial item the user can
                // fix beats a missing one they never learn about.
                ParsedItem(
                    type = CipherType.NOTE,
                    data = CipherData(name = name, notes = notes, fields = emptyList()),
                    folderName = folder,
                )
            }
        }

        if (skipped > 0) warnings += "$skipped row(s) had no name and were skipped."
        return Parsed(items, folderNames, skipped, warnings)
    }

    private fun parseLastpassCsv(contents: String): Parsed {
        val rows = parseCsv(contents)
        val warnings = mutableListOf<String>()
        var skipped = 0

        val items = rows.mapNotNull { row ->
            val name = row.pick("name")
            if (name.isBlank()) { skipped++; return@mapNotNull null }
            login(
                name = name,
                username = row.pick("username"),
                password = row.pick("password"),
                uri = row.pick("url").takeIf { it != "http://sn" } ?: "",
                totp = row.pick("totp"),
                notes = row.pick("extra", "notes"),
                folder = row.pick("grouping").takeIf { it.isNotBlank() },
            )
        }
        if (skipped > 0) warnings += "$skipped row(s) had no name and were skipped."
        return Parsed(items, items.mapNotNull { it.folderName }.distinct(), skipped, warnings)
    }

    private fun parseChromeCsv(contents: String): Parsed {
        val rows = parseCsv(contents)
        var skipped = 0
        val items = rows.mapNotNull { row ->
            val name = row.pick("name").ifBlank { row.pick("url") }
            if (name.isBlank()) { skipped++; return@mapNotNull null }
            login(
                name = name,
                username = row.pick("username"),
                password = row.pick("password"),
                uri = row.pick("url"),
                notes = row.pick("note", "notes"),
            )
        }
        val warnings = if (skipped > 0) listOf("$skipped row(s) had no name or URL and were skipped.") else emptyList()
        return Parsed(items, emptyList(), skipped, warnings)
    }

    private fun parse1PasswordCsv(contents: String): Parsed {
        val rows = parseCsv(contents)
        var skipped = 0
        val items = rows.mapNotNull { row ->
            val name = row.pick("title", "name")
            if (name.isBlank()) { skipped++; return@mapNotNull null }
            login(
                name = name,
                username = row.pick("username", "login name"),
                password = row.pick("password"),
                uri = row.pick("url", "website", "urls"),
                totp = row.pick("otpauth", "one-time password"),
                notes = row.pick("notes", "note"),
                folder = row.pick("type").takeIf { false }, // 1Password's "type" is not a folder
            )
        }
        val warnings = if (skipped > 0) listOf("$skipped row(s) had no title and were skipped.") else emptyList()
        return Parsed(items, emptyList(), skipped, warnings)
    }

    /**
     * Our own export.
     *
     * Handles both the plain and the encrypted archive. The encrypted one is the whole
     * reason this needs a password argument — see `VaultExporter` for why the archive
     * password is deliberately not the master password.
     */
    fun parseLisaVault(contents: String, archivePassword: String? = null): Parsed {
        val root = runCatching { json.parseToJsonElement(contents).jsonObject }
            .getOrElse { throw ImportException("That file is not valid JSON.") }

        val isEncrypted = root["encrypted"]?.jsonPrimitive?.booleanOrNull == true

        val body: JsonObject = if (!isEncrypted) {
            root
        } else {
            if (archivePassword.isNullOrEmpty()) {
                throw ImportException("This archive is password-protected. Enter the password you set when exporting it.")
            }
            val header = root["kdf"]?.jsonObject
                ?: throw ImportException("This archive is missing its key settings and cannot be opened.")
            val salt = header["salt"]?.jsonPrimitive?.contentOrNull
                ?: throw ImportException("This archive is missing its salt and cannot be opened.")
            val kdf = KdfParams(
                type = header["type"]?.jsonPrimitive?.contentOrNull ?: "argon2id",
                iterations = header["iterations"]?.jsonPrimitive?.intOrNull ?: 3,
                memory = header["memory"]?.jsonPrimitive?.intOrNull ?: 65536,
                parallelism = header["parallelism"]?.jsonPrimitive?.intOrNull ?: 4,
            )
            val payload = root["data"]?.jsonPrimitive?.contentOrNull
                ?: throw ImportException("This archive has no contents.")

            // ⚠️ The two lines that make an archive written on the web open here. See
            // VaultExporter — `export:<salt>` where the KDF expects an email, and the
            // protocol constant as the HKDF label.
            val derived = Kdf.deriveMasterKey(archivePassword, "export:$salt", kdf)
            val key = try {
                Kdf.hkdf(derived, VaultExporter.EXPORT_HKDF_INFO, 32)
            } finally {
                derived.fill(0)
            }

            val plain = try {
                EncString.decryptText(payload, key)
            } catch (e: EncString.DecryptionException) {
                // GCM cannot tell a wrong key from a corrupt file, but by far the likely
                // cause is the password — so say that, rather than "corrupt".
                throw ImportException("That password did not open this archive.")
            } finally {
                key.fill(0)
            }
            json.parseToJsonElement(plain).jsonObject
        }

        val folders = (body["folders"] as? JsonArray).orEmpty().mapNotNull {
            it.jsonObject["name"]?.jsonPrimitive?.contentOrNull
        }

        var skipped = 0
        val items = (body["items"] as? JsonArray).orEmpty().mapNotNull { element ->
            val o = element as? JsonObject ?: run { skipped++; return@mapNotNull null }
            val name = o["name"]?.jsonPrimitive?.contentOrNull
            if (name.isNullOrBlank()) { skipped++; return@mapNotNull null }

            val loginObj = o["login"] as? JsonObject
            ParsedItem(
                type = o["type"]?.jsonPrimitive?.intOrNull ?: CipherType.LOGIN,
                data = CipherData(
                    name = name,
                    notes = o["notes"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                    fields = emptyList(),
                    login = loginObj?.let { l ->
                        LoginData(
                            username = l["username"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                            password = l["password"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                            totp = l["totp"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() },
                            uris = (l["uris"] as? JsonArray).orEmpty()
                                .mapNotNull { u -> u.jsonPrimitive.contentOrNull }
                                .filter { it.isNotBlank() }
                                .map { LoginUri(uri = it) },
                        )
                    },
                ),
                folderName = o["folder"]?.jsonPrimitive?.contentOrNull,
            )
        }

        val warnings = if (skipped > 0) listOf("$skipped row(s) could not be read and were skipped.") else emptyList()
        return Parsed(items, folders, skipped, warnings)
    }

    fun parse(format: Format, contents: String, archivePassword: String? = null): Parsed =
        when (format) {
            Format.LISAVAULT -> parseLisaVault(contents, archivePassword)
            Format.BITWARDEN -> parseBitwardenJson(contents)
            Format.LASTPASS -> parseLastpassCsv(contents)
            Format.CHROME -> parseChromeCsv(contents)
            Format.ONEPASSWORD -> parse1PasswordCsv(contents)
            Format.ZOHO -> parseZohoCsv(contents)
            Format.KEEPER -> parseKeeperCsv(contents)
            Format.APPLE, Format.FIREFOX, Format.DASHLANE, Format.NORDPASS,
            Format.PROTONPASS, Format.KEEPASS, Format.CSV -> parseGenericCsv(contents)
        }

    // ── any CSV: column NAMES, not positions — a port of the web's ALIASES reader ──

    private val ALIASES = mapOf(
        "name" to listOf("name", "title", "itemname", "entry", "account", "accountname", "site", "sitename", "service", "label"),
        "username" to listOf("username", "login", "loginname", "loginusername", "user", "userid", "username1"),
        "email" to listOf("email", "emailaddress", "loginemail", "mail"),
        "password" to listOf("password", "loginpassword", "pass", "pwd", "passwd", "secret"),
        "url" to listOf("url", "website", "websiteurl", "websiteaddress", "uri", "loginuri", "loginurl", "urls", "domain", "hostname", "link", "address"),
        "notes" to listOf("notes", "note", "extra", "comments", "comment", "description", "memo"),
        "totp" to listOf("totp", "otpauth", "otp", "otpsecret", "otpurl", "totpsecret", "onetimepassword", "2fa", "mfa", "authenticator"),
        "folder" to listOf("folder", "foldername", "group", "grouping", "category", "vault", "collection", "tags"),
        "cardNumber" to listOf("cardnumber", "ccnumber", "number"),
        "cardholder" to listOf("cardholdername", "cardholder", "nameoncard"),
        "cvc" to listOf("cvc", "cvv", "securitycode", "code"),
        "expiry" to listOf("expirydate", "expiration", "expires", "expiry", "expirationdate"),
        "type" to listOf("type", "itemtype", "kind"),
    )

    internal fun normaliseHeader(h: String) = h.trim().lowercase().replace(Regex("[\\s_\\-.]+"), "")

    private fun normalisedRows(contents: String): List<Map<String, String>> {
        val raw = parseCsvRaw(contents)
        if (raw.isEmpty()) return emptyList()
        val header = raw.first().map(::normaliseHeader)
        return raw.drop(1).map { r -> header.mapIndexed { i, k -> k to (r.getOrNull(i)?.trim() ?: "") }.toMap() }
    }

    private fun Map<String, String>.pickAlias(field: String): String =
        ALIASES.getValue(field).firstNotNullOfOrNull { k -> this[k]?.takeIf { it.isNotBlank() } } ?: ""

    private fun splitExpiry(value: String): Pair<String, String> {
        Regex("^(\\d{1,2})\\s*[/\\-]\\s*(\\d{2,4})$").find(value)?.let { m ->
            val (mm, yy) = m.destructured
            return mm.padStart(2, '0') to (if (yy.length == 2) "20$yy" else yy)
        }
        Regex("^(\\d{4})-(\\d{1,2})").find(value)?.let { m ->
            val (yy, mm) = m.destructured
            return mm.padStart(2, '0') to yy
        }
        return value to ""
    }

    private fun foldersOf(items: List<ParsedItem>) = items.mapNotNull { it.folderName }.distinct()

    internal fun parseGenericCsv(contents: String): Parsed {
        val rows = normalisedRows(contents)
        if (rows.isEmpty()) throw ImportException("No rows found — is this the CSV export file?")
        val headers = rows.first().keys
        fun knows(f: String) = ALIASES.getValue(f).any { it in headers }
        if (!knows("password") && !knows("username") && !knows("email") && !knows("cardNumber") && !knows("notes")) {
            throw ImportException("We couldn't find a password, username or notes column in this file. Is it the passwords export?")
        }
        val items = mutableListOf<ParsedItem>()
        var skipped = 0
        for (row in rows) {
            val name = row.pickAlias("name")
            val url = row.pickAlias("url")
            val username = row.pickAlias("username").ifBlank { row.pickAlias("email") }
            val password = row.pickAlias("password")
            val notes = row.pickAlias("notes")
            val folder = row.pickAlias("folder").replace(Regex("^root/?", RegexOption.IGNORE_CASE), "").ifBlank { null }
            val kind = row.pickAlias("type").lowercase()
            val cardNumber = row.pickAlias("cardNumber").replace(Regex("\\s+"), "")

            if (cardNumber.isNotEmpty() && Regex("^\\d{12,19}$").matches(cardNumber)) {
                val (expMonth, expYear) = splitExpiry(row.pickAlias("expiry"))
                items += ParsedItem(
                    type = CipherType.CARD,
                    data = CipherData(
                        name = name.ifBlank { "Card •••• ${cardNumber.takeLast(4)}" },
                        notes = notes,
                        card = CardData(cardholderName = row.pickAlias("cardholder"), number = cardNumber, code = row.pickAlias("cvc"), expMonth = expMonth, expYear = expYear),
                    ),
                    folderName = folder,
                )
                continue
            }
            if (username.isBlank() && password.isBlank()) {
                if ((notes.isNotBlank() && (kind.contains("note") || url.isBlank())) || kind == "note") {
                    items += ParsedItem(CipherType.NOTE, CipherData(name = name.ifBlank { "Note" }, notes = notes), folder)
                } else {
                    skipped++
                }
                continue
            }
            items += login(name.ifBlank { url.ifBlank { username.ifBlank { "Untitled" } } }, username, password, url, row.pickAlias("totp"), notes, folder)
        }
        val warnings = if (skipped > 0) listOf("$skipped row(s) had no username, password or notes and were left out.") else emptyList()
        return Parsed(items, foldersOf(items), skipped, warnings)
    }

    /** Zoho Vault: username/password live INSIDE "SecretData" as "key: value" lines. */
    internal fun parseZohoCsv(contents: String): Parsed {
        fun kv(blob: String): Map<String, String> = blob.lines().mapNotNull { line ->
            val i = line.indexOf(':')
            if (i > 0) normaliseHeader(line.substring(0, i)) to line.substring(i + 1).trim() else null
        }.toMap()
        val items = mutableListOf<ParsedItem>()
        var skipped = 0
        for (row in normalisedRows(contents)) {
            val secret = kv(row["secretdata"].orEmpty())
            val custom = kv(row["customdata"].orEmpty())
            val username = secret.pick("username", "user", "login", "email", "emailaddress", "loginname")
            val password = secret.pick("password", "pass", "secret")
            val notes = listOf(row["notes"].orEmpty(), row["description"].orEmpty()).filter { it.isNotBlank() }.joinToString("\n")
            if (username.isBlank() && password.isBlank() && notes.isBlank()) { skipped++; continue }
            val base = login(
                row.pick("passwordname", "secretname", "name", "title"), username, password,
                row.pick("passwordurl", "secreturl", "url"), row.pick("totp", "otp"), notes,
                row.pick("foldername", "folder", "chamber"),
            )
            items += base.copy(data = base.data.copy(fields = custom.map { (k, v) -> CustomField(k, v, "text") }))
        }
        return Parsed(items, foldersOf(items), skipped, emptyList())
    }

    /** Keeper: NO header row — Folder, Title, Login, Password, Website, Notes, … */
    internal fun parseKeeperCsv(contents: String): Parsed {
        val first = contents.removePrefix("\uFEFF").lineSequence().firstOrNull().orEmpty().lowercase()
        if (Regex("\\bpassword\\b").containsMatchIn(first) && Regex("\\b(title|login|username)\\b").containsMatchIn(first)) {
            return parseGenericCsv(contents)
        }
        val items = mutableListOf<ParsedItem>()
        var skipped = 0
        for (r in parseCsvRaw(contents)) {
            val c = r.map { it.trim() } + List(6) { "" }
            val folder = c[0]; val title = c[1]; val user = c[2]; val pass = c[3]; val url = c[4]; val notes = c[5]
            if (user.isBlank() && pass.isBlank()) { skipped++; continue }
            items += login(title, user, pass, url, "", notes, folder)
        }
        return Parsed(items, foldersOf(items), skipped, emptyList())
    }

    /** Best guess at which app produced a file — so picking the wrong source is forgiven. */
    fun detectFormat(contents: String): Format? {
        val trimmed = contents.removePrefix("\uFEFF").trim()
        if (trimmed.startsWith("{")) {
            return runCatching {
                val obj = json.parseToJsonElement(trimmed).jsonObject
                if (obj["encrypted"] != null) Format.LISAVAULT
                else if (obj["items"] is JsonArray) Format.BITWARDEN else null
            }.getOrNull()
        }
        val firstLine = trimmed.lineSequence().firstOrNull().orEmpty()
        val headers = firstLine.split(',').map { normaliseHeader(it.trim().trim('"')) }.toSet()
        fun has(vararg k: String) = k.all { it in headers }
        return when {
            has("secretdata") -> Format.ZOHO
            has("grouping", "extra") -> Format.LASTPASS
            has("httprealm") || has("formactionorigin") -> Format.FIREFOX
            has("username2") || (has("otpsecret") && has("category")) -> Format.DASHLANE
            has("vault", "createtime") || has("vault", "modifytime") -> Format.PROTONPASS
            has("cardholdername", "cvc") -> Format.NORDPASS
            has("group", "title") && (has("lastmodified") || has("icon")) -> Format.KEEPASS
            has("otpauth", "title") && !has("archived") -> Format.APPLE
            has("title", "archived") -> Format.ONEPASSWORD
            has("name", "url", "username", "password") -> Format.CHROME
            "password" !in headers && firstLine.split(',').size >= 5 -> Format.KEEPER
            else -> null
        }
    }

    /** True when a LisaVault file will need a password before it can be read. */
    fun needsPassword(contents: String): Boolean = runCatching {
        json.parseToJsonElement(contents).jsonObject["encrypted"]?.jsonPrimitive?.booleanOrNull == true
    }.getOrDefault(false)
}

private fun JsonArray?.orEmpty(): List<kotlinx.serialization.json.JsonElement> = this ?: emptyList()
