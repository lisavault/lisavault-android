package com.lisavault.app.vault

import com.lisavault.app.crypto.EncString
import com.lisavault.app.crypto.Encoding
import com.lisavault.app.crypto.Kdf
import com.lisavault.app.crypto.KdfParams
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.time.Instant

/**
 * Exporting the vault, from the phone.
 *
 * A password manager that makes leaving hard is holding data hostage, so this is a
 * feature the product promises is free on every plan, forever — see the "never gate"
 * list. Everything is built here from already-decrypted items; the server is never asked
 * for an export and never sees one.
 *
 * 🔴 **THE ARCHIVE FORMAT IS A CROSS-PLATFORM CONTRACT.** An encrypted export written on
 * the web must open on a phone and the reverse, years later, from a file somebody kept in
 * cloud storage. The three values below are what make that true, and none of them may
 * change:
 *
 *   salt      `export:<base64 salt>` passed where the web passes an email, so both sides
 *             land on the same `bitsaver:export:<salt>` KDF salt
 *   HKDF info `bitsaver-export-v1` — a PROTOCOL CONSTANT, not branding. Renaming it with
 *             the product makes every archive anyone has already stored unreadable.
 *   JSON      the field names below are the file format; `data` is one AES-GCM EncString
 *
 * `VaultExportParityTest` decrypts a real archive produced by the web implementation, so
 * a change to any of the three fails on the next test run rather than on somebody's
 * backup.
 *
 * ⚠️ One quirk, deliberately preserved: the KDF salt helper lowercases its input, and the
 * base64 salt is case-sensitive, so some case information is lost. That is harmless — a
 * salt needs uniqueness, not secrecy, and it is stored in the file header in clear — but
 * BOTH platforms must lowercase identically, and they do. Do not "fix" it on one side.
 */
object VaultExporter {

    enum class Format { JSON_ENCRYPTED, JSON, CSV }

    private val json = Json { prettyPrint = true; encodeDefaults = true }

    /** The shape shared by the plain and encrypted payloads. */
    private fun items(
        ciphers: List<DecryptedCipher>,
        folders: List<DecryptedFolder>,
    ): JsonArray {
        val folderNames = folders.associate { it.id to it.name }

        return buildJsonArray {
            // Trashed items are deliberately excluded — an export is what you have, not
            // what you threw away.
            ciphers.filter { it.deletedAt == null }.forEach { cipher ->
                add(
                    buildJsonObject {
                        put("type", cipher.type)
                        put("name", cipher.data.name)
                        put("notes", cipher.data.notes)
                        put("favorite", cipher.favorite)
                        put(
                            "folder",
                            cipher.folderId?.let { id ->
                                folderNames[id]?.let(::JsonPrimitive) ?: JsonNull
                            } ?: JsonNull,
                        )
                        put(
                            "fields",
                            buildJsonArray {
                                cipher.data.fields.forEach { field ->
                                    add(
                                        buildJsonObject {
                                            put("name", field.name)
                                            put("value", field.value)
                                            put("type", field.type)
                                        },
                                    )
                                }
                            },
                        )
                        cipher.data.login?.let { login ->
                            put(
                                "login",
                                buildJsonObject {
                                    put("username", login.username)
                                    put("password", login.password)
                                    put("totp", login.totp.orEmpty())
                                    put(
                                        "uris",
                                        buildJsonArray {
                                            login.uris.map { it.uri }.filter { it.isNotBlank() }
                                                .forEach { add(JsonPrimitive(it)) }
                                        },
                                    )
                                },
                            )
                        }
                        put("createdAt", cipher.createdAt)
                    },
                )
            }
        }
    }

    private fun payload(
        ciphers: List<DecryptedCipher>,
        folders: List<DecryptedFolder>,
    ): JsonObject = buildJsonObject {
        put(
            "folders",
            buildJsonArray {
                folders.forEach { folder ->
                    add(buildJsonObject { put("id", folder.id); put("name", folder.name) })
                }
            },
        )
        put("items", items(ciphers, folders))
    }

    /** Plain JSON — what our own importer and Bitwarden's both understand. */
    fun exportJson(
        brand: String,
        ciphers: List<DecryptedCipher>,
        folders: List<DecryptedFolder>,
        now: String = Instant.now().toString(),
    ): String = json.encodeToString(
        JsonObject.serializer(),
        buildJsonObject {
            put("source", brand)
            put("encrypted", false)
            put("format", "v1")
            put("exportedAt", now)
            put("folders", payload(ciphers, folders)["folders"]!!)
            put("items", payload(ciphers, folders)["items"]!!)
        },
    )

    /**
     * CSV, in the column order other managers expect on import.
     *
     * Every password in clear text. Genuinely useful — it is what a competitor can read —
     * and genuinely dangerous, which is why the UI makes this a deliberate choice.
     */
    fun exportCsv(
        ciphers: List<DecryptedCipher>,
        folders: List<DecryptedFolder>,
    ): String {
        val folderNames = folders.associate { it.id to it.name }
        val header = listOf("folder", "favorite", "type", "name", "notes", "fields", "login_uri", "login_username", "login_password", "login_totp")

        val rows = ciphers.filter { it.deletedAt == null }.map { cipher ->
            listOf(
                cipher.folderId?.let { folderNames[it] }.orEmpty(),
                if (cipher.favorite) "1" else "0",
                cipher.type.toString(),
                cipher.data.name,
                cipher.data.notes,
                cipher.data.fields.joinToString("\n") { "${it.name}: ${it.value}" },
                cipher.data.login?.uris?.firstOrNull()?.uri.orEmpty(),
                cipher.data.login?.username.orEmpty(),
                cipher.data.login?.password.orEmpty(),
                cipher.data.login?.totp.orEmpty(),
            )
        }

        return (listOf(header) + rows).joinToString("\n") { row ->
            row.joinToString(",") { cell -> csvCell(cell) }
        }
    }

    /** RFC 4180 quoting. A password containing a comma or a quote must survive intact. */
    private fun csvCell(value: String): String =
        if (value.any { it == ',' || it == '"' || it == '\n' || it == '\r' }) {
            "\"" + value.replace("\"", "\"\"") + "\""
        } else {
            value
        }

    /**
     * A password-protected archive — the format that should be the default.
     *
     * The archive password is deliberately SEPARATE from the master password: exports get
     * shared, copied between machines and kept for years, and one should not unlock the
     * other.
     *
     * A fresh random salt per export, carried in the header. Deriving from the account
     * email instead would make two exports of the same vault trivially linkable by anyone
     * who saw both files.
     */
    fun exportEncrypted(
        brand: String,
        ciphers: List<DecryptedCipher>,
        folders: List<DecryptedFolder>,
        archivePassword: String,
        kdf: KdfParams,
        now: String = Instant.now().toString(),
        salt: ByteArray = Encoding.randomBytes(16),
    ): String {
        val saltB64 = Encoding.toBase64(salt)

        val derived = Kdf.deriveMasterKey(archivePassword, "export:$saltB64", kdf)
        val keyBytes = try {
            Kdf.hkdf(derived, EXPORT_HKDF_INFO, 32)
        } finally {
            derived.fill(0)
        }

        val body = json.encodeToString(JsonObject.serializer(), payload(ciphers, folders))
        val encrypted = try {
            EncString.encryptText(body, keyBytes)
        } finally {
            keyBytes.fill(0)
        }

        return json.encodeToString(
            JsonObject.serializer(),
            buildJsonObject {
                put("source", brand)
                put("encrypted", true)
                put("format", "v1")
                put("exportedAt", now)
                put(
                    "kdf",
                    buildJsonObject {
                        put("type", kdf.type)
                        put("iterations", kdf.iterations)
                        put("memory", kdf.memory)
                        put("parallelism", kdf.parallelism)
                        put("salt", saltB64)
                    },
                )
                put("data", encrypted)
            },
        )
    }

    /**
     * 🔴 PROTOCOL CONSTANT — NOT BRANDING.
     *
     * The HKDF domain label for encrypted archives. It spells the pre-rebrand product
     * name because it was baked into every archive ever written, and renaming it would
     * make all of them permanently unreadable on both platforms at once. Pinned in the
     * web↔Android parity vectors. Leave it.
     */
    const val EXPORT_HKDF_INFO = "bitsaver-export-v1"

    fun filename(format: Format, brandSlug: String, now: String): String {
        val day = now.take(10)
        return when (format) {
            Format.CSV -> "$brandSlug-export-$day.csv"
            else -> "$brandSlug-export-$day.json"
        }
    }

    fun mimeType(format: Format): String =
        if (format == Format.CSV) "text/csv" else "application/json"
}
