package com.lisavault.app

import com.lisavault.app.crypto.KdfParams
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.DecryptedFolder
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import com.lisavault.app.vault.VaultExporter
import com.lisavault.app.vault.VaultImporter
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Getting a vault in and out of the phone.
 *
 * Two obligations, and the first one outranks everything else here:
 *
 *  1. 🔴 **A file already in a user's possession must still open.** An encrypted export
 *     is written once and opened years later — possibly on the other platform, from
 *     cloud storage, after both apps have moved on several versions. So the archive is a
 *     contract with the past, and the test that matters is the one below that decrypts a
 *     REAL archive produced by the web implementation.
 *
 *  2. **Nothing is silently dropped on import.** Quietly losing 30 of somebody's 200
 *     passwords during a migration is the worst outcome available: they will not notice
 *     until they need the one that vanished.
 */
class VaultPortabilityTest {

    private val vectors by lazy {
        val stream = javaClass.classLoader!!.getResourceAsStream("crypto-vectors.json")
            ?: error(
                "crypto-vectors.json missing. Regenerate with: " +
                    "cd bitsaver-webfrontend && npx vitest run scripts/emit-crypto-vectors.test.ts",
            )
        Json.parseToJsonElement(stream.bufferedReader().readText()).jsonObject
    }

    // The WEAKEST parameters KdfBounds permits — the same floor the server enforces at
    // registration — rather than arbitrarily cheap ones. Was iterations=1, which the
    // downgrade defence now correctly refuses to derive under.
    private val fastKdf = KdfParams("argon2id", 2, 16384, 1)

    private fun sampleCiphers() = listOf(
        DecryptedCipher(
            id = "c1",
            type = CipherType.LOGIN,
            folderId = "f1",
            favorite = true,
            data = CipherData(
                name = "Parity Bank",
                notes = "a note, with a comma",
                login = LoginData(
                    username = "aditi@example.in",
                    password = "correct horse battery staple",
                    uris = listOf(LoginUri(uri = "https://bank.example.in")),
                ),
            ),
            deletedAt = null,
            revisionDate = "2026-09-05T00:00:00.000Z",
            createdAt = "2026-09-05T00:00:00.000Z",
        ),
        // Trashed — must never reach an export.
        DecryptedCipher(
            id = "c2",
            type = CipherType.LOGIN,
            folderId = null,
            favorite = false,
            data = CipherData(name = "Deleted thing", login = LoginData(password = "gone")),
            deletedAt = "2026-09-01T00:00:00.000Z",
            revisionDate = "2026-09-01T00:00:00.000Z",
            createdAt = "2026-09-01T00:00:00.000Z",
        ),
    )

    private fun sampleFolders() = listOf(DecryptedFolder(id = "f1", name = "Finance"))

    // ── 🔴 cross-platform, the one that protects existing backups ──

    /**
     * Decrypts an archive the WEB exporter actually produced, carried in the same parity
     * vectors that pin the KDF and the HKDF labels.
     *
     * Three things must agree for this to pass, and each has looked like a harmless edit
     * at some point: the KDF salt is `bitsaver:export:<base64 salt>` (the exporter passes
     * `export:<salt>` where the KDF expects an email), the HKDF label is the protocol
     * constant `bitsaver-export-v1`, and the payload is one AES-GCM EncString of
     * `{ folders, items }`. Break any of them and every archive anyone has stored becomes
     * unreadable — on both platforms at once, with no recovery path.
     */
    @Test
    fun `opens an encrypted archive written by the web app`() {
        val vector = vectors["encryptedExport"]!!.jsonObject
        val archive = vector["archive"]!!.jsonPrimitive.content
        val password = vector["archivePassword"]!!.jsonPrimitive.content
        val expected = vector["expected"]!!.jsonObject

        val parsed = VaultImporter.parseLisaVault(archive, password)

        assertEquals(1, parsed.items.size)
        val item = parsed.items.first()
        assertEquals(expected["itemName"]!!.jsonPrimitive.content, item.data.name)
        assertEquals(expected["itemUsername"]!!.jsonPrimitive.content, item.data.login?.username)
        assertEquals(expected["itemPassword"]!!.jsonPrimitive.content, item.data.login?.password)
        assertEquals(expected["folderName"]!!.jsonPrimitive.content, item.folderName)
        assertTrue(parsed.folders.contains(expected["folderName"]!!.jsonPrimitive.content))
    }

    @Test
    fun `the wrong archive password is reported as a wrong password, not corruption`() {
        // AES-GCM cannot distinguish a wrong key from a corrupt file, but the
        // overwhelmingly likely cause is the password — and "this file is corrupt" would
        // make somebody throw away a backup that is perfectly fine.
        val archive = vectors["encryptedExport"]!!.jsonObject["archive"]!!.jsonPrimitive.content
        val error = runCatching { VaultImporter.parseLisaVault(archive, "not the password") }
            .exceptionOrNull()
        assertNotNull(error)
        assertTrue(error!!.message!!.contains("password", ignoreCase = true))
    }

    @Test
    fun `an encrypted archive refuses to open with no password rather than failing obscurely`() {
        val archive = vectors["encryptedExport"]!!.jsonObject["archive"]!!.jsonPrimitive.content
        assertTrue(VaultImporter.needsPassword(archive))
        val error = runCatching { VaultImporter.parseLisaVault(archive, null) }.exceptionOrNull()
        assertTrue(error!!.message!!.contains("password-protected", ignoreCase = true))
    }

    // ── round trip on this platform ─────────────────────────────

    @Test
    fun `an archive written here opens here`() {
        val archive = VaultExporter.exportEncrypted(
            "LisaVault", sampleCiphers(), sampleFolders(), "archive-pass", fastKdf,
        )
        val parsed = VaultImporter.parseLisaVault(archive, "archive-pass")

        assertEquals(1, parsed.items.size) // the trashed one is excluded
        assertEquals("Parity Bank", parsed.items.first().data.name)
        assertEquals("correct horse battery staple", parsed.items.first().data.login?.password)
    }

    @Test
    fun `an encrypted archive contains no plaintext secret`() {
        val archive = VaultExporter.exportEncrypted(
            "LisaVault", sampleCiphers(), sampleFolders(), "archive-pass", fastKdf,
        )
        // The whole point of the format. If this ever fails, the exporter is writing a
        // plaintext file under an "encrypted" header.
        assertFalse(archive.contains("correct horse battery staple"))
        assertFalse(archive.contains("aditi@example.in"))
        assertFalse(archive.contains("Parity Bank"))
        assertTrue(Json.parseToJsonElement(archive).jsonObject["encrypted"]!!.jsonPrimitive.content == "true")
    }

    @Test
    fun `two exports of the same vault are not linkable by their salt`() {
        // A fresh random salt per export. Deriving from the account email instead would
        // let anyone holding two archives tell they came from the same vault.
        val a = VaultExporter.exportEncrypted("LisaVault", sampleCiphers(), sampleFolders(), "p", fastKdf)
        val b = VaultExporter.exportEncrypted("LisaVault", sampleCiphers(), sampleFolders(), "p", fastKdf)
        val saltA = Json.parseToJsonElement(a).jsonObject["kdf"]!!.jsonObject["salt"]!!.jsonPrimitive.content
        val saltB = Json.parseToJsonElement(b).jsonObject["kdf"]!!.jsonObject["salt"]!!.jsonPrimitive.content
        assertFalse(saltA == saltB)
    }

    @Test
    fun `a trashed item never reaches an export`() {
        val plain = VaultExporter.exportJson("LisaVault", sampleCiphers(), sampleFolders())
        assertFalse(plain.contains("Deleted thing"))
        val csv = VaultExporter.exportCsv(sampleCiphers(), sampleFolders())
        assertFalse(csv.contains("Deleted thing"))
    }

    // ── CSV, where the quiet corruption lives ───────────────────

    @Test
    fun `csv export quotes a value containing a comma`() {
        val csv = VaultExporter.exportCsv(sampleCiphers(), sampleFolders())
        // Unquoted, this note would shift every column after it — an export that looks
        // fine and imports wrong.
        assertTrue(csv.contains("\"a note, with a comma\""))
    }

    @Test
    fun `csv parsing survives commas, quotes and newlines inside fields`() {
        val csv = buildString {
            appendLine("name,username,password,url")
            appendLine("\"Bank, National\",aditi,\"p@ss,w0rd\",https://a.example")
            appendLine("\"Quote \"\"test\"\"\",bob,\"line1\nline2\",https://b.example")
        }
        val rows = VaultImporter.parseCsv(csv)
        assertEquals(2, rows.size)
        assertEquals("Bank, National", rows[0]["name"])
        // A naive split(",") gives "p@ss" here and shifts the URL into the password.
        assertEquals("p@ss,w0rd", rows[0]["password"])
        assertEquals("Quote \"test\"", rows[1]["name"])
        assertEquals("line1\nline2", rows[1]["password"])
    }

    @Test
    fun `a csv round trip through our own exporter survives awkward values`() {
        val nasty = listOf(
            DecryptedCipher(
                id = "c9", type = CipherType.LOGIN, folderId = null, favorite = false,
                data = CipherData(
                    name = "Comma, \"quoted\"",
                    notes = "line1\nline2",
                    login = LoginData(username = "a,b", password = "p\"q"),
                ),
                deletedAt = null, revisionDate = "", createdAt = "",
            ),
        )
        val rows = VaultImporter.parseCsv(VaultExporter.exportCsv(nasty, emptyList()))
        assertEquals(1, rows.size)
        assertEquals("Comma, \"quoted\"", rows[0]["name"])
        assertEquals("a,b", rows[0]["login_username"])
        assertEquals("p\"q", rows[0]["login_password"])
    }

    // ── other managers ──────────────────────────────────────────

    @Test
    fun `imports a bitwarden export including folders`() {
        val json = """
        {"folders":[{"id":"f1","name":"Work"}],
         "items":[
           {"name":"GitHub","folderId":"f1","notes":"n",
            "login":{"username":"aditi","password":"pw","totp":"JBSWY3DPEHPK3PXP",
                     "uris":[{"uri":"https://github.com"}]}},
           {"name":"A note","notes":"just text"}
         ]}
        """.trimIndent()
        val parsed = VaultImporter.parse(VaultImporter.Format.BITWARDEN, json)

        assertEquals(2, parsed.items.size)
        assertEquals("Work", parsed.items[0].folderName)
        assertEquals("pw", parsed.items[0].data.login?.password)
        assertEquals("JBSWY3DPEHPK3PXP", parsed.items[0].data.login?.totp)
        // An item with no login is kept as a note rather than dropped.
        assertEquals(CipherType.NOTE, parsed.items[1].type)
        assertEquals(0, parsed.skipped)
    }

    @Test
    fun `imports a lastpass csv and maps its grouping to a folder`() {
        val csv = "url,username,password,extra,name,grouping,totp\n" +
            "https://a.example,aditi,pw,note,Alpha,Finance,\n"
        val parsed = VaultImporter.parse(VaultImporter.Format.LASTPASS, csv)
        assertEquals(1, parsed.items.size)
        assertEquals("Alpha", parsed.items[0].data.name)
        assertEquals("Finance", parsed.items[0].folderName)
        assertEquals("note", parsed.items[0].data.notes)
    }

    @Test
    fun `imports a chrome csv`() {
        val csv = "name,url,username,password\nexample.com,https://example.com,aditi,pw\n"
        val parsed = VaultImporter.parse(VaultImporter.Format.CHROME, csv)
        assertEquals(1, parsed.items.size)
        assertEquals("https://example.com", parsed.items[0].data.login?.uris?.first()?.uri)
    }

    @Test
    fun `imports a 1password csv`() {
        val csv = "Title,Url,Username,Password,Notes\nBank,https://b.example,aditi,pw,note\n"
        val parsed = VaultImporter.parse(VaultImporter.Format.ONEPASSWORD, csv)
        assertEquals(1, parsed.items.size)
        assertEquals("Bank", parsed.items[0].data.name)
        assertEquals("pw", parsed.items[0].data.login?.password)
    }

    // ── nothing disappears quietly ──────────────────────────────

    @Test
    fun `unreadable rows are counted and reported, never dropped in silence`() {
        val csv = "name,username,password\n,nameless,pw\nReal,aditi,pw\n"
        val parsed = VaultImporter.parse(VaultImporter.Format.CHROME, csv)
        assertEquals(1, parsed.items.size)
        assertEquals(1, parsed.skipped)
        assertTrue(parsed.warnings.any { it.contains("skipped") })
    }

    @Test
    fun `a file that is not what it claims fails loudly`() {
        val error = runCatching {
            VaultImporter.parse(VaultImporter.Format.BITWARDEN, "this is not json")
        }.exceptionOrNull()
        assertNotNull(error)
        assertTrue(error!!.message!!.contains("JSON", ignoreCase = true))
    }

    @Test
    fun `an empty csv imports nothing rather than throwing`() {
        val parsed = VaultImporter.parse(VaultImporter.Format.CHROME, "")
        assertTrue(parsed.items.isEmpty())
    }
}
