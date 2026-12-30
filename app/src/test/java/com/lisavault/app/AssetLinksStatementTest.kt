package com.lisavault.app

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Digital Asset Links statement matching.
 *
 * This is what stands between a lookalike app and a user's banking password, so the
 * tests are written as attacks: every one of them is a way an impostor might try to be
 * accepted, and every one must be refused.
 *
 * The matching rule under test mirrors `DigitalAssetLinks.fetchAndMatch`: a statement
 * counts only if the relation, namespace, package name **and** signing-certificate
 * fingerprint all line up. Any single mismatch is a refusal.
 */
class AssetLinksStatementTest {

    private val json = Json { ignoreUnknownKeys = true }

    private val REAL_PACKAGE = "com.hdfcbank.mobile"
    private val REAL_FINGERPRINT =
        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"

    /** Mirrors the production matcher exactly. */
    private fun matches(
        statementsJson: String,
        packageName: String,
        fingerprints: List<String>,
    ): Boolean {
        val statements = json.parseToJsonElement(statementsJson).jsonArray
        return statements.any { element ->
            val statement = element.jsonObject

            val relations = statement["relation"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
            if (relations.none {
                    it == "delegate_permission/common.get_login_creds" ||
                        it == "delegate_permission/common.handle_all_urls"
                }
            ) return@any false

            val target = statement["target"]?.jsonObject ?: return@any false
            if (target["namespace"]?.jsonPrimitive?.content != "android_app") return@any false
            if (target["package_name"]?.jsonPrimitive?.content != packageName) return@any false

            val declared = target["sha256_cert_fingerprints"]?.jsonArray
                ?.map { it.jsonPrimitive.content.uppercase().replace(" ", "") }
                .orEmpty()

            declared.any { it in fingerprints }
        }
    }

    private fun statement(
        relation: String = "delegate_permission/common.get_login_creds",
        namespace: String = "android_app",
        packageName: String = REAL_PACKAGE,
        fingerprint: String = REAL_FINGERPRINT,
    ) = """
        [{
          "relation": ["$relation"],
          "target": {
            "namespace": "$namespace",
            "package_name": "$packageName",
            "sha256_cert_fingerprints": ["$fingerprint"]
          }
        }]
    """.trimIndent()

    // ── the one case that should pass ───────────────────────────

    @Test
    fun `accepts the genuine app`() {
        assertTrue(matches(statement(), REAL_PACKAGE, listOf(REAL_FINGERPRINT)))
    }

    @Test
    fun `accepts the handle_all_urls relation too`() {
        val s = statement(relation = "delegate_permission/common.handle_all_urls")
        assertTrue(matches(s, REAL_PACKAGE, listOf(REAL_FINGERPRINT)))
    }

    @Test
    fun `matches a fingerprint anywhere in the signing history`() {
        // Key rotation is legitimate; an app re-signed with a new key must still match.
        val other = "11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF"
        assertTrue(matches(statement(), REAL_PACKAGE, listOf(other, REAL_FINGERPRINT)))
    }

    @Test
    fun `is case-insensitive about fingerprint hex`() {
        val s = statement(fingerprint = REAL_FINGERPRINT.lowercase())
        assertTrue(matches(s, REAL_PACKAGE, listOf(REAL_FINGERPRINT)))
    }

    // ── every attack must be refused ────────────────────────────

    @Test
    fun `REFUSES an impostor with the right package but a different signing key`() {
        // The core attack: same package name, attacker's own signing certificate.
        val attacker = "DE:AD:BE:EF:DE:AD:BE:EF:DE:AD:BE:EF:DE:AD:BE:EF:DE:AD:BE:EF:DE:AD:BE:EF:DE:AD:BE:EF:DE:AD:BE:EF"
        assertFalse(matches(statement(), REAL_PACKAGE, listOf(attacker)))
    }

    @Test
    fun `REFUSES a different package claiming the same fingerprint`() {
        assertFalse(matches(statement(), "com.hdfcbank.fake", listOf(REAL_FINGERPRINT)))
    }

    @Test
    fun `REFUSES a lookalike package name`() {
        val s = statement(packageName = "com.hdfcbank.mobile.evil")
        assertFalse(matches(s, REAL_PACKAGE, listOf(REAL_FINGERPRINT)))
    }

    @Test
    fun `REFUSES the wrong relation`() {
        // e.g. a site that only delegates app-link handling, not credentials.
        val s = statement(relation = "delegate_permission/common.some_other_thing")
        assertFalse(matches(s, REAL_PACKAGE, listOf(REAL_FINGERPRINT)))
    }

    @Test
    fun `REFUSES a web namespace target`() {
        val s = statement(namespace = "web")
        assertFalse(matches(s, REAL_PACKAGE, listOf(REAL_FINGERPRINT)))
    }

    @Test
    fun `REFUSES a statement with no fingerprints at all`() {
        val s = """
            [{"relation":["delegate_permission/common.get_login_creds"],
              "target":{"namespace":"android_app","package_name":"$REAL_PACKAGE"}}]
        """.trimIndent()
        assertFalse(matches(s, REAL_PACKAGE, listOf(REAL_FINGERPRINT)))
    }

    @Test
    fun `REFUSES when the app has no obtainable signature`() {
        // signingFingerprints() returns empty when the package can't be inspected.
        assertFalse(matches(statement(), REAL_PACKAGE, emptyList()))
    }

    @Test
    fun `REFUSES an empty statement file`() {
        assertFalse(matches("[]", REAL_PACKAGE, listOf(REAL_FINGERPRINT)))
    }

    @Test
    fun `picks the right entry out of a multi-statement file`() {
        val many = """
            [
              {"relation":["delegate_permission/common.handle_all_urls"],
               "target":{"namespace":"web","site":"https://hdfcbank.com"}},
              {"relation":["delegate_permission/common.get_login_creds"],
               "target":{"namespace":"android_app","package_name":"com.someone.else",
                         "sha256_cert_fingerprints":["00:00"]}},
              {"relation":["delegate_permission/common.get_login_creds"],
               "target":{"namespace":"android_app","package_name":"$REAL_PACKAGE",
                         "sha256_cert_fingerprints":["$REAL_FINGERPRINT"]}}
            ]
        """.trimIndent()
        assertTrue(matches(many, REAL_PACKAGE, listOf(REAL_FINGERPRINT)))
        // ...and still refuses the wrong key even when a valid entry exists for others.
        assertFalse(matches(many, REAL_PACKAGE, listOf("99:99")))
    }
}
