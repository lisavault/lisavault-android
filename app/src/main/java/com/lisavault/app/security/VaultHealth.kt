package com.lisavault.app.security

import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import java.time.Duration
import java.time.Instant

/**
 * Vault health.
 *
 * Bitwarden puts these reports behind a paid plan. They are the single most useful thing a
 * password manager can tell someone — "these eleven accounts share one password, and it's
 * in a breach" is a concrete, actionable problem — so they are free here, and that is a
 * deliberate competitive choice, not an oversight.
 *
 * Every check runs locally against the already-decrypted vault. Nothing is uploaded; the
 * breach check is k-anonymous (see [BreachChecker]).
 *
 * The rules, severities and score formula are ported from the web's `lib/security/health.ts`
 * **deliberately unchanged** — a vault that scores 72 on the web must score 72 here. If you
 * change one, change both. The one honest divergence is the weak-password check, which uses
 * [PasswordStrength] rather than zxcvbn; see that file for why and in which direction.
 */
enum class IssueKind { BREACHED, REUSED, WEAK, OLD, NO_TOTP, UNSECURED_URI }

data class HealthIssue(
    val kind: IssueKind,
    val cipher: DecryptedCipher,
    /** Breach count, reuse count, or age in days, depending on [kind]. */
    val detail: Int,
    /** How much this drags the score down. Higher is worse. */
    val severity: Int,
)

data class HealthReport(
    val score: Int,
    val grade: Char,
    val totalLogins: Int,
    val issues: List<HealthIssue>,
    /** Set when the breach check couldn't reach HIBP, so the UI can say so honestly. */
    val breachCheckFailed: Boolean,
) {
    fun of(kind: IssueKind): List<HealthIssue> = issues.filter { it.kind == kind }
}

object VaultHealth {

    private const val OLD_PASSWORD_DAYS = 365L

    private val SEVERITY = mapOf(
        IssueKind.BREACHED to 40, // a known-breached password is being actively tried
        IssueKind.REUSED to 25,   // one breach becomes many
        IssueKind.WEAK to 20,
        IssueKind.OLD to 8,
        IssueKind.NO_TOTP to 5,
        IssueKind.UNSECURED_URI to 5,
    )

    /**
     * Build the report.
     *
     * [breachCounts] is passed in rather than fetched here so this stays pure and testable —
     * the network half lives in [BreachChecker]. `null` for a password means the check
     * failed for it, which is reported, never treated as "not breached".
     */
    fun analyze(
        ciphers: List<DecryptedCipher>,
        breachCounts: Map<String, Int?> = emptyMap(),
    ): HealthReport {
        val logins = ciphers.filter {
            it.deletedAt == null &&
                it.type == CipherType.LOGIN &&
                !it.data.login?.password.isNullOrEmpty()
        }

        val issues = mutableListOf<HealthIssue>()
        var breachCheckFailed = false

        // ── reuse ───────────────────────────────────────────────
        // Counted across the whole vault, since reuse is a property of the set, not the
        // item — every member of a sharing group is flagged, not just the duplicates.
        logins.groupBy { it.data.login!!.password }
            .values
            .filter { it.size >= 2 }
            .forEach { group ->
                group.forEach { cipher ->
                    issues += HealthIssue(IssueKind.REUSED, cipher, group.size, SEVERITY[IssueKind.REUSED]!!)
                }
            }

        // ── strength, age, TOTP, transport ──────────────────────
        logins.forEach { cipher ->
            val login = cipher.data.login!!

            val strength = PasswordStrength.analyze(login.password)
            if (strength.score <= 1) {
                issues += HealthIssue(IssueKind.WEAK, cipher, strength.score, SEVERITY[IssueKind.WEAK]!!)
            }

            val age = daysSince(login.passwordUpdatedAt ?: cipher.createdAt)
            if (age > OLD_PASSWORD_DAYS) {
                issues += HealthIssue(IssueKind.OLD, cipher, age.toInt(), SEVERITY[IssueKind.OLD]!!)
            }

            // A site that supports 2FA and isn't using it is worth flagging, but we cannot
            // know which sites those are — so this only reports what's missing, softly.
            if (login.totp.isNullOrBlank()) {
                issues += HealthIssue(IssueKind.NO_TOTP, cipher, 0, SEVERITY[IssueKind.NO_TOTP]!!)
            }

            if (login.uris.any { it.uri.startsWith("http://") }) {
                issues += HealthIssue(
                    IssueKind.UNSECURED_URI, cipher, 0, SEVERITY[IssueKind.UNSECURED_URI]!!,
                )
            }
        }

        // ── breaches ────────────────────────────────────────────
        if (breachCounts.isNotEmpty()) {
            logins.forEach { cipher ->
                val password = cipher.data.login!!.password
                if (!breachCounts.containsKey(password)) return@forEach

                val count = breachCounts[password]
                if (count == null) {
                    breachCheckFailed = true
                } else if (count > 0) {
                    issues += HealthIssue(
                        IssueKind.BREACHED, cipher, count, SEVERITY[IssueKind.BREACHED]!!,
                    )
                }
            }
        }

        // ── score ───────────────────────────────────────────────
        // Average penalty per login, so a large tidy vault isn't punished for its size.
        // The informational checks are excluded — they are advice, not failures, and
        // letting them drag the grade down would make the number meaningless.
        val scored = issues.filter {
            it.kind != IssueKind.NO_TOTP && it.kind != IssueKind.UNSECURED_URI
        }
        val penalty = scored.sumOf { it.severity }
        val score = if (logins.isEmpty()) {
            100
        } else {
            maxOf(0, Math.round(100.0 - penalty.toDouble() / logins.size).toInt())
        }

        return HealthReport(
            score = score,
            grade = gradeFor(score),
            totalLogins = logins.size,
            issues = issues,
            breachCheckFailed = breachCheckFailed,
        )
    }

    /** Boundaries match the web's, exactly. */
    fun gradeFor(score: Int): Char = when {
        score >= 90 -> 'A'
        score >= 75 -> 'B'
        score >= 60 -> 'C'
        score >= 40 -> 'D'
        else -> 'F'
    }

    private fun daysSince(iso: String?): Long {
        if (iso.isNullOrBlank()) return 0
        val then = runCatching { Instant.parse(iso) }.getOrNull() ?: return 0
        return Duration.between(then, Instant.now()).toDays()
    }

    /** Plain-language copy, matching the web's `ISSUE_COPY` so both products say the same thing. */
    fun title(kind: IssueKind): String = when (kind) {
        IssueKind.BREACHED -> "Exposed in a data breach"
        IssueKind.REUSED -> "Used more than once"
        IssueKind.WEAK -> "Easy to guess"
        IssueKind.OLD -> "Not changed in over a year"
        IssueKind.NO_TOTP -> "No two-factor code stored"
        IssueKind.UNSECURED_URI -> "Uses an insecure http:// address"
    }

    fun description(kind: IssueKind): String = when (kind) {
        IssueKind.BREACHED ->
            "This exact password appears in a known breach. Attackers try leaked passwords " +
                "against other sites first — change it wherever it is used."
        IssueKind.REUSED ->
            "One site being breached hands an attacker every account sharing this password. " +
                "Give each account its own."
        IssueKind.WEAK -> "Short or predictable enough to fall to an automated attack."
        IssueKind.OLD ->
            "Not urgent on its own — worth doing for accounts that matter, or if the site " +
                "has had an incident."
        IssueKind.NO_TOTP ->
            "If this site supports two-factor authentication, adding it here protects the " +
                "account even if the password leaks."
        IssueKind.UNSECURED_URI ->
            "Anything sent to this address travels unencrypted. Prefer the https:// version."
    }
}
