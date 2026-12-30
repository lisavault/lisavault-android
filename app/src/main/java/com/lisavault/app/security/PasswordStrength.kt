package com.lisavault.app.security

import java.util.Locale

/**
 * Password strength, on zxcvbn's 0–4 scale.
 *
 * ⚠️ **This is an approximation of the web's scorer, not the same scorer.** The web loads
 * zxcvbn with full dictionaries (~460 KB); shipping and running that on Android for a
 * report that mostly needs to answer "is this obviously terrible?" is not worth the size
 * or the startup cost.
 *
 * What this is instead: the web's own documented fallback heuristic ([quickStrength], used
 * there whenever zxcvbn fails to load) **plus** explicit weak-pattern detection. The second
 * half matters — length alone rates `"passwordpassword"` as strong, which is exactly
 * backwards. zxcvbn catches that with a dictionary; here it is caught by looking for the
 * patterns that actually show up in leaked password dumps.
 *
 * **Where the two can disagree, this errs toward flagging.** Under-reporting a weak
 * password is the harmful direction: the user is told they are fine when they are not.
 * Over-reporting costs them an eye-roll. So scores here may be *lower* than the web's for
 * the same password, and that is deliberate.
 *
 * Any real divergence shows up as "the web says this is fine and my phone doesn't", which
 * is annoying but never dangerous. Do not invert that trade.
 */
object PasswordStrength {

    const val MASTER_PASSWORD_MIN_LENGTH = 12
    const val MASTER_PASSWORD_MIN_SCORE = 3

    /** Matches the web's labels so the two products describe a password the same way. */
    val LABELS = listOf("Very weak", "Weak", "Fair", "Strong", "Very strong")

    /**
     * The most common passwords and the stems most often built on. Deliberately short —
     * a real dictionary is zxcvbn's job. These are the ones that appear at the top of
     * every breach corpus, and catching them removes the worst false "strong" ratings.
     */
    private val COMMON_STEMS = setOf(
        "password", "passwd", "qwerty", "qwertyuiop", "asdfgh", "zxcvbn", "letmein",
        "welcome", "admin", "administrator", "login", "iloveyou", "monkey", "dragon",
        "sunshine", "princess", "football", "baseball", "master", "shadow", "superman",
        "trustno1", "starwars", "whatever", "abc123", "changeme", "secret", "google",
        "facebook", "linkedin", "samsung", "michael", "jennifer", "jordan", "hunter",
    )

    data class Result(
        val score: Int,
        val label: String,
        val feedback: List<String>,
    )

    fun analyze(password: String): Result {
        if (password.isEmpty()) return Result(0, LABELS[0], emptyList())

        var score = lengthAndVarietyScore(password)
        val feedback = mutableListOf<String>()

        // Penalties. Each of these makes a password far easier to guess than its length
        // suggests, which is precisely the case a length-based score gets wrong.
        if (containsCommonStem(password)) {
            score = 0
            feedback += "Built on a word that appears in every password-cracking list."
        } else if (isSingleRepeatedUnit(password)) {
            score = 0
            feedback += "Made of one short piece repeated."
        } else if (isSequential(password)) {
            score = 0
            feedback += "Runs straight up the keyboard or the alphabet."
        } else if (password.length < 8) {
            feedback += "Too short to survive an automated attack."
        } else if (distinctCharacters(password) <= 4 && password.length < 20) {
            score = minOf(score, 1)
            feedback += "Uses very few different characters."
        }

        if (score <= 1 && feedback.isEmpty()) {
            feedback += "Short or predictable enough to fall to an automated attack."
        }
        if (score in 2..3) {
            feedback += "Four or five random words beats anything you can memorise."
        }

        return Result(score, LABELS[score], feedback)
    }

    /**
     * The web's `quickStrength`, ported rule for rule.
     *
     * Conservative on purpose: it never awards 4 on length alone.
     */
    private fun lengthAndVarietyScore(password: String): Int {
        val length = password.length
        var score = 0
        if (length >= 8) score = 1
        if (length >= 12 && password.any { it.isLowerCase() } &&
            password.any { it.isUpperCase() || it.isDigit() }
        ) {
            score = 2
        }
        if (length >= 16) score = 3
        // Long AND varied is the only route to the top score.
        if (length >= 20 && distinctCharacters(password) >= 12) score = 4
        return score
    }

    private fun distinctCharacters(password: String): Int = password.toSet().size

    private fun containsCommonStem(password: String): Boolean {
        // Strip the decoration people add to a weak stem: Password1! is not a new idea.
        // Order matters: map the leet digits to letters FIRST. Stripping non-letters up
        // front turns "P4ssw0rd" into "psswrd", and the check silently never fires.
        val stripped = password.lowercase(Locale.ROOT)
            .replace("0", "o").replace("1", "l").replace("3", "e")
            .replace("4", "a").replace("5", "s").replace("7", "t")
            .replace("@", "a").replace("\$", "s")
            .replace(Regex("[^a-z]"), "")

        if (stripped.length < 4) return false
        return COMMON_STEMS.any { stem -> stripped.contains(stem) }
    }

    /** "abcabcabc", "aaaaaaaa" — long, but with almost no entropy. */
    private fun isSingleRepeatedUnit(password: String): Boolean {
        if (password.length < 4) return false
        for (unit in 1..password.length / 2) {
            if (password.length % unit != 0) continue
            val piece = password.substring(0, unit)
            if (password.chunked(unit).all { it == piece }) return true
        }
        return false
    }

    /** "123456", "abcdef", "qwerty" run the other way too. */
    private fun isSequential(password: String): Boolean {
        if (password.length < 4) return false
        val chars = password.lowercase(Locale.ROOT)

        val ascending = chars.zipWithNext().all { (a, b) -> b - a == 1 }
        val descending = chars.zipWithNext().all { (a, b) -> a - b == 1 }
        if (ascending || descending) return true

        val rows = listOf("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")
        return rows.any { row -> row.contains(chars) || row.reversed().contains(chars) }
    }

    /**
     * The bar for a MASTER password, which is stricter than for a site password: there is
     * no reset link behind it, and if it's guessed then everything is.
     */
    fun masterPasswordIssues(password: String, score: Int, email: String): List<String> {
        val issues = mutableListOf<String>()
        if (password.length < MASTER_PASSWORD_MIN_LENGTH) {
            issues += "Use at least $MASTER_PASSWORD_MIN_LENGTH characters."
        }
        val localPart = email.substringBefore('@')
        if (localPart.isNotBlank() && password.lowercase(Locale.ROOT)
                .contains(localPart.lowercase(Locale.ROOT))
        ) {
            issues += "Don't build it out of your email address."
        }
        if (score < MASTER_PASSWORD_MIN_SCORE && password.length >= MASTER_PASSWORD_MIN_LENGTH) {
            issues += "Too predictable — try a passphrase of four or five random words."
        }
        return issues
    }
}
