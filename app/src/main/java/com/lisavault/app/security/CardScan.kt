package com.lisavault.app.security

/**
 * Reading a payment card from the words a camera saw. Pure rules, no Android — the text
 * comes from the on-device reader in `CardScannerDialog`.
 *
 * Two kinds of card are in use: everything printed on one side, or the number on one side
 * and the rest (often the security code) on the other. So a scan is a [Session] that keeps
 * collecting while the person turns the card over, and each detail is accepted only after
 * it was read the same way twice — one blurred frame must not put a wrong digit in a vault.
 *
 * The result is a suggestion for the editor. The person sees every field and can correct
 * it before saving; nothing here writes to the vault.
 *
 * A future iOS app must read cards by the same rules (`CardScanTest` holds the cases).
 */
object CardScan {

    data class Reading(
        val number: String? = null,
        val expMonth: String? = null,
        val expYear: String? = null,
        val name: String? = null,
        val code: String? = null,
    )

    /** Luhn check: the last digit of every real card number is a checksum of the others. */
    fun luhn(digits: String): Boolean {
        if (digits.length !in 13..19 || digits.any { it !in '0'..'9' }) return false
        var sum = 0
        digits.reversed().forEachIndexed { index, c ->
            var d = c - '0'
            if (index % 2 == 1) { d *= 2; if (d > 9) d -= 9 }
            sum += d
        }
        return sum % 10 == 0
    }

    /** The network, from the first digits. Empty when unknown — never a guess. */
    fun brand(number: String): String {
        val n = number.filter { it in '0'..'9' }
        fun prefix(len: Int) = n.take(len).toIntOrNull() ?: -1
        return when {
            n.startsWith("34") || n.startsWith("37") -> "American Express"
            n.startsWith("4") -> "Visa"
            prefix(2) in 51..55 || prefix(4) in 2221..2720 -> "Mastercard"
            n.startsWith("60") || n.startsWith("65") || n.startsWith("81") || n.startsWith("82") || n.startsWith("508") -> "RuPay"
            n.startsWith("36") || n.startsWith("38") || prefix(3) in 300..305 -> "Diners Club"
            n.startsWith("35") -> "JCB"
            else -> ""
        }
    }

    /** Letters a camera commonly reads in place of digits, on a line that is otherwise digits. */
    private fun asDigits(text: String): String? {
        val mapped = buildString {
            for (c in text) when (c) {
                in '0'..'9' -> append(c)
                'O', 'o', 'D' -> append('0')
                'I', 'l', '|' -> append('1')
                'S' -> append('5')
                'B' -> append('8')
                'Z' -> append('2')
                ' ', '-', '.' -> Unit
                else -> return null
            }
        }
        // Mostly real digits, or "BOSS" would become a number.
        return mapped.takeIf { text.count { it in '0'..'9' } * 10 >= mapped.length * 7 }
    }

    private fun number(lines: List<String>): String? {
        // On one line: "4111 1111 1111 1111".
        lines.forEach { line -> asDigits(line)?.takeIf(::luhn)?.let { return it } }
        // Stacked in rows of four, as newer cards print it.
        val groups = lines.map { asDigits(it) }
        for (start in groups.indices) {
            var joined = ""
            for (i in start until minOf(start + 5, groups.size)) {
                val g = groups[i]?.takeIf { it.length in 3..6 } ?: break
                joined += g
                if (luhn(joined) && joined.length >= 15) return joined
            }
        }
        return null
    }

    private val EXPIRY = Regex("""(?<!\d)(0[1-9]|1[0-2])\s?[/\-]\s?(20\d{2}|\d{2})(?!\d)""")

    /** The latest month/year on the card: "valid from" is earlier than "valid thru". */
    private fun expiry(lines: List<String>, thisYear: Int): Pair<String, String>? = lines
        .flatMap { EXPIRY.findAll(it).toList() }
        .map { m -> m.groupValues[1] to m.groupValues[2].let { if (it.length == 2) "20$it" else it } }
        .filter { (_, year) -> year.toInt() in (thisYear - 15)..(thisYear + 20) }
        .maxByOrNull { (month, year) -> year.toInt() * 12 + month.toInt() }

    private val NOT_A_NAME = setOf(
        "BANK", "VISA", "MASTERCARD", "MAESTRO", "RUPAY", "AMERICAN", "EXPRESS", "DINERS", "DEBIT", "CREDIT", "CARD",
        "PLATINUM", "GOLD", "CLASSIC", "TITANIUM", "SIGNATURE", "WORLD", "BUSINESS", "PREMIUM", "SELECT", "REWARDS",
        "VALID", "THRU", "THROUGH", "FROM", "UPTO", "MONTH", "YEAR", "EXPIRES", "EXPIRY", "END", "GOOD", "SINCE", "MEMBER",
        "INTERNATIONAL", "ELECTRONIC", "USE", "ONLY", "AUTHORIZED", "AUTHORISED", "CUSTOMER", "CARE", "CVV", "CVC",
        "INDIA", "LIMITED", "LTD", "NOT", "TRANSFERABLE", "CONTACTLESS", "PAY", "FINANCE", "SERVICES", "THIS", "THE",
    )

    /** A line of capital letters that is not print from the bank. The last one: names sit low on a card. */
    private fun name(lines: List<String>): String? = lines
        .map { it.trim().replace(Regex("""\s+"""), " ") }
        .lastOrNull { line ->
            line.length in 4..26 &&
                line.all { it.isLetter() || it == ' ' || it == '.' } &&
                line.count { it.isLetter() } >= 4 &&
                line == line.uppercase() &&
                line.split(' ', '.').none { it in NOT_A_NAME }
        }

    private val LABELLED_CODE = Regex("""(?i)\b(?:CVV2?|CVC2?|CID|SECURITY CODE)\b\D{0,3}(\d{3,4})(?!\d)""")

    /**
     * The security code: a number next to its label, or else the ONE short number standing
     * alone on this side. Two candidates means no answer — a guess here is worse than a blank.
     */
    private fun code(lines: List<String>, length: Int, used: Set<String>): String? {
        lines.forEach { line -> LABELLED_CODE.find(line)?.let { return it.groupValues[1] } }
        val alone = lines.map { it.trim() }.filter { it.length == length && it.all { c -> c in '0'..'9' } && it !in used }.distinct()
        return alone.singleOrNull()
    }

    /** What one frame says. [lines] are the lines of text the camera read, top to bottom. */
    fun read(lines: List<String>, thisYear: Int, knownNumber: String? = null): Reading {
        val number = number(lines)
        val expiry = expiry(lines, thisYear)
        val amex = (number ?: knownNumber).orEmpty().let { it.startsWith("34") || it.startsWith("37") }
        // Rows of a stacked number are short numbers too; they are not the code.
        val stacked = if (number != null) lines.mapNotNull { asDigits(it) }.filter { number.contains(it) }.toSet() else emptySet()
        return Reading(
            number = number,
            expMonth = expiry?.first,
            expYear = expiry?.second,
            name = name(lines),
            code = code(lines, if (amex) 4 else 3, stacked),
        )
    }

    /** One scan, across as many frames and sides as it takes. */
    class Session(private val thisYear: Int, private val needed: Int = 2) {
        private val numbers = HashMap<String, Int>()
        private val expiries = HashMap<Pair<String, String>, Int>()
        private val names = HashMap<String, Int>()
        private val codes = HashMap<String, Int>()

        private fun <T> HashMap<T, Int>.vote(value: T?) { if (value != null) this[value] = (this[value] ?: 0) + 1 }
        private fun <T> HashMap<T, Int>.winner(): T? = entries.filter { it.value >= needed }.maxByOrNull { it.value }?.key

        fun add(lines: List<String>): Reading {
            val reading = read(lines, thisYear, numbers.winner())
            numbers.vote(reading.number)
            if (reading.expMonth != null && reading.expYear != null) expiries.vote(reading.expMonth to reading.expYear)
            names.vote(reading.name)
            codes.vote(reading.code)
            return result()
        }

        fun result(): Reading {
            val expiry = expiries.winner()
            return Reading(numbers.winner(), expiry?.first, expiry?.second, names.winner(), codes.winner())
        }

        fun complete(): Boolean = result().let { it.number != null && it.expMonth != null && it.name != null && it.code != null }
    }
}
