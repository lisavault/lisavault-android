package com.lisavault.app.vault

/**
 * Share a vault item as a Send link.
 *
 * A Send carries TEXT, so sharing an item means writing the chosen fields out as text and
 * sending that. The link holds a COPY made at that moment: editing the item later changes
 * nothing the recipient sees, and deleting the Send does not touch the item.
 *
 * 🔴 The Kotlin mirror of the web's `lib/vault/share.ts`. Same fields, same order, same
 * defaults, same text — `ItemShareTest` and the web's `share.test.ts` pin the same expected
 * strings. iOS must match both.
 *
 * Defaults: what the other person needs to sign in or use the item is ticked; the
 * authenticator key, custom fields and notes are NOT (a secure note's own text is).
 */
data class ShareField(
    /** Stable within one item — the checkbox key. */
    val id: String,
    val label: String,
    val value: String,
    /** Mask the value in the picker. */
    val secret: Boolean,
    /** Ticked when the screen opens. */
    val on: Boolean,
)

object ItemShare {
    const val MAX_CHARS = 10_000

    fun fields(cipher: DecryptedCipher): List<ShareField> {
        val out = ArrayList<ShareField>()
        fun add(id: String, label: String, value: String?, secret: Boolean, on: Boolean) {
            val v = value.orEmpty().trim()
            if (v.isNotEmpty()) out.add(ShareField(id, label, v, secret, on))
        }
        fun joined(separator: String, vararg parts: String?) =
            parts.map { it.orEmpty().trim() }.filter { it.isNotEmpty() }.joinToString(separator)

        val data = cipher.data
        when (cipher.type) {
            CipherType.LOGIN -> data.login?.let { login ->
                add("username", "Username", login.username, secret = false, on = true)
                add("password", "Password", login.password, secret = true, on = true)
                login.uris.forEachIndexed { i, u -> add("uri-$i", "Website", u.uri, secret = false, on = true) }
                add("totp", "Authenticator key", login.totp, secret = true, on = false)
            }
            CipherType.CARD -> data.card?.let { card ->
                add("cardholder", "Cardholder", card.cardholderName, secret = false, on = true)
                add("number", "Card number", card.number, secret = true, on = true)
                add("expires", "Expires", joined("/", card.expMonth, card.expYear), secret = false, on = true)
                add("code", "Security code", card.code, secret = true, on = true)
            }
            CipherType.IDENTITY -> data.identity?.let { id ->
                add("name", "Name", joined(" ", id.title, id.firstName, id.lastName), secret = false, on = true)
                add("email", "Email", id.email, secret = false, on = true)
                add("phone", "Phone", id.phone, secret = false, on = true)
                add("pan", "PAN", id.panNumber, secret = true, on = true)
                add("aadhaar", "Aadhaar", id.aadhaarNumber, secret = true, on = true)
                add("passport", "Passport", id.passportNumber, secret = true, on = true)
                add("licence", "Driving licence", id.licenseNumber, secret = true, on = true)
                add(
                    "address", "Address",
                    joined(", ", id.address1, id.address2, id.city, id.state, id.postalCode, id.country),
                    secret = false, on = true,
                )
                add("company", "Company", id.company, secret = false, on = true)
            }
        }

        data.fields.forEachIndexed { i, f ->
            if (f.name.trim().isNotEmpty()) add("field-$i", f.name.trim(), f.value, f.type == "hidden", on = false)
        }

        add("notes", "Notes", data.notes, secret = false, on = cipher.type == CipherType.NOTE)
        return out
    }

    /** The text that goes into the Send: the item's name, then one line per chosen field. */
    fun text(name: String, fields: List<ShareField>, chosen: Set<String>): String {
        val lines = ArrayList<String>()
        if (name.trim().isNotEmpty()) lines.add(name.trim())
        for (f in fields) {
            if (f.id !in chosen) continue
            lines.add(if (f.value.contains('\n')) "${f.label}:\n${f.value}" else "${f.label}: ${f.value}")
        }
        return lines.joinToString("\n")
    }

    fun defaultChosen(fields: List<ShareField>): Set<String> = fields.filter { it.on }.map { it.id }.toSet()
}
