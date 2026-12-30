package com.lisavault.app.vault

/**
 * What to tell somebody about their plan, on a platform that cannot sell them one.
 *
 * Pure and Compose-free so it can be tested on the JVM. Every string this produces is
 * user-visible, and the constraints on them are not stylistic:
 *
 * 🔴 **No price, ever.** Not "₹99", not "from ₹99", not "see our plans". A price in this
 *    app is an offer, and an offer that cannot be fulfilled through Play Billing is what
 *    gets a listing pulled.
 * 🔴 **No call to action, no link, no button.** This describes the account. It does not
 *    invite a purchase.
 * 🔴 **Never invent an upsell for a feature this app does not have.** Attachments,
 *    emergency access and shared collections are web-only; telling a phone user they are
 *    missing out on something they cannot use here is both annoying and pointless.
 *
 * What is left is genuinely useful and entirely safe: which plan you are on, whether it
 * is about to end, and where it is managed.
 */
object PlanPresentation {

    data class Display(
        /** "Free", "Premium", "Family" — the tier actually in force. */
        val planName: String,
        /** One line under it. Never contains a price or a CTA. */
        val detail: String,
        /** True when something needs the user's attention (payment failing, ending soon). */
        val needsAttention: Boolean = false,
    )

    private fun titleCase(tier: String) =
        tier.replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }

    /**
     * `state` is null while the request is in flight or if it failed.
     *
     * A failure must NOT be rendered as "Free": telling a paying customer they are on the
     * free plan because a network call timed out is a support ticket and a bad afternoon.
     * It degrades to the plan name with no claim attached.
     */
    fun of(state: SubscriptionState?, formatDate: (String) -> String): Display {
        if (state == null) {
            return Display(planName = "Your plan", detail = "Checking your plan…")
        }

        // The tier being APPLIED, not the one stored — see Entitlements.effectiveTier.
        val tier = state.entitlements.effectiveTier.ifBlank { "free" }
        val name = titleCase(tier)

        // While gating is off, everybody has everything; saying "Free" with no context
        // would understate what the account can actually do.
        if (!state.entitlements.paidLive) {
            return Display(name, "All features are currently unlocked on every account.")
        }

        if (tier == "free") {
            return Display(
                name,
                // Factual, and deliberately not an invitation. It names where plans live
                // without asking anybody to go and buy one.
                "Unlimited items, the authenticator, health reports and breach checking " +
                    "are included on every plan. Paid plans are managed from your account " +
                    "on the web.",
            )
        }

        // A plan granted by support rather than purchased — there is nothing to renew and
        // no billing for the user to go and look at.
        if (state.plan.provider == "manual") {
            return Display(name, "Granted to your account. There is nothing to renew.")
        }

        val sub = state.subscription
        val endsAt = sub?.currentPeriodEnd ?: state.plan.currentPeriodEnd

        val ending = sub?.cancelAtPeriodEnd == true || sub?.status == "cancelled"
        val failing = state.plan.status == "past_due" ||
            sub?.status == "halted" || sub?.status == "pending"

        val detail = when {
            failing && endsAt != null ->
                "A payment did not go through. Your plan keeps working until " +
                    "${formatDate(endsAt)} while it is retried."
            failing ->
                "A payment did not go through. Your plan keeps working while it is retried."
            ending && endsAt != null ->
                "Cancelled — you keep $name until ${formatDate(endsAt)}."
            ending -> "Cancelled — you keep $name until the end of the period you paid for."
            endsAt != null -> "Renews on ${formatDate(endsAt)}."
            else -> "Active."
        }

        return Display(name, detail, needsAttention = failing || ending)
    }

    /**
     * Where a user manages billing. Shown as plain text, never as a tappable link.
     *
     * The distinction matters: a sentence telling somebody their subscription lives on
     * their web account is information. A button that opens a checkout is a purchase
     * flow, and this app is not allowed to have one.
     */
    fun managedOn(brand: String, webBase: String): String {
        val host = webBase
            .removePrefix("https://")
            .removePrefix("http://")
            .trimEnd('/')
            .ifBlank { "the web" }
        return "$brand plans are managed on $host, from the same account you use here. " +
            "Any change you make there appears in this app the next time it syncs."
    }
}
