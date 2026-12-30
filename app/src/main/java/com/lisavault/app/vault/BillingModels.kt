package com.lisavault.app.vault

import kotlinx.serialization.Serializable

/**
 * Billing, as this app is allowed to know about it.
 *
 * ⚠️ PAYMENT IS WEB ONLY, DELIBERATELY. This app must never show a price, open a
 * checkout, or link to one. Directing users to an out-of-app payment method for digital
 * content is the single most reliable way to get a Play listing rejected or pulled, and
 * none of the paid features (attachments, emergency access, shared collections) exist in
 * this app anyway — so there is nothing here to sell and no reason to take the risk.
 *
 * What this DOES do is tell somebody the truth about their own account: which plan they
 * are on and when it renews. That is account information, not a storefront.
 */

@Serializable
data class Entitlements(
    /** What the account pays for. */
    val tier: String = "free",
    /**
     * What is being APPLIED right now — resolved server-side.
     *
     * ⚠️ Always display this, never `tier`. `tier` is what somebody bought; a cancelled
     * plan runs to the end of its period and a lapsed one is worth nothing, and only the
     * server knows which. Reading `tier` here would show "Premium" to an account that
     * expired months ago — and would be a second copy of an expiry rule that must not
     * drift from the one the server enforces on.
     */
    val effectiveTier: String = "free",
    /** False while everything is unlocked for everyone. */
    val paidLive: Boolean = false,
    val features: List<String> = emptyList(),
)

@Serializable
data class SubscriptionSummary(
    val tier: String = "",
    val interval: String = "",
    val status: String = "",
    val currentPeriodEnd: String? = null,
    /** Cancelled, but still running until `currentPeriodEnd`. */
    val cancelAtPeriodEnd: Boolean = false,
)

@Serializable
data class PlanState(
    val tier: String = "free",
    val status: String = "active",
    val currentPeriodEnd: String? = null,
    /** "razorpay" for a purchase, "manual" for a plan granted by support. */
    val provider: String? = null,
)

@Serializable
data class SubscriptionState(
    val plan: PlanState = PlanState(),
    val entitlements: Entitlements = Entitlements(),
    val subscription: SubscriptionSummary? = null,
)
