package com.lisavault.app.vault

import kotlinx.serialization.Serializable

/**
 * Invite friends → a year of Premium (`GET account/referral`).
 *
 * Every number comes from the server, so the offer has one home (`REFERRAL` in the
 * server's referral.service.js) and this screen can never promise something different.
 *
 * ⚠️ Same Play rule as [PlanPresentation]: this is a free reward, not a storefront. No
 * price, no buy wording, no link to a payment page. `InvitePresentationTest` generates
 * every string below and fails on any of them.
 */

@Serializable
data class ReferralReward(
    /** none · active · waiting · ended */
    val state: String = "none",
    val until: String? = null,
)

@Serializable
data class ReferralFriend(
    /** Masked by the server. */
    val email: String = "",
    val joinedAt: String = "",
    val counted: Boolean = false,
)

@Serializable
data class ReferralStatus(
    val code: String = "",
    val friendsNeeded: Int = 0,
    val itemsToCount: Int = 0,
    val rewardDays: Int = 0,
    val joined: Int = 0,
    val qualified: Int = 0,
    val reward: ReferralReward = ReferralReward(),
    val friends: List<ReferralFriend> = emptyList(),
)

object InvitePresentation {

    /** The same link the web app makes: `<site>/?ref=CODE`. */
    fun link(webBase: String, code: String): String = "${webBase.trimEnd('/')}/?ref=$code"

    /** What goes to WhatsApp. Mirrors the web's `inviteMessage`. */
    fun message(brand: String, link: String): String =
        "I keep my passwords in $brand. It also lets you send a password as a link that " +
            "deletes itself, instead of pasting it in WhatsApp. It is free: $link"

    /** For a friend who installs the app first: the code they can type on sign-up. */
    fun codeLine(status: ReferralStatus): String =
        "Your invite code is ${status.code}. A friend signing up in the app can type it."

    fun headline(status: ReferralStatus): String =
        "When ${status.friendsNeeded} friends join with your link and each save " +
            "${status.itemsToCount} items, you get a year of Premium free. No card needed."

    /** Every condition, stated before anybody shares anything. */
    fun rules(status: ReferralStatus): List<String> = listOf(
        "Anyone who signs up after opening your link counts as your friend.",
        "A friend counts once they have saved ${status.itemsToCount} items of their own.",
        "One free year per account.",
        "If you are already on a paid plan, the free year waits and starts by itself when that plan ends.",
        "We show you only part of a friend’s email address, and we never see what they save.",
    )

    fun counted(status: ReferralStatus): Int = minOf(status.qualified, status.friendsNeeded)

    fun progressTitle(status: ReferralStatus): String =
        "${counted(status)} of ${status.friendsNeeded} friends counted"

    fun friendStatus(friend: ReferralFriend, status: ReferralStatus): String =
        if (friend.counted) "Counted" else "Has not saved ${status.itemsToCount} items yet"

    /** Null while nothing has been earned. */
    fun reward(status: ReferralStatus, formatDate: (String) -> String): String? =
        when (status.reward.state) {
            "active" -> status.reward.until
                ?.let { "You earned a year of Premium. It runs until ${formatDate(it)}." }
                ?: "You earned a year of Premium."
            "waiting" -> "You earned a year of Premium. It starts by itself when your current plan ends."
            "ended" -> "You earned a year of Premium with your invites. That year has ended."
            else -> null
        }
}
