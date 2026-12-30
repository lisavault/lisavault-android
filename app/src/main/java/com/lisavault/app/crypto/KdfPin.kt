package com.lisavault.app.crypto

/**
 * Trust-on-first-use pinning for the account's KDF — the Android half of the web
 * client's `lib/crypto/kdf-pin.ts`. The RULES must match; only the storage differs.
 *
 * ── the problem ─────────────────────────────────────────────────────────────
 * `auth/prelogin` is necessarily unauthenticated: on a fresh install we cannot derive
 * anything until we know whether this account is Argon2id or PBKDF2, and only the server
 * knows. So the parameters of the computation we run ON THE SECRET are chosen by an
 * untrusted party, and authHash is on the wire before the wrapped key comes back — a
 * downgrade cannot be caught by the unwrap failing, because the hash has already gone.
 *
 * `KdfBounds` refuses parameters the server would not have accepted at registration,
 * which kills the catastrophic case (PBKDF2 with one iteration). It cannot kill the
 * subtle one: Argon2id-64MiB → PBKDF2-300k is a downgrade between two legitimate
 * configurations, and no stateless rule tells that apart from an account that genuinely
 * uses PBKDF2. Only history can.
 *
 * ⚠️ Pinning does NOT close the first-login window on a device that has never seen the
 * account — there is nothing to compare against yet. What it converts is a silent,
 * permanent downgrade into a one-shot one that any device with existing state refuses.
 * `assertConsistent` below is the only signal available in that first-use case.
 *
 * The real fix for the class is an augmented PAKE (OPAQUE), where no password-derived
 * value ever leaves the device. That is a protocol change, not a patch.
 */

/** Raised when the server offers weaker parameters than this device has already proven. */
class KdfDowngradeException(pinned: KdfParams, offered: KdfParams) : Exception(
    "Refusing to sign in: this device has previously unlocked this account with " +
        "${KdfPin.describe(pinned)}, but the server now says ${KdfPin.describe(offered)}, " +
        "which is weaker. Your master password has NOT been sent. This can mean the " +
        "connection is being tampered with — try a trusted network, and contact support " +
        "if it persists.",
)

/**
 * Raised when the pre-auth and post-auth parameter assertions disagree.
 *
 * 🔴 The only evidence of a downgrade available on a device with no pin. It arrives after
 * authHash has been sent, so it prevents nothing — what it does is stop the attack being
 * SILENT, which it otherwise is: the unwrap succeeds under the honest parameters in the
 * session response while authHash went out under the weak ones, and the user notices
 * nothing at all.
 */
class KdfMismatchException(prelogin: KdfParams, session: KdfParams) : Exception(
    "Sign-in aborted: the server said this account uses ${KdfPin.describe(prelogin)} " +
        "before authentication, then ${KdfPin.describe(session)} after. Those must be the " +
        "same value, so the connection may have been tampered with. Your vault was NOT " +
        "opened. Sign in from a trusted network and CHANGE YOUR MASTER PASSWORD — a " +
        "weakened hash of it may have been disclosed.",
)

object KdfPin {

    /**
     * Argon2id is strictly stronger than PBKDF2 for our purposes: it is memory-hard,
     * which is the property that denies an attacker cheap GPU parallelism. A move from
     * Argon2id to PBKDF2 is therefore always a downgrade, whatever the iteration counts.
     */
    private fun strength(type: String): Int = if (type == "argon2id") 1 else 0

    /**
     * Is [offered] weaker than [pinned]?
     *
     * Equal is fine. STRONGER IS FINE — refusing a legitimate upgrade (we raise the
     * defaults, or an account moves off the low-memory fallback) would be a lockout, and
     * that would be worse than the hole this closes.
     */
    fun isDowngrade(pinned: KdfParams, offered: KdfParams): Boolean {
        val po = strength(offered.type)
        val pp = strength(pinned.type)
        if (po < pp) return true
        if (po > pp) return false

        return if (offered.type == "pbkdf2") {
            offered.iterations < pinned.iterations
        } else {
            offered.memory < pinned.memory ||
                offered.iterations < pinned.iterations ||
                offered.parallelism < pinned.parallelism
        }
    }

    /**
     * 🔴 Call BEFORE the master password is fed to any derivation. The entire value of
     * this check is that nothing leaves the device when it throws.
     */
    fun assertNotDowngrade(pinned: KdfParams?, offered: KdfParams) {
        if (pinned != null && isDowngrade(pinned, offered)) {
            throw KdfDowngradeException(pinned, offered)
        }
    }

    /** On an honest server these are the same field of the same record, read twice. */
    fun matches(a: KdfParams, b: KdfParams): Boolean =
        a.type == b.type &&
            a.iterations == b.iterations &&
            a.memory == b.memory &&
            a.parallelism == b.parallelism

    fun assertConsistent(prelogin: KdfParams, session: KdfParams) {
        if (!matches(prelogin, session)) throw KdfMismatchException(prelogin, session)
    }

    /** Human-readable, for an error a user might actually read and report. */
    fun describe(kdf: KdfParams): String = if (kdf.type == "pbkdf2") {
        "PBKDF2 (${kdf.iterations} iterations)"
    } else {
        "Argon2id (${kdf.memory / 1024} MiB, ${kdf.iterations} passes)"
    }
}
