package com.lisavault.app.crypto

import kotlinx.serialization.Serializable
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * Key derivation — the Android half of the contract in the web client's `lib/crypto/kdf.ts`.
 *
 * Every constant here (the salt prefix, the HKDF info labels, the single PBKDF2 pass for
 * authHash) must match the web exactly. If any one differs, the derived key differs, the
 * vault fails to decrypt, and the user is told their password is wrong. That is why
 * `CryptoParityTest` asserts all of it against vectors generated from the web itself.
 */
@Serializable
data class KdfParams(
    val type: String = "argon2id",
    val iterations: Int = 3,
    val memory: Int = 65536,      // KiB
    val parallelism: Int = 4,
) {
    companion object {
        val ARGON2_DEFAULT = KdfParams("argon2id", 3, 65536, 4)
        val PBKDF2_DEFAULT = KdfParams("pbkdf2", 600_000, 0, 0)
    }
}

/** Thrown when the KDF cannot run at all — an environment fault, never a wrong password. */
class KdfUnavailableException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/**
 * 🔴 THE KDF IS A CONSTANT, NOT A SERVER-SUPPLIED VALUE.
 *
 * The structural fix for the downgrade attack reported 2026-09-08. That bug was possible
 * only because the KDF was PER-ACCOUNT: a fresh install could not know which one an
 * account used, so it asked the unauthenticated `auth/prelogin`, and authHash then went
 * out under whatever the server said. `KdfBounds` and `KdfPin` both DETECT a bad answer;
 * neither can help an install that has never seen the account, having nothing to compare
 * against.
 *
 * Removing the choice removes the question. Every account uses [ACCOUNT_KDF], every client
 * has it compiled in, and the server's answer is now only ever a CROSS-CHECK — never an
 * input to a computation on the master password.
 *
 * ⚠️ Must stay identical to `ACCOUNT_KDF` in the web client's `lib/crypto/kdf.ts`.
 * ⚠️ ACCOUNTS ONLY. An encrypted export archive carries its own parameters in its header
 * and must keep being read from there, or a backup written under other settings becomes
 * unopenable. The import path must NOT call this.
 */
object AccountKdf {
    val ACCOUNT_KDF: KdfParams = KdfParams.ARGON2_DEFAULT

    /**
     * Returns the one KDF every account uses, refusing any different assertion rather than
     * silently ignoring it — a genuine legacy account must surface as a support
     * conversation, never as a silent lockout or a silent downgrade.
     */
    fun resolve(asserted: KdfParams? = null): KdfParams {
        if (asserted != null && asserted != ACCOUNT_KDF) {
            throw KdfAssertionException(asserted)
        }
        return ACCOUNT_KDF
    }
}

/** Thrown when the server states account parameters that are not the ones every account uses. */
class KdfAssertionException(asserted: KdfParams) : Exception(
    "Sign-in aborted: this account is expected to use Argon2id " +
        "(${AccountKdf.ACCOUNT_KDF.memory / 1024} MiB, ${AccountKdf.ACCOUNT_KDF.iterations} passes), " +
        "but the server states ${asserted.type} (iterations=${asserted.iterations}, " +
        "memory=${asserted.memory}). Your master password has NOT been sent. If this persists " +
        "on a trusted network, contact support — do not keep retrying.",
)

/**
 * Thrown when the server asserts KDF parameters we refuse to run. Never a credentials
 * problem — callers must NOT surface it as an incorrect master password.
 */
class KdfRejectedException(message: String) :
    Exception("$message This is not a problem with your master password.")

/**
 * The bounds a KDF answer must satisfy before we will run it.
 *
 * 🔴 THE PARAMETERS ARE AN UNTRUSTED INPUT. `auth/prelogin` is unauthenticated, so on a
 * fresh install the server tells us which KDF this account uses *before* we derive
 * anything and *before* authHash goes out. A hostile server answering
 * `{ type: "pbkdf2", iterations: 1 }` would receive a salted single SHA-256 of the master
 * password, and the wrapped key failing to open afterwards is far too late — the hash has
 * already been sent.
 *
 * This matters MORE here than on the web: this app is delivered signed by Play, so a
 * compromised API server cannot change its code. Without this check the server could pick
 * the cracking cost of every user's master password.
 *
 * The numbers mirror `normalizeKdf` in the server's `utils/validate.js` — the bounds it
 * enforces at REGISTRATION — so nothing legitimately registered can ever be refused, and
 * they must stay in step with `KDF_BOUNDS` in the web client's `lib/crypto/kdf.ts`.
 */
object KdfBounds {
    const val ARGON2_MIN_ITERATIONS = 2
    const val ARGON2_MAX_ITERATIONS = 10
    const val ARGON2_MIN_MEMORY = 16384      // KiB
    const val ARGON2_MAX_MEMORY = 1048576
    const val ARGON2_MIN_PARALLELISM = 1
    const val ARGON2_MAX_PARALLELISM = 16
    const val PBKDF2_MIN_ITERATIONS = 300_000
    const val PBKDF2_MAX_ITERATIONS = 5_000_000

    /**
     * Refuse parameters outside the bounds above. Called from `deriveMasterKey`, the one
     * place every password-derived value on this client passes through.
     */
    fun assertWithinBounds(kdf: KdfParams) {
        when (kdf.type) {
            "pbkdf2" -> if (kdf.iterations !in PBKDF2_MIN_ITERATIONS..PBKDF2_MAX_ITERATIONS) {
                throw KdfRejectedException(
                    "Refusing to sign in: the server asked for PBKDF2 with ${kdf.iterations} " +
                        "iterations, outside the permitted " +
                        "$PBKDF2_MIN_ITERATIONS-$PBKDF2_MAX_ITERATIONS.",
                )
            }

            "argon2id" -> if (
                kdf.iterations !in ARGON2_MIN_ITERATIONS..ARGON2_MAX_ITERATIONS ||
                kdf.memory !in ARGON2_MIN_MEMORY..ARGON2_MAX_MEMORY ||
                kdf.parallelism !in ARGON2_MIN_PARALLELISM..ARGON2_MAX_PARALLELISM
            ) {
                throw KdfRejectedException(
                    "Refusing to sign in: the server asked for Argon2id with " +
                        "iterations=${kdf.iterations}, memory=${kdf.memory} KiB, " +
                        "parallelism=${kdf.parallelism}, outside the permitted range.",
                )
            }

            else -> throw KdfRejectedException(
                "Refusing to sign in: unknown key-derivation function \"${kdf.type}\".",
            )
        }
    }
}

object Kdf {

    /**
     * The per-account salt. Derived from the email rather than stored, so the client can
     * compute it before fetching anything. Normalisation (trim + lowercase) is part of
     * the contract — differ here and every key differs.
     */
    fun saltForEmail(email: String): ByteArray =
        Encoding.utf8("bitsaver:${email.trim().lowercase()}")

    /**
     * masterKey = KDF(masterPassword, salt = derived from email)
     *
     * The root of everything. Never stored, never transmitted, held only long enough to
     * derive the two values below.
     */
    fun deriveMasterKey(
        masterPassword: String,
        email: String,
        kdf: KdfParams = KdfParams.ARGON2_DEFAULT,
    ): ByteArray {
        // Every password-derived value on this client — authHash, the vault key, the
        // export key — funnels through here, so this is the one place the check has to be.
        KdfBounds.assertWithinBounds(kdf)

        val salt = saltForEmail(email)

        return try {
            if (kdf.type == "pbkdf2") {
                pbkdf2(masterPassword.toCharArray(), salt, kdf.iterations, 32)
            } else {
                val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                    .withIterations(kdf.iterations)
                    .withMemoryAsKB(kdf.memory)
                    .withParallelism(kdf.parallelism)
                    .withSalt(salt)
                    .build()

                val generator = Argon2BytesGenerator().apply { init(params) }
                ByteArray(32).also {
                    // Argon2 hashes the UTF-8 bytes of the password; the web passes a
                    // JS string that hash-wasm encodes as UTF-8 the same way.
                    generator.generateBytes(Encoding.utf8(masterPassword), it)
                }
            }
        } catch (error: OutOfMemoryError) {
            // 64 MiB on a memory-constrained device. Surface it as what it is rather
            // than letting it read as a credentials problem.
            throw KdfUnavailableException(
                "Not enough memory to unlock your vault on this device. " +
                    "Try closing other apps and unlocking again.",
                error,
            )
        } catch (error: Exception) {
            throw KdfUnavailableException("Could not run key derivation: ${error.message}", error)
        }
    }

    /**
     * authHash = PBKDF2-SHA256(masterKey, salt = masterPassword, 1 iteration)
     *
     * The only password-derived value the server ever sees, and a dead end: one pass keyed
     * by the master key, which the server does not have. One iteration is deliberate — the
     * expensive work already happened in deriveMasterKey. This step exists purely so the
     * transmitted value differs from the key that actually unwraps the vault.
     */
    fun deriveAuthHash(masterKey: ByteArray, masterPassword: String): String {
        // PBEKeySpec takes a char[] and internally encodes as UTF-8 via the SunJCE/
        // AndroidKeyStore provider — matching WebCrypto's PBKDF2 over the raw key bytes.
        val bits = pbkdf2Raw(masterKey, Encoding.utf8(masterPassword), 1, 32)
        return Encoding.toBase64(bits)
    }

    /** The key that wraps the vault key. Derived locally, never transmitted. */
    fun deriveStretchedMasterKey(masterKey: ByteArray): ByteArray =
        hkdf(masterKey, "bitsaver-wrap-v1", 32)

    /**
     * HKDF-SHA256 (RFC 5869) — extract then expand.
     *
     * Splits one secret into several independent keys. Given the output for one `info`
     * label you learn nothing about another, which is what lets the Recovery Kit hand the
     * server a *verifier* while the *key* never leaves the device.
     */
    fun hkdf(
        ikm: ByteArray,
        info: String,
        length: Int = 32,
        salt: ByteArray = ByteArray(0),
    ): ByteArray {
        val prk = Hmac.sha256(if (salt.isEmpty()) ByteArray(32) else salt, ikm)

        val infoBytes = Encoding.utf8(info)
        val output = ByteArray(length)
        var previous = ByteArray(0)
        var generated = 0
        var counter = 1

        while (generated < length) {
            val input = previous + infoBytes + byteArrayOf(counter.toByte())
            previous = Hmac.sha256(prk, input)
            val take = minOf(previous.size, length - generated)
            previous.copyInto(output, generated, 0, take)
            generated += take
            counter++
        }
        return output
    }

    // ── PBKDF2 ──────────────────────────────────────────────────
    private fun pbkdf2(password: CharArray, salt: ByteArray, iterations: Int, bytes: Int): ByteArray {
        val spec = PBEKeySpec(password, salt, iterations, bytes * 8)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }

    /**
     * PBKDF2 over raw key BYTES rather than a password string.
     *
     * `PBEKeySpec` only accepts a char[], and converting arbitrary key bytes to chars is
     * lossy — it would silently produce a different result from WebCrypto, which derives
     * straight from the raw bytes. So this implements PBKDF2-HMAC-SHA256 directly.
     */
    internal fun pbkdf2Raw(key: ByteArray, salt: ByteArray, iterations: Int, bytes: Int): ByteArray {
        val output = ByteArray(bytes)
        var generated = 0
        var block = 1

        while (generated < bytes) {
            val blockIndex = byteArrayOf(
                (block ushr 24).toByte(), (block ushr 16).toByte(),
                (block ushr 8).toByte(), block.toByte(),
            )
            var u = Hmac.sha256(key, salt + blockIndex)
            val t = u.copyOf()
            for (i in 2..iterations) {
                u = Hmac.sha256(key, u)
                for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
            }
            val take = minOf(t.size, bytes - generated)
            t.copyInto(output, generated, 0, take)
            generated += take
            block++
        }
        return output
    }
}
