package com.lisavault.app.passkey

import com.lisavault.app.autofill.AutofillParser
import com.lisavault.app.vault.CipherData
import com.lisavault.app.vault.CipherType
import com.lisavault.app.vault.DecryptedCipher
import com.lisavault.app.vault.Fido2Credential
import com.lisavault.app.vault.LoginData
import com.lisavault.app.vault.LoginUri
import com.lisavault.app.vault.primaryHost

/**
 * Where passkeys live in the vault: inside login items. Pure rules, no Android.
 *
 * A passkey is never shown, copied, shared or exported on its own — it is used only by
 * [WebAuthn.assert], after the person has been verified.
 */
object PasskeyStore {

    data class Stored(val cipher: DecryptedCipher, val credential: Fido2Credential)

    /** Every usable passkey: not in the trash, readable, complete. */
    fun all(ciphers: List<DecryptedCipher>): List<Stored> = ciphers
        .filter { it.deletedAt == null && it.decryptError == null && it.type == CipherType.LOGIN }
        .flatMap { cipher ->
            cipher.data.login?.fido2Credentials.orEmpty()
                .filter { it.credentialId.isNotBlank() && it.keyValue.isNotBlank() && it.rpId.isNotBlank() }
                .map { Stored(cipher, it) }
        }

    /** Passkeys a sign-in request for [rpId] may use. */
    fun forRequest(ciphers: List<DecryptedCipher>, rpId: String, allowIds: List<String>): List<Stored> =
        all(ciphers).filter { WebAuthn.matching(listOf(it.credential), rpId, allowIds).isNotEmpty() }

    fun find(ciphers: List<DecryptedCipher>, cipherId: String, credentialId: String): Stored? =
        all(ciphers).firstOrNull { it.cipher.id == cipherId && it.credential.credentialId == credentialId }

    /** True when one of the passkeys the website told us to exclude is already here. */
    fun alreadyRegistered(ciphers: List<DecryptedCipher>, rpId: String, excludeIds: List<String>): Boolean =
        excludeIds.isNotEmpty() && forRequest(ciphers, rpId, excludeIds).isNotEmpty()

    /** Logins for the same website, where a new passkey could be kept. Same username first. */
    fun candidates(ciphers: List<DecryptedCipher>, rpId: String, userName: String): List<DecryptedCipher> = ciphers
        .filter { it.deletedAt == null && it.decryptError == null && it.type == CipherType.LOGIN && it.data.login != null }
        .filter { cipher -> cipher.primaryHost()?.let { AutofillParser.domainsMatch(it, rpId) } == true }
        .sortedByDescending { it.data.login?.username.orEmpty().equals(userName, ignoreCase = true) && userName.isNotBlank() }

    /** The candidate to pre-select: only a login with the very same username. Otherwise a new login. */
    fun preselected(candidates: List<DecryptedCipher>, userName: String): DecryptedCipher? =
        candidates.firstOrNull { userName.isNotBlank() && it.data.login?.username.orEmpty().equals(userName, ignoreCase = true) }

    /**
     * [data] with [credential] added. A passkey for the same website and the same account
     * (user handle) is replaced — that is what the website asked for by registering again.
     * Nothing else in the item changes.
     */
    fun withPasskey(data: CipherData, credential: Fido2Credential): CipherData {
        val login = data.login ?: LoginData()
        val kept = login.fido2Credentials.orEmpty().filterNot {
            it.rpId.equals(credential.rpId, ignoreCase = true) && it.userHandle == credential.userHandle
        }
        return data.copy(login = login.copy(fido2Credentials = kept + credential))
    }

    /** [data] without that passkey. The login, its password and its history stay. */
    fun withoutPasskey(data: CipherData, credentialId: String): CipherData {
        val login = data.login ?: return data
        val kept = login.fido2Credentials.orEmpty().filterNot { it.credentialId == credentialId }
        return data.copy(login = login.copy(fido2Credentials = kept.ifEmpty { null }))
    }

    /** A new login item holding only the passkey. */
    fun newLogin(credential: Fido2Credential): CipherData = CipherData(
        name = credential.rpName.ifBlank { credential.rpId },
        login = LoginData(
            username = credential.userName,
            uris = listOf(LoginUri("https://${credential.rpId}")),
            fido2Credentials = listOf(credential),
        ),
    )

    /** The line shown for a passkey in pickers: the account name, or the website when there is none. */
    fun label(credential: Fido2Credential): String =
        credential.userName.ifBlank { credential.userDisplayName }.ifBlank { credential.rpId }
}
