package com.lisavault.app

import android.content.Context
import com.lisavault.app.data.VaultCache
import com.lisavault.app.data.VaultRepository
import com.lisavault.app.data.api.ApiClient
import com.lisavault.app.data.api.LisaVaultApi
import com.lisavault.app.crypto.BiometricVaultKey
import com.lisavault.app.security.BreachChecker
import com.lisavault.app.data.api.LegacyKdfPins
import com.lisavault.app.data.api.TokenStore

/**
 * Manual dependency wiring.
 *
 * A DI framework would earn its keep in a larger app; here the whole graph is five
 * objects with one shared repository, and hand-wiring keeps the startup path obvious —
 * which matters when that path decides whether a vault is locked or open.
 */
class AppContainer(context: Context) {
    val tokenStore = TokenStore(context.applicationContext)
    val apiClient = ApiClient(tokenStore)
    val api = LisaVaultApi(apiClient)
    val cache = VaultCache(context.applicationContext)
    val vault = VaultRepository(api, apiClient, tokenStore, cache)

    init {
        // Retired state from an earlier build — see LegacyKdfPins.
        LegacyKdfPins.purge(context.applicationContext)
    }
    val biometrics = BiometricVaultKey(context.applicationContext)

    /**
     * Talks to HIBP directly, reusing the API client's OkHttp instance, and falls back to
     * our own proxy only if that fails. Either way it sends five hex characters.
     */
    val breachChecker = BreachChecker(
        http = apiClient.http,
        proxyRange = { prefix -> api.hibpRange(prefix) },
    )

    init {
        // A refresh that fails for good drops the app to signed-out rather than leaving
        // the UI half-authenticated and throwing 401s.
        apiClient.onSessionLost = { vault.lock() }
    }
}
