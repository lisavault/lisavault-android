package com.lisavault.app.data.api

import com.lisavault.app.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * HTTP client for the bitsaver API — the Kotlin counterpart of the web's
 * `lib/api/client.ts`, with the same token discipline:
 *
 *   - the short-lived **access token lives in memory only** and dies with the process;
 *   - the **refresh token** is the persisted session (see [TokenStore]) and is useless
 *     on its own — it yields a session, never the vault, which needs the master password
 *     the server has never seen;
 *   - a 401 triggers **one** silent refresh and a replay of the original request.
 *
 * Concurrent 401s are collapsed behind a mutex so ten parallel calls can't mint ten
 * sessions.
 */
class ApiException(
    val status: Int,
    override val message: String,
) : Exception(message)

class ApiClient(
    private val tokenStore: TokenStore,
    private val baseUrl: String = BuildConfig.API_BASE,
) {

    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
        coerceInputValues = true
    }

    /**
     * Shared with [com.lisavault.app.security.BreachChecker], which talks to HIBP directly.
     * One connection pool and one set of timeouts, rather than a second client.
     */
    val http = OkHttpClient.Builder()
        // Argon2 happens on-device, so these cover network only. Generous enough for a
        // slow mobile connection without hanging the UI indefinitely.
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    /** In memory only — never written to disk. */
    @Volatile
    private var accessToken: String? = null

    private val refreshMutex = Mutex()

    /** Called when refreshing fails for good, so the app can drop to signed-out. */
    var onSessionLost: (() -> Unit)? = null

    fun setAccessToken(token: String?) { accessToken = token }

    fun hasSession(): Boolean = tokenStore.refreshToken != null

    fun clearTokens() {
        accessToken = null
        tokenStore.refreshToken = null
    }

    // ── request plumbing ────────────────────────────────────────

    suspend inline fun <reified Req, reified Res> post(
        path: String,
        body: Req,
        authenticated: Boolean = true,
    ): Res = request(path, "POST", json.encodeToString(body), authenticated)

    suspend inline fun <reified Res> post(path: String, authenticated: Boolean = true): Res =
        request(path, "POST", "{}", authenticated)

    suspend inline fun <reified Res> get(path: String, authenticated: Boolean = true): Res =
        request(path, "GET", null, authenticated)

    /** For the one endpoint that returns text rather than JSON (the HIBP range proxy). */
    suspend fun getText(path: String, authenticated: Boolean = true): String =
        execute(path, "GET", null, authenticated, retried = false)

    suspend inline fun <reified Req, reified Res> put(
        path: String,
        body: Req,
        authenticated: Boolean = true,
    ): Res = request(path, "PUT", json.encodeToString(body), authenticated)

    suspend inline fun <reified Req, reified Res> delete(
        path: String,
        body: Req? = null,
        authenticated: Boolean = true,
    ): Res = request(path, "DELETE", body?.let { json.encodeToString(it) }, authenticated)

    suspend inline fun <reified Res> request(
        path: String,
        method: String,
        body: String?,
        authenticated: Boolean,
    ): Res {
        val raw = execute(path, method, body, authenticated, retried = false)
        return if (Res::class == Unit::class) Unit as Res else json.decodeFromString(raw)
    }

    /**
     * Performs the call, refreshing once on a rejected session (401 or 403).
     *
     * `raw` rather than typed so the retry path is shared by every verb; callers decode.
     */
    suspend fun execute(
        path: String,
        method: String,
        body: String?,
        authenticated: Boolean,
        retried: Boolean,
    ): String = withContext(Dispatchers.IO) {
        val builder = Request.Builder()
            .url(baseUrl + path)
            .header("X-Device-Name", deviceName())

        when (method) {
            "GET" -> builder.get()
            "DELETE" -> builder.delete(body?.toRequestBody(jsonMedia))
            "PUT" -> builder.put((body ?: "{}").toRequestBody(jsonMedia))
            else -> builder.post((body ?: "{}").toRequestBody(jsonMedia))
        }

        if (authenticated) accessToken?.let { builder.header("Authorization", "Bearer $it") }

        val response = try {
            http.newCall(builder.build()).execute()
        } catch (error: IOException) {
            throw ApiException(0, "Could not reach the server. Check your connection.")
        }

        response.use {
            val text = it.body?.string().orEmpty()

            // Access tokens last 30 minutes; refresh once and replay.
            //
            // 403 counts too. An expired token used to come back 403 ("Forbidden:
            // Invalid or expired token") from the server's auth strategy rather than
            // 401, so unlocking after the vault auto-locked failed instead of silently
            // refreshing. The server now answers 401 for that; this keeps the client
            // right either way, and 403 is never a permissions verdict here — plan
            // gating is 402 and every other 403 comes from the same auth strategy.
            if ((it.code == 401 || it.code == 403) && authenticated && !retried) {
                return@withContext if (refreshSession()) {
                    execute(path, method, body, authenticated, retried = true)
                } else {
                    clearTokens()
                    onSessionLost?.invoke()
                    throw ApiException(401, "Your session expired. Please sign in again.")
                }
            }

            if (!it.isSuccessful) {
                val message = runCatching {
                    json.decodeFromString<ErrorResponse>(text).message
                }.getOrElse { "Something went wrong. Please try again." }
                throw ApiException(it.code, message)
            }

            text.ifBlank { "{}" }
        }
    }

    /** De-duplicated across concurrent callers. */
    suspend fun refreshSession(): Boolean = refreshMutex.withLock {
        val refreshToken = tokenStore.refreshToken ?: return@withLock false

        try {
            val request = Request.Builder()
                .url(baseUrl + "auth/refresh")
                .post(json.encodeToString(RefreshRequest(refreshToken)).toRequestBody(jsonMedia))
                .build()

            http.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return@withLock false
                val session = json.decodeFromString<SessionResponse>(response.body?.string().orEmpty())
                accessToken = session.accessToken
                // Refresh tokens rotate on every use; a copy stolen from disk stops
                // working the moment the real client refreshes.
                session.refreshToken?.let { tokenStore.refreshToken = it }
                true
            }
        } catch (error: Exception) {
            false
        }
    }

    fun applySession(accessToken: String?, refreshToken: String?) {
        this.accessToken = accessToken
        refreshToken?.let { tokenStore.refreshToken = it }
    }

    private fun deviceName(): String =
        "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}".trim()
            .replaceFirstChar { it.uppercase() }
            .take(100)
}
