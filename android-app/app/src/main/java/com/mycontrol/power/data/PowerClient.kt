package com.mycontrol.power.data

import com.mycontrol.power.model.AuditEntry
import com.mycontrol.power.model.PowerAction
import com.mycontrol.power.model.PowerResponse
import com.mycontrol.power.model.PowerState
import com.mycontrol.power.model.StatusPayload
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import org.json.JSONObject

/** Thrown when the agent/gateway answers 401 — unauthenticated, no action taken. */
class AuthException(message: String) : IOException(message)

/**
 * Trust handling for the agent/gateway self-signed certificates.
 *
 * PROTOCOL.md binds the agent (port 18741) and the gateway (port 18742) to TLS
 * with a self-signed certificate, LAN-only. A stock Android trust store would
 * reject those certificates, so connections to the agent/gateway use this
 * factory, which accepts the self-signed certificate presented by the paired
 * host. Scope is deliberately narrow:
 * - It is applied ONLY to connections made by [PowerClient] / [GatewayClient]
 *   to a user-entered LAN IP (or the configured gateway URL).
 * - It is NEVER used for any public-internet host.
 * - It does not disable HMAC authentication: every request is still signed
 *   with the pairing secret, and a 401 is honoured.
 * Future hardening: pin the agent certificate fingerprint shown at pairing time.
 */
object SelfSignedSsl {
    private val trustAllCerts: Array<TrustManager> = arrayOf(
        object : X509TrustManager {
            override fun checkClientTrusted(
                chain: Array<java.security.cert.X509Certificate>,
                authType: String
            ) {
            }

            override fun checkServerTrusted(
                chain: Array<java.security.cert.X509Certificate>,
                authType: String
            ) {
            }

            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> =
                arrayOf()
        }
    )

    private val socketFactory: SSLSocketFactory by lazy {
        val context = SSLContext.getInstance("TLS")
        context.init(null, trustAllCerts, SecureRandom())
        context.socketFactory
    }

    private val hostnameVerifier = HostnameVerifier { _: String, _: SSLSession -> true }

    fun socketFactory(): SSLSocketFactory = socketFactory
    fun hostnameVerifier(): HostnameVerifier = hostnameVerifier
}

/**
 * HMAC request signing, implemented EXACTLY as PROTOCOL.md specifies:
 *
 *   Authorization: Bearer <device_id>
 *   X-MyControl-Signature: <timestamp>:<nonce>:<hex-hmac-sha256>
 *
 * where the HMAC key is the pairing secret and the message is
 *   device_id + "\n" + timestamp + "\n" + nonce + "\n" + METHOD + "\n" +
 *   path + "\n" + sha256_hex(body)
 * Timestamp = unix seconds; body is "" for GET requests.
 */
object HmacAuth {
    fun sha256Hex(body: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(body.toByteArray(Charsets.UTF_8))
        return hash.joinToString("") { "%02x".format(it) }
    }

    fun sign(
        secretBase64: String,
        deviceId: String,
        method: String,
        path: String,
        body: String
    ): Triple<Long, String, String> {
        val timestamp = System.currentTimeMillis() / 1000L
        val nonce = UUID.randomUUID().toString()
        val message = deviceId + "\n" + timestamp + "\n" + nonce + "\n" +
            method + "\n" + path + "\n" + sha256Hex(body)
        // The HMAC key is the pairing secret STRING itself (its UTF-8
        // bytes), NOT the base64-decoded bytes. The canonical reference
        // shared/power_protocol.py::_hmac_key states the stored base64url
        // string is the canonical form, and the agent + gateway both use
        // the string bytes. Decoding here made every signature mismatch
        // (server audit: "bad_signature") even though pairing succeeded.
        val secretBytes = secretBase64.toByteArray(Charsets.UTF_8)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secretBytes, "HmacSHA256"))
        val signature = mac.doFinal(message.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        return Triple(timestamp, nonce, signature)
    }
}

/**
 * HTTP client for the Windows agent (LAN only, https://<ip>:18741).
 * Plain [HttpURLConnection] is used on purpose — no extra dependency — and all
 * calls are expected to run on Dispatchers.IO from the ViewModel.
 */
class PowerClient(
    private val baseUrl: String,
    private val deviceId: String,
    private val secretBase64: String
) {
    /** Authenticated GET /api/v1/status. Success here is the ONLY thing that proves "online". */
    fun getStatus(): Result<StatusPayload> = runCatching {
        val (code, text) = executeRaw(baseUrl, "GET", "/api/v1/status", null, deviceId, secretBase64)
        if (code == 401) throw AuthException("Unauthenticated (401) — pairing may have been revoked.")
        if (code != 200) throw IOException("GET /status failed: HTTP $code")
        val json = JSONObject(text)
        StatusPayload(
            desktopName = json.optString("desktop_name", ""),
            powerState = PowerState.fromWire(json.optString("power_state", "online")),
            lastSeen = if (json.has("last_seen")) json.optString("last_seen") else null,
            wolAvailable = json.optBoolean("wol_available", false),
            mac = json.optString("mac", ""),
            ip = json.optString("ip", ""),
            version = json.optString("version", ""),
            verified = true,
            basis = "heartbeat"
        )
    }

    /**
     * POST /api/v1/power. shutdown / restart / force_shutdown REQUIRE
     * confirm=true or the agent answers 400; force_shutdown additionally needs
     * force=true, a non-empty reason and require_reauth=true, plus a graceful
     * attempt in the last 5 minutes (agent answers 409 "graceful_first").
     */
    fun postPower(
        action: PowerAction,
        confirm: Boolean,
        force: Boolean = false,
        reason: String? = null,
        requireReauth: Boolean = false
    ): Result<PowerResponse> = runCatching {
        val body = JSONObject().apply {
            put("action", action.wire)
            put("confirm", confirm)
            put("force", force)
            if (reason != null) put("reason", reason)
            put("require_reauth", requireReauth)
        }.toString()
        val (code, text) = executeRaw(baseUrl, "POST", "/api/v1/power", body, deviceId, secretBase64)
        if (code == 401) throw AuthException("Unauthenticated (401) — pairing may have been revoked.")
        if (code == 409) {
            val detail = runCatching { JSONObject(text).optString("error", text) }.getOrDefault(text)
            throw IOException("Rejected by agent (409): $detail")
        }
        if (code != 200) {
            val detail = runCatching { JSONObject(text).optString("error", text) }.getOrDefault(text)
            throw IOException("POST /power failed: HTTP $code — $detail")
        }
        val json = JSONObject(text)
        PowerResponse(
            accepted = json.optBoolean("accepted", false),
            action = PowerAction.fromWire(json.optString("action", action.wire)),
            state = PowerState.fromWire(json.optString("state", "")),
            effectiveAt = if (json.has("effective_at")) json.optString("effective_at") else null
        )
    }

    /** GET /api/v1/power/history — last 50 audit entries, newest first. */
    fun getHistory(): Result<List<AuditEntry>> = runCatching {
        val (code, text) = executeRaw(baseUrl, "GET", "/api/v1/power/history", null, deviceId, secretBase64)
        if (code == 401) throw AuthException("Unauthenticated (401) — pairing may have been revoked.")
        if (code != 200) throw IOException("GET /power/history failed: HTTP $code")
        val json = JSONObject(text)
        val array = json.optJSONArray("entries") ?: return@runCatching emptyList()
        val out = ArrayList<AuditEntry>(array.length())
        for (i in 0 until array.length()) {
            out.add(AuditEntry.fromJson(array.getJSONObject(i)))
        }
        out
    }

    companion object {
        /**
         * Pairing: POST /api/v1/pair with {pairing_code}. No auth headers — the
         * one-time 6-digit code shown in the Windows app IS the credential for
         * this single call. Returns (device_id, secret). The caller must store
         * the secret in EncryptedSharedPreferences immediately.
         */
        fun pair(baseUrl: String, pairingCode: String): Result<Pair<String, String>> =
            runCatching {
                val body = JSONObject().put("pairing_code", pairingCode).toString()
                val (code, text) = executeRaw(baseUrl, "POST", "/api/v1/pair", body, null, null)
                if (code == 401 || code == 403) {
                    throw AuthException("Pairing code rejected or expired (HTTP $code).")
                }
                if (code != 200) {
                    val detail = runCatching { JSONObject(text).optString("error", text) }
                        .getOrDefault(text)
                    throw IOException("Pairing failed: HTTP $code — $detail")
                }
                val json = JSONObject(text)
                json.getString("device_id") to json.getString("secret")
            }

        /**
         * Single low-level request used by [PowerClient] and [GatewayClient].
         * [deviceId]/[secretBase64] are null only for pairing. Returns
         * (HTTP status code, response body as text).
         */
        fun executeRaw(
            baseUrl: String,
            method: String,
            path: String,
            body: String?,
            deviceId: String?,
            secretBase64: String?
        ): Pair<Int, String> {
            val url = URL(baseUrl.trimEnd('/') + path)
            val connection = url.openConnection() as HttpURLConnection
            if (connection is HttpsURLConnection) {
                // Agent/gateway use self-signed TLS (PROTOCOL.md); see SelfSignedSsl.
                connection.sslSocketFactory = SelfSignedSsl.socketFactory()
                connection.hostnameVerifier = SelfSignedSsl.hostnameVerifier()
            }
            connection.requestMethod = method
            connection.connectTimeout = 8000
            connection.readTimeout = 10000
            connection.setRequestProperty("X-MyControl-Version", "19.1")
            val bodyText = body ?: ""
            if (deviceId != null && secretBase64 != null) {
                val (timestamp, nonce, signature) =
                    HmacAuth.sign(secretBase64, deviceId, method, path, bodyText)
                connection.setRequestProperty("Authorization", "Bearer $deviceId")
                connection.setRequestProperty(
                    "X-MyControl-Signature",
                    "$timestamp:$nonce:$signature"
                )
            }
            if (method == "POST") {
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json")
                connection.outputStream.use { stream ->
                    stream.write(bodyText.toByteArray(Charsets.UTF_8))
                }
            }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            connection.disconnect()
            return code to text
        }
    }
}
