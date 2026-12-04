package com.mycontrol.power.data

import java.io.IOException
import org.json.JSONObject

/**
 * Client for the WoL gateway — the remote wake path (PROTOCOL.md).
 *
 * The gateway is a tiny always-on device on the home LAN (Raspberry Pi / NAS /
 * mini-PC / router). Android talks to it over authenticated HTTPS
 * (POST /api/v1/wake, same HMAC auth as the agent); the gateway sends the
 * Magic Packet on the LAN. The gateway is the ONLY component that may wake a
 * fully-off PC from outside the home network. Never port-forward the agent
 * (18741) or UDP 9 to the public internet.
 *
 * A wake response {accepted: true, packets_sent: n} means packets were sent on
 * the LAN — NOT that the PC woke. The caller must still poll GET /status.
 */
class GatewayClient(
    private val gatewayUrl: String,
    private val deviceId: String,
    private val secretBase64: String
) {
    /** POST /api/v1/wake {mac, broadcast?}. Returns packets_sent on success. */
    fun wake(mac: String, broadcast: String?): Result<Int> = runCatching {
        val body = JSONObject().apply {
            put("mac", mac)
            if (!broadcast.isNullOrBlank()) put("broadcast", broadcast)
        }.toString()
        val (code, text) = PowerClient.executeRaw(
            gatewayUrl, "POST", "/api/v1/wake", body, deviceId, secretBase64
        )
        if (code == 401) throw AuthException("Gateway rejected auth (401).")
        if (code != 200) {
            val detail = runCatching { JSONObject(text).optString("error", text) }
                .getOrDefault(text)
            throw IOException("Gateway wake failed: HTTP $code — $detail")
        }
        JSONObject(text).optInt("packets_sent", 0)
    }

    /** GET /api/v1/health — true only on HTTP 200. */
    fun health(): Result<Boolean> = runCatching {
        val (code, _) = PowerClient.executeRaw(
            gatewayUrl, "GET", "/api/v1/health", null, deviceId, secretBase64
        )
        code == 200
    }
}
