package com.mycontrol.power.model

import org.json.JSONObject

/**
 * Power states — the EXACT strings from PROTOCOL.md. Every screen, log entry
 * and status payload in this app must use one of these six values and no other.
 *
 * Honesty rules (binding, see PROTOCOL.md):
 * - ONLINE only after an authenticated GET /status succeeded within 30 s.
 * - OFFLINE is a connectivity statement ("agent unreachable, no action in
 *   flight"), NEVER a claim that the PC is powered off.
 * - UNKNOWN whenever the real power state cannot be verified.
 */
enum class PowerState(val wire: String) {
    ONLINE("online"),
    OFFLINE("offline"),
    SLEEPING("sleeping"),
    WAKING_UP("waking_up"),
    SHUTTING_DOWN("shutting_down"),
    UNKNOWN("unknown");

    companion object {
        fun fromWire(raw: String?): PowerState {
            for (value in values()) {
                if (value.wire == raw) return value
            }
            return UNKNOWN
        }
    }
}

/** Power actions accepted by POST /api/v1/power (PROTOCOL.md). */
enum class PowerAction(val wire: String, val requiresConfirm: Boolean, val label: String) {
    SHUTDOWN("shutdown", true, "Shut Down"),
    RESTART("restart", true, "Restart"),
    SLEEP("sleep", false, "Sleep"),
    HIBERNATE("hibernate", false, "Hibernate"),
    LOCK("lock", false, "Lock"),
    FORCE_SHUTDOWN("force_shutdown", true, "Force Shutdown");

    companion object {
        fun fromWire(raw: String?): PowerAction? {
            for (value in values()) {
                if (value.wire == raw) return value
            }
            return null
        }
    }
}

/**
 * One registered desktop. [id] IS the pairing [device_id] returned by
 * POST /api/v1/pair — it doubles as the Bearer identity for every request.
 * The pairing secret itself is never stored here; it lives in
 * EncryptedSharedPreferences (see DesktopStore).
 */
data class Desktop(
    val id: String,
    val name: String,
    val agentIp: String,
    val agentPort: Int = 18741,
    val mac: String = "",
    val gatewayUrl: String = "",
    val broadcast: String = "",
    val lastSeen: String? = null
) {
    /** Base URL of the Windows agent. The agent is TLS self-signed (PROTOCOL.md). */
    val agentBaseUrl: String get() = "https://$agentIp:$agentPort"

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("agent_ip", agentIp)
        put("agent_port", agentPort)
        put("mac", mac)
        put("gateway_url", gatewayUrl)
        put("broadcast", broadcast)
        if (lastSeen != null) put("last_seen", lastSeen)
    }

    companion object {
        fun fromJson(json: JSONObject): Desktop = Desktop(
            id = json.getString("id"),
            name = json.optString("name", json.getString("id")),
            agentIp = json.getString("agent_ip"),
            agentPort = json.optInt("agent_port", 18741),
            mac = json.optString("mac", ""),
            gatewayUrl = json.optString("gateway_url", ""),
            broadcast = json.optString("broadcast", ""),
            lastSeen = if (json.has("last_seen")) json.optString("last_seen") else null
        )
    }
}

/**
 * Result of a successful authenticated GET /api/v1/status.
 * [verified] / [basis] are set by the caller (the ViewModel), not the agent:
 * a 200 here means the agent answered, so verified=true, basis="heartbeat".
 * The agent payload itself carries desktop_name, power_state, last_seen,
 * wol_available, mac, ip and version (PROTOCOL.md).
 */
data class StatusPayload(
    val desktopName: String,
    val powerState: PowerState,
    val lastSeen: String?,
    val wolAvailable: Boolean,
    val mac: String,
    val ip: String,
    val version: String,
    val verified: Boolean = true,
    val basis: String = "heartbeat"
)

/** Response of POST /api/v1/power. "accepted" means the OS call was issued, NOT that the end state is reached. */
data class PowerResponse(
    val accepted: Boolean,
    val action: PowerAction?,
    val state: PowerState,
    val effectiveAt: String?
)

/**
 * One audit entry. JSONL format shared with the Windows agent and the gateway
 * (PROTOCOL.md): {ts, device_id, actor, action, target, result, detail, ip}.
 * result ∈ accepted | rejected | failed | verified | timeout.
 * Never put secrets, HMACs or pairing codes in [detail].
 */
data class AuditEntry(
    val ts: String,
    val deviceId: String,
    val actor: String,
    val action: String,
    val target: String,
    val result: String,
    val detail: String,
    val ip: String
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("ts", ts)
        put("device_id", deviceId)
        put("actor", actor)
        put("action", action)
        put("target", target)
        put("result", result)
        put("detail", detail)
        put("ip", ip)
    }

    companion object {
        fun fromJson(json: JSONObject): AuditEntry = AuditEntry(
            ts = json.optString("ts", ""),
            deviceId = json.optString("device_id", ""),
            actor = json.optString("actor", ""),
            action = json.optString("action", ""),
            target = json.optString("target", ""),
            result = json.optString("result", ""),
            detail = json.optString("detail", ""),
            ip = json.optString("ip", "")
        )
    }
}
