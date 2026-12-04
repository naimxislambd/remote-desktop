package com.mycontrol.power.viewmodel

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.mycontrol.power.data.AuditLog
import com.mycontrol.power.data.DesktopStore
import com.mycontrol.power.data.GatewayClient
import com.mycontrol.power.data.PowerClient
import com.mycontrol.power.data.WolSender
import com.mycontrol.power.model.AuditEntry
import com.mycontrol.power.model.Desktop
import com.mycontrol.power.model.PowerAction
import com.mycontrol.power.model.PowerState
import java.time.Duration
import java.time.Instant
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * UI phase. Separate from [PowerState]: the phase says what the APP is doing,
 * the power state says what the PC is (as far as verified).
 * Flow: idle → confirming → sending → waking_up / shutting_down → polling →
 * online / unknown / failed. The "confirming" step lives in the UI dialog;
 * the ViewModel records it via [beginConfirm] so the phase is honest.
 */
enum class Phase {
    IDLE, CONFIRMING, SENDING, WAKING_UP, SHUTTING_DOWN, POLLING
}

data class PowerUiState(
    val phase: Phase = Phase.IDLE,
    val powerState: PowerState = PowerState.UNKNOWN,
    val verified: Boolean = false,
    val basis: String = "unknown",
    val desktopName: String = "",
    val lastSeen: String? = null,
    val wolAvailable: Boolean = false,
    val mac: String = "",
    val message: String? = null,
    val error: String? = null,
    val history: List<AuditEntry> = emptyList(),
    val agentHistory: List<AuditEntry> = emptyList(),
    val forceShutdownRevealed: Boolean = false,
    val hasDesktop: Boolean = false,
    val biometricEnabled: Boolean = true,
    val isBusy: Boolean = false,
    val pairingInProgress: Boolean = false
)

/**
 * Honest state machine (PROTOCOL.md — do not weaken these rules):
 *
 * - ONLINE is set ONLY when an authenticated GET /status succeeds. It is
 *   NEVER set from "packet sent", "command accepted" or "no error".
 * - After a wake: state is WAKING_UP while polling GET /status every 5 s for
 *   up to 120 s. On timeout the state becomes UNKNOWN — never ONLINE, never
 *   OFFLINE presented as "powered off".
 * - After an acknowledged shutdown/restart: SHUTTING_DOWN, then UNKNOWN once
 *   the agent stops responding. OFFLINE is used only when the agent vanishes
 *   without a command in flight (connectivity statement, not "PC is off").
 * - After an acknowledged sleep/hibernate: SLEEPING with verified=false and
 *   basis=last_command — sleep vs. off cannot be distinguished remotely.
 * - Every power action is written to the local audit log, success or failure.
 */
class PowerViewModel(application: Application) : AndroidViewModel(application) {

    private val store = DesktopStore(application)
    private val audit = AuditLog(application)
    private val appContext: Context = application.applicationContext

    private val _uiState = MutableStateFlow(PowerUiState())
    val uiState: StateFlow<PowerUiState> = _uiState.asStateFlow()

    private var pollJob: Job? = null

    init {
        refreshLocalState()
    }

    // ---- helpers -----------------------------------------------------------

    private fun activeDesktop(): Desktop? = store.activeDesktop()

    private fun clientFor(desktop: Desktop): PowerClient? {
        val secret = store.getSecret(desktop.id) ?: return null
        return PowerClient(desktop.agentBaseUrl, desktop.id, secret)
    }

    private fun nowIso(): String = Instant.now().toString()

    private fun logAction(action: String, result: String, detail: String, target: String = "") {
        val desktop = activeDesktop()
        audit.append(
            AuditEntry(
                ts = nowIso(),
                deviceId = desktop?.id ?: "",
                actor = "android",
                action = action,
                target = target.ifBlank { desktop?.name ?: "" },
                result = result,
                detail = detail,
                ip = desktop?.agentIp ?: ""
            )
        )
        refreshLocalState()
    }

    private fun refreshLocalState() {
        val desktop = activeDesktop()
        _uiState.update { current ->
            current.copy(
                hasDesktop = desktop != null,
                desktopName = desktop?.name ?: "",
                mac = desktop?.mac ?: "",
                wolAvailable = desktop?.mac?.isNotBlank() == true,
                biometricEnabled = store.biometricForDestructive,
                history = audit.readLast(50)
                // message / error are left untouched here on purpose: a
                // background history refresh must never clear user feedback.
            )
        }
    }

    private fun setError(message: String) {
        _uiState.update { it.copy(error = message, message = null, isBusy = false, phase = Phase.IDLE) }
    }

    private fun setMessage(message: String) {
        _uiState.update { it.copy(message = message, error = null) }
    }

    fun dismissMessage() {
        _uiState.update { it.copy(message = null, error = null) }
    }

    /** A failed/cancelled biometric prompt: show it, and never run the action. */
    fun reportAuthError(message: String) {
        _uiState.update {
            it.copy(
                error = "Authentication failed or cancelled: $message",
                phase = Phase.IDLE,
                isBusy = false
            )
        }
    }

    fun beginConfirm() {
        _uiState.update { it.copy(phase = Phase.CONFIRMING) }
    }

    fun cancelConfirm() {
        _uiState.update { it.copy(phase = Phase.IDLE) }
    }

    /** Long-press on Shut Down reveals the Force Shutdown button for this session. */
    fun revealForceShutdown() {
        _uiState.update { it.copy(forceShutdownRevealed = true) }
        setMessage("Force Shutdown revealed. It still needs a reason and re-authentication.")
    }

    fun setBiometricEnabled(enabled: Boolean) {
        store.biometricForDestructive = enabled
        _uiState.update { it.copy(biometricEnabled = enabled) }
    }

    fun saveGatewayUrl(url: String) {
        val desktop = activeDesktop() ?: return
        store.updateDesktop(desktop.copy(gatewayUrl = url.trim()))
        refreshLocalState()
        setMessage("Gateway URL saved.")
    }

    fun saveBroadcast(address: String) {
        val desktop = activeDesktop() ?: return
        store.updateDesktop(desktop.copy(broadcast = address.trim()))
        refreshLocalState()
        setMessage("Broadcast address saved.")
    }

    fun unpair() {
        pollJob?.cancel()
        val desktop = activeDesktop()
        if (desktop != null) {
            store.removeDesktop(desktop.id)
            logAction("unpair", "accepted", "Desktop unpaired: ${desktop.name}")
        }
        _uiState.update {
            PowerUiState(hasDesktop = store.activeDesktop() != null, history = audit.readLast(50))
        }
    }

    // ---- pairing -----------------------------------------------------------

    /**
     * Pair with the Windows agent: POST /api/v1/pair with the one-time 6-digit
     * code, then immediately GET /status to learn the desktop name, MAC and
     * WoL availability. The secret is stored encrypted; nothing secret is logged.
     */
    fun pair(agentIp: String, agentPort: Int, pairingCode: String, displayName: String) {
        val code = pairingCode.trim()
        if (code.length != 6 || !code.all { it.isDigit() }) {
            setError("Pairing code must be exactly 6 digits.")
            return
        }
        val ip = agentIp.trim()
        if (ip.isEmpty()) {
            setError("Enter the desktop's LAN IP address.")
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(pairingInProgress = true, error = null) }
            val baseUrl = "https://$ip:$agentPort"
            val result = withContext(Dispatchers.IO) { PowerClient.pair(baseUrl, code) }
            result.onFailure { cause ->
                _uiState.update { it.copy(pairingInProgress = false) }
                setError("Pairing failed: ${cause.message}")
                logAction("pair", "failed", "Pairing failed for $ip")
            }
            result.onSuccess { (deviceId, secret) ->
                store.saveSecret(deviceId, secret)
                val desktop = Desktop(
                    id = deviceId,
                    name = displayName.trim().ifBlank { ip },
                    agentIp = ip,
                    agentPort = agentPort
                )
                store.saveDesktop(desktop)
                store.setActiveDesktopId(deviceId)
                logAction("pair", "accepted", "Paired with $ip")
                // Learn the real desktop name / MAC / WoL support from the agent.
                refreshStatus()
                _uiState.update { it.copy(pairingInProgress = false) }
                setMessage("Paired. Desktop is being verified…")
            }
        }
    }

    // ---- status ------------------------------------------------------------

    /** Authenticated status check. Success ⇒ ONLINE (verified, heartbeat). */
    fun refreshStatus() {
        val desktop = activeDesktop() ?: return
        val client = clientFor(desktop) ?: run {
            setError("No pairing secret stored for this desktop. Pair again.")
            return
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) { client.getStatus() }
            result.onSuccess { status ->
                val updated = desktop.copy(
                    name = status.desktopName.ifBlank { desktop.name },
                    mac = status.mac.ifBlank { desktop.mac },
                    lastSeen = status.lastSeen
                )
                store.updateDesktop(updated)
                _uiState.update {
                    it.copy(
                        powerState = PowerState.ONLINE,
                        verified = true,
                        basis = "heartbeat",
                        desktopName = status.desktopName.ifBlank { desktop.name },
                        lastSeen = status.lastSeen,
                        wolAvailable = status.wolAvailable || updated.mac.isNotBlank(),
                        mac = updated.mac,
                        error = null
                    )
                }
                loadAgentHistory(client)
            }
            result.onFailure {
                // No power action in flight and the agent just vanished:
                // that is OFFLINE as a connectivity statement — not "PC is off".
                // If a poll is running, the poll owns the state; leave it alone.
                if (pollJob?.isActive != true) {
                    _uiState.update { current ->
                        if (current.powerState == PowerState.ONLINE) {
                            current.copy(
                                powerState = PowerState.OFFLINE,
                                verified = false,
                                basis = "unknown",
                                error = "Agent unreachable — check the PC and the LAN."
                            )
                        } else {
                            current.copy(error = "Agent unreachable — check the PC and the LAN.")
                        }
                    }
                }
            }
        }
    }

    private fun loadAgentHistory(client: PowerClient) {
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) { client.getHistory() }
            result.onSuccess { entries ->
                _uiState.update { it.copy(agentHistory = entries) }
            }
        }
    }

    // ---- wake (Power On) ---------------------------------------------------

    /**
     * Power On via Wake-on-LAN. Path selection (PROTOCOL.md):
     *  1. Same LAN (phone on Wi-Fi) → direct Magic Packet via [WolSender].
     *  2. Not on Wi-Fi and a gateway URL is configured → POST /api/v1/wake.
     *  3. Neither → error with VPN guidance (join the home LAN over
     *     WireGuard/Tailscale, then Power On again).
     * Sending packets only ever yields WAKING_UP + polling. ONLINE requires a
     * successful authenticated GET /status afterwards.
     */
    fun powerOn() {
        val desktop = activeDesktop() ?: return
        if (desktop.mac.isBlank()) {
            setError("No MAC address registered for this desktop. Pair again or open the desktop's WoL setup.")
            return
        }
        pollJob?.cancel()
        viewModelScope.launch {
            _uiState.update {
                it.copy(phase = Phase.SENDING, isBusy = true, error = null, message = null)
            }
            val onWifi = isOnWifi()
            val gatewayUrl = desktop.gatewayUrl.trim()
            val via: String
            val packets: Int
            try {
                if (onWifi || gatewayUrl.isEmpty()) {
                    packets = withContext(Dispatchers.IO) {
                        WolSender.send(desktop.mac, appContext, desktop.broadcast.ifBlank { null })
                    }
                    via = "lan"
                } else {
                    val secret = store.getSecret(desktop.id)
                        ?: throw IllegalStateException("No pairing secret stored.")
                    val gateway = GatewayClient(gatewayUrl, desktop.id, secret)
                    packets = withContext(Dispatchers.IO) {
                        gateway.wake(desktop.mac, desktop.broadcast.ifBlank { null }).getOrThrow()
                    }
                    via = "gateway"
                }
            } catch (cause: Exception) {
                _uiState.update { it.copy(isBusy = false, phase = Phase.IDLE) }
                if (!onWifi && gatewayUrl.isEmpty()) {
                    setError(
                        "Not on the home Wi-Fi and no WoL gateway is configured. " +
                            "Join the home LAN over VPN (WireGuard / Tailscale) and try again, " +
                            "or set a gateway URL in Settings."
                    )
                } else {
                    setError("Wake failed: ${cause.message}")
                }
                val attempted = if (onWifi || gatewayUrl.isEmpty()) "lan" else "gateway"
                logAction("wake", "failed", "Wake failed via $attempted: ${cause.message}")
                return@launch
            }
            logAction("wake", "accepted", "Magic packet(s) sent: $packets via $via (PC wake NOT yet confirmed)")
            _uiState.update {
                it.copy(
                    phase = Phase.POLLING,
                    powerState = PowerState.WAKING_UP,
                    verified = false,
                    basis = "last_command",
                    isBusy = true,
                    message = "Wake packet sent ($packets packet(s) via $via). Waiting for the PC to come online…"
                )
            }
            pollUntilOnline()
        }
    }

    /**
     * Polls GET /status every 5 s for up to 120 s. ONLINE only on success.
     * On timeout the state becomes UNKNOWN — never ONLINE, never OFFLINE-as-off.
     */
    private fun pollUntilOnline() {
        pollJob?.cancel()
        pollJob = viewModelScope.launch {
            val desktop = activeDesktop() ?: return@launch
            val client = clientFor(desktop) ?: return@launch
            val attempts = 120 / 5
            repeat(attempts) {
                delay(5000)
                val ok = withContext(Dispatchers.IO) {
                    client.getStatus().isSuccess
                }
                if (ok) {
                    _uiState.update { it.copy(phase = Phase.IDLE, isBusy = false) }
                    logAction("wake", "verified", "PC verified online after wake")
                    refreshStatus()
                    setMessage("Desktop is online.")
                    return@launch
                }
            }
            _uiState.update {
                it.copy(
                    phase = Phase.IDLE,
                    isBusy = false,
                    powerState = PowerState.UNKNOWN,
                    verified = false,
                    basis = "unknown"
                )
            }
            logAction("wake", "timeout", "No status reply within 120 s after wake — state unknown")
            setError(
                "Wake timed out: the PC did not answer within 120 s. " +
                    "State is UNKNOWN — it may still be booting, asleep, or off. " +
                    "Check the BIOS/NIC WoL settings and try again."
            )
        }
    }

    // ---- power actions (agent running) --------------------------------------

    /**
     * Sends a power command to the running agent. The UI must already have
     * shown the confirmation dialog for [PowerAction.requiresConfirm] actions
     * and, when biometric re-auth is on, completed BiometricPrompt — so
     * [reauthenticated] must be true for shutdown/restart/force_shutdown when
     * the setting is on (the agent also enforces require_reauth for force).
     */
    fun sendPower(action: PowerAction, reason: String? = null, reauthenticated: Boolean = false) {
        val desktop = activeDesktop() ?: return
        val client = clientFor(desktop) ?: run {
            setError("No pairing secret stored for this desktop. Pair again.")
            return
        }
        if (action == PowerAction.FORCE_SHUTDOWN) {
            if (reason.isNullOrBlank()) {
                setError("Force Shutdown needs a reason.")
                return
            }
            if (!hasRecentGracefulAttempt()) {
                logAction("force_shutdown", "rejected", "Blocked: no graceful shutdown/restart in the last 5 minutes")
                setError(
                    "Force Shutdown is blocked: try a graceful Shut Down first. " +
                        "It becomes available only if the graceful attempt does not take effect within 5 minutes."
                )
                return
            }
        }
        pollJob?.cancel()
        viewModelScope.launch {
            _uiState.update { it.copy(phase = Phase.SENDING, isBusy = true, error = null) }
            val result = withContext(Dispatchers.IO) {
                client.postPower(
                    action = action,
                    confirm = action.requiresConfirm,
                    force = action == PowerAction.FORCE_SHUTDOWN,
                    reason = reason,
                    requireReauth = reauthenticated
                )
            }
            result.onFailure { cause ->
                _uiState.update { it.copy(isBusy = false, phase = Phase.IDLE) }
                setError("${action.label} failed: ${cause.message}")
                logAction(action.wire, "failed", "${action.label} failed: ${cause.message}")
            }
            result.onSuccess { response ->
                if (!response.accepted) {
                    _uiState.update { it.copy(isBusy = false, phase = Phase.IDLE) }
                    setError("${action.label} was not accepted by the agent.")
                    logAction(action.wire, "rejected", "${action.label} not accepted by agent")
                    return@launch
                }
                logAction(action.wire, "accepted", "${action.label} accepted by agent")
                when (action) {
                    PowerAction.SHUTDOWN, PowerAction.RESTART, PowerAction.FORCE_SHUTDOWN -> {
                        _uiState.update {
                            it.copy(
                                phase = Phase.POLLING,
                                powerState = PowerState.SHUTTING_DOWN,
                                verified = false,
                                basis = "last_command",
                                message = "${action.label} accepted. Waiting for the PC to go away…"
                            )
                        }
                        pollUntilGone(action)
                    }
                    PowerAction.SLEEP, PowerAction.HIBERNATE -> {
                        // Accepted, but sleep vs. off cannot be distinguished
                        // remotely without a gateway ARP/link check.
                        _uiState.update {
                            it.copy(
                                phase = Phase.IDLE,
                                isBusy = false,
                                powerState = PowerState.SLEEPING,
                                verified = false,
                                basis = "last_command",
                                message = "${action.label} accepted. State is Sleeping (unverified — sleep vs. off cannot be told apart remotely)."
                            )
                        }
                    }
                    PowerAction.LOCK -> {
                        _uiState.update { it.copy(phase = Phase.IDLE, isBusy = false) }
                        setMessage("Lock accepted. The PC stays online.")
                        refreshStatus()
                    }
                }
            }
        }
    }

    /**
     * After shutdown/restart: poll until the agent stops answering (up to
     * 60 s), then UNKNOWN. Still answering after 60 s is also UNKNOWN —
     * the command may not have taken effect; never claim "off".
     */
    private fun pollUntilGone(action: PowerAction) {
        pollJob?.cancel()
        pollJob = viewModelScope.launch {
            val desktop = activeDesktop() ?: return@launch
            val client = clientFor(desktop) ?: return@launch
            repeat(12) {
                delay(5000)
                val reachable = withContext(Dispatchers.IO) {
                    client.getStatus().isSuccess
                }
                if (!reachable) {
                    _uiState.update {
                        it.copy(
                            phase = Phase.IDLE,
                            isBusy = false,
                            powerState = PowerState.UNKNOWN,
                            verified = false,
                            basis = "unknown"
                        )
                    }
                    logAction(action.wire, "verified", "Agent stopped responding after ${action.label} — state unknown (PC may be off)")
                    setMessage("${action.label} done: the agent stopped responding. State is Unknown — the PC may be off.")
                    return@launch
                }
            }
            _uiState.update {
                it.copy(
                    phase = Phase.IDLE,
                    isBusy = false,
                    powerState = PowerState.UNKNOWN,
                    verified = false,
                    basis = "unknown"
                )
            }
            logAction(action.wire, "timeout", "Agent still responding 60 s after ${action.label}")
            setError("${action.label} may not have taken effect: the agent is still responding after 60 s. State is Unknown.")
        }
    }

    /**
     * Force-shutdown gate (local mirror of the agent's rule): a graceful
     * shutdown/restart accepted in the last 5 minutes. The agent enforces
     * this too (409 graceful_first); this check fails fast with a clear message.
     */
    private fun hasRecentGracefulAttempt(): Boolean {
        val cutoff = Instant.now().minus(Duration.ofMinutes(5))
        return audit.readLast(50).any { entry ->
            (entry.action == PowerAction.SHUTDOWN.wire || entry.action == PowerAction.RESTART.wire) &&
                entry.result == "accepted" &&
                runCatching { Instant.parse(entry.ts).isAfter(cutoff) }.getOrDefault(false)
        }
    }

    private fun isOnWifi(): Boolean {
        val manager = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return false
        val capabilities = manager.getNetworkCapabilities(manager.activeNetwork) ?: return false
        return capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
    }
}
