package com.mycontrol.power.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Divider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.mycontrol.power.auth.BiometricAuth
import com.mycontrol.power.model.PowerAction
import com.mycontrol.power.model.PowerState
import com.mycontrol.power.viewmodel.PowerViewModel
import java.time.Duration
import java.time.Instant

private val Green = Color(0xFF2E7D32)
private val Red = Color(0xFFC62828)
private val Amber = Color(0xFFEF6C00)
private val Blue = Color(0xFF1565C0)
private val Grey = Color(0xFF616161)

private fun statusColor(state: PowerState): Color = when (state) {
    PowerState.ONLINE -> Green
    PowerState.OFFLINE -> Red
    PowerState.SLEEPING -> Blue
    PowerState.WAKING_UP -> Amber
    PowerState.SHUTTING_DOWN -> Amber
    PowerState.UNKNOWN -> Grey
}

/** "2026-12-04T10:00:00Z" → "3m ago" (falls back to the raw string). */
private fun formatLastSeen(iso: String?): String {
    if (iso.isNullOrBlank()) return "never"
    return runCatching {
        val seconds = Duration.between(Instant.parse(iso), Instant.now()).seconds
        when {
            seconds < 0 -> "just now"
            seconds < 60 -> "${seconds}s ago"
            seconds < 3600 -> "${seconds / 60}m ago"
            seconds < 86400 -> "${seconds / 3600}h ago"
            else -> "${seconds / 86400}d ago"
        }
    }.getOrDefault(iso)
}

/**
 * Power Management dashboard (PROTOCOL.md § Android app):
 * desktop name, status chip with the exact state string + verified/unverified
 * badge, last seen, WoL availability, the six power buttons, action status,
 * and the command history (local audit + agent history when online).
 *
 * Force Shutdown is hidden until the user long-presses Shut Down, and even
 * then it needs a reason plus confirmation and (by default) biometric re-auth.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun PowerDashboard(
    viewModel: PowerViewModel,
    onOpenSettings: () -> Unit,
    onAddDesktop: () -> Unit
) {
    val state by viewModel.uiState.collectAsState()
    val context = LocalContext.current
    var pendingAction by remember { mutableStateOf<PowerAction?>(null) }
    var reason by remember { mutableStateOf("") }

    fun requestConfirm(action: PowerAction) {
        viewModel.beginConfirm()
        pendingAction = action
    }

    fun runWithReauth(action: PowerAction, actionReason: String?) {
        // Destructive actions need biometric re-auth when the setting is on.
        // The ViewModel call happens ONLY inside onSuccess — never on cancel.
        if (state.biometricEnabled && action.requiresConfirm) {
            val activity = context as? FragmentActivity
            if (activity != null && BiometricAuth.canAuthenticate(activity)) {
                BiometricAuth.authenticate(
                    activity = activity,
                    title = "Confirm ${action.label}",
                    subtitle = "Authenticate to ${action.label.lowercase()} ${state.desktopName}.",
                    onSuccess = {
                        viewModel.sendPower(action, actionReason, reauthenticated = true)
                    },
                    onError = { message -> viewModel.reportAuthError(message) }
                )
                return
            }
        }
        viewModel.sendPower(action, actionReason, reauthenticated = false)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Power Management",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            Row {
                TextButton(onClick = onAddDesktop) { Text("Add PC") }
                TextButton(onClick = onOpenSettings) { Text("Settings") }
            }
        }

        // ---- desktop identity + status ------------------------------------
        Text(
            text = state.desktopName.ifBlank { "No desktop selected" },
            style = MaterialTheme.typography.titleMedium
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(16.dp))
                    .background(statusColor(state.powerState))
                    .padding(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Text(
                    text = state.powerState.wire,
                    color = Color.White,
                    fontWeight = FontWeight.Bold
                )
            }
            Text(
                text = if (state.verified) "✓ verified" else "unverified",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Bold,
                color = if (state.verified) Green else Amber
            )
        }
        Text(text = "Status basis: ${state.basis}", style = MaterialTheme.typography.bodyMedium)
        Text(text = "Last seen: ${formatLastSeen(state.lastSeen)}", style = MaterialTheme.typography.bodyMedium)
        Text(
            text = if (state.wolAvailable) "Wake-on-LAN: available" else "Wake-on-LAN: not available",
            style = MaterialTheme.typography.bodyMedium
        )
        if (state.mac.isNotBlank()) {
            Text(text = "MAC: ${state.mac}", style = MaterialTheme.typography.bodyMedium)
        }
        if (state.powerState == PowerState.OFFLINE) {
            Text(
                text = "Offline means the agent is unreachable — it does not prove the PC is powered off.",
                style = MaterialTheme.typography.bodySmall,
                color = Grey
            )
        }

        if (state.isBusy) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                CircularProgressIndicator()
                Text(text = state.message ?: "Working…")
            }
        }
        state.message?.let { Text(text = it, color = Green) }
        state.error?.let { Text(text = it, color = Red) }
        if (state.message != null || state.error != null) {
            TextButton(onClick = { viewModel.dismissMessage() }) { Text("Dismiss") }
        }

        Divider()

        // ---- power actions -------------------------------------------------
        Text(text = "Power actions", fontWeight = FontWeight.Bold)
        Button(
            onClick = { viewModel.powerOn() },
            enabled = !state.isBusy,
            modifier = Modifier.fillMaxWidth()
        ) { Text("Power On (Wake-on-LAN)") }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            // Long-press reveals Force Shutdown; a normal tap asks for confirm.
            // One combinedClickable handles both gestures (a Button's own
            // onClick plus an outer combinedClickable would double-fire).
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(4.dp))
                    .background(if (state.isBusy) Red.copy(alpha = 0.38f) else Red)
                    .combinedClickable(
                        enabled = !state.isBusy,
                        onClick = { requestConfirm(PowerAction.SHUTDOWN) },
                        onLongClick = { viewModel.revealForceShutdown() }
                    )
                    .padding(vertical = 10.dp),
                contentAlignment = Alignment.Center
            ) {
                Text("Shut Down", color = Color.White)
            }
            Button(
                onClick = { requestConfirm(PowerAction.RESTART) },
                enabled = !state.isBusy,
                modifier = Modifier.weight(1f),
                colors = ButtonDefaults.buttonColors(containerColor = Red)
            ) { Text("Restart") }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Button(
                onClick = { viewModel.sendPower(PowerAction.SLEEP) },
                enabled = !state.isBusy,
                modifier = Modifier.weight(1f)
            ) { Text("Sleep") }
            Button(
                onClick = { viewModel.sendPower(PowerAction.HIBERNATE) },
                enabled = !state.isBusy,
                modifier = Modifier.weight(1f)
            ) { Text("Hibernate") }
        }
        Button(
            onClick = { viewModel.sendPower(PowerAction.LOCK) },
            enabled = !state.isBusy,
            modifier = Modifier.fillMaxWidth()
        ) { Text("Lock Screen") }

        if (state.forceShutdownRevealed) {
            Text(
                text = "Force Shutdown bypasses a graceful shutdown and can lose unsaved work. " +
                    "It only works after a graceful attempt in the last 5 minutes.",
                style = MaterialTheme.typography.bodySmall,
                color = Red
            )
            Button(
                onClick = { requestConfirm(PowerAction.FORCE_SHUTDOWN) },
                enabled = !state.isBusy,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF7F0000))
            ) { Text("Force Shutdown") }
        } else {
            Text(
                text = "Tip: long-press Shut Down to reveal Force Shutdown.",
                style = MaterialTheme.typography.bodySmall,
                color = Grey
            )
        }

        TextButton(
            onClick = { viewModel.refreshStatus() },
            enabled = !state.isBusy
        ) { Text("Refresh status") }

        Divider()

        // ---- history --------------------------------------------------------
        Text(text = "Last power commands (this phone)", fontWeight = FontWeight.Bold)
        if (state.history.isEmpty()) {
            Text(text = "No power commands yet.", style = MaterialTheme.typography.bodyMedium)
        } else {
            state.history.take(20).forEach { entry ->
                Column(modifier = Modifier.padding(vertical = 4.dp)) {
                    Text(
                        text = "${entry.action} — ${entry.result}",
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "${formatLastSeen(entry.ts)} · ${entry.detail}",
                        style = MaterialTheme.typography.bodySmall,
                        color = Grey
                    )
                }
            }
        }
        if (state.agentHistory.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(text = "Agent history (from the PC)", fontWeight = FontWeight.Bold)
            state.agentHistory.take(20).forEach { entry ->
                Column(modifier = Modifier.padding(vertical = 4.dp)) {
                    Text(
                        text = "${entry.action} — ${entry.result}",
                        fontWeight = FontWeight.Bold,
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "${formatLastSeen(entry.ts)} · ${entry.detail}",
                        style = MaterialTheme.typography.bodySmall,
                        color = Grey
                    )
                }
            }
        }
    }

    // ---- confirmation dialog ----------------------------------------------
    val action = pendingAction
    if (action != null) {
        val needsReason = action == PowerAction.FORCE_SHUTDOWN
        AlertDialog(
            onDismissRequest = {
                pendingAction = null
                reason = ""
                viewModel.cancelConfirm()
            },
            title = { Text("Confirm ${action.label}") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = when (action) {
                            PowerAction.SHUTDOWN -> "Shut down ${state.desktopName}? Unsaved work on the PC may be lost."
                            PowerAction.RESTART -> "Restart ${state.desktopName}?"
                            PowerAction.FORCE_SHUTDOWN -> "Force-shut down ${state.desktopName} now? This kills running apps immediately and can lose unsaved work. Only use it when a graceful shutdown did not work."
                            else -> "Run ${action.label}?"
                        }
                    )
                    if (needsReason) {
                        OutlinedTextField(
                            value = reason,
                            onValueChange = { reason = it },
                            label = { Text("Reason (required)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    if (state.biometricEnabled && action.requiresConfirm) {
                        Text(
                            text = "Biometric re-authentication is required.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !needsReason || reason.isNotBlank(),
                    onClick = {
                        pendingAction = null
                        val givenReason = reason.ifBlank { null }
                        reason = ""
                        runWithReauth(action, givenReason)
                    }
                ) { Text(action.label) }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        pendingAction = null
                        reason = ""
                        viewModel.cancelConfirm()
                    }
                ) { Text("Cancel") }
            }
        )
    }
}
