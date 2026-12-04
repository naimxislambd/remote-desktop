package com.mycontrol.power.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.mycontrol.power.data.Discovery
import com.mycontrol.power.viewmodel.PowerViewModel

/**
 * Pairing screen. The Windows app shows a one-time 6-digit code (expires in
 * 5 minutes, single use); entering it here calls POST /api/v1/pair and the
 * returned device_id + secret are stored (secret encrypted). No hard-coded
 * IPs or secrets: the address is entered manually or picked from mDNS
 * discovery of agents advertising `_mycontrol._tcp` on the LAN.
 */
@Composable
fun PairingScreen(viewModel: PowerViewModel, onPaired: () -> Unit, onBack: (() -> Unit)? = null) {
    val state by viewModel.uiState.collectAsState()
    val context = LocalContext.current
    var agentIp by remember { mutableStateOf("") }
    var agentPort by remember { mutableStateOf("18741") }
    var pairingCode by remember { mutableStateOf("") }
    var displayName by remember { mutableStateOf("") }
    var discovering by remember { mutableStateOf(false) }
    val found = remember { mutableStateListOf<Discovery.FoundService>() }
    val discovery = remember { Discovery(context) }

    DisposableEffect(Unit) {
        onDispose { discovery.stop() }
    }

    // Navigate away only when a pairing started on THIS screen completes.
    // (hasDesktop is already true when the user taps "Add PC" for a second
    // desktop, so it must not trigger navigation on its own.)
    var pairingStarted by remember { mutableStateOf(false) }
    if (state.pairingInProgress) pairingStarted = true
    LaunchedEffect(state.pairingInProgress, state.hasDesktop) {
        if (pairingStarted && !state.pairingInProgress && state.hasDesktop) {
            pairingStarted = false
            onPaired()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "Pair a desktop",
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold
        )
        if (state.hasDesktop && onBack != null) {
            TextButton(onClick = onBack) { Text("Back to dashboard") }
        }
        Text(
            text = "On the Windows PC, open MyControl → Power → Pair a phone and read the " +
                "6-digit code. Enter it here within 5 minutes.",
            style = MaterialTheme.typography.bodyMedium
        )

        OutlinedTextField(
            value = agentIp,
            onValueChange = { agentIp = it },
            label = { Text("Desktop LAN IP address") },
            placeholder = { Text("192.168.1.10") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = agentPort,
            onValueChange = { agentPort = it },
            label = { Text("Agent port") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = pairingCode,
            onValueChange = { pairingCode = it.filter { ch -> ch.isDigit() }.take(6) },
            label = { Text("6-digit pairing code") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = displayName,
            onValueChange = { displayName = it },
            label = { Text("Display name (optional)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Button(
            onClick = {
                viewModel.pair(
                    agentIp = agentIp,
                    agentPort = agentPort.toIntOrNull() ?: 18741,
                    pairingCode = pairingCode,
                    displayName = displayName
                )
            },
            enabled = !state.pairingInProgress,
            modifier = Modifier.fillMaxWidth()
        ) { Text("Pair") }
        if (state.pairingInProgress) {
            CircularProgressIndicator()
        }
        state.error?.let { Text(text = it, color = MaterialTheme.colorScheme.error) }
        state.message?.let { Text(text = it) }

        Text(text = "Or discover on this Wi-Fi network", fontWeight = FontWeight.Bold)
        TextButton(
            onClick = {
                if (discovering) {
                    discovery.stop()
                    discovering = false
                } else {
                    found.clear()
                    discovering = true
                    discovery.start { service ->
                        if (found.none { it.host == service.host }) {
                            found.add(service)
                        }
                    }
                }
            }
        ) { Text(if (discovering) "Stop discovery" else "Discover desktops on LAN") }
        if (found.isEmpty() && discovering) {
            Text(
                text = "Searching for _mycontrol._tcp … (the PC and the phone must be on the same network, and the agent must be running.)",
                style = MaterialTheme.typography.bodyMedium
            )
        }
        found.forEach { service ->
            TextButton(
                onClick = {
                    agentIp = service.host
                    agentPort = service.port.toString()
                    discovery.stop()
                    discovering = false
                }
            ) { Text("${service.name} — ${service.host}:${service.port}") }
        }
    }
}
