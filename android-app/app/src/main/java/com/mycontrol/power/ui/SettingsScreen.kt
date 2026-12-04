package com.mycontrol.power.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.mycontrol.power.viewmodel.PowerViewModel

/**
 * Settings: biometric re-auth toggle (default ON for destructive actions),
 * WoL gateway URL for remote wake, subnet broadcast override, and unpair.
 * The gateway is the only way to wake a fully-off PC from outside the home
 * LAN; without it, remote wake needs a VPN into the home LAN.
 */
@Composable
fun SettingsScreen(viewModel: PowerViewModel, onBack: () -> Unit) {
    val state by viewModel.uiState.collectAsState()
    var gatewayUrl by remember { mutableStateOf("") }
    var broadcast by remember { mutableStateOf("") }
    var confirmUnpair by remember { mutableStateOf(false) }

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
                text = "Settings",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            TextButton(onClick = onBack) { Text("Back") }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(text = "Biometric re-authentication", fontWeight = FontWeight.Bold)
                Text(
                    text = "Require biometric / device-credential confirmation before Shut Down, Restart and Force Shutdown. Recommended ON.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Switch(
                checked = state.biometricEnabled,
                onCheckedChange = { viewModel.setBiometricEnabled(it) }
            )
        }

        Text(text = "Remote wake (WoL gateway)", fontWeight = FontWeight.Bold)
        Text(
            text = "HTTPS URL of the always-on WoL gateway on your home LAN, e.g. https://192.168.1.5:18742. " +
                "Used when the phone is not on the home Wi-Fi. Without a gateway, join the home LAN over VPN (WireGuard / Tailscale) to wake the PC.",
            style = MaterialTheme.typography.bodySmall
        )
        OutlinedTextField(
            value = gatewayUrl,
            onValueChange = { gatewayUrl = it },
            label = { Text("Gateway URL (optional)") },
            placeholder = { Text("https://192.168.1.5:18742") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Button(onClick = { viewModel.saveGatewayUrl(gatewayUrl) }) { Text("Save gateway URL") }

        Text(text = "Broadcast address (optional)", fontWeight = FontWeight.Bold)
        Text(
            text = "Extra subnet directed broadcast for the Magic Packet, e.g. 192.168.1.255. " +
                "Leave empty to use the automatic broadcast plus 255.255.255.255.",
            style = MaterialTheme.typography.bodySmall
        )
        OutlinedTextField(
            value = broadcast,
            onValueChange = { broadcast = it },
            label = { Text("Broadcast address") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Button(onClick = { viewModel.saveBroadcast(broadcast) }) { Text("Save broadcast address") }

        state.message?.let { Text(text = it) }
        state.error?.let { Text(text = it, color = MaterialTheme.colorScheme.error) }

        Button(
            onClick = { confirmUnpair = true },
            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFC62828)),
            modifier = Modifier.fillMaxWidth()
        ) { Text("Unpair this desktop") }
    }

    if (confirmUnpair) {
        AlertDialog(
            onDismissRequest = { confirmUnpair = false },
            title = { Text("Unpair desktop?") },
            text = { Text("This removes the pairing and the stored secret from this phone. The PC will no longer accept power commands from it.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmUnpair = false
                        viewModel.unpair()
                        onBack()
                    }
                ) { Text("Unpair") }
            },
            dismissButton = {
                TextButton(onClick = { confirmUnpair = false }) { Text("Cancel") }
            }
        )
    }
}
