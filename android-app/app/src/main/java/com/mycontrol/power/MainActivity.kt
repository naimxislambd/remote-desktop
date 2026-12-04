package com.mycontrol.power

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import com.mycontrol.power.ui.PairingScreen
import com.mycontrol.power.ui.PowerDashboard
import com.mycontrol.power.ui.SettingsScreen
import com.mycontrol.power.viewmodel.PowerViewModel

/**
 * Single-activity host. Navigation is deliberately state-based (no nav
 * library): Pairing when no desktop is paired, Dashboard otherwise, Settings
 * on top. FragmentActivity (not ComponentActivity) so BiometricPrompt works.
 */
class MainActivity : FragmentActivity() {

    private val viewModel: PowerViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    val uiState by viewModel.uiState.collectAsState()
                    var screen by remember { mutableStateOf(Screen.DASHBOARD) }

                    when {
                        screen == Screen.SETTINGS -> {
                            SettingsScreen(
                                viewModel = viewModel,
                                onBack = { screen = Screen.DASHBOARD }
                            )
                        }
                        screen == Screen.PAIRING || !uiState.hasDesktop -> {
                            PairingScreen(
                                viewModel = viewModel,
                                onPaired = { screen = Screen.DASHBOARD },
                                onBack = if (uiState.hasDesktop) {
                                    { screen = Screen.DASHBOARD }
                                } else {
                                    null
                                }
                            )
                        }
                        else -> {
                            PowerDashboard(
                                viewModel = viewModel,
                                onOpenSettings = { screen = Screen.SETTINGS },
                                onAddDesktop = { screen = Screen.PAIRING }
                            )
                        }
                    }
                }
            }
        }
    }

    private enum class Screen {
        DASHBOARD, SETTINGS, PAIRING
    }
}
