package com.budi.snifferpaket

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Send
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector

private sealed class Tab(val label: String, val icon: ImageVector) {
    data object Tangkap : Tab("Tangkap", Icons.Filled.Visibility)
    data object Statistik : Tab("Statistik", Icons.Filled.BarChart)
    data object Https : Tab("HTTPS", Icons.Filled.Lock)
    data object KirimRequest : Tab("Kirim Request", Icons.Filled.Send)
}

class MainActivity : ComponentActivity() {

    private var selectedTab by mutableStateOf<Tab>(Tab.Tangkap)

    // Aplikasi yang dipilih untuk di-sniff; null = semua aplikasi.
    private var selectedApp by mutableStateOf<AppChoice?>(null)

    // Saklar MITM HTTPS (default mati). Disimpan di preferensi supaya
    // tetap nyala saat VPN di-Start lagi.
    private var mitmEnabled by mutableStateOf(false)

    // Isian form Kirim Request dari "Kirim Ulang" di tab HTTPS.
    private var requestPrefill by mutableStateOf<HttpHistoryItem?>(null)

    private lateinit var vpnPermissionLauncher: ActivityResultLauncher<Intent>

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        mitmEnabled = getSharedPreferences(PacketCaptureService.PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(PacketCaptureService.PREF_MITM_ENABLED, false)
        vpnPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            if (result.resultCode == RESULT_OK) {
                startCaptureService(selectedApp?.packageName)
            }
        }
        setContent {
            SnifferPaketTheme {
                val tabs = listOf(Tab.Tangkap, Tab.Statistik, Tab.Https, Tab.KirimRequest)
                val isCapturing by PacketStore.isCapturing.collectAsState()
                // Ganti pilihan aplikasi saat VPN jalan = restart VPN supaya
                // addAllowedApplication baru berlaku. Daftar + statistik tidak dihapus.
                LaunchedEffect(selectedApp) {
                    if (isCapturing) {
                        restartCaptureService(selectedApp?.packageName)
                    }
                }
                Scaffold(
                    topBar = { SnifferTopBar() },
                    bottomBar = {
                        NavigationBar {
                            tabs.forEach { tab ->
                                NavigationBarItem(
                                    selected = selectedTab == tab,
                                    onClick = { selectedTab = tab },
                                    icon = { Icon(tab.icon, contentDescription = tab.label) },
                                    label = { Text(tab.label) }
                                )
                            }
                        }
                    }
                ) { padding ->
                    when (selectedTab) {
                        Tab.Tangkap -> CaptureScreen(
                            onStartCapture = { requestVpnPermission() },
                            onStopCapture = { stopCaptureService() },
                            selectedApp = selectedApp,
                            onSelectApp = { selectedApp = it },
                            modifier = Modifier.padding(padding)
                        )
                        Tab.Statistik -> StatsScreen(
                            selectedApp = selectedApp,
                            onClearFilter = { selectedApp = null },
                            modifier = Modifier.padding(padding)
                        )
                        Tab.Https -> HttpsScreen(
                            mitmEnabled = mitmEnabled,
                            onToggleMitm = { applyMitmEnabled(it) },
                            onReplay = { exchange ->
                                requestPrefill = HttpHistoryItem(
                                    method = exchange.method,
                                    url = exchange.url,
                                    headers = exchange.requestHeaders,
                                    body = exchange.requestBody,
                                    timeoutSec = 30,
                                    timestamp = System.currentTimeMillis()
                                )
                                selectedTab = Tab.KirimRequest
                            },
                            modifier = Modifier.padding(padding)
                        )
                        Tab.KirimRequest -> RequestScreen(
                            prefill = requestPrefill,
                            onPrefillConsumed = { requestPrefill = null },
                            modifier = Modifier.padding(padding)
                        )
                    }
                }
            }
        }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun SnifferTopBar() {
        TopAppBar(title = { Text("Sniffer Paket") })
    }

    private fun requestVpnPermission() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            // Android menampilkan dialog sistem "izinkan aplikasi ini menyiapkan VPN?"
            vpnPermissionLauncher.launch(intent)
        } else {
            startCaptureService(selectedApp?.packageName)
        }
    }

    private fun startCaptureService(allowedPackage: String? = null) {
        val intent = Intent(this, PacketCaptureService::class.java).apply {
            action = PacketCaptureService.ACTION_START
            allowedPackage?.let { putExtra(PacketCaptureService.EXTRA_ALLOWED_APP, it) }
            putExtra(PacketCaptureService.EXTRA_MITM_ENABLED, mitmEnabled)
        }
        startForegroundService(intent)
    }

    // Ubah saklar MITM: simpan preferensi, lalu kabari service yang sedang
    // jalan (tanpa restart VPN — routing diputuskan per koneksi baru).
    // (Namanya applyMitmEnabled, bukan setMitmEnabled, supaya tidak bentrok
    // dengan setter JVM dari properti mitmEnabled di atas.)
    private fun applyMitmEnabled(enabled: Boolean) {
        mitmEnabled = enabled
        getSharedPreferences(PacketCaptureService.PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(PacketCaptureService.PREF_MITM_ENABLED, enabled).apply()
        if (PacketStore.isCapturing.value) {
            val intent = Intent(this, PacketCaptureService::class.java).apply {
                action = PacketCaptureService.ACTION_SET_MITM
                putExtra(PacketCaptureService.EXTRA_MITM_ENABLED, enabled)
            }
            startService(intent)
        }
    }

    // Restart VPN saat pilihan aplikasi berubah. Stop dulu, lalu start lagi
    // setelah jeda singkat supaya TUN lama sempat dilepas.
    private val restartHandler = Handler(Looper.getMainLooper())
    private var restartRunnable: Runnable? = null

    private fun restartCaptureService(allowedPackage: String?) {
        stopCaptureService()
        restartRunnable?.let { restartHandler.removeCallbacks(it) }
        val runnable = Runnable { startCaptureService(allowedPackage) }
        restartRunnable = runnable
        restartHandler.postDelayed(runnable, 500)
    }

    private fun stopCaptureService() {
        val intent = Intent(this, PacketCaptureService::class.java).apply {
            action = PacketCaptureService.ACTION_STOP
        }
        startService(intent)
    }
}
