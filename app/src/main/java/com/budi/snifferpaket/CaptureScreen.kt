package com.budi.snifferpaket

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun CaptureScreen(
    onStartCapture: () -> Unit,
    onStopCapture: () -> Unit,
    selectedApp: AppChoice?,
    onSelectApp: (AppChoice?) -> Unit,
    modifier: Modifier = Modifier
) {
    val isCapturing by PacketStore.isCapturing.collectAsState()
    val packets by PacketStore.packets.collectAsState()
    val totalPackets by PacketStore.totalPackets.collectAsState()
    val bytesOut by PacketStore.bytesOut.collectAsState()
    val bytesIn by PacketStore.bytesIn.collectAsState()
    val pkgStats by PacketStore.perPackageStats.collectAsState()
    var protoFilter by remember { mutableStateOf("Semua") }
    var showPicker by remember { mutableStateOf(false) }

    val filtered = packets.filter { p ->
        (protoFilter == "Semua" || p.protocol == protoFilter) &&
            (selectedApp == null || p.packageName == selectedApp.packageName)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(12.dp)
    ) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = if (isCapturing) "● MENANGKAP" else "○ BERHENTI",
                        fontWeight = FontWeight.Bold,
                        color = if (isCapturing) MaterialTheme.colorScheme.primary
                        else MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                    )
                    Spacer(modifier = Modifier.weight(1f))
                    if (isCapturing) {
                        Button(onClick = onStopCapture) { Text("Stop") }
                    } else {
                        Button(onClick = onStartCapture) { Text("Start") }
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
                val shownStats = selectedApp?.let { pkgStats[it.packageName] }
                Text(
                    if (selectedApp == null) {
                        "Paket: $totalPackets  •  Kirim: ${formatBytes(bytesOut)}  •  Terima: ${formatBytes(bytesIn)}"
                    } else {
                        val s = shownStats ?: PackageStats(0, 0, 0)
                        "${selectedApp.name} — Paket: ${s.packets}  •  Kirim: ${formatBytes(s.bytesOut)}  •  Terima: ${formatBytes(s.bytesIn)}"
                    }
                )
                if (!isCapturing) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Saat pertama Start, Android akan menampilkan dialog \"izinkan aplikasi ini " +
                            "menyiapkan VPN?\" — tap OK. VPN ini lokal di HP saja, tidak ada server luar.",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                    )
                }
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("Semua", "TCP", "UDP", "ICMP").forEach { proto ->
                AssistChip(
                    onClick = { protoFilter = proto },
                    label = { Text(proto) },
                    leadingIcon = if (protoFilter == proto) {
                        { Text("✓", fontSize = 12.sp) }
                    } else null
                )
            }
            Spacer(modifier = Modifier.weight(1f))
            IconButton(onClick = { PacketStore.clear() }) {
                Icon(Icons.Filled.Delete, contentDescription = "Bersihkan log")
            }
        }
        OutlinedButton(
            onClick = { showPicker = true },
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(Icons.Filled.Apps, contentDescription = null)
            Spacer(modifier = Modifier.width(8.dp))
            Text("Aplikasi: ${selectedApp?.name ?: "Semua aplikasi"}")
        }
        Spacer(modifier = Modifier.height(8.dp))
        if (filtered.isEmpty()) {
            Text(
                text = when {
                    selectedApp != null -> "Belum ada paket tertangkap dari ${selectedApp.name}."
                    isCapturing -> "Menunggu paket…"
                    else -> "Belum ada paket. Tap Start untuk mulai menangkap."
                },
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
            )
        }
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            itemsIndexed(filtered) { index, p ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = if (p.direction == Direction.KELUAR) Icons.Filled.ArrowUpward
                            else Icons.Filled.ArrowDownward,
                            contentDescription = p.direction.name,
                            tint = if (p.direction == Direction.KELUAR) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.tertiary
                        )
                        Column(modifier = Modifier.weight(1f).padding(start = 8.dp)) {
                            Text(
                                text = "${p.appName}  •  ${p.protocol}  •  ${formatBytes(p.size.toLong())}",
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp
                            )
                            Text(
                                text = "${p.srcIp}:${p.srcPort}  →  ${p.dstIp}:${p.dstPort}",
                                fontSize = 12.sp
                            )
                            if (p.info.isNotBlank()) {
                                Text(
                                    text = p.info,
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                                )
                            }
                        }
                        Text(
                            text = formatTime(p.timeMillis),
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                        )
                    }
                }
            }
        }
        if (showPicker) {
            AppPickerDialog(
                current = selectedApp,
                onPick = { onSelectApp(it); showPicker = false },
                onDismiss = { showPicker = false }
            )
        }
    }
}
