package com.budi.snifferpaket

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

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
    var selectedPacket by remember { mutableStateOf<PacketRecord?>(null) }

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
                if (selectedApp != null) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "VPN hanya untuk ${selectedApp.name} — aplikasi lain tidak masuk VPN.",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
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
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { selectedPacket = p }
                ) {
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
                            if (!p.host.isNullOrBlank()) {
                                Text(
                                    text = p.host,
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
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
        selectedPacket?.let { p ->
            PacketDetailDialog(
                packet = p,
                onDismiss = { selectedPacket = null }
            )
        }
    }
}

@Composable
private fun PacketDetailDialog(
    packet: PacketRecord,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var copied by remember { mutableStateOf(false) }
    val waktu = remember(packet.timeMillis) {
        SimpleDateFormat("dd/MM/yyyy HH:mm:ss.SSS", Locale.getDefault())
            .format(Date(packet.timeMillis))
    }
    val arah = if (packet.direction == Direction.KELUAR) "KELUAR \u2191" else "MASUK \u2193"
    val namaAplikasi = packet.appName.ifBlank { "-" }
    val aplikasi = if (packet.packageName.isNullOrBlank()) {
        namaAplikasi
    } else {
        "$namaAplikasi (${packet.packageName})"
    }
    val sumber = "${packet.srcIp.ifBlank { "-" }}:${packet.srcPort}"
    val tujuan = "${packet.dstIp.ifBlank { "-" }}:${packet.dstPort}"
    val ukuran = "${"%,d".format(Locale.getDefault(), packet.size)} byte " +
        "(${formatBytes(packet.size.toLong())})"
    val info = packet.info.ifBlank { "-" }
    val protokol = packet.protocol.ifBlank { "-" }
    val host = packet.host?.ifBlank { null }

    // Byte mentah paket (ditautkan lewat id record) + hasil parse-nya.
    val raw = remember(packet.id) { PacketStore.rawBytes(packet.id) }
    val parsed = remember(raw) { raw?.let { parsePacket(it) } }
    val header = remember(parsed) { parsed?.let { headerText(it) } }
    val hex = remember(raw) { raw?.let { hexDump(it) } }
    val payload = remember(raw, parsed) {
        if (raw == null || parsed == null) null else payloadText(raw, parsed.payloadOffset)
    }

    val detailText = buildString {
        appendLine("Waktu: $waktu")
        appendLine("Arah: $arah")
        appendLine("Protokol: $protokol")
        appendLine("Aplikasi: $aplikasi")
        if (host != null) appendLine("Host: $host")
        appendLine("Sumber: $sumber")
        appendLine("Tujuan: $tujuan")
        appendLine("Ukuran: $ukuran")
        appendLine("Info: $info")
        if (header != null) {
            appendLine()
            appendLine("Header:")
            appendLine(header)
        }
        if (hex != null) {
            appendLine()
            appendLine("Data (hex):")
            appendLine(hex)
        }
        if (payload != null) {
            appendLine()
            appendLine("Data teks:")
            append(payload)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Detail Paket") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                DetailRow("Waktu", waktu)
                DetailRow("Arah", arah)
                DetailRow("Protokol", protokol)
                DetailRow("Aplikasi", aplikasi)
                if (host != null) {
                    DetailRow("Host", host)
                }
                DetailRow("Sumber", sumber)
                DetailRow("Tujuan", tujuan)
                DetailRow("Ukuran", ukuran)
                DetailRow("Info", info)
                if (raw == null) {
                    DetailRow("Data", "Data paket tidak tersedia.")
                } else {
                    DetailRow("Header", header ?: "-")
                    Column {
                        Text(
                            text = "Data (hex)",
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                        )
                        Row(
                            modifier = Modifier.horizontalScroll(rememberScrollState())
                        ) {
                            Text(
                                text = hex ?: "-",
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                    DetailRow("Data teks", payload ?: "-", mono = true)
                }
                if (copied) {
                    Text(
                        text = "Detail disalin",
                        color = MaterialTheme.colorScheme.primary,
                        fontSize = 12.sp
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val clipboard =
                    context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                clipboard.setPrimaryClip(
                    ClipData.newPlainText("Detail paket", detailText)
                )
                copied = true
            }) {
                Text("Salin detail")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Tutup")
            }
        }
    )
}

@Composable
private fun DetailRow(label: String, value: String, mono: Boolean = false) {
    Column {
        Text(
            text = label,
            fontSize = 11.sp,
            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
        )
        Text(
            text = value,
            fontSize = if (mono) 12.sp else 13.sp,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default
        )
    }
}
