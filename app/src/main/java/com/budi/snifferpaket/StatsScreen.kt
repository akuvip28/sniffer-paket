package com.budi.snifferpaket

import android.content.Intent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private data class HostStat(
    val host: String,
    val requests: Int,
    val bytesOut: Long,
    val bytesIn: Long
)

@Composable
fun StatsScreen(
    selectedApp: AppChoice? = null,
    onClearFilter: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val totalPackets by PacketStore.totalPackets.collectAsState()
    val bytesOut by PacketStore.bytesOut.collectAsState()
    val bytesIn by PacketStore.bytesIn.collectAsState()
    val perApp by PacketStore.perAppBytes.collectAsState()
    val perDest by PacketStore.perDestBytes.collectAsState()
    val pkgStats by PacketStore.perPackageStats.collectAsState()
    val pkgDests by PacketStore.perPackageDestBytes.collectAsState()
    val httpExchanges by HttpLog.exchanges.collectAsState()
    val perHostOut by PacketStore.perHostOut.collectAsState()
    val perHostIn by PacketStore.perHostIn.collectAsState()
    var saveMessage by remember { mutableStateOf("") }
    var savedUri by remember { mutableStateOf<android.net.Uri?>(null) }

    // Kalau satu aplikasi dipilih, semua angka di layar ini hanya untuk aplikasi itu.
    val selStats = selectedApp?.let { pkgStats[it.packageName] }
    val shownTotalPackets = selStats?.packets ?: totalPackets
    val shownBytesOut = selStats?.bytesOut ?: bytesOut
    val shownBytesIn = selStats?.bytesIn ?: bytesIn
    val topApps = if (selectedApp == null) {
        perApp.entries.sortedByDescending { it.value }.take(10).map { it.key to it.value }
    } else {
        val total = (selStats?.bytesOut ?: 0L) + (selStats?.bytesIn ?: 0L)
        if (total > 0) listOf(selectedApp.name to total) else emptyList()
    }
    val topDests = if (selectedApp == null) {
        perDest.entries.sortedByDescending { it.value }.take(10).map { it.key to it.value }
    } else {
        pkgDests[selectedApp.packageName].orEmpty().entries
            .sortedByDescending { it.value }.take(10).map { it.key to it.value }
    }
    val maxApp = topApps.firstOrNull()?.second?.toFloat() ?: 1f
    val maxDest = topDests.firstOrNull()?.second?.toFloat() ?: 1f

    // Top host: gabungan request HTTPS (jumlah request + byte naik/turun)
    // dan trafik paket yang host-nya diketahui dari SNI/DNS. Kalau host
    // punya request HTTPS, pakai byte HTTPS-nya; kalau tidak, pakai byte paket.
    val topHosts = run {
        val hosts = (httpExchanges.map { it.host } + perHostOut.keys + perHostIn.keys).toSet()
        hosts.map { h ->
            val reqs = httpExchanges.count { it.host == h }
            val httpOut = httpExchanges.filter { it.host == h }.sumOf { it.bytesOut }
            val httpIn = httpExchanges.filter { it.host == h }.sumOf { it.bytesIn }
            HostStat(
                host = h,
                requests = reqs,
                bytesOut = if (httpOut > 0) httpOut else (perHostOut[h] ?: 0L),
                bytesIn = if (httpIn > 0) httpIn else (perHostIn[h] ?: 0L)
            )
        }.sortedByDescending { it.bytesOut + it.bytesIn }.take(10)
    }
    val maxHost = topHosts.firstOrNull()?.let { (it.bytesOut + it.bytesIn).toFloat() } ?: 1f

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(12.dp)
    ) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp)) {
                if (selectedApp != null) {
                    Text("Aplikasi: ${selectedApp.name}", fontWeight = FontWeight.Bold)
                }
                Text("Total paket: $shownTotalPackets", fontWeight = FontWeight.Bold)
                Text("Total kirim: ${formatBytes(shownBytesOut)}")
                Text("Total terima: ${formatBytes(shownBytesIn)}")
                if (selectedApp != null) {
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = { onClearFilter?.invoke() },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Tampilkan semua aplikasi")
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(12.dp))
        Text("Top aplikasi (berdasarkan byte)", fontWeight = FontWeight.Bold, fontSize = 15.sp)
        Spacer(modifier = Modifier.height(6.dp))
        if (topApps.isEmpty()) {
            Text("Belum ada data.", color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f))
        }
        topApps.forEach { (app, bytes) ->
            Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                Row {
                    Text(app, modifier = Modifier.weight(1f), fontSize = 13.sp)
                    Text(formatBytes(bytes), fontSize = 13.sp)
                }
                LinearProgressIndicator(
                    progress = { (bytes.toFloat() / maxApp).coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
        Spacer(modifier = Modifier.height(12.dp))
        Text("Top tujuan (IP:port)", fontWeight = FontWeight.Bold, fontSize = 15.sp)
        Spacer(modifier = Modifier.height(6.dp))
        if (topDests.isEmpty()) {
            Text("Belum ada data.", color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f))
        }
        topDests.forEach { (dest, bytes) ->
            Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                Row {
                    Text(dest, modifier = Modifier.weight(1f), fontSize = 13.sp)
                    Text(formatBytes(bytes), fontSize = 13.sp)
                }
                LinearProgressIndicator(
                    progress = { (bytes.toFloat() / maxDest).coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
        Spacer(modifier = Modifier.height(12.dp))
        Text("Top host (HTTPS + trafik SNI/DNS)", fontWeight = FontWeight.Bold, fontSize = 15.sp)
        Spacer(modifier = Modifier.height(6.dp))
        if (topHosts.isEmpty()) {
            Text("Belum ada data.", color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f))
        }
        topHosts.forEach { h ->
            Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                Row {
                    Text(h.host, modifier = Modifier.weight(1f), fontSize = 13.sp)
                    Text("${h.requests} req", fontSize = 13.sp)
                }
                Row {
                    Text(
                        "↑ ${formatBytes(h.bytesOut)}   ↓ ${formatBytes(h.bytesIn)}",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                    )
                }
                LinearProgressIndicator(
                    progress = { ((h.bytesOut + h.bytesIn).toFloat() / maxHost).coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
        Spacer(modifier = Modifier.height(16.dp))
        Button(
            onClick = {
                val result = PcapWriter.save(context, PacketStore.snapshotRaw())
                saveMessage = result.message
                savedUri = result.uri
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Simpan capture ke file PCAP")
        }
        if (saveMessage.isNotBlank()) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(saveMessage, fontSize = 13.sp)
        }
        savedUri?.let { uri ->
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedButton(
                onClick = {
                    val share = Intent(Intent.ACTION_SEND).apply {
                        type = "application/vnd.tcpdump.pcap"
                        putExtra(Intent.EXTRA_STREAM, uri)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    context.startActivity(Intent.createChooser(share, "Buka / bagikan file PCAP"))
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Buka / bagikan file PCAP")
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "File PCAP bisa dibuka di Wireshark di komputer.",
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
            )
        }
    }
}
