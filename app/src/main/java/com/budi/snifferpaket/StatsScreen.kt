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

@Composable
fun StatsScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val totalPackets by PacketStore.totalPackets.collectAsState()
    val bytesOut by PacketStore.bytesOut.collectAsState()
    val bytesIn by PacketStore.bytesIn.collectAsState()
    val perApp by PacketStore.perAppBytes.collectAsState()
    val perDest by PacketStore.perDestBytes.collectAsState()
    var saveMessage by remember { mutableStateOf("") }
    var savedUri by remember { mutableStateOf<android.net.Uri?>(null) }

    val topApps = perApp.entries.sortedByDescending { it.value }.take(10)
    val topDests = perDest.entries.sortedByDescending { it.value }.take(10)
    val maxApp = topApps.firstOrNull()?.value?.toFloat() ?: 1f
    val maxDest = topDests.firstOrNull()?.value?.toFloat() ?: 1f

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(12.dp)
    ) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp)) {
                Text("Total paket: $totalPackets", fontWeight = FontWeight.Bold)
                Text("Total kirim: ${formatBytes(bytesOut)}")
                Text("Total terima: ${formatBytes(bytesIn)}")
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
