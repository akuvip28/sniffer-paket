package com.budi.snifferpaket

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

private const val MAX_BODY_DISPLAY = 100_000

@Composable
fun HttpsScreen(
    mitmEnabled: Boolean,
    onToggleMitm: (Boolean) -> Unit,
    onReplay: (HttpExchange) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val isCapturing by PacketStore.isCapturing.collectAsState()
    val exchanges by HttpLog.exchanges.collectAsState()
    var query by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<HttpExchange?>(null) }
    var caMessage by remember { mutableStateOf("") }
    var harMessage by remember { mutableStateOf("") }
    var exportingCa by remember { mutableStateOf(false) }
    var exportingHar by remember { mutableStateOf(false) }

    val filtered = exchanges.filter { e ->
        query.isBlank() ||
            e.url.contains(query, ignoreCase = true) ||
            e.host.contains(query, ignoreCase = true) ||
            e.method.contains(query, ignoreCase = true) ||
            e.requestBody.contains(query, ignoreCase = true) ||
            e.responseBody.contains(query, ignoreCase = true)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(12.dp)
    ) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("MITM HTTPS", fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    Spacer(modifier = Modifier.weight(1f))
                    Switch(
                        checked = mitmEnabled,
                        onCheckedChange = onToggleMitm
                    )
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = if (mitmEnabled) {
                        "Aktif: lalu lintas HTTPS (port 443) diarahkan ke proxy lokal " +
                            "127.0.0.1:18080 untuk dibuka isinya."
                    } else {
                        "Mati: HTTPS diteruskan langsung tanpa dibuka isinya."
                    },
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                )
                if (mitmEnabled && !isCapturing) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Proxy mulai bekerja begitu VPN di-Start dari tab Tangkap.",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                Row {
                    OutlinedButton(
                        onClick = {
                            if (exportingCa) return@OutlinedButton
                            exportingCa = true
                            caMessage = ""
                            scope.launch {
                                val res = withContext(Dispatchers.IO) { MitmCa.exportCaCert(context) }
                                caMessage = res.message
                                exportingCa = false
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (exportingCa) "Menyiapkan…" else "Ekspor sertifikat CA")
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = {
                            if (exportingHar) return@OutlinedButton
                            exportingHar = true
                            harMessage = ""
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    HarWriter.save(context, HttpLog.exchanges.value)
                                }
                                harMessage = res.message
                                exportingHar = false
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (exportingHar) "Menyiapkan…" else "Ekspor HAR")
                    }
                }
                if (caMessage.isNotBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(caMessage, fontSize = 12.sp)
                }
                if (harMessage.isNotBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(harMessage, fontSize = 12.sp)
                }
                Spacer(modifier = Modifier.height(10.dp))
                Text("Cara install CA (sekali saja):", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                Text(
                    text = "1. Tap \"Ekspor sertifikat CA\" — file sniffer-paket-ca.crt masuk Downloads.\n" +
                        "2. Buka Pengaturan → Keamanan → Enkripsi & kredensial → Install sertifikat → Sertifikat CA → pilih berkasnya.\n" +
                        "3. Android akan memberi peringatan \"jaringan mungkin dipantau\" — itu memang yang terjadi, dan ini HP sendiri.",
                    fontSize = 12.sp
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Batasan jujur: sejak Android 7, kebanyakan APLIKASI tidak percaya CA installan " +
                        "pengguna (hanya CA sistem) — jadi MITM paling efektif untuk browser & WebView. " +
                        "Aplikasi dengan certificate pinning tetap tidak bisa dibuka. Situs dengan " +
                        "ECH (SNI terenkripsi) juga tidak bisa dibuka.",
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                )
            }
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text("Cari host / URL / isi…") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            IconButton(onClick = { HttpLog.clear() }) {
                Icon(Icons.Filled.Delete, contentDescription = "Bersihkan log HTTPS")
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        if (filtered.isEmpty()) {
            Text(
                text = when {
                    exchanges.isEmpty() -> "Belum ada request HTTPS yang tertangkap. Nyalakan MITM, " +
                        "install CA, lalu buka situs di browser."
                    else -> "Tidak ada yang cocok dengan pencarian."
                },
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
            )
        }
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            items(filtered, key = { it.id }) { e ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { selected = e }
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = e.method,
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "${e.statusCode}",
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp
                            )
                            Spacer(modifier = Modifier.weight(1f))
                            Text(
                                text = formatTime(e.timeMillis),
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                            )
                        }
                        Text(
                            text = e.url,
                            fontSize = 13.sp,
                            maxLines = 2
                        )
                        Text(
                            text = "${e.host}  •  ${formatBytes(e.bytesOut)} ↑  •  ${formatBytes(e.bytesIn)} ↓  •  ${e.durationMs} ms",
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                        )
                    }
                }
            }
        }
        selected?.let { e ->
            HttpExchangeDialog(
                exchange = e,
                onReplay = {
                    onReplay(e)
                    selected = null
                },
                onDismiss = { selected = null }
            )
        }
    }
}

private fun headersText(headers: List<Pair<String, String>>): String {
    if (headers.isEmpty()) return "-"
    return headers.joinToString("\n") { (k, v) -> "$k: $v" }
}

// Rapikan JSON otomatis (pretty-print); kalau bukan JSON tampilkan apa adanya.
private fun prettyJson(text: String): String {
    val t = text.trim()
    if (t.isEmpty()) return text
    return try {
        when {
            t.startsWith("{") -> JSONObject(t).toString(2)
            t.startsWith("[") -> JSONArray(t).toString(2)
            else -> text
        }
    } catch (e: Exception) {
        text
    }
}

private fun capDisplay(text: String): String {
    return if (text.length > MAX_BODY_DISPLAY) {
        text.take(MAX_BODY_DISPLAY) + "\n… (dipotong, terlalu besar untuk ditampilkan)"
    } else {
        text
    }
}

// Kumpulkan semua cookie dari header respons (Set-Cookie) jadi satu baris
// "Cookie: a=b; c=d". Kalau tidak ada, pakai header Cookie dari request.
private fun extractCookies(exchange: HttpExchange): String {
    val pairs = mutableListOf<String>()
    for ((k, v) in exchange.responseHeaders) {
        if (!k.equals("set-cookie", ignoreCase = true)) continue
        val nv = v.substringBefore(';').trim()
        if (nv.isNotBlank()) pairs.add(nv)
    }
    if (pairs.isNotEmpty()) return pairs.joinToString("; ")
    for ((k, v) in exchange.requestHeaders) {
        if (k.equals("cookie", ignoreCase = true)) return v.trim()
    }
    return ""
}

@Composable
private fun HttpExchangeDialog(
    exchange: HttpExchange,
    onReplay: () -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var copied by remember { mutableStateOf("") }
    val reqBodyPretty = remember(exchange.requestBody) { capDisplay(prettyJson(exchange.requestBody)) }
    val respBodyPretty = remember(exchange.responseBody) { capDisplay(prettyJson(exchange.responseBody)) }

    val fullText = buildString {
        appendLine("${exchange.method} ${exchange.url}")
        appendLine("Status: ${exchange.statusCode} ${exchange.statusLine}")
        appendLine()
        appendLine("Request:")
        appendLine(headersText(exchange.requestHeaders))
        if (exchange.requestBody.isNotBlank()) {
            appendLine()
            appendLine("Body request:")
            appendLine(exchange.requestBody)
        }
        appendLine()
        appendLine("Respons:")
        appendLine(headersText(exchange.responseHeaders))
        if (exchange.responseBody.isNotBlank()) {
            appendLine()
            appendLine("Body respons:")
            appendLine(exchange.responseBody)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("${exchange.method}  ${exchange.statusCode}") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(exchange.url, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text("Request", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Row(modifier = Modifier.horizontalScroll(rememberScrollState())) {
                    Text(headersText(exchange.requestHeaders), fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                }
                if (exchange.requestBody.isNotBlank()) {
                    Text("Body request:", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    Text(reqBodyPretty, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                    if (exchange.requestBodyTruncated) {
                        Text("(body request dipotong saat disimpan)", fontSize = 11.sp)
                    }
                }
                Text("Respons (${exchange.statusCode})", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Row(modifier = Modifier.horizontalScroll(rememberScrollState())) {
                    Text(headersText(exchange.responseHeaders), fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                }
                if (exchange.responseBody.isNotBlank()) {
                    Text("Body respons:", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    Text(respBodyPretty, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                    if (exchange.responseBodyTruncated) {
                        Text("(body respons dipotong saat disimpan)", fontSize = 11.sp)
                    }
                }
                if (copied.isNotBlank()) {
                    Text(copied, color = MaterialTheme.colorScheme.primary, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            Row {
                TextButton(onClick = {
                    val cookies = extractCookies(exchange)
                    if (cookies.isBlank()) {
                        copied = "Tidak ada cookie di request/respons ini."
                        return@TextButton
                    }
                    val clipboard =
                        context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(
                        ClipData.newPlainText("Cookie", "Cookie: $cookies")
                    )
                    copied = "Cookie disalin (${cookies.split(';').size} cookie)."
                }) {
                    Text("Ekstrak cookie")
                }
                TextButton(onClick = onReplay) {
                    Text("Kirim Ulang")
                }
            }
        },
        dismissButton = {
            Row {
                TextButton(onClick = {
                    val clipboard =
                        context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(
                        ClipData.newPlainText("Detail HTTPS", fullText)
                    )
                    copied = "Detail disalin."
                }) {
                    Text("Salin")
                }
                TextButton(onClick = onDismiss) {
                    Text("Tutup")
                }
            }
        }
    )
}
