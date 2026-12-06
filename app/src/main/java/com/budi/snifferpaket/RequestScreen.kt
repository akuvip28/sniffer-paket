package com.budi.snifferpaket

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

private const val PREFS_NAME = "sniffer_paket"
private const val HISTORY_KEY = "request_history"
private const val MAX_HISTORY = 20
private const val MAX_BODY_DISPLAY = 100_000

data class HttpHistoryItem(
    val method: String,
    val url: String,
    val headers: List<Pair<String, String>>,
    val body: String,
    val timeoutSec: Int,
    val timestamp: Long
)

data class HttpResult(
    val statusLine: String,
    val elapsedMs: Long,
    val sizeBytes: Long,
    val headersText: String,
    val bodyText: String,
    val error: String? = null
)

private fun loadHistory(context: Context): List<HttpHistoryItem> {
    return try {
        val json = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(HISTORY_KEY, "[]") ?: "[]"
        val arr = JSONArray(json)
        val list = mutableListOf<HttpHistoryItem>()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            val headers = mutableListOf<Pair<String, String>>()
            val hArr = o.optJSONArray("headers") ?: JSONArray()
            for (j in 0 until hArr.length()) {
                val h = hArr.getJSONObject(j)
                headers.add(h.optString("k") to h.optString("v"))
            }
            list.add(
                HttpHistoryItem(
                    method = o.optString("method", "GET"),
                    url = o.optString("url"),
                    headers = headers,
                    body = o.optString("body"),
                    timeoutSec = o.optInt("timeoutSec", 30),
                    timestamp = o.optLong("timestamp", 0L)
                )
            )
        }
        list
    } catch (e: Exception) {
        emptyList()
    }
}

private fun saveHistory(context: Context, history: List<HttpHistoryItem>) {
    try {
        val arr = JSONArray()
        for (item in history) {
            val o = JSONObject()
            o.put("method", item.method)
            o.put("url", item.url)
            val hArr = JSONArray()
            for ((k, v) in item.headers) {
                val h = JSONObject()
                h.put("k", k)
                h.put("v", v)
                hArr.put(h)
            }
            o.put("headers", hArr)
            o.put("body", item.body)
            o.put("timeoutSec", item.timeoutSec)
            o.put("timestamp", item.timestamp)
            arr.put(o)
        }
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putString(HISTORY_KEY, arr.toString()).apply()
    } catch (e: Exception) {
        // Gagal simpan riwayat — bukan fatal.
    }
}

@Composable
fun RequestScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val isCapturing by PacketStore.isCapturing.collectAsState()
    val scope = rememberCoroutineScope()

    var url by remember { mutableStateOf("") }
    var method by remember { mutableStateOf("GET") }
    val headers = remember { mutableStateListOf<Pair<String, String>>() }
    var body by remember { mutableStateOf("") }
    var timeoutText by remember { mutableStateOf("30") }
    var result by remember { mutableStateOf<HttpResult?>(null) }
    var sending by remember { mutableStateOf(false) }
    var formError by remember { mutableStateOf("") }
    var history by remember { mutableStateOf(loadHistory(context)) }

    fun doSend() {
        formError = ""
        val trimmedUrl = url.trim()
        if (!trimmedUrl.startsWith("http://") && !trimmedUrl.startsWith("https://")) {
            formError = "URL harus diawali http:// atau https://"
            return
        }
        val timeoutSec = timeoutText.toIntOrNull()?.coerceIn(1, 300) ?: 30
        val headersCopy = headers.toList()
        val bodyCopy = body
        val methodCopy = method
        sending = true
        result = null
        scope.launch {
            val res = withContext(Dispatchers.IO) { executeRequest(methodCopy, trimmedUrl, headersCopy, bodyCopy, timeoutSec) }
            sending = false
            result = res
            if (res.error == null) {
                val item = HttpHistoryItem(methodCopy, trimmedUrl, headersCopy, bodyCopy, timeoutSec, System.currentTimeMillis())
                val updated = (listOf(item) + history).take(MAX_HISTORY)
                history = updated
                saveHistory(context, updated)
            }
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(12.dp)
    ) {
        Text(
            text = "Kirim Request (HTTP client sederhana)",
            fontWeight = FontWeight.Bold,
            fontSize = 16.sp
        )
        if (isCapturing) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Catatan: VPN capture sedang aktif — request yang dikirim dari tab ini juga " +
                    "akan ketangkap dan muncul di tab Tangkap.",
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.primary
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedTextField(
            value = url,
            onValueChange = { url = it },
            label = { Text("URL (mis. https://example.com/api)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text("Method", fontWeight = FontWeight.Bold, fontSize = 13.sp)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("GET", "POST", "PUT", "DELETE", "HEAD").forEach { m ->
                AssistChip(
                    onClick = { method = m },
                    label = { Text(m) },
                    leadingIcon = if (method == m) {
                        { Text("✓", fontSize = 12.sp) }
                    } else null
                )
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        Text("Header", fontWeight = FontWeight.Bold, fontSize = 13.sp)
        headers.forEachIndexed { index, (k, v) ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = k,
                    onValueChange = { headers[index] = it to v },
                    label = { Text("Key") },
                    singleLine = true,
                    modifier = Modifier.weight(1f).padding(end = 4.dp)
                )
                OutlinedTextField(
                    value = v,
                    onValueChange = { headers[index] = k to it },
                    label = { Text("Value") },
                    singleLine = true,
                    modifier = Modifier.weight(1f).padding(end = 4.dp)
                )
                IconButton(onClick = { headers.removeAt(index) }) {
                    Icon(Icons.Filled.Close, contentDescription = "Hapus header")
                }
            }
        }
        OutlinedButton(onClick = { headers.add("" to "") }) {
            Text("+ Tambah header")
        }
        if (method == "POST" || method == "PUT") {
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = body,
                onValueChange = { body = it },
                label = { Text("Body (teks)") },
                minLines = 3,
                modifier = Modifier.fillMaxWidth()
            )
        }
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedTextField(
            value = timeoutText,
            onValueChange = { timeoutText = it.filter { c -> c.isDigit() }.take(3) },
            label = { Text("Timeout (detik)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        if (formError.isNotBlank()) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(formError, color = MaterialTheme.colorScheme.error, fontSize = 13.sp)
        }
        Spacer(modifier = Modifier.height(10.dp))
        Button(
            onClick = { doSend() },
            enabled = !sending,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (sending) "Mengirim…" else "Kirim")
        }
        result?.let { r ->
            Spacer(modifier = Modifier.height(12.dp))
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text("Hasil", fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    if (r.error != null) {
                        Text(
                            text = "Error: ${r.error}",
                            color = MaterialTheme.colorScheme.error,
                            fontSize = 13.sp
                        )
                    } else {
                        Text("Status: ${r.statusLine}", fontSize = 13.sp)
                        Text(
                            "Waktu: ${r.elapsedMs} ms  •  Ukuran: ${formatBytes(r.sizeBytes)}",
                            fontSize = 13.sp
                        )
                        if (r.headersText.isNotBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Text("Header respons:", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            Text(r.headersText, fontSize = 12.sp)
                        }
                        if (r.bodyText.isNotBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Text("Body respons:", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            Text(r.bodyText, fontSize = 12.sp)
                        }
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(16.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Riwayat (maks 20)", fontWeight = FontWeight.Bold, fontSize = 15.sp)
            Spacer(modifier = Modifier.weight(1f))
            if (history.isNotEmpty()) {
                IconButton(onClick = {
                    history = emptyList()
                    saveHistory(context, emptyList())
                }) {
                    Icon(Icons.Filled.Delete, contentDescription = "Hapus riwayat")
                }
            }
        }
        if (history.isEmpty()) {
            Text("Belum ada riwayat.", color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f))
        }
        history.forEach { item ->
            Card(
                modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                onClick = {
                    method = item.method
                    url = item.url
                    headers.clear()
                    headers.addAll(item.headers)
                    body = item.body
                    timeoutText = item.timeoutSec.toString()
                }
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Text("${item.method}  ${item.url}", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    Text(
                        "Tap untuk isi ulang form dan kirim ulang",
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                    )
                }
            }
        }
        Spacer(modifier = Modifier.height(16.dp))
    }
}

/** Eksekusi HTTP via HttpURLConnection (tanpa dependensi tambahan). */
private fun executeRequest(
    method: String,
    url: String,
    headers: List<Pair<String, String>>,
    body: String,
    timeoutSec: Int
): HttpResult {
    val start = System.currentTimeMillis()
    var conn: HttpURLConnection? = null
    return try {
        conn = URL(url).openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = timeoutSec * 1000
        conn.readTimeout = timeoutSec * 1000
        conn.instanceFollowRedirects = true
        for ((k, v) in headers) {
            if (k.isNotBlank()) conn.setRequestProperty(k, v)
        }
        if ((method == "POST" || method == "PUT") && body.isNotEmpty()) {
            conn.doOutput = true
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        }
        val code = conn.responseCode
        val statusLine = "$code ${conn.responseMessage ?: ""}".trim()
        val headersText = buildString {
            for ((k, values) in conn.headerFields) {
                if (k != null) append(k).append(": ").append(values.joinToString(", ")).append("\n")
            }
        }.trim()
        val stream = if (code >= 400) conn.errorStream else conn.inputStream
        var bodyText = ""
        var size = 0L
        if (stream != null) {
            val bytes = stream.readBytes()
            size = bytes.size.toLong()
            bodyText = String(bytes, Charsets.UTF_8)
            if (bodyText.length > MAX_BODY_DISPLAY) {
                bodyText = bodyText.take(MAX_BODY_DISPLAY) + "\n… (dipotong, respons terlalu besar)"
            }
        }
        HttpResult(
            statusLine = statusLine,
            elapsedMs = System.currentTimeMillis() - start,
            sizeBytes = size,
            headersText = headersText,
            bodyText = bodyText
        )
    } catch (e: Exception) {
        HttpResult(
            statusLine = "",
            elapsedMs = System.currentTimeMillis() - start,
            sizeBytes = 0,
            headersText = "",
            bodyText = "",
            error = when (e) {
                is java.net.SocketTimeoutException -> "Timeout setelah $timeoutSec detik — server tidak merespons."
                is java.net.UnknownHostException -> "Host tidak ditemukan — periksa URL / koneksi internet."
                is java.net.ConnectException -> "Tidak bisa terhubung ke server (${e.message})."
                is javax.net.ssl.SSLHandshakeException -> "Gagal SSL/TLS (${e.message})."
                else -> e.message ?: "Error jaringan tidak dikenal."
            }
        )
    } finally {
        conn?.disconnect()
    }
}
