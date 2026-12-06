package com.budi.snifferpaket

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

// Ekspor log HTTPS ke berkas .har (format HAR 1.2 standar, bisa dibuka di
// alat analisis lain) di folder Downloads.
object HarWriter {

    fun save(context: Context, exchanges: List<HttpExchange>): PcapWriter.SaveResult {
        if (exchanges.isEmpty()) {
            return PcapWriter.SaveResult(false, "Belum ada request HTTPS yang tertangkap.")
        }
        val fileName = "sniffer-paket-" +
            SimpleDateFormat("yyyyMMdd-HHmmss", Locale.getDefault()).format(Date()) + ".har"
        return try {
            val json = buildHar(exchanges)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.MIME_TYPE, "application/json")
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                }
                val uri = context.contentResolver.insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, values
                ) ?: return PcapWriter.SaveResult(false, "Gagal membuat file di Downloads.")
                context.contentResolver.openOutputStream(uri)?.use {
                    it.write(json.toByteArray(Charsets.UTF_8))
                } ?: return PcapWriter.SaveResult(false, "Gagal menulis file.")
                PcapWriter.SaveResult(true, "Tersimpan: Downloads/$fileName (${exchanges.size} entri)", uri)
            } else {
                val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                val file = File(dir, fileName)
                FileOutputStream(file).use { it.write(json.toByteArray(Charsets.UTF_8)) }
                PcapWriter.SaveResult(true, "Tersimpan: Downloads/$fileName (${exchanges.size} entri)", Uri.fromFile(file))
            }
        } catch (e: Exception) {
            PcapWriter.SaveResult(false, "Gagal menyimpan HAR: ${e.message}")
        }
    }

    private fun isoTime(millis: Long): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date(millis))
    }

    private fun headersJson(headers: List<Pair<String, String>>): JSONArray {
        val arr = JSONArray()
        for ((k, v) in headers) {
            arr.put(JSONObject().put("name", k).put("value", v))
        }
        return arr
    }

    private fun headerValue(headers: List<Pair<String, String>>, name: String): String? {
        for ((k, v) in headers) {
            if (k.equals(name, ignoreCase = true)) return v
        }
        return null
    }

    private fun mimeOf(headers: List<Pair<String, String>>): String {
        return headerValue(headers, "content-type")?.substringBefore(';')?.trim() ?: "text/plain"
    }

    // Cookie request: "Cookie: a=b; c=d" → [{name: a, value: b}, ...].
    private fun cookiesFromRequest(headers: List<Pair<String, String>>): JSONArray {
        val arr = JSONArray()
        val cookie = headerValue(headers, "cookie") ?: return arr
        for (part in cookie.split(';')) {
            val nv = part.trim()
            if (nv.isEmpty()) continue
            val idx = nv.indexOf('=')
            if (idx > 0) {
                arr.put(JSONObject().put("name", nv.substring(0, idx).trim()).put("value", nv.substring(idx + 1).trim()))
            }
        }
        return arr
    }

    // Cookie respons: tiap "Set-Cookie: name=value; ..." → [{name, value}].
    private fun cookiesFromResponse(headers: List<Pair<String, String>>): JSONArray {
        val arr = JSONArray()
        for ((k, v) in headers) {
            if (!k.equals("set-cookie", ignoreCase = true)) continue
            val nv = v.substringBefore(';').trim()
            val idx = nv.indexOf('=')
            if (idx > 0) {
                arr.put(JSONObject().put("name", nv.substring(0, idx).trim()).put("value", nv.substring(idx + 1).trim()))
            }
        }
        return arr
    }

    private fun queryJson(url: String): JSONArray {
        val arr = JSONArray()
        val q = url.substringAfter('?', "")
        if (q.isEmpty()) return arr
        for (part in q.split('&')) {
            if (part.isEmpty()) continue
            val idx = part.indexOf('=')
            if (idx >= 0) {
                arr.put(JSONObject().put("name", part.substring(0, idx)).put("value", part.substring(idx + 1)))
            } else {
                arr.put(JSONObject().put("name", part).put("value", ""))
            }
        }
        return arr
    }

    private fun buildHar(exchanges: List<HttpExchange>): String {
        val log = JSONObject()
        log.put("version", "1.2")
        log.put("creator", JSONObject().put("name", "Sniffer Paket").put("version", "1.0"))
        val entries = JSONArray()
        for (e in exchanges) {
            val entry = JSONObject()
            entry.put("startedDateTime", isoTime(e.timeMillis))
            entry.put("time", e.durationMs)
            val req = JSONObject()
            req.put("method", e.method)
            req.put("url", e.url)
            req.put("httpVersion", "HTTP/1.1")
            req.put("cookies", cookiesFromRequest(e.requestHeaders))
            req.put("headers", headersJson(e.requestHeaders))
            req.put("queryString", queryJson(e.url))
            req.put("headersSize", -1)
            req.put("bodySize", e.requestBody.toByteArray(Charsets.UTF_8).size)
            if (e.requestBody.isNotBlank()) {
                val post = JSONObject()
                post.put("mimeType", mimeOf(e.requestHeaders))
                post.put("text", e.requestBody)
                req.put("postData", post)
            }
            entry.put("request", req)
            val resp = JSONObject()
            resp.put("status", e.statusCode)
            val statusText = e.statusLine.split(" ", limit = 3).let { parts ->
                if (parts.size >= 3) parts[2] else ""
            }
            resp.put("statusText", statusText)
            resp.put("httpVersion", "HTTP/1.1")
            resp.put("cookies", cookiesFromResponse(e.responseHeaders))
            resp.put("headers", headersJson(e.responseHeaders))
            val content = JSONObject()
            content.put("size", e.responseBody.toByteArray(Charsets.UTF_8).size)
            content.put("mimeType", mimeOf(e.responseHeaders))
            content.put("text", e.responseBody)
            resp.put("content", content)
            resp.put("redirectURL", "")
            resp.put("headersSize", -1)
            resp.put("bodySize", e.responseBody.toByteArray(Charsets.UTF_8).size)
            entry.put("response", resp)
            entry.put("cache", JSONObject())
            entry.put("timings", JSONObject().put("send", 0).put("wait", e.durationMs).put("receive", 0))
            entries.put(entry)
        }
        log.put("entries", entries)
        val root = JSONObject()
        root.put("log", log)
        return root.toString(2)
    }
}
