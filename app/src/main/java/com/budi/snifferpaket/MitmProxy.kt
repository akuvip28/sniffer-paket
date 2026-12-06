package com.budi.snifferpaket

import android.content.Context
import android.util.Log
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.SequenceInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Locale
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

// Baca header HTTP (sampai \r\n\r\n) tanpa over-read: baca byte per byte,
// jadi byte setelah header tidak ikut tertelan. Null kalau EOF/timeout/terlalu besar.
internal fun readHttpHeaders(input: InputStream, maxBytes: Int = 65536): ByteArray? {
    val out = ByteArrayOutputStream()
    val one = ByteArray(1)
    val window = ByteArray(4)
    var filled = 0
    try {
        while (out.size() < maxBytes) {
            val n = input.read(one)
            if (n == -1) return null
            val b = one[0]
            out.write(b.toInt())
            if (filled < 4) {
                window[filled] = b
                filled++
            } else {
                window[0] = window[1]
                window[1] = window[2]
                window[2] = window[3]
                window[3] = b
            }
            if (filled == 4 && window[0] == 13.toByte() && window[1] == 10.toByte() &&
                window[2] == 13.toByte() && window[3] == 10.toByte()
            ) {
                return out.toByteArray()
            }
        }
        return null
    } catch (e: Exception) {
        return null
    }
}

// Proxy MITM HTTPS lokal (127.0.0.1:18080), ala HttpCanary / Reqable.
// Alur: terima CONNECT host:443 → balas 200 → intip ClientHello (plaintext)
// untuk dapat SNI → sodorkan sertifikat per-host yang ditandatangani CA kita →
// buka TLS kedua ke server asli → teruskan request/respons sambil mencatatnya.
class MitmProxy(
    private val context: Context,
    private val protectSocket: (Socket) -> Boolean
) {
    companion object {
        const val PORT = 18080
        private const val TAG = "MitmProxy"
        private const val MAX_HEADER_BYTES = 65536
        private const val MAX_BODY_STORED = 1024 * 1024
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val IDLE_TIMEOUT_MS = 60_000
    }

    @Volatile
    var isRunning = false
        private set

    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null

    @Synchronized
    fun start() {
        if (isRunning) return
        try {
            val ss = ServerSocket(PORT, 50, InetAddress.getByName("127.0.0.1"))
            serverSocket = ss
            isRunning = true
            acceptThread = thread(name = "mitm-accept", isDaemon = true) {
                try {
                    while (isRunning) {
                        val client = ss.accept()
                        thread(name = "mitm-conn", isDaemon = true) {
                            handleConnection(client)
                        }
                    }
                } catch (e: Exception) {
                    // Server socket ditutup saat stop — bukan error.
                }
            }
            Log.i(TAG, "MitmProxy jalan di 127.0.0.1:$PORT")
        } catch (e: Exception) {
            Log.e(TAG, "MitmProxy gagal start", e)
            isRunning = false
            try {
                serverSocket?.close()
            } catch (e2: Exception) {
                // Abaikan.
            }
            serverSocket = null
        }
    }

    @Synchronized
    fun stop() {
        isRunning = false
        try {
            serverSocket?.close()
        } catch (e: Exception) {
            // Abaikan.
        }
        serverSocket = null
    }

    private fun closeQuietly(s: Socket?) {
        try {
            s?.close()
        } catch (e: Exception) {
            // Abaikan.
        }
    }

    private fun handleConnection(client: Socket) {
        try {
            client.soTimeout = CONNECT_TIMEOUT_MS
            val input = client.getInputStream()
            val output = client.getOutputStream()
            val head = readHttpHeaders(input, 16384) ?: run {
                closeQuietly(client)
                return
            }
            val (firstLine, _) = parseHeaderBlock(head)
            val parts = firstLine.split(" ")
            if (parts.size < 2 || !parts[0].equals("CONNECT", ignoreCase = true)) {
                // Proxy ini hanya melayani CONNECT — tolak yang lain.
                try {
                    output.write("HTTP/1.1 405 Method Not Allowed\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    output.flush()
                } catch (e: Exception) {
                    // Abaikan.
                }
                closeQuietly(client)
                return
            }
            val target = parts[1]
            val connectHost = target.substringBefore(':').trim()
            if (connectHost.isEmpty()) {
                closeQuietly(client)
                return
            }
            output.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
            output.flush()
            // Intip ClientHello (masih plaintext) untuk dapat SNI sebelum
            // memilih sertifikat — kalau tidak, sertifikat akan memakai IP
            // dan browser menolak karena nama host tidak cocok.
            val clientHello = peekClientHello(input)
            val sni = clientHello?.let { extractSni(it) }
            val host = sni?.takeIf { it.isNotBlank() } ?: connectHost
            val hostCert = MitmCa.issueHostCert(context, host) ?: run {
                closeQuietly(client)
                return
            }
            val serverCtx = buildServerContext(hostCert) ?: run {
                closeQuietly(client)
                return
            }
            if (clientHello == null) {
                // Intip gagal — byte ClientHello mungkin sudah sebagian terbaca
                // dari socket; tutup saja supaya pemanggil (VPN) fallback ke
                // sambungan langsung dan internet tetap jalan.
                closeQuietly(client)
                return
            }
            // Bungkus socket klien jadi SSLSocket server-side; byte ClientHello
            // yang sudah dibaca dikembalikan lewat getInputStream() wrapper
            // (overload createSocket(Socket, InputStream, boolean) tidak
            // diterima compiler Android SDK, jadi pakai cara ini).
            val clientTls = try {
                val replayed = ReplayedInputSocket(client, clientHello)
                val s = serverCtx.socketFactory.createSocket(replayed, host, 443, true) as SSLSocket
                s.useClientMode = false
                s.soTimeout = IDLE_TIMEOUT_MS
                s.startHandshake()
                s
            } catch (e: Exception) {
                Log.w(TAG, "TLS handshake klien gagal: $host", e)
                closeQuietly(client)
                return
            }
            val serverTls = openUpstream(host) ?: run {
                closeQuietly(clientTls)
                return
            }
            exchangeLoop(clientTls, serverTls, host)
        } catch (e: Exception) {
            closeQuietly(client)
        }
    }

    // Baca satu TLS record pertama (ClientHello). Null kalau bukan TLS / rusak.
    private fun peekClientHello(input: InputStream): ByteArray? {
        val head = ByteArray(5)
        var read = 0
        try {
            while (read < 5) {
                val n = input.read(head, read, 5 - read)
                if (n == -1) return null
                read += n
            }
            if (head[0] != 0x16.toByte()) return null // bukan record handshake
            val len = ((head[3].toInt() and 0xFF) shl 8) or (head[4].toInt() and 0xFF)
            if (len <= 0 || len > 16384) return null
            val body = ByteArray(len)
            var off = 0
            while (off < len) {
                val n = input.read(body, off, len - off)
                if (n == -1) return null
                off += n
            }
            return head + body
        } catch (e: Exception) {
            return null
        }
    }

    // Socket pembungkus yang mengembalikan byte awalan (ClientHello yang sudah
    // diintip) sebelum byte dari socket asli — supaya SSLSocket bisa handshake
    // meski byte awalnya sudah dibaca duluan. Semua hal lain didelegasikan
    // ke socket asli.
    private class ReplayedInputSocket(
        private val delegate: Socket,
        prefix: ByteArray
    ) : Socket() {
        private val replayedIn: InputStream =
            SequenceInputStream(ByteArrayInputStream(prefix), delegate.getInputStream())

        override fun getInputStream(): InputStream = replayedIn
        override fun getOutputStream(): OutputStream = delegate.getOutputStream()
        override fun getInetAddress(): InetAddress? = delegate.inetAddress
        override fun getPort(): Int = delegate.port
        override fun getLocalAddress(): InetAddress = delegate.localAddress
        override fun getLocalPort(): Int = delegate.localPort
        override fun getRemoteSocketAddress(): SocketAddress? = delegate.remoteSocketAddress
        override fun getLocalSocketAddress(): SocketAddress? = delegate.localSocketAddress
        override fun isConnected(): Boolean = delegate.isConnected
        override fun isClosed(): Boolean = delegate.isClosed
        override fun isInputShutdown(): Boolean = delegate.isInputShutdown
        override fun isOutputShutdown(): Boolean = delegate.isOutputShutdown
        override fun setSoTimeout(timeout: Int) {
            delegate.soTimeout = timeout
        }
        override fun getSoTimeout(): Int = delegate.soTimeout
        override fun setTcpNoDelay(on: Boolean) {
            delegate.tcpNoDelay = on
        }
        override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay
        override fun shutdownInput() {
            delegate.shutdownInput()
        }
        override fun shutdownOutput() {
            delegate.shutdownOutput()
        }
        override fun close() {
            delegate.close()
        }
    }

    private fun buildServerContext(hostCert: MitmCa.HostCert): SSLContext? {
        return try {
            val ks = KeyStore.getInstance("PKCS12")
            ks.load(null, null)
            ks.setKeyEntry(
                "host", hostCert.privateKey, CharArray(0),
                arrayOf(hostCert.cert, hostCert.caCert)
            )
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(ks, CharArray(0))
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(kmf.keyManagers, null, SecureRandom())
            ctx
        } catch (e: Exception) {
            Log.e(TAG, "buildServerContext gagal", e)
            null
        }
    }

    // Buka TLS ke server asli (pakai CA sistem buat validasi + SNI eksplisit).
    private fun openUpstream(host: String): SSLSocket? {
        return try {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val sock = factory.createSocket() as SSLSocket
            if (!protectSocket(sock)) Log.w(TAG, "protect upstream gagal: $host")
            val params = sock.sslParameters
            params.serverNames = listOf(SNIHostName(host))
            sock.sslParameters = params
            sock.connect(InetSocketAddress(host, 443), CONNECT_TIMEOUT_MS)
            sock.soTimeout = IDLE_TIMEOUT_MS
            sock.startHandshake()
            sock
        } catch (e: Exception) {
            Log.w(TAG, "upstream TLS gagal: $host", e)
            null
        }
    }

    // Loop request-respons di satu koneksi TLS (mendukung keep-alive).
    private fun exchangeLoop(clientTls: SSLSocket, serverTls: SSLSocket, host: String) {
        val clientIn = clientTls.inputStream
        val clientOut = clientTls.outputStream
        val serverIn = serverTls.inputStream
        val serverOut = serverTls.outputStream
        try {
            while (true) {
                val startMs = System.currentTimeMillis()
                val reqHead = readHttpHeaders(clientIn) ?: break
                val (reqLine, reqHeaders) = parseHeaderBlock(reqHead)
                val reqParts = reqLine.split(" ")
                if (reqParts.size < 2) break
                val method = reqParts[0]
                val path = reqParts[1]
                val url = if (path.startsWith("http://") || path.startsWith("https://")) {
                    path
                } else {
                    "https://$host$path"
                }
                if (headerValue(reqHeaders, "expect")
                        ?.equals("100-continue", ignoreCase = true) == true
                ) {
                    try {
                        clientOut.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray(Charsets.US_ASCII))
                        clientOut.flush()
                    } catch (e: Exception) {
                        break
                    }
                }
                // Teruskan request apa adanya ke server asli.
                serverOut.write(reqHead)
                serverOut.flush()
                val reqCap = BodyCapture()
                val reqBodyBytes = forwardBody(clientIn, serverOut, reqHeaders, reqCap, untilEof = false)
                // Baca respons (lewati respons interim 100 dari server).
                var respHead = readHttpHeaders(serverIn)
                if (respHead == null) break
                var (statusLine, respHeaders) = parseHeaderBlock(respHead)
                var statusCode = parseStatusCode(statusLine)
                var respOk = true
                while (statusCode == 100) {
                    val next = readHttpHeaders(serverIn)
                    if (next == null) {
                        respOk = false
                        break
                    }
                    respHead = next
                    val parsed = parseHeaderBlock(respHead)
                    statusLine = parsed.first
                    respHeaders = parsed.second
                    statusCode = parseStatusCode(statusLine)
                }
                if (!respOk) break
                // respHead adalah var yang ditimpa di loop di atas, jadi
                // smart-cast Kotlin batal — kunci ke val non-null di sini.
                val respHeadOk = respHead ?: break
                clientOut.write(respHeadOk)
                clientOut.flush()
                val respCap = BodyCapture()
                val respBodyBytes = if (responseHasBody(method, statusCode)) {
                    forwardBody(serverIn, clientOut, respHeaders, respCap, untilEof = true)
                } else {
                    0L
                }
                HttpLog.add(
                    HttpExchange(
                        timeMillis = startMs,
                        durationMs = System.currentTimeMillis() - startMs,
                        method = method,
                        url = url,
                        host = host,
                        requestHeaders = reqHeaders,
                        requestBody = bodyToText(reqCap, reqBodyBytes, reqHeaders),
                        requestBodyTruncated = reqCap.truncated,
                        statusCode = statusCode,
                        statusLine = statusLine,
                        responseHeaders = respHeaders,
                        responseBody = bodyToText(respCap, respBodyBytes, respHeaders),
                        responseBodyTruncated = respCap.truncated,
                        bytesOut = reqHead.size.toLong() + reqBodyBytes,
                        bytesIn = respHeadOk.size.toLong() + respBodyBytes
                    )
                )
                val connClose =
                    headerValue(reqHeaders, "connection")?.contains("close", ignoreCase = true) == true ||
                        headerValue(respHeaders, "connection")?.contains("close", ignoreCase = true) == true
                if (connClose) break
            }
        } catch (e: Exception) {
            // Koneksi selesai / putus — bukan error fatal.
        } finally {
            closeQuietly(clientTls)
            closeQuietly(serverTls)
        }
    }

    // ------------------------------------------------------------------ HTTP

    private fun parseHeaderBlock(head: ByteArray): Pair<String, List<Pair<String, String>>> {
        val text = String(head, Charsets.ISO_8859_1)
        val lines = text.split("\r\n")
        val first = lines.firstOrNull() ?: ""
        val headers = mutableListOf<Pair<String, String>>()
        for (line in lines.drop(1)) {
            if (line.isBlank()) continue
            val idx = line.indexOf(':')
            if (idx > 0) headers.add(line.substring(0, idx).trim() to line.substring(idx + 1).trim())
        }
        return first to headers
    }

    private fun headerValue(headers: List<Pair<String, String>>, name: String): String? {
        for ((k, v) in headers) {
            if (k.equals(name, ignoreCase = true)) return v
        }
        return null
    }

    private fun parseStatusCode(statusLine: String): Int {
        val parts = statusLine.split(" ")
        return if (parts.size >= 2) parts[1].toIntOrNull() ?: 0 else 0
    }

    private fun responseHasBody(method: String, statusCode: Int): Boolean {
        if (method.equals("HEAD", ignoreCase = true)) return false
        if (statusCode in 100..199 || statusCode == 204 || statusCode == 304) return false
        return true
    }

    // Teruskan body sambil menangkap max 1 MB untuk log. Kembalikan byte yang diteruskan.
    private fun forwardBody(
        input: InputStream,
        output: OutputStream,
        headers: List<Pair<String, String>>,
        capture: BodyCapture,
        untilEof: Boolean
    ): Long {
        val te = headerValue(headers, "transfer-encoding")?.lowercase(Locale.ROOT) ?: ""
        val cl = headerValue(headers, "content-length")?.toLongOrNull()
        return when {
            te.contains("chunked") -> forwardChunked(input, output, capture)
            cl != null && cl > 0 -> forwardFixed(input, output, cl, capture)
            untilEof -> forwardUntilEof(input, output, capture)
            else -> 0L
        }
    }

    private fun forwardFixed(
        input: InputStream,
        output: OutputStream,
        length: Long,
        capture: BodyCapture
    ): Long {
        val buf = ByteArray(8192)
        var remaining = length
        var forwarded = 0L
        try {
            while (remaining > 0) {
                val n = input.read(buf, 0, minOf(buf.size.toLong(), remaining).toInt())
                if (n == -1) break
                output.write(buf, 0, n)
                capture.write(buf, 0, n)
                remaining -= n
                forwarded += n
            }
            output.flush()
        } catch (e: Exception) {
            // Putus di tengah jalan — teruskan apa yang sempat terbaca.
        }
        return forwarded
    }

    private fun forwardUntilEof(
        input: InputStream,
        output: OutputStream,
        capture: BodyCapture
    ): Long {
        val buf = ByteArray(8192)
        var forwarded = 0L
        try {
            while (true) {
                val n = input.read(buf)
                if (n == -1) break
                output.write(buf, 0, n)
                capture.write(buf, 0, n)
                forwarded += n
            }
            output.flush()
        } catch (e: Exception) {
            // Timeout / putus — anggap body selesai.
        }
        return forwarded
    }

    // Baca satu baris sampai '\n' (termasuk '\n'). Null kalau EOF sebelum ada byte.
    private fun readLineRaw(input: InputStream, maxBytes: Int = 8192): ByteArray? {
        val out = ByteArrayOutputStream()
        val one = ByteArray(1)
        try {
            while (out.size() < maxBytes) {
                val n = input.read(one)
                if (n == -1) return if (out.size() == 0) null else out.toByteArray()
                out.write(one[0].toInt())
                if (one[0] == '\n'.code.toByte()) return out.toByteArray()
            }
            return out.toByteArray()
        } catch (e: Exception) {
            return null
        }
    }

    private fun forwardChunked(
        input: InputStream,
        output: OutputStream,
        capture: BodyCapture
    ): Long {
        var forwarded = 0L
        try {
            while (true) {
                val sizeLine = readLineRaw(input) ?: break
                output.write(sizeLine)
                val sizeStr = String(sizeLine, Charsets.US_ASCII).trim().substringBefore(';').trim()
                val size = sizeStr.toLongOrNull(16) ?: break
                if (size == 0L) {
                    // Trailer sampai baris kosong.
                    while (true) {
                        val trailer = readLineRaw(input) ?: break
                        output.write(trailer)
                        if (trailer.size <= 2) break
                    }
                    break
                }
                var remaining = size
                val buf = ByteArray(8192)
                while (remaining > 0) {
                    val n = input.read(buf, 0, minOf(buf.size.toLong(), remaining).toInt())
                    if (n == -1) break
                    output.write(buf, 0, n)
                    capture.write(buf, 0, n)
                    remaining -= n
                    forwarded += n
                }
                // CRLF penutup chunk.
                val crlf = ByteArray(2)
                var read = 0
                while (read < 2) {
                    val n = input.read(crlf, read, 2 - read)
                    if (n == -1) break
                    read += n
                }
                output.write(crlf, 0, read)
            }
            output.flush()
        } catch (e: Exception) {
            // Putus di tengah chunked — teruskan apa yang sempat terbaca.
        }
        return forwarded
    }

    // Penangkap body: simpan max 1 MB pertama, sisanya tetap diteruskan tapi tidak disimpan.
    private class BodyCapture {
        private val buf = ByteArrayOutputStream()
        var truncated = false
            private set

        fun write(b: ByteArray, off: Int, len: Int) {
            if (len <= 0) return
            if (buf.size() >= MAX_BODY_STORED) {
                truncated = true
                return
            }
            val room = MAX_BODY_STORED - buf.size()
            if (len <= room) {
                buf.write(b, off, len)
            } else {
                buf.write(b, off, room)
                truncated = true
            }
        }

        fun bytes(): ByteArray = buf.toByteArray()
    }

    private fun isBinaryBody(headers: List<Pair<String, String>>, bytes: ByteArray): Boolean {
        val encoding = headerValue(headers, "content-encoding")?.lowercase(Locale.ROOT) ?: ""
        if (encoding.contains("gzip") || encoding.contains("deflate") || encoding.contains("br")) return true
        val ct = headerValue(headers, "content-type")?.lowercase(Locale.ROOT) ?: ""
        val binaryTypes = listOf(
            "image/", "video/", "audio/", "font/",
            "application/octet-stream", "application/pdf",
            "application/zip", "application/gzip", "application/x-", "multipart/"
        )
        if (binaryTypes.any { ct.startsWith(it) }) return true
        if (ct.startsWith("text/") || ct.contains("json") || ct.contains("xml") ||
            ct.contains("javascript") || ct.contains("urlencoded")
        ) return false
        if (bytes.isEmpty()) return false
        val sample = bytes.take(4096)
        var bad = 0
        for (b in sample) {
            val v = b.toInt() and 0xFF
            if (!(v in 32..126 || v == 10 || v == 13 || v == 9)) bad++
        }
        return bad.toDouble() / sample.size > 0.1
    }

    private fun bodyToText(
        capture: BodyCapture,
        totalBytes: Long,
        headers: List<Pair<String, String>>
    ): String {
        val bytes = capture.bytes()
        if (totalBytes == 0L && bytes.isEmpty()) return ""
        if (isBinaryBody(headers, bytes)) return "(body biner, $totalBytes byte)"
        val text = String(bytes, Charsets.UTF_8)
        return if (capture.truncated) "$text\n… (dipotong, total $totalBytes byte)" else text
    }
}
