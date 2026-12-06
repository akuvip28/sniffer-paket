package com.budi.snifferpaket

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import kotlin.random.Random

/**
 * VpnService penangkap paket (tanpa root, ala PCAPdroid).
 *
 * Cara kerja: Android merutekan semua lalu lintas IPv4 lewat interface TUN
 * 10.0.0.2. Service ini membaca paket dari TUN, mencatatnya, lalu MENERUSKAN
 * ke tujuan asli (UDP via DatagramSocket, TCP via userspace TCP proxy,
 * ICMP echo dibalas langsung) supaya internet HP tetap jalan saat VPN aktif.
 *
 * PENTING: setiap Socket/DatagramSocket keluar WAJIB dipanggil protect()
 * supaya lalu lintas forwarder tidak masuk lagi ke TUN (loop tak berujung).
 */
class PacketCaptureService : VpnService() {

    companion object {
        const val ACTION_START = "com.budi.snifferpaket.START"
        const val ACTION_STOP = "com.budi.snifferpaket.STOP"
        const val ACTION_SET_MITM = "com.budi.snifferpaket.SET_MITM"
        const val EXTRA_ALLOWED_APP = "com.budi.snifferpaket.ALLOWED_APP"
        const val EXTRA_MITM_ENABLED = "com.budi.snifferpaket.MITM_ENABLED"
        const val PREFS_NAME = "sniffer_paket"
        const val PREF_MITM_ENABLED = "mitm_enabled"
        private const val HOST_MAP_MAX_AGE_MS = 600_000L
        private const val TAG = "SnifferPaket"
        private const val NOTIF_ID = 1
        private const val CHANNEL_ID = "sniffer_paket_channel"
        private const val TUN_ADDRESS = "10.0.0.2"
        private const val MTU = 1500
        private const val MAX_SEGMENT = 1400
        private const val TCP_IDLE_TIMEOUT_MS = 180_000L
        private const val UDP_IDLE_TIMEOUT_MS = 60_000L
        private const val CLOSED_KEEP_MS = 5_000L
    }

    private enum class TcpState { CONNECTING, SYN_RECEIVED, ESTABLISHED, CLOSING, CLOSED }

    private class TcpSession(
        val localPort: Int,
        val remoteIp: String,
        val remotePort: Int,
        @Volatile var clientSeq: Long, // seq berikutnya yang diharapkan dari klien
        @Volatile var ourSeq: Long, // seq berikutnya yang akan kita kirim
        val ourIsn: Long,
        @Volatile var state: TcpState,
        @Volatile var socket: Socket? = null,
        val toRemote: LinkedBlockingQueue<ByteArray> = LinkedBlockingQueue(),
        @Volatile var finSent: Boolean = false,
        @Volatile var lastActivity: Long = System.currentTimeMillis(),
        @Volatile var closedAt: Long = 0L
    )

    private class UdpSession(
        val localPort: Int,
        val remoteIp: String,
        val remotePort: Int,
        val socket: DatagramSocket,
        @Volatile var lastActivity: Long = System.currentTimeMillis()
    )

    private var tunFd: ParcelFileDescriptor? = null
    private var tunIn: FileInputStream? = null
    private var tunOut: FileOutputStream? = null
    private val running = AtomicBoolean(false)
    private val outQueue = LinkedBlockingQueue<ByteArray>()
    private val udpMap = ConcurrentHashMap<Int, UdpSession>()
    private val tcpMap = ConcurrentHashMap<Int, TcpSession>()
    // Nama host per koneksi (ip:port server -> host + waktu), supaya paket
    // balasan dari IP yang sama ikut menampilkan host-nya. Dibersihkan berkala.
    private val hostByFlow = ConcurrentHashMap<String, Pair<String, Long>>()
    private var ipId = 0

    // Saklar MITM HTTPS (default mati). Kalau nyala, koneksi TCP port 443
    // dirutekan ke proxy MITM lokal, bukan langsung ke server asli.
    @Volatile
    private var mitmEnabled = false
    private var mitmProxy: MitmProxy? = null

    // ------------------------------------------------------------------ siklus

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopCapture()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                startCapture(intent.getStringExtra(EXTRA_ALLOWED_APP), intent)
                return START_STICKY
            }
            ACTION_SET_MITM -> {
                val enabled = intent.getBooleanExtra(EXTRA_MITM_ENABLED, false)
                setMitmEnabled(enabled)
                // Kalau VPN tidak jalan, jangan biarkan service hidup sia-sia.
                if (!running.get()) stopSelf()
                return START_NOT_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopCapture()
        super.onDestroy()
    }

    private fun startCapture(allowedApp: String? = null, intent: Intent? = null) {
        if (running.get()) return
        // Saklar MITM: dari Intent kalau ada, kalau tidak dari preferensi tersimpan.
        mitmEnabled = if (intent?.hasExtra(EXTRA_MITM_ENABLED) == true) {
            intent.getBooleanExtra(EXTRA_MITM_ENABLED, false)
        } else {
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(PREF_MITM_ENABLED, false)
        }
        createNotificationChannel()
        startForeground(NOTIF_ID, buildNotification())
        val builder = Builder()
            .setSession("Sniffer Paket")
            .addAddress(TUN_ADDRESS, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .setMtu(MTU)
        if (!allowedApp.isNullOrBlank()) {
            // Hanya aplikasi ini yang masuk VPN (API resmi Android).
            try {
                builder.addAllowedApplication(allowedApp)
            } catch (e: PackageManager.NameNotFoundException) {
                Log.w(TAG, "addAllowedApplication gagal: aplikasi tidak ditemukan: $allowedApp", e)
            } catch (e: Exception) {
                Log.w(TAG, "addAllowedApplication gagal: $allowedApp", e)
            }
        }
        val fd = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "establish() gagal", e)
            null
        }
        if (fd == null) {
            stopSelf()
            return
        }
        tunFd = fd
        tunIn = FileInputStream(fd.fileDescriptor)
        tunOut = FileOutputStream(fd.fileDescriptor)
        running.set(true)
        PacketStore.setCapturing(true)
        if (mitmEnabled) startMitmProxy()
        thread(name = "tun-reader", isDaemon = true) { readLoop() }
        thread(name = "tun-writer", isDaemon = true) { writeLoop() }
        thread(name = "reaper", isDaemon = true) { reaperLoop() }
    }

    // Nyalakan proxy MITM lokal (hanya kalau saklar MITM nyala).
    private fun startMitmProxy() {
        if (mitmProxy != null) return
        try {
            val proxy = MitmProxy(applicationContext) { socket -> protect(socket) }
            proxy.start()
            mitmProxy = proxy
        } catch (e: Exception) {
            Log.e(TAG, "MitmProxy gagal start", e)
        }
    }

    private fun stopMitmProxy() {
        try {
            mitmProxy?.stop()
        } catch (e: Exception) {
            // Abaikan.
        }
        mitmProxy = null
    }

    // Ubah saklar MITM saat service jalan (tanpa restart VPN — routing
    // diputuskan per koneksi baru di connectAndHandshake).
    private fun setMitmEnabled(enabled: Boolean) {
        mitmEnabled = enabled
        try {
            getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putBoolean(PREF_MITM_ENABLED, enabled).apply()
        } catch (e: Exception) {
            // Abaikan — saklar tetap berlaku selama service jalan.
        }
        if (enabled) {
            if (running.get()) startMitmProxy()
        } else {
            stopMitmProxy()
        }
    }

    private fun stopCapture() {
        if (!running.getAndSet(false)) return
        stopMitmProxy()
        try { tunFd?.close() } catch (e: Exception) { /* abaikan */ }
        tunFd = null
        tunIn = null
        tunOut = null
        tcpMap.values.forEach { closeSession(it) }
        tcpMap.clear()
        udpMap.values.forEach { try { it.socket.close() } catch (e: Exception) { /* abaikan */ } }
        udpMap.clear()
        outQueue.clear()
        PacketStore.setCapturing(false)
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (e: Exception) { /* abaikan */ }
    }

    // ------------------------------------------------------------------ notifikasi

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID, "Sniffer Paket",
                NotificationManager.IMPORTANCE_LOW
            ).apply { description = "Menangkap paket jaringan" }
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val intent = Intent(this, MainActivity::class.java)
        val pending = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("Sniffer Paket aktif")
            .setContentText("Menangkap paket jaringan — tap untuk membuka aplikasi")
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentIntent(pending)
            .setOngoing(true)
            .build()
    }

    // ------------------------------------------------------------------ loop TUN

    private fun readLoop() {
        val input = tunIn ?: return
        val buf = ByteArray(32767)
        try {
            while (running.get()) {
                val n = input.read(buf)
                if (n <= 0) continue
                val pkt = buf.copyOf(n)
                try {
                    handlePacket(pkt, n)
                } catch (e: Exception) {
                    Log.w(TAG, "handlePacket error", e)
                }
            }
        } catch (e: Exception) {
            if (running.get()) Log.w(TAG, "readLoop berakhir", e)
        }
    }

    private fun writeLoop() {
        val output = tunOut ?: return
        try {
            while (running.get()) {
                val pkt = outQueue.poll(500, TimeUnit.MILLISECONDS) ?: continue
                try {
                    output.write(pkt)
                } catch (e: Exception) {
                    break
                }
            }
        } catch (e: Exception) {
            if (running.get()) Log.w(TAG, "writeLoop berakhir", e)
        }
    }

    /** Bersihkan koneksi yang sudah mati / idle supaya tidak bocor memori. */
    private fun reaperLoop() {
        try {
            while (running.get()) {
                Thread.sleep(5000)
                val now = System.currentTimeMillis()
                val tcpIt = tcpMap.entries.iterator()
                while (tcpIt.hasNext()) {
                    val s = tcpIt.next().value
                    if (s.state == TcpState.CLOSED && now - s.closedAt > CLOSED_KEEP_MS) {
                        tcpIt.remove()
                    } else if (s.state != TcpState.CLOSED && now - s.lastActivity > TCP_IDLE_TIMEOUT_MS) {
                        closeSession(s)
                        tcpIt.remove()
                    }
                }
                val udpIt = udpMap.entries.iterator()
                while (udpIt.hasNext()) {
                    val s = udpIt.next().value
                    if (now - s.lastActivity > UDP_IDLE_TIMEOUT_MS) {
                        try { s.socket.close() } catch (e: Exception) { /* abaikan */ }
                        udpIt.remove()
                    }
                }
                val hostIt = hostByFlow.entries.iterator()
                while (hostIt.hasNext()) {
                    val e = hostIt.next()
                    if (now - e.value.second > HOST_MAP_MAX_AGE_MS) hostIt.remove()
                }
            }
        } catch (e: InterruptedException) {
            // Service berhenti.
        }
    }

    // ------------------------------------------------------------------ parse paket

    private fun handlePacket(pkt: ByteArray, len: Int) {
        if (len < 20) return
        val version = (pkt[0].toInt() ushr 4) and 0xF
        if (version != 4) return // hanya IPv4 yang dirutekan lewat TUN ini
        val ihl = (pkt[0].toInt() and 0xF) * 4
        if (len < ihl || ihl < 20) return
        val totalLen = ((pkt[2].toInt() and 0xFF) shl 8) or (pkt[3].toInt() and 0xFF)
        val actualLen = minOf(totalLen, len)
        // Abaikan paket terfragmentasi (jarang terjadi, PMTU menjaga ukuran).
        val fragField = ((pkt[6].toInt() and 0xFF) shl 8) or (pkt[7].toInt() and 0xFF)
        if ((fragField and 0x1FFF) != 0 || (fragField and 0x2000) != 0) return
        val proto = pkt[9].toInt() and 0xFF
        val srcIp = ipToString(pkt, 12)
        val dstIp = ipToString(pkt, 16)
        if (srcIp != TUN_ADDRESS) return // hanya paket dari HP sendiri
        when (proto) {
            6 -> handleTcp(pkt, ihl, actualLen, srcIp, dstIp)
            17 -> handleUdp(pkt, ihl, actualLen, srcIp, dstIp)
            1 -> handleIcmp(pkt, ihl, actualLen, srcIp, dstIp)
            else -> {
                val app = AppAttribution.resolve(applicationContext, 0)
                PacketStore.add(
                    PacketRecord(System.currentTimeMillis(), Direction.KELUAR, "LAIN",
                        app.name, app.packageName, srcIp, 0, dstIp, 0, actualLen, "proto $proto"),
                    pkt, true
                )
            }
        }
    }

    // ------------------------------------------------------------------ TCP

    private fun handleTcp(pkt: ByteArray, ihl: Int, len: Int, srcIp: String, dstIp: String) {
        if (len < ihl + 20) return
        val bb = ByteBuffer.wrap(pkt).order(ByteOrder.BIG_ENDIAN)
        val srcPort = bb.getShort(ihl).toInt() and 0xFFFF
        val dstPort = bb.getShort(ihl + 2).toInt() and 0xFFFF
        val seq = bb.getInt(ihl + 4).toLong() and 0xFFFFFFFFL
        val ack = bb.getInt(ihl + 8).toLong() and 0xFFFFFFFFL
        val dataOffset = ((pkt[ihl + 12].toInt() ushr 4) and 0xF) * 4
        val flags = pkt[ihl + 13].toInt() and 0xFF
        val payloadStart = ihl + dataOffset
        if (payloadStart > len) return
        val payloadLen = len - payloadStart
        val isSyn = flags and 0x02 != 0
        val isAck = flags and 0x10 != 0
        val isFin = flags and 0x01 != 0
        val isRst = flags and 0x04 != 0
        val isPsh = flags and 0x08 != 0
        val info = buildString {
            if (isSyn) append("SYN ")
            if (isAck) append("ACK ")
            if (isPsh) append("PSH ")
            if (isFin) append("FIN ")
            if (isRst) append("RST ")
        }.trim()
        val isPureAck = isAck && !isSyn && !isFin && !isRst && !isPsh && payloadLen == 0
        val app = AppAttribution.resolve(applicationContext, srcPort)
        // SNI ada di paket pertama yang membawa data ClientHello (port 443).
        // Simpan ke peta host supaya paket berikutnya + balasan ikut menampilkan host-nya.
        var host: String? = null
        if (dstPort == 443 && payloadLen > 0) {
            host = extractSni(pkt.copyOfRange(payloadStart, len))
            if (host != null) hostByFlow["$dstIp:$dstPort"] = host to System.currentTimeMillis()
        }
        if (host == null) host = hostByFlow["$dstIp:$dstPort"]?.first
        PacketStore.add(
            PacketRecord(System.currentTimeMillis(), Direction.KELUAR, "TCP",
                app.name, app.packageName, srcIp, srcPort, dstIp, dstPort, len, info, host = host),
            pkt, !isPureAck
        )

        if (isRst) {
            tcpMap[srcPort]?.let { closeSession(it); tcpMap.remove(srcPort) }
            return
        }
        val session = tcpMap[srcPort]
        if (session == null) {
            if (isSyn && !isAck) {
                val ourIsn = Random.nextLong() and 0xFFFFFFFFL
                val s = TcpSession(
                    localPort = srcPort, remoteIp = dstIp, remotePort = dstPort,
                    clientSeq = seq + 1, // SYN menghabiskan 1 nomor urut
                    ourSeq = ourIsn, ourIsn = ourIsn, state = TcpState.CONNECTING
                )
                tcpMap[srcPort] = s
                thread(name = "tcp-connect-$srcPort", isDaemon = true) {
                    connectAndHandshake(s)
                }
            } else {
                // Paket liar tanpa koneksi: tolak dengan RST.
                sendRstForStray(dstIp, dstPort, srcIp, srcPort, seq, ack, payloadLen, flags)
            }
            return
        }
        session.lastActivity = System.currentTimeMillis()
        when (session.state) {
            TcpState.CONNECTING -> {
                // Handshake belum selesai — data akan dikirim ulang oleh kernel.
            }
            TcpState.SYN_RECEIVED -> {
                if (isSyn) {
                    // SYN dikirim ulang: kirim ulang SYN-ACK.
                    sendSynAck(session)
                } else if (isAck && ack == session.ourSeq) {
                    session.state = TcpState.ESTABLISHED
                    startRemoteWriter(session)
                    startRemoteReader(session)
                    // ACK ini bisa membawa data (piggyback) — proses juga.
                    if (payloadLen > 0 && seq == session.clientSeq) {
                        val payload = pkt.copyOfRange(payloadStart, payloadStart + payloadLen)
                        session.toRemote.offer(payload)
                        session.clientSeq += payloadLen
                        sendAck(session)
                    }
                }
            }
            TcpState.ESTABLISHED -> {
                if (payloadLen > 0) {
                    if (seq == session.clientSeq) {
                        val payload = pkt.copyOfRange(payloadStart, payloadStart + payloadLen)
                        session.toRemote.offer(payload)
                        session.clientSeq += payloadLen
                        sendAck(session)
                    } else {
                        // Duplikat (seq < expected) atau ada celah (seq > expected):
                        // kirim ACK dengan nomor yang diharapkan, kernel akan kirim ulang.
                        sendAck(session)
                    }
                }
                if (isFin) {
                    session.clientSeq += 1
                    sendAck(session)
                    try { session.socket?.shutdownOutput() } catch (e: Exception) { /* abaikan */ }
                    sendFin(session)
                    session.state = TcpState.CLOSING
                }
            }
            TcpState.CLOSING, TcpState.CLOSED -> {
                // Abaikan, reaper akan membersihkan.
            }
        }
    }

    private fun connectAndHandshake(session: TcpSession) {
        try {
            val socket = if (mitmEnabled && session.remotePort == 443) {
                // MITM nyala: coba lewat proxy lokal dulu; kalau gagal,
                // fallback ke sambungan langsung supaya internet tetap jalan.
                connectViaMitm(session) ?: connectDirect(session)
            } else {
                connectDirect(session)
            }
            if (socket == null) {
                sendRstToClient(session)
                tcpMap.remove(session.localPort)
                return
            }
            session.socket = socket
            session.state = TcpState.SYN_RECEIVED
            sendSynAck(session)
        } catch (e: Exception) {
            Log.w(TAG, "TCP connect gagal ${session.remoteIp}:${session.remotePort}", e)
            sendRstToClient(session)
            tcpMap.remove(session.localPort)
        }
    }

    // Sambungan langsung ke server asli (perilaku lama).
    private fun connectDirect(session: TcpSession): Socket? {
        return try {
            val socket = Socket()
            socket.tcpNoDelay = true
            protect(socket) // WAJIB: jangan sampai trafik forwarder masuk TUN lagi.
            socket.connect(InetSocketAddress(session.remoteIp, session.remotePort), 10_000)
            socket
        } catch (e: Exception) {
            Log.w(TAG, "TCP connect langsung gagal ${session.remoteIp}:${session.remotePort}", e)
            null
        }
    }

    // Sambungan lewat proxy MITM lokal: CONNECT host:443, tunggu balasan 200.
    // Setelah ini, relay TCP biasa yang mengantar byte TLS antara aplikasi
    // dan proxy — proxy yang membuka dan mencatat isi HTTPS-nya.
    // Null kalau gagal (pemanggil fallback ke sambungan langsung).
    private fun connectViaMitm(session: TcpSession): Socket? {
        var socket: Socket? = null
        try {
            socket = Socket()
            socket.tcpNoDelay = true
            protect(socket)
            socket.connect(InetSocketAddress("127.0.0.1", MitmProxy.PORT), 10_000)
            val host = hostByFlow["${session.remoteIp}:${session.remotePort}"]?.first
                ?: session.remoteIp
            val out = socket.getOutputStream()
            out.write(
                "CONNECT $host:443 HTTP/1.1\r\nHost: $host:443\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII)
            )
            out.flush()
            socket.soTimeout = 10_000
            val head = readHttpHeaders(socket.getInputStream(), 4096)
            if (head == null) {
                Log.w(TAG, "CONNECT MITM: proxy tidak membalas")
                closeQuietly(socket)
                return null
            }
            val firstLine = String(head, Charsets.ISO_8859_1).split("\r\n").firstOrNull() ?: ""
            if (!firstLine.contains(" 200 ")) {
                Log.w(TAG, "CONNECT MITM ditolak: $firstLine")
                closeQuietly(socket)
                return null
            }
            socket.soTimeout = 0 // tanpa timeout baca (relay mengatur sendiri)
            return socket
        } catch (e: Exception) {
            Log.w(TAG, "CONNECT MITM gagal ${session.remoteIp}:443", e)
            closeQuietly(socket)
            return null
        }
    }

    private fun closeQuietly(socket: Socket?) {
        try {
            socket?.close()
        } catch (e: Exception) {
            // Abaikan.
        }
    }

    private fun sendSynAck(session: TcpSession) {
        val pkt = buildTcpPacket(
            session.remoteIp, TUN_ADDRESS, session.remotePort, session.localPort,
            session.ourIsn, session.clientSeq, 0x12, ByteArray(0)
        )
        session.ourSeq = session.ourIsn + 1 // SYN menghabiskan 1 nomor urut
        outQueue.offer(pkt)
        logIncomingTcp(session, pkt, "SYN ACK")
    }

    private fun sendAck(session: TcpSession) {
        val pkt = buildTcpPacket(
            session.remoteIp, TUN_ADDRESS, session.remotePort, session.localPort,
            session.ourSeq, session.clientSeq, 0x10, ByteArray(0)
        )
        outQueue.offer(pkt)
        // ACK murni: tetap dicatat + disimpan mentah, tapi tidak tampil di daftar.
        logIncomingTcp(session, pkt, "ACK", visible = false)
    }

    private fun sendFin(session: TcpSession) {
        if (session.finSent) return
        session.finSent = true
        val pkt = buildTcpPacket(
            session.remoteIp, TUN_ADDRESS, session.remotePort, session.localPort,
            session.ourSeq, session.clientSeq, 0x11, ByteArray(0)
        )
        session.ourSeq += 1 // FIN menghabiskan 1 nomor urut
        outQueue.offer(pkt)
        logIncomingTcp(session, pkt, "FIN ACK")
    }

    private fun sendRstToClient(session: TcpSession) {
        val pkt = buildTcpPacket(
            session.remoteIp, TUN_ADDRESS, session.remotePort, session.localPort,
            0L, session.clientSeq, 0x14, ByteArray(0)
        )
        outQueue.offer(pkt)
        logIncomingTcp(session, pkt, "RST ACK")
    }

    private fun sendRstForStray(
        srcIp: String, srcPort: Int, dstIp: String, dstPort: Int,
        seq: Long, ack: Long, payloadLen: Int, flags: Int
    ) {
        val rstSeq = if (flags and 0x10 != 0) ack else 0L
        var rstAck = seq + payloadLen
        if (flags and 0x02 != 0) rstAck += 1
        if (flags and 0x01 != 0) rstAck += 1
        val pkt = buildTcpPacket(srcIp, dstIp, srcPort, dstPort, rstSeq, rstAck, 0x14, ByteArray(0))
        outQueue.offer(pkt)
    }

    private fun startRemoteWriter(session: TcpSession) {
        thread(name = "tcp-writer-${session.localPort}", isDaemon = true) {
            try {
                while (running.get() && session.state != TcpState.CLOSED) {
                    val data = session.toRemote.poll(200, TimeUnit.MILLISECONDS) ?: continue
                    val socket = session.socket ?: continue
                    try {
                        val out = socket.getOutputStream()
                        out.write(data)
                        out.flush()
                    } catch (e: Exception) {
                        closeSession(session)
                        break
                    }
                }
            } catch (e: InterruptedException) {
                // Berhenti.
            }
        }
    }

    private fun startRemoteReader(session: TcpSession) {
        thread(name = "tcp-reader-${session.localPort}", isDaemon = true) {
            val socket = session.socket ?: return@thread
            val buf = ByteArray(MAX_SEGMENT)
            try {
                val input = socket.getInputStream()
                while (running.get() && session.state != TcpState.CLOSED) {
                    val n = input.read(buf)
                    if (n == -1) break
                    if (n <= 0) continue
                    var off = 0
                    while (off < n) {
                        val chunk = minOf(MAX_SEGMENT, n - off)
                        val payload = buf.copyOfRange(off, off + chunk)
                        val pkt = buildTcpPacket(
                            session.remoteIp, TUN_ADDRESS, session.remotePort, session.localPort,
                            session.ourSeq, session.clientSeq, 0x18, payload
                        )
                        session.ourSeq += chunk
                        outQueue.offer(pkt)
                        logIncomingTcp(session, pkt, "PSH ACK")
                        off += chunk
                    }
                }
            } catch (e: Exception) {
                // Socket ditutup / error — koneksi selesai.
            }
            if (!session.finSent && session.state == TcpState.ESTABLISHED) {
                sendFin(session)
            }
            closeSession(session)
        }
    }

    private fun closeSession(session: TcpSession) {
        if (session.state == TcpState.CLOSED) return
        session.state = TcpState.CLOSED
        session.closedAt = System.currentTimeMillis()
        try { session.socket?.close() } catch (e: Exception) { /* abaikan */ }
    }

    private fun logIncomingTcp(session: TcpSession, pkt: ByteArray, info: String, visible: Boolean = true) {
        val app = AppAttribution.resolve(applicationContext, session.localPort)
        val host = hostByFlow["${session.remoteIp}:${session.remotePort}"]?.first
        PacketStore.add(
            PacketRecord(System.currentTimeMillis(), Direction.MASUK, "TCP",
                app.name, app.packageName, session.remoteIp, session.remotePort,
                TUN_ADDRESS, session.localPort, pkt.size, info, host = host),
            pkt, visible
        )
    }

    // ------------------------------------------------------------------ UDP

    private fun handleUdp(pkt: ByteArray, ihl: Int, len: Int, srcIp: String, dstIp: String) {
        if (len < ihl + 8) return
        val bb = ByteBuffer.wrap(pkt).order(ByteOrder.BIG_ENDIAN)
        val srcPort = bb.getShort(ihl).toInt() and 0xFFFF
        val dstPort = bb.getShort(ihl + 2).toInt() and 0xFFFF
        val payloadStart = ihl + 8
        if (payloadStart > len) return
        val payload = pkt.copyOfRange(payloadStart, len)
        val app = AppAttribution.resolve(applicationContext, srcPort)
        // Query DNS (port 53) berisi nama host yang ditanya, dalam teks polos.
        var host: String? = null
        if (dstPort == 53 && payload.isNotEmpty()) {
            host = extractDnsQuery(payload)
            if (host != null) hostByFlow["$dstIp:$dstPort"] = host to System.currentTimeMillis()
        }
        if (host == null) host = hostByFlow["$dstIp:$dstPort"]?.first
        PacketStore.add(
            PacketRecord(System.currentTimeMillis(), Direction.KELUAR, "UDP",
                app.name, app.packageName, srcIp, srcPort, dstIp, dstPort, len, "", host = host),
            pkt, true
        )
        var session = udpMap[srcPort]
        if (session == null || session.remoteIp != dstIp || session.remotePort != dstPort) {
            session?.let { try { it.socket.close() } catch (e: Exception) { /* abaikan */ } }
            try {
                val socket = DatagramSocket()
                protect(socket) // WAJIB: jangan sampai trafik forwarder masuk TUN lagi.
                val s = UdpSession(srcPort, dstIp, dstPort, socket)
                udpMap[srcPort] = s
                session = s
                startUdpReceiver(s)
            } catch (e: Exception) {
                Log.w(TAG, "UDP socket gagal", e)
                return
            }
        }
        session!!.lastActivity = System.currentTimeMillis()
        try {
            val dp = DatagramPacket(payload, payload.size, InetAddress.getByName(dstIp), dstPort)
            session!!.socket.send(dp)
        } catch (e: Exception) {
            Log.w(TAG, "UDP send gagal", e)
        }
    }

    private fun startUdpReceiver(session: UdpSession) {
        thread(name = "udp-${session.localPort}", isDaemon = true) {
            val buf = ByteArray(32767)
            try {
                while (running.get()) {
                    val dp = DatagramPacket(buf, buf.size)
                    session.socket.receive(dp)
                    session.lastActivity = System.currentTimeMillis()
                    val payload = dp.data.copyOfRange(0, dp.length)
                    val pkt = buildUdpPacket(
                        session.remoteIp, TUN_ADDRESS, session.remotePort, session.localPort, payload
                    )
                    outQueue.offer(pkt)
                    val app = AppAttribution.resolve(applicationContext, session.localPort)
                    val host = hostByFlow["${session.remoteIp}:${session.remotePort}"]?.first
                    PacketStore.add(
                        PacketRecord(System.currentTimeMillis(), Direction.MASUK, "UDP",
                            app.name, app.packageName, session.remoteIp, session.remotePort,
                            TUN_ADDRESS, session.localPort, pkt.size, "", host = host),
                        pkt, true
                    )
                }
            } catch (e: Exception) {
                // Socket ditutup — thread selesai.
            }
        }
    }

    // ------------------------------------------------------------------ ICMP

    private fun handleIcmp(pkt: ByteArray, ihl: Int, len: Int, srcIp: String, dstIp: String) {
        if (len < ihl + 8) return
        val type = pkt[ihl].toInt() and 0xFF
        val info = when (type) {
            8 -> "Echo request"
            0 -> "Echo reply"
            3 -> "Destination unreachable"
            11 -> "Time exceeded"
            else -> "type $type"
        }
        val app = AppAttribution.resolve(applicationContext, 0)
        PacketStore.add(
            PacketRecord(System.currentTimeMillis(), Direction.KELUAR, "ICMP",
                app.name, app.packageName, srcIp, 0, dstIp, 0, len, info),
            pkt, true
        )
        if (type == 8) {
            // Balas ping langsung dari TUN (tanpa root tidak bisa raw socket).
            val icmpLen = len - ihl
            val icmp = pkt.copyOfRange(ihl, ihl + icmpLen)
            icmp[0] = 0 // type: echo reply
            icmp[1] = 0 // code
            icmp[2] = 0; icmp[3] = 0 // checksum dihitung ulang
            val cs = checksum(icmp, 0, icmp.size)
            icmp[2] = (cs ushr 8).toByte()
            icmp[3] = (cs and 0xFF).toByte()
            val reply = buildIpPacket(dstIp, srcIp, 1, icmp)
            outQueue.offer(reply)
            PacketStore.add(
                PacketRecord(System.currentTimeMillis(), Direction.MASUK, "ICMP",
                    app.name, app.packageName, dstIp, 0, srcIp, 0, reply.size, "Echo reply"),
                reply, true
            )
        }
    }

    // ------------------------------------------------------------------ pembangun paket

    private fun ipToBytes(ip: String): ByteArray {
        val parts = ip.split(".")
        return byteArrayOf(
            parts[0].toInt().toByte(), parts[1].toInt().toByte(),
            parts[2].toInt().toByte(), parts[3].toInt().toByte()
        )
    }

    private fun ipToString(pkt: ByteArray, offset: Int): String =
        "${pkt[offset].toInt() and 0xFF}.${pkt[offset + 1].toInt() and 0xFF}" +
            ".${pkt[offset + 2].toInt() and 0xFF}.${pkt[offset + 3].toInt() and 0xFF}"

    /** Checksum one's complement (RFC 1071). */
    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i + 1 < offset + length) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < offset + length) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    private fun tcpChecksum(srcIp: String, dstIp: String, tcp: ByteArray): Int {
        val pseudo = ByteArray(12 + tcp.size)
        System.arraycopy(ipToBytes(srcIp), 0, pseudo, 0, 4)
        System.arraycopy(ipToBytes(dstIp), 0, pseudo, 4, 4)
        pseudo[8] = 0
        pseudo[9] = 6
        pseudo[10] = (tcp.size ushr 8).toByte()
        pseudo[11] = (tcp.size and 0xFF).toByte()
        System.arraycopy(tcp, 0, pseudo, 12, tcp.size)
        return checksum(pseudo, 0, pseudo.size)
    }

    private fun udpChecksum(srcIp: String, dstIp: String, udp: ByteArray): Int {
        val pseudo = ByteArray(12 + udp.size)
        System.arraycopy(ipToBytes(srcIp), 0, pseudo, 0, 4)
        System.arraycopy(ipToBytes(dstIp), 0, pseudo, 4, 4)
        pseudo[8] = 0
        pseudo[9] = 17
        pseudo[10] = (udp.size ushr 8).toByte()
        pseudo[11] = (udp.size and 0xFF).toByte()
        System.arraycopy(udp, 0, pseudo, 12, udp.size)
        return checksum(pseudo, 0, pseudo.size)
    }

    private fun buildIpPacket(srcIp: String, dstIp: String, protocol: Int, payload: ByteArray): ByteArray {
        val total = 20 + payload.size
        val buf = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x45.toByte()) // version 4, IHL 5
        buf.put(0)
        buf.putShort(total.toShort())
        ipId = (ipId + 1) and 0xFFFF
        buf.putShort(ipId.toShort())
        buf.putShort(0x4000.toShort()) // DF
        buf.put(64.toByte()) // TTL
        buf.put(protocol.toByte())
        buf.putShort(0) // checksum (dihitung di bawah)
        buf.put(ipToBytes(srcIp))
        buf.put(ipToBytes(dstIp))
        buf.put(payload)
        val arr = buf.array()
        val cs = checksum(arr, 0, 20)
        arr[10] = (cs ushr 8).toByte()
        arr[11] = (cs and 0xFF).toByte()
        return arr
    }

    private fun buildTcpPacket(
        srcIp: String, dstIp: String, srcPort: Int, dstPort: Int,
        seq: Long, ack: Long, flags: Int, payload: ByteArray
    ): ByteArray {
        val tcp = ByteBuffer.allocate(20 + payload.size).order(ByteOrder.BIG_ENDIAN)
        tcp.putShort(srcPort.toShort())
        tcp.putShort(dstPort.toShort())
        tcp.putInt(seq.toInt())
        tcp.putInt(ack.toInt())
        tcp.put(((5 shl 4)).toByte()) // data offset 5, reserved 0
        tcp.put(flags.toByte())
        tcp.putShort(65535.toShort()) // window
        tcp.putShort(0) // checksum (dihitung di bawah)
        tcp.putShort(0) // urgent pointer
        tcp.put(payload)
        val tcpArr = tcp.array()
        val cs = tcpChecksum(srcIp, dstIp, tcpArr)
        tcpArr[16] = (cs ushr 8).toByte()
        tcpArr[17] = (cs and 0xFF).toByte()
        return buildIpPacket(srcIp, dstIp, 6, tcpArr)
    }

    private fun buildUdpPacket(
        srcIp: String, dstIp: String, srcPort: Int, dstPort: Int, payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val udp = ByteBuffer.allocate(udpLen).order(ByteOrder.BIG_ENDIAN)
        udp.putShort(srcPort.toShort())
        udp.putShort(dstPort.toShort())
        udp.putShort(udpLen.toShort())
        udp.putShort(0) // checksum (dihitung di bawah)
        udp.put(payload)
        val udpArr = udp.array()
        val cs = udpChecksum(srcIp, dstIp, udpArr)
        udpArr[6] = (cs ushr 8).toByte()
        udpArr[7] = (cs and 0xFF).toByte()
        return buildIpPacket(srcIp, dstIp, 17, udpArr)
    }
}
