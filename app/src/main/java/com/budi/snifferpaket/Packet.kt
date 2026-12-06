package com.budi.snifferpaket

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class Direction { KELUAR, MASUK }

data class PacketRecord(
    val timeMillis: Long,
    val direction: Direction,
    val protocol: String, // TCP, UDP, ICMP, LAIN
    val appName: String,
    val packageName: String?,
    val srcIp: String,
    val srcPort: Int,
    val dstIp: String,
    val dstPort: Int,
    val size: Int,
    val info: String, // mis. "SYN", "PSH+ACK", "Echo request"
    val id: Long = 0L, // nomor urut, diisi PacketStore.add — kunci byte mentah paket
    val host: String? = null // nama host dari SNI / query DNS, kalau ada
)

data class RawPacket(val timeMicros: Long, val bytes: ByteArray)

/** Total paket dan byte untuk satu package aplikasi. */
data class PackageStats(val packets: Long, val bytesOut: Long, val bytesIn: Long)

/** Penyimpanan paket hasil tangkapan (in-memory, dibatasi supaya HP tidak penuh). */
object PacketStore {
    private const val MAX_PACKETS = 500
    private const val MAX_RAW = 5000

    private val _packets = MutableStateFlow<List<PacketRecord>>(emptyList())
    val packets: StateFlow<List<PacketRecord>> = _packets.asStateFlow()

    private val _isCapturing = MutableStateFlow(false)
    val isCapturing: StateFlow<Boolean> = _isCapturing.asStateFlow()

    private val _totalPackets = MutableStateFlow(0L)
    val totalPackets: StateFlow<Long> = _totalPackets.asStateFlow()

    private val _bytesOut = MutableStateFlow(0L)
    val bytesOut: StateFlow<Long> = _bytesOut.asStateFlow()

    private val _bytesIn = MutableStateFlow(0L)
    val bytesIn: StateFlow<Long> = _bytesIn.asStateFlow()

    private val _perAppBytes = MutableStateFlow<Map<String, Long>>(emptyMap())
    val perAppBytes: StateFlow<Map<String, Long>> = _perAppBytes.asStateFlow()

    private val _perDestBytes = MutableStateFlow<Map<String, Long>>(emptyMap())
    val perDestBytes: StateFlow<Map<String, Long>> = _perDestBytes.asStateFlow()

    // Statistik per package aplikasi (kunci = packageName), supaya layar
    // Tangkap dan Statistik bisa difilter ke satu aplikasi saja.
    private val _perPackageStats = MutableStateFlow<Map<String, PackageStats>>(emptyMap())
    val perPackageStats: StateFlow<Map<String, PackageStats>> = _perPackageStats.asStateFlow()

    private val _perPackageDestBytes = MutableStateFlow<Map<String, Map<String, Long>>>(emptyMap())
    val perPackageDestBytes: StateFlow<Map<String, Map<String, Long>>> =
        _perPackageDestBytes.asStateFlow()

    // Byte naik/turun per host (dari SNI/DNS), untuk bagian "Top host" di Statistik.
    private val _perHostOut = MutableStateFlow<Map<String, Long>>(emptyMap())
    val perHostOut: StateFlow<Map<String, Long>> = _perHostOut.asStateFlow()

    private val _perHostIn = MutableStateFlow<Map<String, Long>>(emptyMap())
    val perHostIn: StateFlow<Map<String, Long>> = _perHostIn.asStateFlow()

    private val rawPackets = ArrayDeque<RawPacket>()
    private val lock = Any()

    // Nomor urut record + byte mentah paket per record (untuk dialog detail).
    // Dibatasi: saat record terbuang dari daftar (lebih dari MAX_PACKETS),
    // byte mentahnya ikut dibuang supaya memori tidak membengkak.
    private var nextId = 1L
    private val rawById = HashMap<Long, ByteArray>()

    /** Byte mentah paket untuk satu record. Null kalau tidak ada / sudah terbuang. */
    fun rawBytes(id: Long): ByteArray? = synchronized(lock) { rawById[id] }

    fun setCapturing(v: Boolean) {
        _isCapturing.value = v
    }

    /**
     * Catat satu paket. Kalau [visible] false (mis. ACK murni tanpa data),
     * paket tetap dihitung di total + disimpan mentah untuk PCAP, tapi tidak
     * ditampilkan di daftar supaya layar tidak banjir ACK.
     */
    fun add(rec: PacketRecord, raw: ByteArray?, visible: Boolean = true) {
        synchronized(lock) {
            val record = rec.copy(id = nextId++)
            if (visible) {
                val list = _packets.value.toMutableList()
                list.add(0, record)
                if (list.size > MAX_PACKETS) {
                    val removed = list.removeAt(list.size - 1)
                    rawById.remove(removed.id)
                }
                _packets.value = list
                if (raw != null) rawById[record.id] = raw.copyOf()
            }
            _totalPackets.value = _totalPackets.value + 1
            if (record.direction == Direction.KELUAR) {
                _bytesOut.value = _bytesOut.value + record.size
            } else {
                _bytesIn.value = _bytesIn.value + record.size
            }
            val appMap = _perAppBytes.value.toMutableMap()
            appMap[record.appName] = (appMap[record.appName] ?: 0L) + record.size
            _perAppBytes.value = appMap
            val destKey = "${record.dstIp}:${record.dstPort}"
            val destMap = _perDestBytes.value.toMutableMap()
            destMap[destKey] = (destMap[destKey] ?: 0L) + record.size
            _perDestBytes.value = destMap
            record.packageName?.let { pkg ->
                val cur = _perPackageStats.value[pkg] ?: PackageStats(0, 0, 0)
                val upd = if (record.direction == Direction.KELUAR) {
                    cur.copy(packets = cur.packets + 1, bytesOut = cur.bytesOut + record.size)
                } else {
                    cur.copy(packets = cur.packets + 1, bytesIn = cur.bytesIn + record.size)
                }
                val statsMap = _perPackageStats.value.toMutableMap()
                statsMap[pkg] = upd
                _perPackageStats.value = statsMap
                val pkgDestMap = _perPackageDestBytes.value.toMutableMap()
                val perDest = pkgDestMap[pkg]?.toMutableMap() ?: mutableMapOf()
                perDest[destKey] = (perDest[destKey] ?: 0L) + record.size
                pkgDestMap[pkg] = perDest
                _perPackageDestBytes.value = pkgDestMap
            }
            // Byte per host (kalau host-nya diketahui dari SNI/DNS).
            record.host?.let { h ->
                if (record.direction == Direction.KELUAR) {
                    val m = _perHostOut.value.toMutableMap()
                    m[h] = (m[h] ?: 0L) + record.size
                    _perHostOut.value = m
                } else {
                    val m = _perHostIn.value.toMutableMap()
                    m[h] = (m[h] ?: 0L) + record.size
                    _perHostIn.value = m
                }
            }
            if (raw != null) {
                rawPackets.addLast(RawPacket(System.currentTimeMillis() * 1000L, raw.copyOf()))
                if (rawPackets.size > MAX_RAW) rawPackets.removeFirst()
            }
        }
    }

    fun snapshotRaw(): List<RawPacket> = synchronized(lock) { rawPackets.toList() }

    fun clear() {
        synchronized(lock) {
            _packets.value = emptyList()
            _totalPackets.value = 0
            _bytesOut.value = 0
            _bytesIn.value = 0
            _perAppBytes.value = emptyMap()
            _perDestBytes.value = emptyMap()
            _perPackageStats.value = emptyMap()
            _perPackageDestBytes.value = emptyMap()
            _perHostOut.value = emptyMap()
            _perHostIn.value = emptyMap()
            rawPackets.clear()
            rawById.clear()
        }
    }
}

fun formatBytes(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024L * 1024 -> "%.1f KB".format(bytes / 1024.0)
    bytes < 1024L * 1024 * 1024 -> "%.2f MB".format(bytes / (1024.0 * 1024))
    else -> "%.2f GB".format(bytes / (1024.0 * 1024 * 1024))
}

fun formatTime(millis: Long): String =
    SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault()).format(Date(millis))
