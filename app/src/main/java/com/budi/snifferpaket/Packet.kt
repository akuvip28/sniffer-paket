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
    val info: String // mis. "SYN", "PSH+ACK", "Echo request"
)

data class RawPacket(val timeMicros: Long, val bytes: ByteArray)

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

    private val rawPackets = ArrayDeque<RawPacket>()
    private val lock = Any()

    fun setCapturing(v: Boolean) {
        _isCapturing.value = v
    }

    /**
     * Catat satu paket. Kalau [visible] false (mis. ACK murni tanpa data),
     * paket tetap dihitung di total + disimpan mentah untuk PCAP, tapi tidak
     * ditampilkan di daftar supaya layar tidak banjir ACK.
     */
    fun add(record: PacketRecord, raw: ByteArray?, visible: Boolean = true) {
        synchronized(lock) {
            if (visible) {
                val list = _packets.value.toMutableList()
                list.add(0, record)
                if (list.size > MAX_PACKETS) list.removeAt(list.size - 1)
                _packets.value = list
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
            rawPackets.clear()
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
