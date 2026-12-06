package com.budi.snifferpaket

// Parse header + hex dump dari byte mentah paket IP (IPv4, big-endian).
// Semua fungsi tahan terhadap data pendek/rusak: kalau tidak bisa di-parse,
// kembalikan null / "-" dan jangan pernah crash.

data class IpHeaderInfo(
    val version: Int,
    val headerLen: Int,
    val totalLength: Int,
    val ttl: Int,
    val protocol: Int
)

data class TcpHeaderInfo(
    val srcPort: Int,
    val dstPort: Int,
    val seq: Long,
    val ack: Long,
    val headerLen: Int,
    val flags: Int,
    val window: Int
)

data class UdpHeaderInfo(val srcPort: Int, val dstPort: Int, val length: Int)

data class IcmpHeaderInfo(val type: Int, val code: Int)

data class ParsedPacket(
    val ip: IpHeaderInfo?,
    val tcp: TcpHeaderInfo?,
    val udp: UdpHeaderInfo?,
    val icmp: IcmpHeaderInfo?,
    val payloadOffset: Int // posisi awal payload; sama dengan ukuran byte kalau tidak ada
)

private fun u8(b: ByteArray, i: Int): Int = b[i].toInt() and 0xFF

private fun u16(b: ByteArray, i: Int): Int = (u8(b, i) shl 8) or u8(b, i + 1)

private fun u32(b: ByteArray, i: Int): Long =
    (u8(b, i).toLong() shl 24) or (u8(b, i + 1).toLong() shl 16) or
        (u8(b, i + 2).toLong() shl 8) or u8(b, i + 3).toLong()

/** Parse header IP + TCP/UDP/ICMP dari paket IP utuh. */
fun parsePacket(bytes: ByteArray): ParsedPacket {
    if (bytes.size < 20) return ParsedPacket(null, null, null, null, bytes.size)
    val version = (u8(bytes, 0) ushr 4) and 0xF
    if (version != 4) return ParsedPacket(null, null, null, null, bytes.size)
    val ihl = (u8(bytes, 0) and 0xF) * 4
    if (ihl < 20 || ihl > bytes.size) return ParsedPacket(null, null, null, null, bytes.size)
    val ip = IpHeaderInfo(
        version = version,
        headerLen = ihl,
        totalLength = u16(bytes, 2),
        ttl = u8(bytes, 8),
        protocol = u8(bytes, 9)
    )
    return when (ip.protocol) {
        6 -> {
            if (bytes.size < ihl + 20) return ParsedPacket(ip, null, null, null, ihl)
            val tcpLen = maxOf(20, ((u8(bytes, ihl + 12) ushr 4) and 0xF) * 4)
            val tcp = TcpHeaderInfo(
                srcPort = u16(bytes, ihl),
                dstPort = u16(bytes, ihl + 2),
                seq = u32(bytes, ihl + 4),
                ack = u32(bytes, ihl + 8),
                headerLen = tcpLen,
                flags = u8(bytes, ihl + 13),
                window = u16(bytes, ihl + 14)
            )
            val payloadOff = (ihl + tcpLen).coerceAtMost(bytes.size)
            ParsedPacket(ip, tcp, null, null, payloadOff)
        }
        17 -> {
            if (bytes.size < ihl + 8) return ParsedPacket(ip, null, null, null, ihl)
            val udp = UdpHeaderInfo(
                srcPort = u16(bytes, ihl),
                dstPort = u16(bytes, ihl + 2),
                length = u16(bytes, ihl + 4)
            )
            val payloadOff = (ihl + 8).coerceAtMost(bytes.size)
            ParsedPacket(ip, null, udp, null, payloadOff)
        }
        1 -> {
            if (bytes.size < ihl + 8) return ParsedPacket(ip, null, null, null, ihl)
            val icmp = IcmpHeaderInfo(type = u8(bytes, ihl), code = u8(bytes, ihl + 1))
            val payloadOff = (ihl + 8).coerceAtMost(bytes.size)
            ParsedPacket(ip, null, null, icmp, payloadOff)
        }
        else -> ParsedPacket(ip, null, null, null, ihl)
    }
}

private fun protoName(p: Int): String = when (p) {
    6 -> "TCP"
    17 -> "UDP"
    1 -> "ICMP"
    else -> "lain"
}

fun tcpFlagsText(flags: Int): String {
    val parts = mutableListOf<String>()
    if (flags and 0x01 != 0) parts.add("FIN")
    if (flags and 0x02 != 0) parts.add("SYN")
    if (flags and 0x04 != 0) parts.add("RST")
    if (flags and 0x08 != 0) parts.add("PSH")
    if (flags and 0x10 != 0) parts.add("ACK")
    if (flags and 0x20 != 0) parts.add("URG")
    if (flags and 0x40 != 0) parts.add("ECE")
    if (flags and 0x80 != 0) parts.add("CWR")
    return if (parts.isEmpty()) "-" else parts.joinToString("+")
}

/** Ringkasan header hasil parse, satu baris per protokol. */
fun headerText(parsed: ParsedPacket): String {
    val ip = parsed.ip ?: return "Header IP tidak bisa di-parse."
    val lines = mutableListOf<String>()
    lines.add(
        "IP: versi ${ip.version}, header ${ip.headerLen} byte, " +
            "total ${ip.totalLength} byte, TTL ${ip.ttl}, " +
            "protokol ${ip.protocol} (${protoName(ip.protocol)})"
    )
    parsed.tcp?.let { t ->
        lines.add(
            "TCP: ${t.srcPort} -> ${t.dstPort}, seq ${t.seq}, ack ${t.ack}, " +
                "flags ${tcpFlagsText(t.flags)}, window ${t.window}"
        )
    }
    parsed.udp?.let { u ->
        lines.add("UDP: ${u.srcPort} -> ${u.dstPort}, length ${u.length} byte")
    }
    parsed.icmp?.let { c ->
        lines.add("ICMP: type ${c.type}, code ${c.code}")
    }
    return lines.joinToString("\n")
}

private const val HEX_MAX_BYTES = 2048

/** Hex dump klasik: tiap baris 16 byte — offset, hex, lalu kolom ASCII. */
fun hexDump(bytes: ByteArray): String {
    val shown = bytes.take(HEX_MAX_BYTES)
    val sb = StringBuilder()
    var off = 0
    while (off < shown.size) {
        val row = shown.subList(off, minOf(off + 16, shown.size))
        val hex = row.joinToString(" ") { "%02x".format(it.toInt() and 0xFF) }
        val ascii = row.map { b ->
            val v = b.toInt() and 0xFF
            if (v in 32..126) v.toChar() else '.'
        }.joinToString("")
        sb.append("%04x  %-47s  |%s|".format(off, hex, ascii))
        off += 16
        if (off < shown.size) sb.append('\n')
    }
    if (bytes.size > HEX_MAX_BYTES) {
        sb.append("\n…dipotong, total ${bytes.size} byte")
    }
    return sb.toString()
}

/** Payload sebagai teks ASCII — byte yang bisa dicetak ditampilkan, sisanya titik. */
fun payloadText(bytes: ByteArray, payloadOffset: Int): String {
    if (payloadOffset >= bytes.size) return "(tidak ada payload)"
    val sb = StringBuilder()
    for (i in payloadOffset until bytes.size) {
        val v = bytes[i].toInt() and 0xFF
        sb.append(if (v in 32..126) v.toChar() else '.')
    }
    return sb.toString()
}
