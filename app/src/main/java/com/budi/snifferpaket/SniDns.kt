package com.budi.snifferpaket

// Baca nama host dari SNI (TLS ClientHello) dan query DNS — tanpa dekripsi.
// Semua fungsi tahan terhadap data pendek/rusak: kembalikan null, jangan pernah crash.

/** Ambil nama host SNI dari payload TCP (ClientHello TLS). Null kalau bukan ClientHello. */
fun extractSni(payload: ByteArray): String? {
    try {
        if (payload.size < 5) return null
        if ((payload[0].toInt() and 0xFF) != 0x16) return null // TLS record: handshake
        if ((payload[1].toInt() and 0xFF) != 0x03) return null // TLS major version 3
        // Record header 5 byte, lalu handshake header 4 byte (tipe + panjang 3 byte).
        if (payload.size < 9) return null
        if ((payload[5].toInt() and 0xFF) != 0x01) return null // handshake: ClientHello
        var pos = 9
        // Versi (2) + random (32).
        if (pos + 34 > payload.size) return null
        pos += 34
        // Session id: 1 byte panjang + isi.
        if (pos >= payload.size) return null
        val sessionLen = payload[pos].toInt() and 0xFF
        pos += 1 + sessionLen
        if (pos + 2 > payload.size) return null
        // Cipher suites: 2 byte panjang + isi.
        val cipherLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
        pos += 2 + cipherLen
        if (pos >= payload.size) return null
        // Compression: 1 byte panjang + isi.
        val compLen = payload[pos].toInt() and 0xFF
        pos += 1 + compLen
        if (pos + 2 > payload.size) return null
        // Extensions: 2 byte panjang + isi.
        val extTotal = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
        pos += 2
        val extEnd = minOf(pos + extTotal, payload.size)
        while (pos + 4 <= extEnd) {
            val extType = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
            val extLen = ((payload[pos + 2].toInt() and 0xFF) shl 8) or (payload[pos + 3].toInt() and 0xFF)
            val dataStart = pos + 4
            if (dataStart + extLen > payload.size) return null
            if (extType == 0x0000) {
                // server_name: panjang daftar (2) lalu entri (tipe 1, panjang 2, nama).
                if (extLen < 5) return null
                var p = dataStart + 2
                if (p + 3 > dataStart + extLen) return null
                if ((payload[p].toInt() and 0xFF) != 0) return null // tipe 0 = host_name
                val nameLen = ((payload[p + 1].toInt() and 0xFF) shl 8) or (payload[p + 2].toInt() and 0xFF)
                p += 3
                if (nameLen <= 0 || p + nameLen > dataStart + extLen) return null
                val name = String(payload, p, nameLen, Charsets.UTF_8).trim()
                return if (name.isNotEmpty()) name else null
            }
            pos = dataStart + extLen
        }
        return null
    } catch (e: Exception) {
        return null
    }
}

/** Ambil nama host yang ditanya dari payload query DNS (UDP port 53). Null kalau bukan query DNS. */
fun extractDnsQuery(payload: ByteArray): String? {
    try {
        if (payload.size < 12) return null
        val qdCount = ((payload[4].toInt() and 0xFF) shl 8) or (payload[5].toInt() and 0xFF)
        if (qdCount < 1) return null
        var pos = 12
        val labels = mutableListOf<String>()
        var guard = 0
        while (pos < payload.size && guard < 16) {
            guard++
            val len = payload[pos].toInt() and 0xFF
            if (len == 0) {
                return if (labels.isEmpty()) null else labels.joinToString(".")
            }
            if (len and 0xC0 != 0) return null // pointer kompresi — bukan query biasa
            pos += 1
            if (pos + len > payload.size) return null
            labels.add(String(payload, pos, len, Charsets.UTF_8))
            pos += len
        }
        return null
    } catch (e: Exception) {
        return null
    }
}
