package com.budi.snifferpaket

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Menulis hasil tangkapan ke file PCAP (LINKTYPE_RAW = paket IP mentah,
 * bisa dibuka di Wireshark) di folder Downloads.
 */
object PcapWriter {

    data class SaveResult(val ok: Boolean, val message: String, val uri: Uri? = null)

    fun save(context: Context, packets: List<RawPacket>): SaveResult {
        if (packets.isEmpty()) {
            return SaveResult(false, "Belum ada paket yang tertangkap.")
        }
        val fileName = "sniffer-paket-" +
            SimpleDateFormat("yyyyMMdd-HHmmss", Locale.getDefault()).format(Date()) + ".pcap"
        return try {
            val bytes = buildPcapBytes(packets)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.MIME_TYPE, "application/vnd.tcpdump.pcap")
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                }
                val uri = context.contentResolver.insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, values
                ) ?: return SaveResult(false, "Gagal membuat file di Downloads.")
                context.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                    ?: return SaveResult(false, "Gagal menulis file.")
                SaveResult(true, "Tersimpan: Downloads/$fileName (${packets.size} paket)", uri)
            } else {
                val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                val file = File(dir, fileName)
                FileOutputStream(file).use { it.write(bytes) }
                SaveResult(true, "Tersimpan: Downloads/$fileName (${packets.size} paket)", Uri.fromFile(file))
            }
        } catch (e: Exception) {
            SaveResult(false, "Gagal menyimpan PCAP: ${e.message}")
        }
    }

    private fun buildPcapBytes(packets: List<RawPacket>): ByteArray {
        val totalSize = 24 + packets.sumOf { 16 + it.bytes.size }
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        // Global header: magic 0xa1b2c3d4 (little-endian), versi 2.4, snaplen 65535, network 101 (RAW).
        buf.putInt(0xa1b2c3d4.toInt())
        buf.putShort(2)
        buf.putShort(4)
        buf.putInt(0) // thiszone
        buf.putInt(0) // sigfigs
        buf.putInt(65535) // snaplen
        buf.putInt(101) // network: LINKTYPE_RAW
        for (p in packets) {
            val sec = (p.timeMicros / 1_000_000L).toInt()
            val usec = (p.timeMicros % 1_000_000L).toInt()
            buf.putInt(sec)
            buf.putInt(usec)
            buf.putInt(p.bytes.size)
            buf.putInt(p.bytes.size)
            buf.put(p.bytes)
        }
        return buf.array()
    }
}
