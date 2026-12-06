package com.budi.snifferpaket

import android.content.Context
import java.io.File

data class AppInfo(val name: String, val packageName: String?)

/**
 * Atribusi paket ke aplikasi: petakan port lokal -> UID lewat /proc/net/tcp dan udp,
 * lalu UID -> nama aplikasi lewat PackageManager.
 * Cache dipakai supaya tidak baca file /proc dan PackageManager tiap paket.
 */
object AppAttribution {
    private val uidCache = HashMap<Int, AppInfo>()
    private var portToUid: Map<Int, Int> = emptyMap()
    private var lastRefresh = 0L
    private const val REFRESH_MS = 2000L

    fun resolve(context: Context, localPort: Int): AppInfo {
        val now = System.currentTimeMillis()
        if (now - lastRefresh > REFRESH_MS) {
            portToUid = readPortUidMap()
            lastRefresh = now
        }
        val uid = portToUid[localPort] ?: return AppInfo("Tidak diketahui", null)
        synchronized(uidCache) {
            uidCache[uid]?.let { return it }
        }
        val info = try {
            val pm = context.packageManager
            val pkgs = pm.getPackagesForUid(uid)
            val pkg = pkgs?.firstOrNull()
            if (pkg != null) {
                val appInfo = pm.getApplicationInfo(pkg, 0)
                AppInfo(pm.getApplicationLabel(appInfo).toString(), pkg)
            } else {
                AppInfo("UID $uid", null)
            }
        } catch (e: Exception) {
            AppInfo("UID $uid", null)
        }
        synchronized(uidCache) { uidCache[uid] = info }
        return info
    }

    /**
     * Format /proc/net/tcp (dan tcp6/udp/udp6):
     * kolom: sl | local_address | rem_address | st | tx:rx | tr:tm | retrnsmt | uid | ...
     * local_address = HEXIP:HEXPORT.
     */
    private fun readPortUidMap(): Map<Int, Int> {
        val map = HashMap<Int, Int>()
        for (file in listOf("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6")) {
            try {
                File(file).bufferedReader().useLines { lines ->
                    lines.drop(1).forEach { line ->
                        val parts = line.trim().split(Regex("\\s+"))
                        if (parts.size < 8) return@forEach
                        val portHex = parts[1].substringAfter(":", "")
                        val port = portHex.toIntOrNull(16) ?: return@forEach
                        val uid = parts[7].toIntOrNull() ?: return@forEach
                        map[port] = uid
                    }
                }
            } catch (e: Exception) {
                // File tidak ada / tidak bisa dibaca — abaikan, atribusi jadi "Tidak diketahui".
            }
        }
        return map
    }
}
