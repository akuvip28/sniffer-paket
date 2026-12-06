package com.budi.snifferpaket

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Satu aplikasi yang bisa dipilih untuk di-sniff. */
data class AppChoice(
    val name: String,
    val packageName: String,
    val isActive: Boolean // true kalau aplikasi ini sudah terlihat di trafik tangkapan
)

/**
 * Susun daftar aplikasi yang bisa dipilih, urutan paling relevan dulu:
 * 1. aplikasi yang sudah terlihat di trafik hasil tangkapan (label aktif),
 * 2. aplikasi yang sedang berjalan menurut ActivityManager,
 * 3. semua aplikasi yang bisa diluncurkan dari launcher.
 * Duplikat digabung, yang aktif tetap ditandai aktif.
 */
fun loadAppChoices(context: Context): List<AppChoice> {
    val pm = context.packageManager
    val result = LinkedHashMap<String, AppChoice>()

    // 1. Aplikasi yang sudah terlihat di trafik tangkapan.
    PacketStore.packets.value
        .mapNotNull { p -> p.packageName?.let { pkg -> pkg to p.appName } }
        .distinct()
        .sortedBy { it.second.lowercase() }
        .forEach { (pkg, name) -> result[pkg] = AppChoice(name, pkg, true) }

    // 2. Aplikasi yang sedang berjalan (di Android modern daftarnya terbatas).
    try {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        am.runningAppProcesses.orEmpty()
            .mapNotNull { proc ->
                val pkg = proc.processName.substringBefore(":")
                try {
                    val info = pm.getApplicationInfo(pkg, 0)
                    pkg to pm.getApplicationLabel(info).toString()
                } catch (e: Exception) {
                    null
                }
            }
            .distinct()
            .sortedBy { it.second.lowercase() }
            .forEach { (pkg, name) ->
                result.getOrPut(pkg) { AppChoice(name, pkg, false) }
            }
    } catch (e: Exception) {
        // Abaikan, lanjut ke daftar launcher.
    }

    // 3. Fallback: semua aplikasi yang bisa diluncurkan.
    try {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        pm.queryIntentActivities(intent, 0)
            .mapNotNull { ri ->
                val pkg = ri.activityInfo?.packageName ?: return@mapNotNull null
                val name = ri.loadLabel(pm)?.toString() ?: pkg
                pkg to name
            }
            .distinct()
            .sortedBy { it.second.lowercase() }
            .forEach { (pkg, name) ->
                result.getOrPut(pkg) { AppChoice(name, pkg, false) }
            }
    } catch (e: Exception) {
        // Abaikan, kembalikan apa yang sudah terkumpul.
    }

    return result.values.sortedWith(
        compareByDescending<AppChoice> { it.isActive }.thenBy { it.name.lowercase() }
    )
}

/** Dialog pilih satu aplikasi untuk di-sniff. Pilih "Semua aplikasi" untuk tanpa filter. */
@Composable
fun AppPickerDialog(
    current: AppChoice?,
    onPick: (AppChoice?) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var query by remember { mutableStateOf("") }
    var choices by remember { mutableStateOf<List<AppChoice>?>(null) }

    LaunchedEffect(Unit) {
        choices = withContext(Dispatchers.IO) { loadAppChoices(context) }
    }

    val shown = remember(query, choices) {
        val list = choices.orEmpty()
        if (query.isBlank()) list
        else list.filter {
            it.name.contains(query, ignoreCase = true) ||
                it.packageName.contains(query, ignoreCase = true)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Pilih aplikasi") },
        text = {
            Column {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    label = { Text("Cari aplikasi") },
                    leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(8.dp))
                if (choices == null) {
                    Text(
                        "Memuat daftar aplikasi…",
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                    )
                } else {
                    LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 400.dp)) {
                        item {
                            AppChoiceRow(
                                name = "Semua aplikasi",
                                packageName = "Tampilkan semua paket",
                                isActive = false,
                                isSelected = current == null,
                                onClick = { onPick(null) }
                            )
                        }
                        items(shown) { app ->
                            AppChoiceRow(
                                name = app.name,
                                packageName = app.packageName,
                                isActive = app.isActive,
                                isSelected = current?.packageName == app.packageName,
                                onClick = { onPick(app) }
                            )
                        }
                        if (shown.isEmpty()) {
                            item {
                                Text(
                                    "Tidak ada aplikasi yang cocok.",
                                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                                    modifier = Modifier.padding(vertical = 8.dp)
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Batal") }
        }
    )
}

@Composable
private fun AppChoiceRow(
    name: String,
    packageName: String,
    isActive: Boolean,
    isSelected: Boolean,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 8.dp, horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(name, fontWeight = FontWeight.Bold, fontSize = 14.sp)
            Text(
                packageName,
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
            )
        }
        if (isActive) {
            Text(
                "aktif",
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.padding(end = 6.dp)
            )
        }
        if (isSelected) {
            Icon(
                Icons.Filled.Check,
                contentDescription = "Dipilih",
                tint = MaterialTheme.colorScheme.primary
            )
        }
    }
}
