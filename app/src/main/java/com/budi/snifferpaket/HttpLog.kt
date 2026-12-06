package com.budi.snifferpaket

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

// Satu pasangan request + respons HTTP yang terbaca lewat MITM HTTPS.
data class HttpExchange(
    val id: Long = 0L, // nomor urut, diisi HttpLog.add
    val timeMillis: Long,
    val durationMs: Long,
    val method: String,
    val url: String, // https://host + path
    val host: String,
    val requestHeaders: List<Pair<String, String>>,
    val requestBody: String, // teks, atau "(body biner, N byte)"
    val requestBodyTruncated: Boolean,
    val statusCode: Int,
    val statusLine: String,
    val responseHeaders: List<Pair<String, String>>,
    val responseBody: String, // teks, atau "(body biner, N byte)"
    val responseBodyTruncated: Boolean,
    val bytesOut: Long, // byte request (header + body) yang diteruskan
    val bytesIn: Long // byte respons (header + body) yang diteruskan
)

// Log HTTPS di memori (max 200 entri, yang lama terbuang duluan).
object HttpLog {
    private const val MAX_EXCHANGES = 200

    private val _exchanges = MutableStateFlow<List<HttpExchange>>(emptyList())
    val exchanges: StateFlow<List<HttpExchange>> = _exchanges.asStateFlow()

    private var nextId = 1L
    private val lock = Any()

    fun add(exchange: HttpExchange) {
        synchronized(lock) {
            val withId = exchange.copy(id = nextId++)
            val list = (listOf(withId) + _exchanges.value).take(MAX_EXCHANGES)
            _exchanges.value = list
        }
    }

    fun findById(id: Long): HttpExchange? = _exchanges.value.firstOrNull { it.id == id }

    fun clear() {
        synchronized(lock) {
            _exchanges.value = emptyList()
        }
    }
}
