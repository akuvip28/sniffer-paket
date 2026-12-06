# Sniffer Paket

Aplikasi Android untuk menangkap paket jaringan yang dikirim dan diterima HP —
packet sniffer beneran pakai VPN lokal, tanpa root, ala PCAPdroid.

## Cara pakai

1. Install APK, buka aplikasi.
2. Tab **Tangkap** → tap **Start**.
3. Saat pertama kali, Android menampilkan dialog
   *"izinkan aplikasi ini menyiapkan VPN?"* — tap **OK**.
   VPN ini lokal di HP saja (alamat TUN 10.0.0.2), tidak ada server luar.
4. Buka aplikasi lain (browser, Telegram, dll) — paketnya langsung muncul
   di daftar: waktu, aplikasi, protokol (TCP/UDP/ICMP), alamat asal → tujuan,
   ukuran. Filter berdasarkan aplikasi dan protokol.
5. Tap **Stop** untuk berhenti.

## Tab Statistik & Simpan

- Total paket, total byte kirim/terima, top aplikasi (berdasarkan byte),
  top tujuan (IP:port).
- **Simpan capture ke file PCAP** — file `sniffer-paket-YYYYMMDD-HHmmss.pcap`
  tersimpan di folder Downloads, bisa dibuka di Wireshark.

## Tab Kirim Request (HTTP client sederhana)

- Isi URL, pilih method (GET, POST, PUT, DELETE, HEAD), tambah header
  key-value, isi body (untuk POST/PUT), atur timeout (default 30 detik).
- Tap **Kirim** — hasil menampilkan status code, header respons, body respons,
  waktu tempuh (ms), dan ukuran respons.
- Riwayat 20 request terakhir tersimpan otomatis — tap riwayat untuk isi ulang
  form dan kirim ulang.
- Catatan: kalau VPN capture sedang aktif, request dari tab ini juga akan
  ketangkap dan muncul di tab Tangkap (karena lalu lintasnya lewat TUN yang sama).

## Cara kerja (teknis)

- `VpnService` membuat interface TUN `10.0.0.2`, merutekan semua IPv4
  (`0.0.0.0/0`) lewat TUN, DNS `8.8.8.8`.
- Paket dibaca dari TUN, di-parse (header IPv4, TCP/UDP/ICMP), dicatat,
  lalu **diteruskan** ke tujuan asli supaya internet tetap jalan:
  - UDP: diteruskan via `DatagramSocket`, balasan ditulis balik ke TUN.
  - TCP: userspace TCP proxy — handshake SYN/SYN-ACK/ACK, relay data dua
    arah via `java.net.Socket`, FIN/RST ditangani.
  - ICMP echo: dibalas langsung dari TUN.
- Atribusi per aplikasi: port lokal → UID lewat `/proc/net/tcp|tcp6|udp|udp6`,
  lalu UID → nama aplikasi lewat PackageManager.
- Semua socket keluar dipanggil `protect()` supaya tidak masuk lagi ke TUN.
- Tanpa login, tanpa backend/server, tanpa iklan, tanpa analytics.

## Batasan (v1)

- Hanya IPv4 yang ditangkap; lalu lintas IPv6 melewati VPN (tidak ditangkap,
  tapi tetap jalan normal).
- TCP proxy sederhana: tanpa retransmisi, tanpa window scaling, tanpa SACK.
  Koneksi idle > 3 menit ditutup otomatis.
- ACK murni (tanpa data) tetap dihitung di total dan disimpan ke PCAP, tapi
  tidak ditampilkan di daftar supaya layar tidak banjir.
- Log layar dibatasi 500 paket terbaru; file PCAP dibatasi 5000 paket.

## Build

APK di-build lewat GitHub Actions (workflow `build-apk.yml`):
JDK 17 + Gradle 8.7 → `assembleDebug` → artifact `sniffer-paket-debug-apk`.

## Privasi

Semua penangkapan terjadi lokal di HP. Aplikasi tidak mengirim data apa pun
ke server mana pun.
