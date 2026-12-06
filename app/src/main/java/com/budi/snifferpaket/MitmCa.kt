package com.budi.snifferpaket

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.util.Log
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.RSAPrivateCrtKeySpec
import java.security.spec.RSAPublicKeySpec
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

// Pembuat + penyimpan sertifikat CA dan sertifikat per-host untuk MITM HTTPS.
// CA dibuat sekali saja (kunci RSA 2048, self-signed, berlaku 10 tahun) dan
// disimpan sebagai PKCS12 di penyimpanan privat aplikasi. Sertifikat per-host
// memakai satu kunci RSA yang dipakai ulang, ditandatangani CA, berlaku 1 tahun,
// di-cache di memori + file supaya tidak dibuat ulang tiap koneksi.
object MitmCa {
    private const val TAG = "MitmCa"
    private const val KEYSTORE_FILE = "mitm-ca.p12"
    private const val ALIAS_CA = "ca"
    private const val ALIAS_HOST_KEY = "host-key"
    private const val PREF_CA_PASSWORD = "mitm_ca_password"
    private const val CERTS_DIR = "mitm-certs"
    private const val CA_CN = "Sniffer Paket CA"
    private const val CA_VALIDITY_DAYS = 3650L
    private const val HOST_VALIDITY_DAYS = 365L

    data class CaBundle(val privateKey: PrivateKey, val cert: X509Certificate)
    data class HostCert(val privateKey: PrivateKey, val cert: X509Certificate, val caCert: X509Certificate)

    // Provider BouncyCastle dipakai eksplisit (jangan andalkan provider "BC"
    // bawaan Android yang sudah dipangkas). addProvider dijaga try/catch:
    // kalau nama "BC" sudah dipakai platform, pemakaian eksplisit tetap jalan.
    private val bcProvider: BouncyCastleProvider by lazy {
        BouncyCastleProvider().also { p ->
            try {
                if (Security.getProvider(p.name) == null) Security.addProvider(p)
            } catch (e: Exception) {
                Log.w(TAG, "addProvider BC gagal (tetap pakai provider eksplisit)", e)
            }
        }
    }

    private val hostCertCache = ConcurrentHashMap<String, HostCert>()

    @Volatile
    private var cachedCa: CaBundle? = null

    @Volatile
    private var cachedHostKey: PrivateKey? = null

    @Volatile
    private var cachedHostPublic: PublicKey? = null

    private fun generateRsaKeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("RSA", bcProvider)
        gen.initialize(2048, SecureRandom())
        return gen.generateKeyPair()
    }

    private fun randomSerial(): BigInteger {
        val s = BigInteger(64, SecureRandom())
        return if (s.signum() == 0) BigInteger.ONE else s
    }

    private fun buildCaCert(keyPair: KeyPair): X509Certificate {
        val now = System.currentTimeMillis()
        val notBefore = Date(now - 24L * 60 * 60 * 1000)
        val notAfter = Date(now + CA_VALIDITY_DAYS * 24L * 60 * 60 * 1000)
        val name = X500Name("CN=$CA_CN")
        val builder = JcaX509v3CertificateBuilder(
            name, randomSerial(), notBefore, notAfter, name, keyPair.public
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        builder.addExtension(
            Extension.keyUsage, true,
            KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign)
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA")
            .setProvider(bcProvider).build(keyPair.private)
        val holder = builder.build(signer)
        return JcaX509CertificateConverter().setProvider(bcProvider).getCertificate(holder)
    }

    private fun buildHostCert(host: String, ca: CaBundle, hostPublic: PublicKey): X509Certificate {
        val now = System.currentTimeMillis()
        val notBefore = Date(now - 24L * 60 * 60 * 1000)
        val notAfter = Date(now + HOST_VALIDITY_DAYS * 24L * 60 * 60 * 1000)
        val isIp = host.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))
        // Issuer = subject CA apa adanya (jangan dibungkus "CN=" lagi).
        val issuer = X500Name(ca.cert.subjectX500Principal.name)
        val builder = JcaX509v3CertificateBuilder(
            issuer, randomSerial(), notBefore, notAfter,
            X500Name("CN=$host"), hostPublic
        )
        val san = if (isIp) {
            GeneralNames(GeneralName(GeneralName.iPAddress, host))
        } else {
            GeneralNames(GeneralName(GeneralName.dNSName, host))
        }
        builder.addExtension(Extension.subjectAlternativeName, false, san)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(
            Extension.keyUsage, true,
            KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment)
        )
        builder.addExtension(
            Extension.extendedKeyUsage, false,
            ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth)
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA")
            .setProvider(bcProvider).build(ca.privateKey)
        val holder = builder.build(signer)
        return JcaX509CertificateConverter().setProvider(bcProvider).getCertificate(holder)
    }

    // Ambil kunci publik RSA dari kunci privat (lewat modulus + exponent publik).
    private fun rsaPublicFromPrivate(privateKey: PrivateKey): PublicKey? {
        return try {
            val kf = KeyFactory.getInstance("RSA", bcProvider)
            val spec = kf.getKeySpec(privateKey, RSAPrivateCrtKeySpec::class.java)
            kf.generatePublic(RSAPublicKeySpec(spec.modulus, spec.publicExponent))
        } catch (e: Exception) {
            Log.w(TAG, "rsaPublicFromPrivate gagal", e)
            null
        }
    }

    private fun prefs(context: Context) =
        context.getSharedPreferences(PacketCaptureService.PREFS_NAME, Context.MODE_PRIVATE)

    private fun loadKeystore(context: Context): Pair<KeyStore, CharArray>? {
        return try {
            val password = prefs(context).getString(PREF_CA_PASSWORD, null) ?: return null
            val file = File(context.filesDir, KEYSTORE_FILE)
            if (!file.exists()) return null
            val ks = KeyStore.getInstance("PKCS12")
            FileInputStream(file).use { ks.load(it, password.toCharArray()) }
            ks to password.toCharArray()
        } catch (e: Exception) {
            Log.w(TAG, "loadKeystore gagal", e)
            null
        }
    }

    private fun storeKeystore(context: Context, ks: KeyStore, password: CharArray) {
        val file = File(context.filesDir, KEYSTORE_FILE)
        FileOutputStream(file).use { ks.store(it, password) }
    }

    // Pastikan CA ada: baca dari keystore kalau sudah ada, kalau tidak buat baru.
    // Sekali dibuat, CA yang sama dipakai terus (jangan bikin baru tiap start).
    @Synchronized
    fun ensureCa(context: Context): CaBundle? {
        cachedCa?.let { return it }
        return try {
            val loaded = loadKeystore(context)
            if (loaded != null) {
                val (ks, password) = loaded
                try {
                    val key = ks.getKey(ALIAS_CA, password) as? PrivateKey
                    val cert = ks.getCertificate(ALIAS_CA) as? X509Certificate
                    val hostKey = ks.getKey(ALIAS_HOST_KEY, password) as? PrivateKey
                    if (key != null && cert != null) {
                        cert.checkValidity()
                        cachedHostKey = hostKey
                        cachedHostPublic = hostKey?.let { rsaPublicFromPrivate(it) }
                        val bundle = CaBundle(key, cert)
                        cachedCa = bundle
                        return bundle
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "CA di keystore rusak/kedaluwarsa, buat baru", e)
                }
            }
            // Buat CA baru + kunci host baru.
            val caPair = generateRsaKeyPair()
            val caCert = buildCaCert(caPair)
            val hostPair = generateRsaKeyPair()
            var password = prefs(context).getString(PREF_CA_PASSWORD, null)
            if (password == null) {
                password = UUID.randomUUID().toString()
                prefs(context).edit().putString(PREF_CA_PASSWORD, password).apply()
            }
            val pw = password.toCharArray()
            val ks = KeyStore.getInstance("PKCS12")
            ks.load(null, pw)
            ks.setKeyEntry(ALIAS_CA, caPair.private, pw, arrayOf(caCert))
            ks.setKeyEntry(ALIAS_HOST_KEY, hostPair.private, pw, arrayOf(caCert))
            storeKeystore(context, ks, pw)
            cachedHostKey = hostPair.private
            cachedHostPublic = hostPair.public
            val bundle = CaBundle(caPair.private, caCert)
            cachedCa = bundle
            bundle
        } catch (e: Exception) {
            Log.e(TAG, "ensureCa gagal", e)
            null
        }
    }

    // Kunci privat host (dipakai ulang untuk semua sertifikat host).
    private fun hostKeys(context: Context): Pair<PrivateKey, PublicKey>? {
        cachedHostKey?.let { priv ->
            cachedHostPublic?.let { pub -> return priv to pub }
            rsaPublicFromPrivate(priv)?.let { pub ->
                cachedHostPublic = pub
                return priv to pub
            }
        }
        val ca = ensureCa(context) ?: return null
        cachedHostKey?.let { priv ->
            cachedHostPublic?.let { pub -> return priv to pub }
            rsaPublicFromPrivate(priv)?.let { pub ->
                cachedHostPublic = pub
                return priv to pub
            }
        }
        // Keystore tidak punya kunci host (CA lama dari sebelum kunci host
        // disimpan) — buat kunci host baru dan simpan ke keystore.
        return try {
            val loaded = loadKeystore(context) ?: return null
            val (ks, password) = loaded
            val hostPair = generateRsaKeyPair()
            ks.setKeyEntry(ALIAS_HOST_KEY, hostPair.private, password, arrayOf(ca.cert))
            storeKeystore(context, ks, password)
            cachedHostKey = hostPair.private
            cachedHostPublic = hostPair.public
            hostPair.private to hostPair.public
        } catch (e: Exception) {
            Log.e(TAG, "hostKeys gagal", e)
            null
        }
    }

    private fun sanitizeFileName(host: String): String =
        host.lowercase(Locale.ROOT).replace(Regex("[^a-z0-9.-]"), "_")

    // Ambil/buat sertifikat untuk satu host. Di-cache di memori + file.
    @Synchronized
    fun issueHostCert(context: Context, host: String): HostCert? {
        val cleanHost = host.trim().lowercase(Locale.ROOT)
        if (cleanHost.isEmpty()) return null
        hostCertCache[cleanHost]?.let { return it }
        return try {
            val ca = ensureCa(context) ?: return null
            val (hostKey, hostPublic) = hostKeys(context) ?: return null
            val certFile = File(File(context.filesDir, CERTS_DIR), sanitizeFileName(cleanHost) + ".crt")
            if (certFile.exists()) {
                try {
                    val cf = CertificateFactory.getInstance("X.509")
                    val cert = FileInputStream(certFile).use { cf.generateCertificate(it) } as X509Certificate
                    cert.checkValidity()
                    val hc = HostCert(hostKey, cert, ca.cert)
                    hostCertCache[cleanHost] = hc
                    return hc
                } catch (e: Exception) {
                    Log.w(TAG, "Sertifikat host tersimpan rusak/kedaluwarsa, buat baru: $cleanHost", e)
                }
            }
            val cert = buildHostCert(cleanHost, ca, hostPublic)
            try {
                File(context.filesDir, CERTS_DIR).mkdirs()
                FileOutputStream(certFile).use { it.write(cert.encoded) }
            } catch (e: Exception) {
                Log.w(TAG, "Gagal menyimpan sertifikat host: $cleanHost", e)
            }
            val hc = HostCert(hostKey, cert, ca.cert)
            hostCertCache[cleanHost] = hc
            hc
        } catch (e: Exception) {
            Log.e(TAG, "issueHostCert gagal: $cleanHost", e)
            null
        }
    }

    // Ekspor sertifikat publik CA (.crt, DER) ke folder Downloads.
    fun exportCaCert(context: Context): PcapWriter.SaveResult {
        val ca = ensureCa(context)
            ?: return PcapWriter.SaveResult(false, "Gagal membuat/membaca sertifikat CA.")
        val fileName = "sniffer-paket-ca.crt"
        return try {
            val der = ca.cert.encoded
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.MIME_TYPE, "application/x-x509-ca-cert")
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                }
                val uri = context.contentResolver.insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, values
                ) ?: return PcapWriter.SaveResult(false, "Gagal membuat file di Downloads.")
                context.contentResolver.openOutputStream(uri)?.use { it.write(der) }
                    ?: return PcapWriter.SaveResult(false, "Gagal menulis file.")
                PcapWriter.SaveResult(
                    true,
                    "Tersimpan: Downloads/$fileName — install lewat Pengaturan → Keamanan → Install sertifikat CA.",
                    uri
                )
            } else {
                val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                val file = File(dir, fileName)
                FileOutputStream(file).use { it.write(der) }
                PcapWriter.SaveResult(
                    true,
                    "Tersimpan: Downloads/$fileName — install lewat Pengaturan → Keamanan → Install sertifikat CA.",
                    Uri.fromFile(file)
                )
            }
        } catch (e: Exception) {
            PcapWriter.SaveResult(false, "Gagal mengekspor CA: ${e.message}")
        }
    }
}
