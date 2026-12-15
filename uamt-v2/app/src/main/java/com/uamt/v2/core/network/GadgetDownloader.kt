package com.uamt.v2.core.network

import android.content.Context
import com.uamt.v2.core.storage.StorageHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.tukaani.xz.XZInputStream
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL

object GadgetDownloader {

    private const val FALLBACK_VERSION = "16.6.6"

    private val ABI_TO_FRIDA_TAG = mapOf(
        "arm64-v8a" to "android-arm64",
        "armeabi-v7a" to "android-arm",
        "x86_64" to "android-x86_64",
        "x86" to "android-x86"
    )

    data class ReleaseInfo(val version: String, val fromFallback: Boolean)

    suspend fun fetchLatestVersion(): ReleaseInfo = withContext(Dispatchers.IO) {
        try {
            val conn = (URL("https://api.github.com/repos/frida/frida/releases/latest").openConnection() as HttpURLConnection).apply {
                connectTimeout = 8000
                readTimeout = 8000
                setRequestProperty("User-Agent", "UAMT-V2")
            }
            val code = conn.responseCode
            if (code in 200..299) {
                val body = conn.inputStream.bufferedReader().readText()
                val tag = JSONObject(body).optString("tag_name").trim()
                if (tag.isNotEmpty()) return@withContext ReleaseInfo(tag, false)
            }
        } catch (_: Exception) {
        }
        ReleaseInfo(FALLBACK_VERSION, true)
    }

    suspend fun downloadAndUnpack(
        context: Context,
        version: String,
        abi: String,
        onProgress: (percent: Int, status: String) -> Unit
    ): File = withContext(Dispatchers.IO) {
        val tag = ABI_TO_FRIDA_TAG[abi] ?: throw IllegalArgumentException("Unsupported ABI: $abi")
        val fileName = "frida-gadget-$version-$tag.so.xz"
        val url = "https://github.com/frida/frida/releases/download/$version/$fileName"

        val tmpDir = File(context.cacheDir, "dl").apply { mkdirs() }
        val tmpXz = File(tmpDir, fileName)
        val outSo = StorageHelper.gadgetFile(context, abi)
        val tmpSo = File(tmpDir, "unpacked_$abi.so")

        try {
            onProgress(5, "Connecting ($abi)...")
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = 15000
                readTimeout = 30000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "UAMT-V2")
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code downloading $fileName")
            }
            val total = conn.contentLengthLong
            var downloaded = 0L
            val buf = ByteArray(64 * 1024)
            conn.inputStream.use { input ->
                FileOutputStream(tmpXz).use { out ->
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        out.write(buf, 0, n)
                        downloaded += n
                        if (total > 0) {
                            val pct = (5 + (downloaded * 75 / total)).toInt().coerceIn(5, 80)
                            onProgress(pct, "Downloading $abi (${StorageHelper.formatSize(downloaded)})...")
                        }
                    }
                }
            }

            onProgress(85, "Decompressing XZ ($abi)...")
            XZInputStream(BufferedInputStream(FileInputStream(tmpXz))).use { xzIn ->
                FileOutputStream(tmpSo).use { out ->
                    while (true) {
                        val n = xzIn.read(buf)
                        if (n <= 0) break
                        out.write(buf, 0, n)
                    }
                }
            }
            outSo.parentFile?.mkdirs()
            tmpSo.copyTo(outSo, overwrite = true)
            onProgress(100, "Saved $abi (${StorageHelper.formatSize(outSo.length())})")
            outSo
        } finally {
            tmpXz.delete()
            tmpSo.delete()
        }
    }

    suspend fun testTcpConnection(host: String, port: Int): Result<Long> = withContext(Dispatchers.IO) {
        runCatching {
            val start = System.currentTimeMillis()
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), 3000)
            }
            System.currentTimeMillis() - start
        }
    }
}
