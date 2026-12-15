package com.uamt.v2.core.storage

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import androidx.annotation.RequiresApi
import androidx.core.content.FileProvider
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

object StorageHelper {

    val SUPPORTED_ABIS = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

    fun detectDeviceAbi(): String {
        val primary = Build.SUPPORTED_ABIS.firstOrNull { it in SUPPORTED_ABIS }
        if (primary != null) return primary
        return runCatching {
            val proc = ProcessBuilder("getprop", "ro.product.cpu.abi").start()
            val out = proc.inputStream.bufferedReader().readText().trim()
            proc.waitFor()
            out.takeIf { it in SUPPORTED_ABIS }
        }.getOrNull() ?: "arm64-v8a"
    }

    fun defaultTargetArchs(): List<String> {
        val dev = detectDeviceAbi()
        return if (dev == "arm64-v8a") listOf("arm64-v8a", "armeabi-v7a") else listOf(dev)
    }

    fun gadgetDir(context: Context): File =
        File(context.filesDir, "frida_gadgets").apply { mkdirs() }

    fun gadgetFile(context: Context, abi: String): File =
        File(gadgetDir(context), "libfrida-$abi.so")

    fun publicAppOutputDir(context: Context): File =
        File(context.getExternalFilesDir(null) ?: context.filesDir, "UAMT").apply { mkdirs() }

    fun copyUriToCache(context: Context, uri: Uri, prefix: String): Pair<File, String> {
        val displayName = resolveDisplayName(context, uri)
        val safeName = sanitizeFileName(displayName)
        val dir = File(context.cacheDir, "picked").apply { mkdirs() }
        val dst = File(dir, "${prefix}_${System.currentTimeMillis()}_$safeName")
        context.contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(dst).use { out -> input.copyTo(out, 256 * 1024) }
        } ?: throw IllegalStateException("Cannot open selected file")
        return dst to displayName
    }

    fun resolveDisplayName(context: Context, uri: Uri): String {
        if (uri.scheme == "file") {
            return File(uri.path ?: "file").name
        }
        runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        val name = c.getString(idx)
                        if (!name.isNullOrBlank()) return name
                    }
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "file.apk"
    }

    fun sanitizeFileName(name: String): String =
        name.replace(Regex("[^a-zA-Z0-9._-]"), "_")

    fun publishToDownloads(context: Context, srcApk: File, fileName: String): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            publishViaMediaStore(context, srcApk, fileName)
        } else {
            publishLegacyAndroid9(srcApk, fileName)
        }
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun publishViaMediaStore(context: Context, srcApk: File, fileName: String): Boolean = runCatching {
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, fileName)
            put(MediaStore.Downloads.MIME_TYPE, "application/vnd.android.package-archive")
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/UAMT")
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val resolver = context.contentResolver
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return false
        resolver.openOutputStream(uri)?.use { out ->
            FileInputStream(srcApk).use { input -> input.copyTo(out, 256 * 1024) }
        } ?: return false
        values.clear()
        values.put(MediaStore.Downloads.IS_PENDING, 0)
        resolver.update(uri, values, null, null)
        true
    }.getOrDefault(false)

    @Suppress("DEPRECATION")
    private fun publishLegacyAndroid9(srcApk: File, fileName: String): Boolean = runCatching {
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val outDir = File(downloads, "UAMT").apply { mkdirs() }
        val dst = File(outDir, fileName)
        srcApk.copyTo(dst, overwrite = true)
        true
    }.getOrDefault(false)

    fun hasAllFilesAccess(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            context.checkSelfPermission(android.Manifest.permission.READ_EXTERNAL_STORAGE) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED
        }
    }

    fun installApkIntent(context: Context, apkFile: File): Intent {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", apkFile)
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    fun shareApkIntent(context: Context, apkFile: File): Intent {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", apkFile)
        return Intent(Intent.ACTION_SEND).apply {
            type = "application/vnd.android.package-archive"
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun cleanTempCache(context: Context): Long {
        var freed = 0L
        val cache = context.cacheDir
        cache.listFiles()?.forEach { f ->
            freed += dirSize(f)
            f.deleteRecursively()
        }
        return freed
    }

    fun dirSize(file: File): Long {
        if (!file.exists()) return 0L
        if (file.isFile) return file.length()
        var sum = 0L
        file.listFiles()?.forEach { sum += dirSize(it) }
        return sum
    }

    fun formatSize(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024) return "%.1f KB".format(kb)
        val mb = kb / 1024.0
        if (mb < 1024) return "%.1f MB".format(mb)
        return "%.2f GB".format(mb / 1024.0)
    }
}
