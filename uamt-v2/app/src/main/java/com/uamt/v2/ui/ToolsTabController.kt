package com.uamt.v2.ui

import android.content.Intent
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import com.uamt.v2.R
import com.uamt.v2.core.inspector.ApkInspector
import com.uamt.v2.core.perf.PerfConfig
import com.uamt.v2.core.sign.ApkSignerHelper
import com.uamt.v2.core.sign.KeyManager
import com.uamt.v2.core.storage.StorageHelper
import com.uamt.v2.core.zip.ZipAligner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class ToolsTabController(
    private val activity: MainActivity,
    private val root: View,
    private val scope: CoroutineScope
) {
    private val btnInspectApk: Button = root.findViewById(R.id.btnInspectApk)
    private val tvInspectOutput: TextView = root.findViewById(R.id.tvInspectOutput)

    private val btnQuickSign: Button = root.findViewById(R.id.btnQuickSign)
    private val tvSignStatus: TextView = root.findViewById(R.id.tvSignStatus)
    private val panelSignResult: LinearLayout = root.findViewById(R.id.panelSignResult)
    private val btnInstallSigned: Button = root.findViewById(R.id.btnInstallSigned)
    private val btnShareSigned: Button = root.findViewById(R.id.btnShareSigned)

    private val tvStorageStats: TextView = root.findViewById(R.id.tvStorageStats)
    private val btnGrantStorage: Button = root.findViewById(R.id.btnGrantStorage)
    private val btnCleanTemp: Button = root.findViewById(R.id.btnCleanTemp)

    private var lastSignedApk: File? = null

    fun bind() {
        btnInspectApk.setOnClickListener {
            activity.pickDocument { uri -> inspectUri(uri) }
        }

        btnQuickSign.setOnClickListener {
            activity.pickDocument { uri -> signUri(uri) }
        }

        btnInstallSigned.setOnClickListener {
            val out = lastSignedApk ?: return@setOnClickListener
            activity.startActivity(StorageHelper.installApkIntent(activity, out))
        }
        btnShareSigned.setOnClickListener {
            val out = lastSignedApk ?: return@setOnClickListener
            activity.startActivity(Intent.createChooser(StorageHelper.shareApkIntent(activity, out), "Share Signed APK"))
        }

        btnGrantStorage.setOnClickListener {
            activity.requestAllFilesPermission()
        }
        btnCleanTemp.setOnClickListener {
            val freed = StorageHelper.cleanTempCache(activity)
            Toast.makeText(activity, "Cleaned ${StorageHelper.formatSize(freed)}", Toast.LENGTH_SHORT).show()
            refreshStorageStats()
        }

        refreshStorageStats()
    }

    fun refreshStorageStats() {
        scope.launch {
            val stats = withContext(Dispatchers.IO) {
                val gadgetsSize = StorageHelper.dirSize(StorageHelper.gadgetDir(activity))
                val cacheSize = StorageHelper.dirSize(activity.cacheDir)
                val allFiles = StorageHelper.hasAllFilesAccess(activity)
                val fp = runCatching { KeyManager.getFingerprintSha256(activity) }.getOrElse { "Generated on first sign" }
                val perf = PerfConfig.profile(activity)
                buildString {
                    append("Perf Tuning: ${perf.summary()}\n")
                    append("All Files Access: ${if (allFiles) "Granted (/sdcard browser ready)" else "Not granted (SAF still works)"}\n")
                    append("Cached Gadgets: ${StorageHelper.formatSize(gadgetsSize)}\n")
                    append("Temp Cache: ${StorageHelper.formatSize(cacheSize)}\n")
                    append("Output Folder: Download/UAMT/\n")
                    append("Key SHA-256: $fp")
                }
            }
            tvStorageStats.text = stats
        }
    }

    private fun inspectUri(uri: android.net.Uri) {
        tvInspectOutput.text = "Inspecting..."
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val (cached, name) = StorageHelper.copyUriToCache(activity, uri, "inspect")
                    ApkInspector.inspect(cached, name)
                }
            }
            res.onSuccess { info ->
                tvInspectOutput.text = buildString {
                    appendLine("File: ${info.displayName} (${StorageHelper.formatSize(info.sizeBytes)})")
                    appendLine("Label: ${info.appLabel ?: "n/a"}")
                    appendLine("Package: ${info.packageName ?: "n/a"}")
                    appendLine("Version: ${info.versionName ?: "?"} (${info.versionCode ?: "?"})")
                    appendLine("SDK: min=${info.minSdk ?: "?"} target=${info.targetSdk ?: "?"}")
                    appendLine("Debuggable: ${info.debuggable} • extractNativeLibs: ${info.extractNativeLibs ?: "default"}")
                    appendLine("Launch Activity: ${info.launchableActivity ?: "none"}")
                    appendLine("Application: ${info.applicationClass ?: "default"}")
                    appendLine("Major Lib: ${info.majorLib ?: "none"}")
                    appendLine("DEX Files (${info.dexFiles.size}): ${info.dexFiles.joinToString()}")
                    appendLine("ABIs: ${if (info.abis.isEmpty()) "none" else info.abis.joinToString()}")
                    for ((abi, libs) in info.libsByAbi) {
                        appendLine("  [$abi] ${libs.take(12).joinToString()}${if (libs.size > 12) " (+${libs.size - 12} more)" else ""}")
                    }
                    appendLine("Permissions (${info.permissions.size}):")
                    info.permissions.forEach { appendLine("  • $it") }
                }
            }.onFailure { err ->
                tvInspectOutput.text = "Inspect failed: ${err.message}"
            }
        }
    }

    private fun signUri(uri: android.net.Uri) {
        panelSignResult.visibility = View.GONE
        tvSignStatus.text = "Aligning & signing APK..."
        btnQuickSign.isEnabled = false
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val (src, name) = StorageHelper.copyUriToCache(activity, uri, "sign")
                    val work = File(activity.cacheDir, "sign_${System.currentTimeMillis()}").apply { mkdirs() }
                    try {
                        val aligned = File(work, "aligned.apk")
                        val signed = File(work, "signed.apk")
                        ZipAligner.rebuild(src, aligned, emptyMap(), emptyMap(), workers = PerfConfig.profile(activity).heavyWorkers)
                        ApkSignerHelper.sign(activity, aligned, signed)
                        val outName = "signed_" + StorageHelper.sanitizeFileName(name)
                        val dst = File(StorageHelper.publicAppOutputDir(activity), outName)
                        signed.copyTo(dst, overwrite = true)
                        val dlOk = StorageHelper.publishToDownloads(activity, dst, outName)
                        dst to (if (dlOk) "Saved to Download/UAMT/$outName" else "Saved: ${dst.absolutePath}")
                    } finally {
                        work.deleteRecursively()
                    }
                }
            }
            btnQuickSign.isEnabled = true
            res.onSuccess { (file, msg) ->
                lastSignedApk = file
                tvSignStatus.text = msg
                panelSignResult.visibility = View.VISIBLE
            }.onFailure { err ->
                tvSignStatus.text = "Sign failed: ${err.message}"
            }
        }
    }
}
