package com.uamt.v2.core.pipeline

import android.content.Context
import com.uamt.v2.core.axml.AxmlCodec
import com.uamt.v2.core.axml.ManifestEditor
import com.uamt.v2.core.model.ApkInfo
import com.uamt.v2.core.model.InjectOptions
import com.uamt.v2.core.model.InjectResult
import com.uamt.v2.core.model.PayloadType
import com.uamt.v2.core.model.UamtException
import com.uamt.v2.core.perf.PerfConfig
import com.uamt.v2.core.sign.ApkSignerHelper
import com.uamt.v2.core.storage.StorageHelper
import com.uamt.v2.core.zip.ZipAligner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipFile

/**
 * Contract for any mod plugin (Frida, Custom .so, and future features like DocumentsProvider,
 * Toast injection, Manifest Tweaks, custom instrumentation, etc.).
 *
 * To add a new feature later:
 *   1. Implement [ModFeature] in `features/`.
 *   2. Register it in [com.uamt.v2.features.FeatureRegistry].
 */
interface ModFeature {
    val id: String
    val title: String
    val description: String
    val isCorePayload: Boolean get() = false

    fun apply(session: ModSession)
}

class ModSession(
    val context: Context,
    val apkInfo: ApkInfo,
    val options: InjectOptions,
    val workDir: File,
    val perf: PerfConfig.Profile,
    private val logSink: (String) -> Unit,
    private val progressSink: (Float, String) -> Unit
) {
    val replacements = linkedMapOf<String, File>()
    val additions = linkedMapOf<String, File>()
    val byteReplacements = linkedMapOf<String, ByteArray>()
    val removals = linkedSetOf<String>()

    var methodUsed: String = ""
    var targetLibUsed: String? = null

    private var manifestEditor: ManifestEditor? = null

    val manifest: ManifestEditor
        get() {
            manifestEditor?.let { return it }
            val bytes = ZipFile(apkInfo.apkFile).use { zip ->
                val e = zip.getEntry("AndroidManifest.xml")
                    ?: throw UamtException("APK missing AndroidManifest.xml")
                zip.getInputStream(e).use { it.readBytes() }
            }
            return ManifestEditor(AxmlCodec.decode(bytes)).also { manifestEditor = it }
        }

    fun log(msg: String) = logSink(msg)

    fun progress(fraction: Float, status: String) = progressSink(fraction, status)

    fun extractEntry(entryName: String, dest: File): Boolean {
        if (entryName in removals) return false
        val overrideFile = replacements[entryName] ?: additions[entryName]
        if (overrideFile != null && overrideFile.exists()) {
            dest.parentFile?.mkdirs()
            overrideFile.copyTo(dest, overwrite = true)
            return true
        }
        val overrideBytes = byteReplacements[entryName]
        if (overrideBytes != null) {
            dest.parentFile?.mkdirs()
            dest.writeBytes(overrideBytes)
            return true
        }
        return ZipFile(apkInfo.apkFile).use { zip ->
            val e = zip.getEntry(entryName) ?: return@use false
            dest.parentFile?.mkdirs()
            zip.getInputStream(e).use { input ->
                FileOutputStream(dest).use { out -> input.copyTo(out, 256 * 1024) }
            }
            true
        }
    }

    fun currentDexFile(dexName: String): File? {
        val out = File(workDir, "cur_$dexName")
        return if (extractEntry(dexName, out)) out else null
    }

    fun replaceDexFile(dexName: String, patchedDex: File) {
        replacements[dexName] = patchedDex
    }

    fun createNextDexName(): String {
        val existing = (apkInfo.dexFiles + replacements.keys + additions.keys)
            .filter { it.startsWith("classes") && it.endsWith(".dex") }
            .toSet()
        if ("classes.dex" !in existing) return "classes.dex"
        var n = 2
        while ("classes$n.dex" in existing) n++
        return "classes$n.dex"
    }

    internal fun flushManifestIfModified() {
        val editor = manifestEditor ?: return
        if (editor.isModified()) {
            byteReplacements["AndroidManifest.xml"] = editor.encode()
        }
    }
}

class PipelineRunner(private val context: Context) {

    suspend fun run(
        apkInfo: ApkInfo,
        options: InjectOptions,
        features: List<ModFeature>,
        onLog: (String) -> Unit,
        onProgress: (Float, String) -> Unit
    ): InjectResult = withContext(Dispatchers.IO) {
        if (!apkInfo.apkFile.exists() || apkInfo.apkFile.length() == 0L) {
            throw UamtException("Target APK file is missing. Pick the APK again.")
        }
        if (options.payloadType != PayloadType.NONE && options.archs.isEmpty()) {
            throw UamtException("Select at least one target architecture.")
        }
        if (features.isEmpty()) {
            throw UamtException("Select a payload or enable at least one mod plugin.")
        }
        currentCoroutineContext().ensureActive()

        val workDir = File(context.cacheDir, "work_${System.currentTimeMillis()}").apply { mkdirs() }
        try {
            val perf = PerfConfig.profile(context)
            val session = ModSession(context, apkInfo, options, workDir, perf, onLog, onProgress)
            session.log("Target: ${apkInfo.displayName} (${StorageHelper.formatSize(apkInfo.sizeBytes)})")
            if (!apkInfo.packageName.isNullOrBlank()) {
                session.log("Package: ${apkInfo.packageName} • Label: ${apkInfo.appLabel ?: "n/a"}")
            }
            session.log("Device tuning: ${perf.summary()}")
            if (options.payloadType != PayloadType.NONE) {
                session.log("Target ABIs: ${options.archs.joinToString()}")
            }

            onProgress(0.10f, "Applying mod plugins...")
            for (feature in features) {
                currentCoroutineContext().ensureActive()
                session.log("Running plugin: ${feature.title}")
                feature.apply(session)
            }
            session.flushManifestIfModified()

            currentCoroutineContext().ensureActive()
            val origHasStoredSoOnly = ZipFile(apkInfo.apkFile).use { zf ->
                val sos = zf.entries().toList().filter { it.name.endsWith(".so") }
                sos.isNotEmpty() && sos.all { it.method == java.util.zip.ZipEntry.STORED }
            }
            val needsNativeExtract = session.additions.keys.any { it.endsWith(".so") }
            val storeNativeLibs = if (needsNativeExtract) {
                false
            } else {
                (apkInfo.extractNativeLibs == false) ||
                    (apkInfo.extractNativeLibs == null && origHasStoredSoOnly)
            }
            val storeResources = (apkInfo.targetSdk ?: 30) >= 30
            if (needsNativeExtract && apkInfo.extractNativeLibs != true) {
                session.manifest.setApplicationBoolAttr("extractNativeLibs", true)
                session.flushManifestIfModified()
                session.log("Manifest: set android:extractNativeLibs=true (unpacks config/scripts & .so libs)")
            }
            session.log("Packaging: .so=${if (storeNativeLibs) "STORED (aligned)" else "DEFLATED (compressed)"}")

            onProgress(0.45f, "Rebuilding & zipaligning APK...")
            val alignedApk = File(workDir, "aligned.apk")
            ZipAligner.rebuild(
                sourceApk = apkInfo.apkFile,
                output = alignedApk,
                replacements = session.replacements,
                additions = session.additions,
                byteReplacements = session.byteReplacements,
                removals = session.removals,
                workers = perf.heavyWorkers,
                storeNativeLibs = storeNativeLibs,
                storeResourcesArsc = storeResources,
                onProgress = { done, total ->
                    val frac = 0.45f + 0.35f * (done.toFloat() / total.coerceAtLeast(1))
                    onProgress(frac, "Rebuilding APK ($done/$total entries)...")
                }
            )

            currentCoroutineContext().ensureActive()
            onProgress(0.85f, "Signing APK (v1/v2/v3)...")
            session.log("Signing with UAMT keystore...")
            val signedApk = File(workDir, "signed.apk")
            ApkSignerHelper.sign(context, alignedApk, signedApk)

            currentCoroutineContext().ensureActive()
            onProgress(0.95f, "Saving output...")
            val outName = "patched_" + StorageHelper.sanitizeFileName(apkInfo.displayName)
            val appOut = File(StorageHelper.publicAppOutputDir(context), outName)
            signedApk.copyTo(appOut, overwrite = true)

            val downloadsOk = StorageHelper.publishToDownloads(context, appOut, outName)
            val summary = buildString {
                append("Saved: ")
                append(appOut.absolutePath)
                if (downloadsOk) append("\nDownloads copy: Download/UAMT/$outName")
            }
            session.log("Done! Output: $outName")
            onProgress(1f, "Completed (${session.methodUsed.ifBlank { "Modded" }})")

            InjectResult(
                outputFile = appOut,
                downloadsPublished = downloadsOk,
                locationSummary = summary,
                methodUsed = session.methodUsed.ifBlank {
                    when (options.payloadType) {
                        PayloadType.FRIDA -> "Frida"
                        PayloadType.CUSTOM_SO -> "Custom .so"
                        PayloadType.NONE -> "Mods Only"
                    }
                },
                targetLib = session.targetLibUsed
            )
        } finally {
            workDir.deleteRecursively()
        }
    }
}
