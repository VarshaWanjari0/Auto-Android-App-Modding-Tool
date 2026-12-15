package com.uamt.v2.core.inspector

import com.uamt.v2.core.axml.AxmlCodec
import com.uamt.v2.core.axml.ManifestEditor
import com.uamt.v2.core.model.ApkInfo
import java.io.File
import java.util.zip.ZipFile

/**
 * Fast APK scanner: reads AndroidManifest.xml (via our AxmlCodec), optionally resolves
 * @string app label from resources.arsc, and scans ZIP entries for ABIs, major .so libs, and DEX files.
 */
object ApkInspector {

    // Exact priority list from uamt1.3.1.py
    private val MAJOR_LIBS = listOf(
        "libil2cpp.so", "libunity.so", "libmain.so", "libmonosgen-2.0.so",
        "libflutter.so", "libapp.so", "libcocos2dcpp.so", "libcocos2djs.so",
        "libgUE4.so", "libue4.so", "libgodot_android.so", "libreactnativejni.so",
        "libgame.so", "libnative-lib.so", "libgl2jni.so", "libgdx.so"
    )

    fun inspect(apkFile: File, displayName: String = apkFile.name): ApkInfo {
        ZipFile(apkFile).use { zip ->
            val manifestEntry = zip.getEntry("AndroidManifest.xml")
                ?: throw IllegalArgumentException("Not a valid APK (missing AndroidManifest.xml)")
            val manifestBytes = zip.getInputStream(manifestEntry).use { it.readBytes() }
            val editor = ManifestEditor(AxmlCodec.decode(manifestBytes))

            val arscBytes = zip.getEntry("resources.arsc")?.let { e ->
                zip.getInputStream(e).use { it.readBytes() }
            }
            val appLabel = editor.resolveLabel(arscBytes)

            val libsByAbi = LinkedHashMap<String, MutableList<String>>()
            val dexFiles = mutableListOf<String>()

            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val name = entries.nextElement().name
                if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains('/')) {
                    dexFiles += name
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    val parts = name.split('/')
                    if (parts.size == 3) {
                        val abi = parts[1]
                        val libName = parts[2]
                        libsByAbi.getOrPut(abi) { mutableListOf() }.add(libName)
                    }
                }
            }

            dexFiles.sortWith(compareBy<String> {
                if (it == "classes.dex") 1 else it.removePrefix("classes").removeSuffix(".dex").toIntOrNull() ?: 999
            })

            val majorLib = detectMajorLibrary(appLabel, libsByAbi)
            val perms = editor.permissions()

            return ApkInfo(
                apkFile = apkFile,
                displayName = displayName,
                sizeBytes = apkFile.length(),
                packageName = editor.packageName,
                appLabel = appLabel,
                versionName = editor.versionName,
                versionCode = editor.versionCode,
                minSdk = editor.minSdk,
                targetSdk = editor.targetSdk,
                launchableActivity = editor.findLaunchableActivity(),
                applicationClass = editor.applicationClass,
                hasInternetPermission = "android.permission.INTERNET" in perms,
                debuggable = editor.debuggable,
                extractNativeLibs = editor.extractNativeLibs,
                permissions = perms,
                abis = libsByAbi.keys.toList(),
                libsByAbi = libsByAbi,
                dexFiles = dexFiles,
                majorLib = majorLib
            )
        }
    }

    private fun detectMajorLibrary(appLabel: String?, libsByAbi: Map<String, List<String>>): String? {
        val allLibs = libsByAbi.values.flatten().toSet()
        if (allLibs.isEmpty()) return null

        // Priority 1: App-label derived library (libMyApp.so / libmyapp.so) — matches V1
        if (!appLabel.isNullOrBlank()) {
            val clean = appLabel.filter { it.isLetterOrDigit() }
            if (clean.isNotEmpty()) {
                val camel = "lib$clean.so"
                val lower = "lib${clean.lowercase()}.so"
                if (camel in allLibs) return camel
                if (lower in allLibs) return lower
            }
        }

        // Priority 2: Standard major game/framework libraries
        return MAJOR_LIBS.firstOrNull { it in allLibs }
    }
}
