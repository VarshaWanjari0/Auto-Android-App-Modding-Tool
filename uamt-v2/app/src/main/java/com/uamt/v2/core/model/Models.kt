package com.uamt.v2.core.model

import java.io.File

enum class PayloadType {
    FRIDA,
    CUSTOM_SO,
    NONE
}

enum class FridaMode {
    LISTEN,
    SCRIPT,
    CUSTOM_JSON
}

enum class FridaOnLoad(val jsonValue: String) {
    RESUME("resume"),
    WAIT("wait")
}

enum class Strategy(val label: String) {
    AUTO("Auto"),
    NATIVE("Native (ELF)"),
    DEX("DEX (loadLibrary)")
}

data class ApkInfo(
    val apkFile: File,
    val displayName: String,
    val sizeBytes: Long,
    val packageName: String?,
    val appLabel: String?,
    val versionName: String?,
    val versionCode: Long?,
    val minSdk: Int?,
    val targetSdk: Int?,
    val launchableActivity: String?,
    val applicationClass: String?,
    val hasInternetPermission: Boolean,
    val debuggable: Boolean,
    val extractNativeLibs: Boolean?,
    val permissions: List<String>,
    val abis: List<String>,
    val libsByAbi: Map<String, List<String>>,
    val dexFiles: List<String>,
    val majorLib: String?
)

data class InjectOptions(
    val payloadType: PayloadType,
    val fridaMode: FridaMode = FridaMode.LISTEN,
    val fridaOnLoad: FridaOnLoad = FridaOnLoad.RESUME,
    val listenHost: String = "127.0.0.1",
    val listenPort: Int = 27042,
    val scriptFile: File? = null,
    val customConfigJson: String = "",
    val autoAddInternet: Boolean = true,
    val customSoFile: File? = null,
    val customLibName: String = "custom",
    val archs: List<String>,
    val strategy: Strategy = Strategy.AUTO,
    val enabledExtraFeatureIds: Set<String> = emptySet(),
    val extraFeatureParams: Map<String, String> = emptyMap()
)

data class InjectResult(
    val outputFile: File,
    val downloadsPublished: Boolean,
    val locationSummary: String,
    val methodUsed: String,
    val targetLib: String?
)

class UamtException(message: String, cause: Throwable? = null) : Exception(message, cause)
