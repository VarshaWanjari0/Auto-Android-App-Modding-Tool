package com.uamt.v2.ui

import android.content.res.ColorStateList
import android.net.Uri
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.uamt.v2.R
import com.uamt.v2.core.elf.ElfPatcher
import com.uamt.v2.core.inspector.ApkInspector
import com.uamt.v2.core.model.ApkInfo
import com.uamt.v2.core.model.FridaMode
import com.uamt.v2.core.model.FridaOnLoad
import com.uamt.v2.core.model.InjectOptions
import com.uamt.v2.core.model.InjectResult
import com.uamt.v2.core.model.PayloadType
import com.uamt.v2.core.model.Strategy
import com.uamt.v2.core.pipeline.PipelineRunner
import com.uamt.v2.core.storage.StorageHelper
import com.uamt.v2.features.FeatureRegistry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class InjectTabController(
    private val activity: MainActivity,
    private val root: View,
    private val scope: CoroutineScope
) {
    private val btnPickApk: Button = root.findViewById(R.id.btnPickApk)
    private val btnBrowseApk: Button = root.findViewById(R.id.btnBrowseApk)
    private val tvApkSummary: TextView = root.findViewById(R.id.tvApkSummary)

    private val pillPayloadFrida: TextView = root.findViewById(R.id.pillPayloadFrida)
    private val pillPayloadCustom: TextView = root.findViewById(R.id.pillPayloadCustom)
    private val pillPayloadNone: TextView = root.findViewById(R.id.pillPayloadNone)
    private val panelFrida: LinearLayout = root.findViewById(R.id.panelFrida)
    private val panelCustomSo: LinearLayout = root.findViewById(R.id.panelCustomSo)

    private val pillFridaListen: TextView = root.findViewById(R.id.pillFridaListen)
    private val pillFridaScript: TextView = root.findViewById(R.id.pillFridaScript)
    private val pillFridaCustom: TextView = root.findViewById(R.id.pillFridaCustom)
    private val panelOnLoad: LinearLayout = root.findViewById(R.id.panelOnLoad)
    private val pillOnLoadResume: TextView = root.findViewById(R.id.pillOnLoadResume)
    private val pillOnLoadWait: TextView = root.findViewById(R.id.pillOnLoadWait)
    private val panelListenOpts: LinearLayout = root.findViewById(R.id.panelListenOpts)
    private val etListenHost: EditText = root.findViewById(R.id.etListenHost)
    private val etListenPort: EditText = root.findViewById(R.id.etListenPort)
    private val panelScriptOpts: LinearLayout = root.findViewById(R.id.panelScriptOpts)
    private val btnPickScript: Button = root.findViewById(R.id.btnPickScript)
    private val btnBrowseScript: Button = root.findViewById(R.id.btnBrowseScript)
    private val tvScriptName: TextView = root.findViewById(R.id.tvScriptName)
    private val panelCustomJson: LinearLayout = root.findViewById(R.id.panelCustomJson)
    private val etCustomJson: EditText = root.findViewById(R.id.etCustomJson)
    private val cbAutoInternet: CheckBox = root.findViewById(R.id.cbAutoInternet)

    private val btnPickCustomSo: Button = root.findViewById(R.id.btnPickCustomSo)
    private val btnBrowseCustomSo: Button = root.findViewById(R.id.btnBrowseCustomSo)
    private val tvCustomSoName: TextView = root.findViewById(R.id.tvCustomSoName)
    private val etCustomLibName: EditText = root.findViewById(R.id.etCustomLibName)

    private val cbArchArm64: CheckBox = root.findViewById(R.id.cbArchArm64)
    private val cbArchArmv7: CheckBox = root.findViewById(R.id.cbArchArmv7)
    private val cbArchX86_64: CheckBox = root.findViewById(R.id.cbArchX86_64)
    private val cbArchX86: CheckBox = root.findViewById(R.id.cbArchX86)

    private val cardArchStrategy: LinearLayout = root.findViewById(R.id.cardArchStrategy)
    private val pillStratAuto: TextView = root.findViewById(R.id.pillStratAuto)
    private val pillStratNative: TextView = root.findViewById(R.id.pillStratNative)
    private val pillStratDex: TextView = root.findViewById(R.id.pillStratDex)
    private val cardExtraFeatures: LinearLayout = root.findViewById(R.id.cardExtraFeatures)
    private val containerExtraFeatures: LinearLayout = root.findViewById(R.id.containerExtraFeatures)

    private val btnRunInject: Button = root.findViewById(R.id.btnRunInject)
    private val btnCancelInject: Button = root.findViewById(R.id.btnCancelInject)
    private val progressInject: ProgressBar = root.findViewById(R.id.progressInject)
    private val tvInjectStatus: TextView = root.findViewById(R.id.tvInjectStatus)
    private val panelResultActions: LinearLayout = root.findViewById(R.id.panelResultActions)
    private val tvOutputPath: TextView = root.findViewById(R.id.tvOutputPath)
    private val btnInstallResult: Button = root.findViewById(R.id.btnInstallResult)
    private val btnShareResult: Button = root.findViewById(R.id.btnShareResult)
    private val scrollInjectLogs: ScrollView = root.findViewById(R.id.scrollInjectLogs)
    private val tvInjectLogs: TextView = root.findViewById(R.id.tvInjectLogs)

    private var payloadType = PayloadType.FRIDA
    private var fridaMode = FridaMode.LISTEN
    private var fridaOnLoad = FridaOnLoad.RESUME
    private var strategy = Strategy.AUTO

    private var currentApkInfo: ApkInfo? = null
    private var pickedScriptFile: File? = null
    private var pickedCustomSoFile: File? = null
    private var lastOutputResult: InjectResult? = null
    private var runningJob: Job? = null
    private var userTouchedArchs = false
    private val extraCheckboxes = linkedMapOf<String, CheckBox>()

    fun bind() {
        setupDefaults()
        setupExtraPluginToggles()

        btnPickApk.setOnClickListener {
            activity.pickDocument { uri -> onApkUriPicked(uri) }
        }
        btnBrowseApk.setOnClickListener {
            FileBrowserDialog.show(
                context = activity,
                title = "Select Target APK",
                extensions = setOf(".apk"),
                onRequestPermission = { activity.requestAllFilesPermission() },
                onPicked = { file -> inspectLocalApk(file, file.name) }
            )
        }

        pillPayloadFrida.setOnClickListener { setPayloadType(PayloadType.FRIDA) }
        pillPayloadCustom.setOnClickListener { setPayloadType(PayloadType.CUSTOM_SO) }
        pillPayloadNone.setOnClickListener { setPayloadType(PayloadType.NONE) }

        pillFridaListen.setOnClickListener { setFridaMode(FridaMode.LISTEN) }
        pillFridaScript.setOnClickListener { setFridaMode(FridaMode.SCRIPT) }
        pillFridaCustom.setOnClickListener { setFridaMode(FridaMode.CUSTOM_JSON) }

        pillOnLoadResume.setOnClickListener { setOnLoad(FridaOnLoad.RESUME) }
        pillOnLoadWait.setOnClickListener { setOnLoad(FridaOnLoad.WAIT) }

        btnPickScript.setOnClickListener {
            activity.pickDocument { uri -> onScriptUriPicked(uri) }
        }
        btnBrowseScript.setOnClickListener {
            FileBrowserDialog.show(
                context = activity,
                title = "Select .js Script",
                extensions = setOf(".js"),
                onRequestPermission = { activity.requestAllFilesPermission() },
                onPicked = { file ->
                    pickedScriptFile = file
                    tvScriptName.text = "Script: ${file.name} (${StorageHelper.formatSize(file.length())})"
                }
            )
        }

        btnPickCustomSo.setOnClickListener {
            activity.pickDocument { uri -> onCustomSoUriPicked(uri) }
        }
        btnBrowseCustomSo.setOnClickListener {
            FileBrowserDialog.show(
                context = activity,
                title = "Select Custom .so",
                extensions = setOf(".so"),
                onRequestPermission = { activity.requestAllFilesPermission() },
                onPicked = { file -> applyPickedCustomSo(file, file.name) }
            )
        }

        pillStratAuto.setOnClickListener { setStrategy(Strategy.AUTO) }
        pillStratNative.setOnClickListener { setStrategy(Strategy.NATIVE) }
        pillStratDex.setOnClickListener { setStrategy(Strategy.DEX) }

        listOf(cbArchArm64, cbArchArmv7, cbArchX86_64, cbArchX86).forEach { cb ->
            cb.setOnClickListener { userTouchedArchs = true }
        }

        btnRunInject.setOnClickListener { startInjection() }
        btnCancelInject.setOnClickListener {
            runningJob?.cancel()
            appendLog("Cancelled by user.")
            setRunningState(false, "Cancelled")
        }

        btnInstallResult.setOnClickListener {
            val out = lastOutputResult?.outputFile ?: return@setOnClickListener
            activity.startActivity(StorageHelper.installApkIntent(activity, out))
        }
        btnShareResult.setOnClickListener {
            val out = lastOutputResult?.outputFile ?: return@setOnClickListener
            activity.startActivity(android.content.Intent.createChooser(StorageHelper.shareApkIntent(activity, out), "Share APK"))
        }
    }

    private fun setupDefaults() {
        val devAbi = StorageHelper.detectDeviceAbi()
        if (devAbi == "arm64-v8a") cbArchArm64.text = "arm64-v8a (Device)"
        if (devAbi == "armeabi-v7a") cbArchArmv7.text = "armeabi-v7a (Device)"
        if (devAbi == "x86_64") cbArchX86_64.text = "x86_64 (Device)"
        if (devAbi == "x86") cbArchX86.text = "x86 (Device)"

        etCustomJson.setText(
            "{\n  \"interaction\": {\n    \"type\": \"listen\",\n    \"address\": \"127.0.0.1\",\n    \"port\": 27042,\n    \"on_load\": \"resume\"\n  }\n}"
        )

        setPayloadType(PayloadType.FRIDA)
        setFridaMode(FridaMode.LISTEN)
        setOnLoad(FridaOnLoad.RESUME)
        setStrategy(Strategy.AUTO)
        syncArchChecksFromDownloadedGadgets(force = true)
    }

    fun refreshDownloadedArchSelection() {
        if (payloadType == PayloadType.FRIDA && !userTouchedArchs) {
            syncArchChecksFromDownloadedGadgets(force = false)
        }
    }

    private fun syncArchChecksFromDownloadedGadgets(force: Boolean) {
        if (!force && userTouchedArchs) return
        val downloaded = StorageHelper.SUPPORTED_ABIS.filter { arch ->
            val f = StorageHelper.gadgetFile(activity, arch)
            f.exists() && f.length() > 0L
        }
        val activeArchs = if (downloaded.isNotEmpty()) {
            downloaded
        } else {
            listOf(StorageHelper.detectDeviceAbi())
        }
        cbArchArm64.isChecked = "arm64-v8a" in activeArchs
        cbArchArmv7.isChecked = "armeabi-v7a" in activeArchs
        cbArchX86_64.isChecked = "x86_64" in activeArchs
        cbArchX86.isChecked = "x86" in activeArchs
    }

    private fun setupExtraPluginToggles() {
        val extras = FeatureRegistry.extraFeatures
        if (extras.isEmpty()) {
            cardExtraFeatures.visibility = View.GONE
            return
        }
        cardExtraFeatures.visibility = View.VISIBLE
        containerExtraFeatures.removeAllViews()
        extraCheckboxes.clear()
        val tint = ColorStateList.valueOf(activity.getColor(R.color.accent_blue))
        for (feat in extras) {
            val cb = CheckBox(activity).apply {
                text = "${feat.title}\n${feat.description}"
                setTextColor(activity.getColor(R.color.text_primary))
                buttonTintList = tint
                textSize = 12f
                setPadding(6, 8, 6, 8)
            }
            extraCheckboxes[feat.id] = cb
            containerExtraFeatures.addView(cb)
        }
    }

    private fun setPayloadType(type: PayloadType) {
        payloadType = type
        selectPill(pillPayloadFrida, type == PayloadType.FRIDA)
        selectPill(pillPayloadCustom, type == PayloadType.CUSTOM_SO)
        selectPill(pillPayloadNone, type == PayloadType.NONE)
        panelFrida.visibility = if (type == PayloadType.FRIDA) View.VISIBLE else View.GONE
        panelCustomSo.visibility = if (type == PayloadType.CUSTOM_SO) View.VISIBLE else View.GONE
        cardArchStrategy.visibility = if (type == PayloadType.NONE) View.GONE else View.VISIBLE
        if (type == PayloadType.FRIDA && !userTouchedArchs) {
            syncArchChecksFromDownloadedGadgets(force = false)
        }
    }

    private fun setFridaMode(mode: FridaMode) {
        fridaMode = mode
        selectPill(pillFridaListen, mode == FridaMode.LISTEN)
        selectPill(pillFridaScript, mode == FridaMode.SCRIPT)
        selectPill(pillFridaCustom, mode == FridaMode.CUSTOM_JSON)

        panelOnLoad.visibility = if (mode != FridaMode.CUSTOM_JSON) View.VISIBLE else View.GONE
        panelListenOpts.visibility = if (mode == FridaMode.LISTEN) View.VISIBLE else View.GONE
        panelScriptOpts.visibility = if (mode == FridaMode.SCRIPT) View.VISIBLE else View.GONE
        panelCustomJson.visibility = if (mode == FridaMode.CUSTOM_JSON) View.VISIBLE else View.GONE
        cbAutoInternet.visibility = View.VISIBLE
    }

    private fun setOnLoad(onLoad: FridaOnLoad) {
        fridaOnLoad = onLoad
        selectPill(pillOnLoadResume, onLoad == FridaOnLoad.RESUME)
        selectPill(pillOnLoadWait, onLoad == FridaOnLoad.WAIT)
    }

    private fun setStrategy(s: Strategy) {
        strategy = s
        selectPill(pillStratAuto, s == Strategy.AUTO)
        selectPill(pillStratNative, s == Strategy.NATIVE)
        selectPill(pillStratDex, s == Strategy.DEX)
    }

    private fun selectPill(view: TextView, selected: Boolean) {
        view.isSelected = selected
        view.setTextColor(activity.getColor(if (selected) R.color.text_primary else R.color.text_secondary))
    }

    private fun onApkUriPicked(uri: Uri) {
        tvApkSummary.text = "Inspecting APK..."
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val (cached, display) = StorageHelper.copyUriToCache(activity, uri, "target")
                    ApkInspector.inspect(cached, display)
                }
            }
            res.onSuccess { applyInspectedApk(it) }
                .onFailure { tvApkSummary.text = "Failed to inspect APK: ${it.message}" }
        }
    }

    private fun inspectLocalApk(file: File, name: String) {
        tvApkSummary.text = "Inspecting $name..."
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching { ApkInspector.inspect(file, name) }
            }
            res.onSuccess { applyInspectedApk(it) }
                .onFailure { tvApkSummary.text = "Failed to inspect APK: ${it.message}" }
        }
    }

    private fun applyInspectedApk(info: ApkInfo) {
        currentApkInfo = info
        val summary = buildString {
            append("${info.displayName} (${StorageHelper.formatSize(info.sizeBytes)})\n")
            append("App: ${info.appLabel ?: "?"} • Pkg: ${info.packageName ?: "?"}\n")
            append("Launch: ${info.launchableActivity ?: "None detected"}\n")
            append("ABIs: ${if (info.abis.isEmpty()) "None (Java/Kotlin only)" else info.abis.joinToString()}\n")
            append("Major .so: ${info.majorLib ?: "None"} • INTERNET: ${if (info.hasInternetPermission) "Yes" else "Missing"}")
        }
        tvApkSummary.text = summary
    }

    private fun onScriptUriPicked(uri: Uri) {
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching { StorageHelper.copyUriToCache(activity, uri, "script") }
            }
            res.onSuccess { (file, name) ->
                pickedScriptFile = file
                tvScriptName.text = "Script: $name (${StorageHelper.formatSize(file.length())})"
            }.onFailure {
                Toast.makeText(activity, "Failed to read script: ${it.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun onCustomSoUriPicked(uri: Uri) {
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching { StorageHelper.copyUriToCache(activity, uri, "so") }
            }
            res.onSuccess { (file, name) ->
                applyPickedCustomSo(file, name)
            }.onFailure {
                Toast.makeText(activity, "Failed to read .so: ${it.message}", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun applyPickedCustomSo(file: File, displayName: String) {
        pickedCustomSoFile = file
        val abi = ElfPatcher.detectAbi(file)
        val sizeStr = StorageHelper.formatSize(file.length())
        tvCustomSoName.text = if (abi != null) {
            "Library: $displayName ($sizeStr) • ELF: $abi"
        } else {
            "Library: $displayName ($sizeStr) • Unknown ELF"
        }
        if (abi != null) {
            cbArchArm64.isChecked = abi == "arm64-v8a"
            cbArchArmv7.isChecked = abi == "armeabi-v7a"
            cbArchX86_64.isChecked = abi == "x86_64"
            cbArchX86.isChecked = abi == "x86"
        }
        val curLibName = etCustomLibName.text.toString().trim()
        if (curLibName.isEmpty() || curLibName == "custom") {
            val stem = displayName.removeSuffix(".so").removePrefix("lib")
            if (stem.isNotEmpty()) etCustomLibName.setText(stem)
        }
    }

    private fun selectedArchs(): List<String> {
        val list = mutableListOf<String>()
        if (cbArchArm64.isChecked) list += "arm64-v8a"
        if (cbArchArmv7.isChecked) list += "armeabi-v7a"
        if (cbArchX86_64.isChecked) list += "x86_64"
        if (cbArchX86.isChecked) list += "x86"
        return list
    }

    private fun startInjection() {
        val info = currentApkInfo
        if (info == null) {
            Toast.makeText(activity, "Pick a Target APK first!", Toast.LENGTH_SHORT).show()
            return
        }
        val archs = selectedArchs()
        if (payloadType != PayloadType.NONE && archs.isEmpty()) {
            Toast.makeText(activity, "Select at least one architecture.", Toast.LENGTH_SHORT).show()
            return
        }
        val enabledExtra = extraCheckboxes.filterValues { it.isChecked }.keys.toSet()
        if (payloadType == PayloadType.NONE && enabledExtra.isEmpty()) {
            Toast.makeText(activity, "Enable at least one mod plugin.", Toast.LENGTH_SHORT).show()
            return
        }
        val port = etListenPort.text.toString().trim().toIntOrNull() ?: 27042

        val options = InjectOptions(
            payloadType = payloadType,
            fridaMode = fridaMode,
            fridaOnLoad = fridaOnLoad,
            listenHost = etListenHost.text.toString().trim().ifBlank { "127.0.0.1" },
            listenPort = port,
            scriptFile = pickedScriptFile,
            customConfigJson = etCustomJson.text.toString(),
            autoAddInternet = cbAutoInternet.isChecked,
            customSoFile = pickedCustomSoFile,
            customLibName = etCustomLibName.text.toString().trim(),
            archs = archs,
            strategy = strategy,
            enabledExtraFeatureIds = enabledExtra
        )

        val features = FeatureRegistry.resolveForRun(payloadType, enabledExtra)
        tvInjectLogs.text = ""
        panelResultActions.visibility = View.GONE
        progressInject.progress = 0
        setRunningState(true, "Starting...")

        runningJob = scope.launch {
            val runner = PipelineRunner(activity)
            val result = runCatching {
                runner.run(
                    apkInfo = info,
                    options = options,
                    features = features,
                    onLog = { msg -> activity.runOnUiThread { appendLog(msg) } },
                    onProgress = { frac, step ->
                        activity.runOnUiThread {
                            progressInject.progress = (frac * 100).toInt().coerceIn(0, 100)
                            tvInjectStatus.text = "${(frac * 100).toInt()}% — $step"
                        }
                    }
                )
            }
            result.onSuccess { res ->
                lastOutputResult = res
                setRunningState(false, "Done (${res.methodUsed})")
                panelResultActions.visibility = View.VISIBLE
                tvOutputPath.text = res.locationSummary
            }.onFailure { err ->
                if (err !is kotlinx.coroutines.CancellationException) {
                    appendLog("ERROR: ${err.message}")
                    setRunningState(false, "Failed: ${err.message}")
                }
            }
        }
    }

    private fun setRunningState(running: Boolean, status: String) {
        btnRunInject.isEnabled = !running
        btnRunInject.alpha = if (running) 0.5f else 1f
        btnCancelInject.visibility = if (running) View.VISIBLE else View.GONE
        tvInjectStatus.text = status
    }

    private fun appendLog(line: String) {
        val prev = tvInjectLogs.text?.toString().orEmpty()
        tvInjectLogs.text = if (prev.isEmpty() || prev == "Logs will appear here...") line else "$prev\n$line"
        scrollInjectLogs.post { scrollInjectLogs.fullScroll(View.FOCUS_DOWN) }
    }
}
