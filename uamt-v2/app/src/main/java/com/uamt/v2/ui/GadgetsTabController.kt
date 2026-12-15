package com.uamt.v2.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import com.uamt.v2.R
import com.uamt.v2.core.network.GadgetDownloader
import com.uamt.v2.core.perf.PerfConfig
import com.uamt.v2.core.storage.StorageHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

class GadgetsTabController(
    private val activity: MainActivity,
    private val root: View,
    private val scope: CoroutineScope
) {
    private val tvFridaReleaseInfo: TextView = root.findViewById(R.id.tvFridaReleaseInfo)
    private val btnRefreshFrida: ImageButton = root.findViewById(R.id.btnRefreshFrida)
    private val containerGadgetAbis: LinearLayout = root.findViewById(R.id.containerGadgetAbis)
    private val btnDownloadGadgets: Button = root.findViewById(R.id.btnDownloadGadgets)
    private val progressGadgetDownload: ProgressBar = root.findViewById(R.id.progressGadgetDownload)
    private val tvGadgetStatus: TextView = root.findViewById(R.id.tvGadgetStatus)

    private val etConnectHost: EditText = root.findViewById(R.id.etConnectHost)
    private val etConnectPort: EditText = root.findViewById(R.id.etConnectPort)
    private val etConnectScriptPath: EditText = root.findViewById(R.id.etConnectScriptPath)
    private val btnTestTcp: Button = root.findViewById(R.id.btnTestTcp)
    private val btnCopyFridaCmd: Button = root.findViewById(R.id.btnCopyFridaCmd)
    private val tvConnectResult: TextView = root.findViewById(R.id.tvConnectResult)

    private var currentVersion: String = "16.6.6"
    private val abiCheckboxes = linkedMapOf<String, CheckBox>()

    fun bind() {
        renderAbiRows()
        refreshRelease()

        btnRefreshFrida.setOnClickListener { refreshRelease() }
        btnDownloadGadgets.setOnClickListener { downloadSelected() }

        val watcher = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                updateCliPreview()
            }
            override fun afterTextChanged(s: Editable?) {}
        }
        etConnectHost.addTextChangedListener(watcher)
        etConnectPort.addTextChangedListener(watcher)
        etConnectScriptPath.addTextChangedListener(watcher)

        btnTestTcp.setOnClickListener { testTcp() }
        btnCopyFridaCmd.setOnClickListener { copyCliCommand() }
        updateCliPreview()
    }

    fun renderAbiRows() {
        val deviceAbi = StorageHelper.detectDeviceAbi()
        val prevChecked = abiCheckboxes.mapValues { it.value.isChecked }
        abiCheckboxes.clear()
        containerGadgetAbis.removeAllViews()

        for (abi in StorageHelper.SUPPORTED_ABIS) {
            val row = LayoutInflater.from(activity).inflate(R.layout.item_gadget_abi, containerGadgetAbis, false)
            val cb = row.findViewById<CheckBox>(R.id.cbAbiSelect)
            val tvName = row.findViewById<TextView>(R.id.tvAbiName)
            val tvBadge = row.findViewById<TextView>(R.id.tvAbiDeviceBadge)
            val tvStatus = row.findViewById<TextView>(R.id.tvAbiStatus)
            val btnDel = row.findViewById<ImageButton>(R.id.btnDeleteAbi)

            tvName.text = abi
            tvBadge.visibility = if (abi == deviceAbi) View.VISIBLE else View.GONE

            val cached = StorageHelper.gadgetFile(activity, abi)
            val isCached = cached.exists() && cached.length() > 0L
            if (isCached) {
                tvStatus.text = "Cached (${StorageHelper.formatSize(cached.length())})"
                tvStatus.setTextColor(activity.getColor(R.color.accent_green))
                btnDel.visibility = View.VISIBLE
            } else {
                tvStatus.text = "Not downloaded"
                tvStatus.setTextColor(activity.getColor(R.color.text_secondary))
                btnDel.visibility = View.GONE
            }

            cb.isChecked = prevChecked[abi] ?: (abi == deviceAbi && !isCached)
            btnDel.setOnClickListener {
                cached.delete()
                renderAbiRows()
            }

            abiCheckboxes[abi] = cb
            containerGadgetAbis.addView(row)
        }
    }

    private fun refreshRelease() {
        tvFridaReleaseInfo.text = "Checking latest Frida release..."
        scope.launch {
            val info = GadgetDownloader.fetchLatestVersion()
            currentVersion = info.version
            tvFridaReleaseInfo.text = if (info.fromFallback) {
                "Frida version: ${info.version} (offline fallback)"
            } else {
                "Latest Frida release: ${info.version}"
            }
        }
    }

    private fun downloadSelected() {
        val selected = abiCheckboxes.filterValues { it.isChecked }.keys.toList()
        if (selected.isEmpty()) {
            Toast.makeText(activity, "Select at least one ABI to download.", Toast.LENGTH_SHORT).show()
            return
        }
        btnDownloadGadgets.isEnabled = false
        btnDownloadGadgets.alpha = 0.5f

        val perf = PerfConfig.profile(activity)
        val sem = Semaphore(perf.ioWorkers)
        scope.launch {
            val results = selected.map { abi ->
                async {
                    sem.withPermit {
                        abi to runCatching {
                            GadgetDownloader.downloadAndUnpack(activity, currentVersion, abi) { pct, msg ->
                                activity.runOnUiThread {
                                    progressGadgetDownload.progress = pct
                                    tvGadgetStatus.text = msg
                                }
                            }
                        }
                    }
                }
            }.awaitAll()

            val failed = results.filter { it.second.isFailure }
            btnDownloadGadgets.isEnabled = true
            btnDownloadGadgets.alpha = 1f
            renderAbiRows()
            if (failed.isEmpty()) {
                tvGadgetStatus.text = "Ready! Downloaded ${selected.joinToString()} (v$currentVersion)."
            } else {
                val firstErr = failed.first()
                tvGadgetStatus.text = "Failed (${firstErr.first}): ${firstErr.second.exceptionOrNull()?.message}"
            }
        }
    }

    private fun buildCliCommand(): String {
        val host = etConnectHost.text.toString().trim().ifBlank { "127.0.0.1" }
        val port = etConnectPort.text.toString().trim().toIntOrNull() ?: 27042
        val script = etConnectScriptPath.text.toString().trim()
        return if (script.isNotEmpty()) {
            "frida -H $host:$port gadget -l \"$script\""
        } else {
            "frida -H $host:$port gadget"
        }
    }

    private fun updateCliPreview() {
        tvConnectResult.text = buildCliCommand()
    }

    private fun testTcp() {
        val host = etConnectHost.text.toString().trim().ifBlank { "127.0.0.1" }
        val port = etConnectPort.text.toString().trim().toIntOrNull() ?: 27042
        tvConnectResult.text = "Pinging $host:$port..."
        scope.launch {
            val res = GadgetDownloader.testTcpConnection(host, port)
            res.onSuccess { ms ->
                tvConnectResult.text =
                    "REACHABLE in ${ms}ms!\nRun from Termux/PC:\n${buildCliCommand()}"
            }.onFailure { err ->
                tvConnectResult.text =
                    "Not reachable on $host:$port (${err.message}).\nMake sure the modded app is open in Listen mode."
            }
        }
    }

    private fun copyCliCommand() {
        val cmd = buildCliCommand()
        val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("Frida Command", cmd))
        Toast.makeText(activity, "Copied command!", Toast.LENGTH_SHORT).show()
    }
}
