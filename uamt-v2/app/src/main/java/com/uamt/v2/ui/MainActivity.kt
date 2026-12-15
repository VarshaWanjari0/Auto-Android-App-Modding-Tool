package com.uamt.v2.ui

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import com.uamt.v2.R
import com.uamt.v2.core.storage.StorageHelper

class MainActivity : ComponentActivity() {

    private var pendingDocCallback: ((Uri) -> Unit)? = null

    private val openDocLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) pendingDocCallback?.invoke(uri)
        pendingDocCallback = null
    }

    private val legacyStorageLauncher = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        toolsController.refreshStorageStats()
    }

    private lateinit var tabInjectRoot: View
    private lateinit var tabGadgetsRoot: View
    private lateinit var tabToolsRoot: View

    private lateinit var navInject: LinearLayout
    private lateinit var navGadgets: LinearLayout
    private lateinit var navTools: LinearLayout
    private lateinit var navInjectIcon: ImageView
    private lateinit var navGadgetsIcon: ImageView
    private lateinit var navToolsIcon: ImageView
    private lateinit var navInjectLabel: TextView
    private lateinit var navGadgetsLabel: TextView
    private lateinit var navToolsLabel: TextView

    private lateinit var injectController: InjectTabController
    private lateinit var gadgetsController: GadgetsTabController
    private lateinit var toolsController: ToolsTabController

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        findViewById<TextView>(R.id.tvHeaderAbi).text = StorageHelper.detectDeviceAbi()

        tabInjectRoot = findViewById(R.id.tabInjectRoot)
        tabGadgetsRoot = findViewById(R.id.tabGadgetsRoot)
        tabToolsRoot = findViewById(R.id.tabToolsRoot)

        navInject = findViewById(R.id.navInject)
        navGadgets = findViewById(R.id.navGadgets)
        navTools = findViewById(R.id.navTools)
        navInjectIcon = findViewById(R.id.navInjectIcon)
        navGadgetsIcon = findViewById(R.id.navGadgetsIcon)
        navToolsIcon = findViewById(R.id.navToolsIcon)
        navInjectLabel = findViewById(R.id.navInjectLabel)
        navGadgetsLabel = findViewById(R.id.navGadgetsLabel)
        navToolsLabel = findViewById(R.id.navToolsLabel)

        injectController = InjectTabController(this, tabInjectRoot, lifecycleScope).apply { bind() }
        gadgetsController = GadgetsTabController(this, tabGadgetsRoot, lifecycleScope).apply { bind() }
        toolsController = ToolsTabController(this, tabToolsRoot, lifecycleScope).apply { bind() }

        navInject.setOnClickListener { selectTab(0) }
        navGadgets.setOnClickListener { selectTab(1) }
        navTools.setOnClickListener { selectTab(2) }
        selectTab(0)
    }

    override fun onResume() {
        super.onResume()
        if (::injectController.isInitialized) injectController.refreshDownloadedArchSelection()
        if (::toolsController.isInitialized) toolsController.refreshStorageStats()
    }

    fun pickDocument(onPicked: (Uri) -> Unit) {
        pendingDocCallback = onPicked
        openDocLauncher.launch(arrayOf("*/*"))
    }

    fun requestAllFilesPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                startActivity(
                    Intent(
                        Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:$packageName")
                    )
                )
            }.onFailure {
                startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
            }
        } else {
            legacyStorageLauncher.launch(
                arrayOf(
                    Manifest.permission.READ_EXTERNAL_STORAGE,
                    Manifest.permission.WRITE_EXTERNAL_STORAGE
                )
            )
        }
    }

    private fun selectTab(index: Int) {
        tabInjectRoot.visibility = if (index == 0) View.VISIBLE else View.GONE
        tabGadgetsRoot.visibility = if (index == 1) View.VISIBLE else View.GONE
        tabToolsRoot.visibility = if (index == 2) View.VISIBLE else View.GONE

        styleNav(navInject, navInjectIcon, navInjectLabel, index == 0)
        styleNav(navGadgets, navGadgetsIcon, navGadgetsLabel, index == 1)
        styleNav(navTools, navToolsIcon, navToolsLabel, index == 2)

        if (index == 0) injectController.refreshDownloadedArchSelection()
        if (index == 1) gadgetsController.renderAbiRows()
        if (index == 2) toolsController.refreshStorageStats()
    }

    private fun styleNav(container: LinearLayout, icon: ImageView, label: TextView, active: Boolean) {
        container.isSelected = active
        val color = getColor(if (active) R.color.accent_blue else R.color.text_secondary)
        icon.setColorFilter(color)
        label.setTextColor(color)
    }
}
