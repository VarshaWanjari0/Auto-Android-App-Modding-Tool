package com.uamt.v2.ui

import android.app.AlertDialog
import android.content.Context
import android.graphics.Color
import android.os.Environment
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.ListView
import android.widget.TextView
import com.uamt.v2.R
import com.uamt.v2.core.storage.StorageHelper
import java.io.File

/**
 * Built-in /sdcard file browser (GUI counterpart to V1's TUI file_selector).
 * Works directly when Storage / All-Files access is granted.
 */
object FileBrowserDialog {

    fun show(
        context: Context,
        title: String,
        extensions: Set<String> = emptySet(),
        startDir: File = Environment.getExternalStorageDirectory(),
        onRequestPermission: () -> Unit,
        onPicked: (File) -> Unit
    ) {
        if (!StorageHelper.hasAllFilesAccess(context)) {
            AlertDialog.Builder(context)
                .setTitle("All Files Access Needed")
                .setMessage(
                    "To browse /sdcard folders directly like V1's file picker, grant All Files Access — " +
                        "or use the main Select button (works with zero permissions!)."
                )
                .setPositiveButton("Grant Access") { _, _ -> onRequestPermission() }
                .setNegativeButton("Cancel", null)
                .show()
            return
        }

        val view = LayoutInflater.from(context).inflate(R.layout.dialog_file_browser, null)
        val tvTitle = view.findViewById<TextView>(R.id.tvBrowserTitle)
        val tvPath = view.findViewById<TextView>(R.id.tvBrowserPath)
        val btnUp = view.findViewById<ImageButton>(R.id.btnBrowserUp)
        val lvFiles = view.findViewById<ListView>(R.id.lvBrowserFiles)
        val btnCancel = view.findViewById<Button>(R.id.btnBrowserCancel)

        tvTitle.text = title
        val dialog = AlertDialog.Builder(context).setView(view).create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)

        var currentDir = if (startDir.exists() && startDir.isDirectory) startDir else File("/sdcard")
        var entries = emptyList<File>()

        val adapter = object : BaseAdapter() {
            override fun getCount(): Int = entries.size
            override fun getItem(pos: Int): File = entries[pos]
            override fun getItemId(pos: Int): Long = pos.toLong()
            override fun getView(pos: Int, convertView: View?, parent: ViewGroup): View {
                val row = convertView ?: LayoutInflater.from(context).inflate(R.layout.item_file_row, parent, false)
                val item = entries[pos]
                val iv = row.findViewById<ImageView>(R.id.ivFileIcon)
                val tvName = row.findViewById<TextView>(R.id.tvFileName)
                val tvMeta = row.findViewById<TextView>(R.id.tvFileMeta)

                tvName.text = item.name
                if (item.isDirectory) {
                    iv.setImageResource(R.drawable.ic_folder)
                    iv.setColorFilter(Color.parseColor("#F59E0B"))
                    tvName.setTextColor(Color.parseColor("#F1F5F9"))
                    tvMeta.text = "Folder"
                } else {
                    iv.setImageResource(R.drawable.ic_file)
                    val lower = item.name.lowercase()
                    val color = when {
                        lower.endsWith(".apk") -> "#3B82F6"
                        lower.endsWith(".so") -> "#22C55E"
                        lower.endsWith(".js") -> "#F59E0B"
                        else -> "#94A3B8"
                    }
                    iv.setColorFilter(Color.parseColor(color))
                    tvName.setTextColor(Color.parseColor(color))
                    tvMeta.text = StorageHelper.formatSize(item.length())
                }
                return row
            }
        }
        lvFiles.adapter = adapter

        fun refreshDir(dir: File) {
            currentDir = dir
            tvPath.text = dir.absolutePath
            val list = dir.listFiles()?.toList().orEmpty()
            val dirs = list.filter { it.isDirectory && !it.name.startsWith(".") }
                .sortedBy { it.name.lowercase() }
            val files = list.filter { f ->
                f.isFile && (extensions.isEmpty() || extensions.any { f.name.lowercase().endsWith(it) })
            }.sortedBy { it.name.lowercase() }
            entries = dirs + files
            adapter.notifyDataSetChanged()
        }

        val initial = File("/sdcard/Download").takeIf { it.exists() && it.isDirectory } ?: currentDir
        refreshDir(initial)

        btnUp.setOnClickListener {
            val parent = currentDir.parentFile
            if (parent != null && parent.canRead()) refreshDir(parent)
        }

        lvFiles.setOnItemClickListener { _, _, pos, _ ->
            val picked = entries[pos]
            if (picked.isDirectory) {
                refreshDir(picked)
            } else {
                dialog.dismiss()
                onPicked(picked)
            }
        }

        btnCancel.setOnClickListener { dialog.dismiss() }
        dialog.show()
    }
}
