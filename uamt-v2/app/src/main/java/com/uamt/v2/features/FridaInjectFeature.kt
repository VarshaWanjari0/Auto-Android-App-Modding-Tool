package com.uamt.v2.features

import com.uamt.v2.core.model.FridaMode
import com.uamt.v2.core.model.UamtException
import com.uamt.v2.core.pipeline.ModFeature
import com.uamt.v2.core.pipeline.ModSession
import com.uamt.v2.core.storage.StorageHelper
import org.json.JSONObject
import java.io.File

class FridaInjectFeature : ModFeature {
    override val id: String = "frida_inject"
    override val title: String = "Frida Gadget Injection"
    override val description: String = "Injects libfrida.so + config (Listen / Script / Custom JSON) across selected ABIs"
    override val isCorePayload: Boolean = true

    override fun apply(session: ModSession) {
        val opts = session.options
        val cfgJson = buildConfigJson(session)
        val cfgFile = File(session.workDir, "libfrida.config.so").apply { writeText(cfgJson) }

        val perArchGadgets = linkedMapOf<String, File>()
        val extraPerArch = linkedMapOf<String, MutableList<Pair<String, File>>>()

        for (arch in opts.archs) {
            val gadget = StorageHelper.gadgetFile(session.context, arch)
            if (!gadget.exists() || gadget.length() == 0L) {
                throw UamtException(
                    "Frida Gadget for $arch is not downloaded yet.\n" +
                        "Open the Gadgets tab and download $arch first."
                )
            }
            perArchGadgets[arch] = gadget
            val extras = mutableListOf("libfrida.config.so" to cfgFile)
            if (opts.fridaMode == FridaMode.SCRIPT) {
                val scr = opts.scriptFile
                    ?: throw UamtException("Select a .js script file for Script mode.")
                if (!scr.exists() || scr.length() == 0L) {
                    throw UamtException("Selected .js script file is missing or empty.")
                }
                extras += "libfscr.so" to scr
            }
            extraPerArch[arch] = extras
        }

        if (opts.fridaMode == FridaMode.LISTEN && !session.apkInfo.hasInternetPermission) {
            if (opts.autoAddInternet) {
                val added = session.manifest.addPermission("android.permission.INTERNET")
                if (added) {
                    session.log("Manifest: auto-added android.permission.INTERNET for Listen mode.")
                }
            } else {
                session.log("Warning: Target APK lacks INTERNET permission; Listen mode may fail to bind socket.")
            }
        }

        LibInjectionSupport.injectLibraryAcrossArchs(
            session = session,
            payloadName = "libfrida.so",
            perArchFiles = perArchGadgets,
            extraPerArchFiles = extraPerArch
        )
    }

    private fun buildConfigJson(session: ModSession): String {
        val opts = session.options
        return when (opts.fridaMode) {
            FridaMode.LISTEN -> {
                val host = opts.listenHost.trim().ifBlank { "127.0.0.1" }
                val port = opts.listenPort
                if (port !in 1..65535) throw UamtException("Listen port must be between 1 and 65535.")
                JSONObject().put(
                    "interaction",
                    JSONObject()
                        .put("type", "listen")
                        .put("address", host)
                        .put("port", port)
                        .put("on_port_conflict", "fail")
                        .put("on_load", opts.fridaOnLoad.jsonValue)
                ).toString(4)
            }
            FridaMode.SCRIPT -> {
                JSONObject().put(
                    "interaction",
                    JSONObject()
                        .put("type", "script")
                        .put("path", "libfscr.so")
                        .put("on_load", opts.fridaOnLoad.jsonValue)
                ).toString(4)
            }
            FridaMode.CUSTOM_JSON -> {
                val raw = opts.customConfigJson.trim()
                if (raw.isEmpty()) throw UamtException("Paste a valid Frida config JSON first.")
                try {
                    JSONObject(raw).toString(4)
                } catch (e: Exception) {
                    throw UamtException("Invalid Custom Frida JSON: ${e.message}")
                }
            }
        }
    }
}
