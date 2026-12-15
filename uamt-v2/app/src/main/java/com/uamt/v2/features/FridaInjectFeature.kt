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

        val customInteraction = if (opts.fridaMode == FridaMode.CUSTOM_JSON) {
            runCatching { JSONObject(cfgJson).optJSONObject("interaction") }.getOrNull()
        } else {
            null
        }
        val needsScriptFile = (opts.fridaMode == FridaMode.SCRIPT) ||
            (customInteraction?.optString("type") == "script" &&
                customInteraction.optString("path") == "libfscr.so" &&
                opts.scriptFile?.exists() == true &&
                (opts.scriptFile?.length() ?: 0L) > 0L)

        var bridgeAttached = false
        val bundledScript: File? = if (needsScriptFile) {
            val scr = opts.scriptFile
                ?: throw UamtException("Select a .js script file for Script mode.")
            if (!scr.exists() || scr.length() == 0L) {
                throw UamtException("Selected .js script file is missing or empty.")
            }
            val cleanText = scr.readText(Charsets.UTF_8).removePrefix("\uFEFF")
            val finalScript = maybeWrapWithJavaBridge(session, cleanText).also {
                bridgeAttached = it.length > cleanText.length
            }
            File(session.workDir, "libfscr.so").apply { writeText(finalScript, Charsets.UTF_8) }
        } else {
            null
        }

        when (opts.fridaMode) {
            FridaMode.LISTEN -> session.log(
                "Frida: mode=listen (${opts.listenHost.trim().ifBlank { "127.0.0.1" }}:${opts.listenPort}, on_load=${opts.fridaOnLoad.jsonValue})"
            )
            FridaMode.SCRIPT -> session.log(
                "Frida: mode=script (libfscr.so, ${bundledScript?.length() ?: 0} bytes, " +
                    "on_load=${opts.fridaOnLoad.jsonValue}" +
                    (if (bridgeAttached) ", +frida-java-bridge" else "") + ")"
            )
            FridaMode.CUSTOM_JSON -> session.log(
                "Frida: mode=custom JSON (${cfgFile.length()} bytes" +
                    (if (bundledScript != null) ", +libfscr.so" else "") + ")"
            )
        }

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
            if (bundledScript != null) {
                extras += "libfscr.so" to bundledScript
            }
            extraPerArch[arch] = extras
        }

        if (!session.apkInfo.hasInternetPermission) {
            if (opts.autoAddInternet) {
                if (session.manifest.addPermission("android.permission.INTERNET")) {
                    session.log("Manifest: auto-added android.permission.INTERNET.")
                }
            } else if (opts.fridaMode == FridaMode.LISTEN || customInteraction?.optString("type") == "listen") {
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

    /**
     * Frida 17 unbundled Java/ObjC/Swift runtime bridges out of frida-gadget.
     * For plain `Java.perform(...)` scripts, inject the official frida-java-bridge
     * guarded by `typeof globalThis.Java === "undefined"` so both Frida 16 and 17 work.
     */
    private fun maybeWrapWithJavaBridge(session: ModSession, scriptText: String): String {
        val usesJava = Regex("""\bJava\s*\.""").containsMatchIn(scriptText)
        val alreadyBundled = scriptText.contains("frida-java-bridge") ||
            scriptText.contains("var bridge=function()") ||
            scriptText.contains("Object.defineProperty(globalThis,'Java'") ||
            scriptText.contains("Object.defineProperty(globalThis, 'Java'")
        if (!usesJava || alreadyBundled) return scriptText

        val bridgeSrc = runCatching {
            session.context.assets.open("frida_java_bridge.js").bufferedReader(Charsets.UTF_8).use {
                it.readText()
            }
        }.getOrNull() ?: return scriptText

        return buildString(bridgeSrc.length + scriptText.length + 256) {
            append("if (typeof globalThis.Java === \"undefined\") {\n")
            append("  (function () {\n")
            append(bridgeSrc)
            append("\n    Object.defineProperty(globalThis, 'Java', { value: bridge, configurable: true, enumerable: true });\n")
            append("  })();\n")
            append("}\n\n")
            append(scriptText)
        }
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
