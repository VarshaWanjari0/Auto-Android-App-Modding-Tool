package com.uamt.v2.features

import com.uamt.v2.core.model.UamtException
import com.uamt.v2.core.pipeline.ModFeature
import com.uamt.v2.core.pipeline.ModSession
import java.io.File

class CustomSoFeature : ModFeature {
    override val id: String = "custom_so"
    override val title: String = "Custom .so Library Injection"
    override val description: String = "Injects your own native .so library into selected ABIs via ELF or DEX"
    override val isCorePayload: Boolean = true

    override fun apply(session: ModSession) {
        val opts = session.options
        val soFile = opts.customSoFile
            ?: throw UamtException("Select a custom .so file first.")
        if (!soFile.exists() || soFile.length() == 0L) {
            throw UamtException("Selected .so file is missing or empty.")
        }

        val rawName = opts.customLibName.trim().ifBlank { "custom" }
        val payloadName = when {
            rawName.startsWith("lib") && rawName.endsWith(".so") -> rawName
            rawName.endsWith(".so") -> "lib$rawName"
            rawName.startsWith("lib") -> "$rawName.so"
            else -> "lib$rawName.so"
        }

        val perArch = linkedMapOf<String, File>()
        for (arch in opts.archs) {
            perArch[arch] = soFile
        }

        LibInjectionSupport.injectLibraryAcrossArchs(
            session = session,
            payloadName = payloadName,
            perArchFiles = perArch
        )
    }
}
