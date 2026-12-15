package com.uamt.v2.features

import com.uamt.v2.core.elf.ElfPatcher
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

        val detectedAbi = ElfPatcher.detectAbi(soFile)
            ?: throw UamtException("Selected file is not a valid Android ELF shared library (.so).")

        val targetArchs = opts.archs.filter { it == detectedAbi }
        if (targetArchs.isEmpty()) {
            throw UamtException(
                "Selected .so is compiled for $detectedAbi, which is not checked in Target Architectures (${opts.archs.joinToString()})."
            )
        }
        val skipped = opts.archs.filter { it != detectedAbi }
        if (skipped.isNotEmpty()) {
            session.log("Custom .so: ELF is $detectedAbi — skipping mismatched arch(s): ${skipped.joinToString()}")
        }

        val rawName = opts.customLibName.trim().ifBlank { "custom" }
        val payloadName = when {
            rawName.startsWith("lib") && rawName.endsWith(".so") -> rawName
            rawName.endsWith(".so") -> "lib$rawName"
            rawName.startsWith("lib") -> "$rawName.so"
            else -> "lib$rawName.so"
        }

        session.log("Custom .so: packing $payloadName ($detectedAbi, ${soFile.length()} bytes)")
        val perArch = linkedMapOf(detectedAbi to soFile)

        LibInjectionSupport.injectLibraryAcrossArchs(
            session = session,
            payloadName = payloadName,
            perArchFiles = perArch
        )
    }
}
