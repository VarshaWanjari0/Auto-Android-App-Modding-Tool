package com.uamt.v2.features

import com.uamt.v2.core.dex.DexPatcher
import com.uamt.v2.core.elf.ElfPatcher
import com.uamt.v2.core.model.Strategy
import com.uamt.v2.core.model.UamtException
import com.uamt.v2.core.perf.PerfConfig
import com.uamt.v2.core.pipeline.ModSession
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipFile

/**
 * Shared Native (ELF DT_NEEDED) + DEX (loadLibrary) injection strategy with
 * bidirectional fallback and device-adaptive multi-core execution.
 */
object LibInjectionSupport {

    private sealed class NativeArchOutcome {
        data class Skipped(val arch: String) : NativeArchOutcome()
        data class Patched(val arch: String, val entryName: String, val file: File) : NativeArchOutcome()
        data class Failed(val arch: String, val entryName: String, val reason: String) : NativeArchOutcome()
    }

    fun injectLibraryAcrossArchs(
        session: ModSession,
        payloadName: String,
        perArchFiles: Map<String, File>,
        extraPerArchFiles: Map<String, List<Pair<String, File>>> = emptyMap()
    ) {
        val libNameNoExt = payloadName.removePrefix("lib").removeSuffix(".so")

        for ((arch, file) in perArchFiles) {
            session.additions["lib/$arch/$payloadName"] = file
            extraPerArchFiles[arch].orEmpty().forEach { (extraName, extraFile) ->
                session.additions["lib/$arch/$extraName"] = extraFile
            }
        }

        val info = session.apkInfo
        val strategy = session.options.strategy

        fun tryNative(): Boolean {
            val major = info.majorLib
            if (major == null) {
                session.log("Native: no major library detected — native method unavailable.")
                return false
            }
            session.targetLibUsed = major
            session.progress(0.15f, "Patching $major across ${session.options.archs.size} ABI(s)...")

            // Extract and ELF-patch all selected ABIs in parallel using adaptive worker count
            val outcomes = PerfConfig.mapParallel(session.options.archs, session.perf.heavyWorkers) { arch ->
                val entryName = "lib/$arch/$major"
                val tmpSo = File(session.workDir, "${arch}_$major")
                val extracted = if (entryName in session.replacements || entryName in session.additions) {
                    session.extractEntry(entryName, tmpSo)
                } else {
                    ZipFile(info.apkFile).use { zip ->
                        val e = zip.getEntry(entryName) ?: return@use false
                        zip.getInputStream(e).use { input ->
                            FileOutputStream(tmpSo).use { out -> input.copyTo(out, 256 * 1024) }
                        }
                        true
                    }
                }
                if (!extracted) {
                    NativeArchOutcome.Skipped(arch)
                } else {
                    try {
                        if (ElfPatcher.addNeeded(tmpSo, payloadName)) {
                            NativeArchOutcome.Patched(arch, entryName, tmpSo)
                        } else {
                            tmpSo.delete()
                            NativeArchOutcome.Failed(arch, entryName, "cannot map new PT_LOAD/DT_NEEDED")
                        }
                    } catch (e: Exception) {
                        tmpSo.delete()
                        NativeArchOutcome.Failed(arch, entryName, e.message ?: "ELF error")
                    }
                }
            }

            val patchedSoMap = linkedMapOf<String, File>()
            var anyPatched = false
            var anyFailed = false
            for (o in outcomes) {
                when (o) {
                    is NativeArchOutcome.Skipped ->
                        session.log("Native: $major not found in ${o.arch} — skipping that arch.")
                    is NativeArchOutcome.Patched -> {
                        patchedSoMap[o.entryName] = o.file
                        anyPatched = true
                        session.log("Native: patched ${o.entryName} (+DT_NEEDED $payloadName)")
                    }
                    is NativeArchOutcome.Failed -> {
                        anyFailed = true
                        session.log("Native: ${o.entryName} failed (${o.reason}).")
                    }
                }
            }

            return if (anyPatched && !anyFailed) {
                session.replacements.putAll(patchedSoMap)
                true
            } else {
                false
            }
        }

        fun tryDex(): Boolean {
            val activity = info.launchableActivity
            if (activity == null) {
                session.log("DEX: no launchable Activity in manifest — DEX method unavailable.")
                return false
            }
            session.log("DEX: target Activity = $activity (scanning ${info.dexFiles.size} DEX file(s) in parallel...)")
            session.progress(0.18f, "Scanning ${info.dexFiles.size} DEX file(s)...")

            // Parallel stream-scan directly inside APK ZIP with ZERO disk writes for non-matching DEXs
            val candidateDexes = PerfConfig.mapParallel(info.dexFiles, session.perf.ioWorkers) { dexName ->
                val hit = if (dexName in session.replacements || dexName in session.additions) {
                    val tmp = File(session.workDir, "scan_$dexName")
                    try {
                        session.extractEntry(dexName, tmp) && DexPatcher.mayContainClass(tmp, activity)
                    } finally {
                        tmp.delete()
                    }
                } else {
                    ZipFile(info.apkFile).use { zip ->
                        val e = zip.getEntry(dexName) ?: return@use false
                        zip.getInputStream(e).use { stream ->
                            DexPatcher.mayContainClassStream(stream, activity)
                        }
                    }
                }
                if (hit) dexName else null
            }.filterNotNull()

            for (dexName in candidateDexes) {
                session.log("DEX: found class in $dexName — patching...")
                session.progress(0.32f, "Patching $dexName...")
                val curDex = session.currentDexFile(dexName) ?: continue
                val patchedDex = File(session.workDir, "patched_$dexName")
                val res = try {
                    DexPatcher.patchLoadLibrary(curDex, patchedDex, activity, libNameNoExt)
                } catch (e: Exception) {
                    session.log("DEX: $dexName error (${e.message})")
                    continue
                }
                if (res.activityFound) {
                    session.log("DEX: $dexName -> ${res.detail}")
                }
                if (res.patched) {
                    session.replaceDexFile(dexName, patchedDex)
                    return true
                }
            }
            return false
        }

        val wantNativeFirst = when (strategy) {
            Strategy.NATIVE -> true
            Strategy.DEX -> false
            Strategy.AUTO -> info.majorLib != null
        }

        val firstLabel = if (wantNativeFirst) "Native (ELF)" else "DEX (loadLibrary)"
        val secondLabel = if (wantNativeFirst) "DEX (loadLibrary)" else "Native (ELF)"

        val firstOk = if (wantNativeFirst) tryNative() else tryDex()
        if (firstOk) {
            session.methodUsed = firstLabel
            session.log("Injection method used: $firstLabel")
            return
        }

        session.log("Retrying with $secondLabel...")
        val secondOk = if (wantNativeFirst) tryDex() else tryNative()
        if (secondOk) {
            session.methodUsed = secondLabel
            session.log("Injection method used: $secondLabel")
            return
        }

        throw UamtException(
            "Injection failed with both Native (ELF) and DEX methods.\n" +
                "• Native needs a major .so (e.g. libil2cpp.so) patchable via ELF.\n" +
                "• DEX needs a launchable Activity in classes*.dex."
        )
    }
}
