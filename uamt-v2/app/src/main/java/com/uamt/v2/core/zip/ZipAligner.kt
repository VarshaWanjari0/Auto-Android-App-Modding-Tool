package com.uamt.v2.core.zip

import com.uamt.v2.core.perf.PerfConfig
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Fast APK rebuilder + zipaligner.
 *
 * Copies unmodified DEFLATED/STORED entries directly by raw compressed bytes
 * (no decompression + re-compression -> massive speedup on large game APKs!)
 * while stripping old META-INF signature files and aligning STORED entries
 * (16KB page alignment for .so files, 4-byte alignment for resources.arsc and others).
 *
 * Automatically falls back to standard ZipOutputStream if an archive uses ZIP64.
 */
object ZipAligner {

    private const val ALIGN_DEFAULT = 4
    private const val ALIGN_SO = 16384 // 16KB page alignment (Android 15+ ready)
    private const val BUF_SIZE = 512 * 1024

    private data class CdEntry(
        val name: String,
        val nameBytes: ByteArray,
        val flags: Int,
        val method: Int,
        val dosTime: Int,
        val dosDate: Int,
        val crc: Long,
        val compressedSize: Long,
        val size: Long,
        val externalAttr: Long,
        val localHeaderOffset: Long
    )

    private data class WrittenCdEntry(
        val nameBytes: ByteArray,
        val flags: Int,
        val method: Int,
        val dosTime: Int,
        val dosDate: Int,
        val crc: Long,
        val compressedSize: Long,
        val size: Long,
        val externalAttr: Long,
        val localHeaderOffset: Long
    )

    private data class PreparedFile(
        val store: Boolean,
        val crc: Long,
        val rawSize: Long,
        val compSize: Long,
        val sourceFile: File,
        val isTempCompressed: Boolean
    )

    fun rebuild(
        sourceApk: File,
        output: File,
        replacements: Map<String, File>,
        additions: Map<String, File>,
        byteReplacements: Map<String, ByteArray> = emptyMap(),
        removals: Set<String> = emptySet(),
        workers: Int = 2,
        storeNativeLibs: Boolean? = null,
        storeResourcesArsc: Boolean = true,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> }
    ) {
        output.parentFile?.mkdirs()
        val parsed = readCentralDirectory(sourceApk)
        if (parsed != null) {
            val resolvedStoreSo = storeNativeLibs ?: run {
                val sos = parsed.filter { it.name.endsWith(".so") }
                sos.isNotEmpty() && sos.all { it.method == ZipEntry.STORED }
            }
            rebuildFastRawCopy(
                sourceApk, output, parsed, replacements, additions,
                byteReplacements, removals, workers, resolvedStoreSo, storeResourcesArsc, onProgress
            )
        } else {
            val resolvedStoreSo = storeNativeLibs ?: false
            rebuildStandardFallback(
                sourceApk, output, replacements, additions, byteReplacements, removals,
                resolvedStoreSo, storeResourcesArsc, onProgress
            )
        }
    }

    private fun isOldSignatureEntry(name: String): Boolean {
        if (!name.startsWith("META-INF/")) return false
        val upper = name.uppercase()
        return upper == "META-INF/MANIFEST.MF" ||
            upper.endsWith(".SF") ||
            upper.endsWith(".RSA") ||
            upper.endsWith(".DSA") ||
            upper.endsWith(".EC")
    }

    private fun mustBeStored(name: String, storeNativeLibs: Boolean, storeResourcesArsc: Boolean): Boolean =
        (storeNativeLibs && name.endsWith(".so")) || (storeResourcesArsc && name == "resources.arsc")

    private fun alignmentFor(name: String): Int =
        if (name.endsWith(".so")) ALIGN_SO else ALIGN_DEFAULT

    private fun rebuildFastRawCopy(
        sourceApk: File,
        output: File,
        cdEntries: List<CdEntry>,
        replacements: Map<String, File>,
        additions: Map<String, File>,
        byteReplacements: Map<String, ByteArray>,
        removals: Set<String>,
        workers: Int,
        storeNativeLibs: Boolean,
        storeResourcesArsc: Boolean,
        onProgress: (done: Int, total: Int) -> Unit
    ) {
        val fileOverrides = LinkedHashMap<String, File>(additions.size + replacements.size).apply {
            putAll(additions)
            putAll(replacements)
        }
        val keptEntries = cdEntries.filter { e ->
            !isOldSignatureEntry(e.name) && e.name !in removals
        }
        val existingMap = keptEntries.associateBy { it.name }
        val existingNames = existingMap.keys
        val newAdditions = fileOverrides.filterKeys { it !in existingNames && it !in removals }
        val newByteAdditions = byteReplacements.filterKeys { it !in existingNames && it !in removals }

        // Pre-compute CRC32 (for STORED) and pre-deflate (for DEFLATED) across worker cores in parallel
        val tmpParent = output.parentFile ?: output.absoluteFile.parentFile
        val prepTasks = fileOverrides.entries.filter { it.key !in removals }.map { (name, file) ->
            val existing = existingMap[name]
            val store = if (name.endsWith(".so")) {
                storeNativeLibs
            } else if (existing != null) {
                (existing.method == ZipEntry.STORED) || mustBeStored(name, storeNativeLibs, storeResourcesArsc)
            } else {
                mustBeStored(name, storeNativeLibs, storeResourcesArsc)
            }
            Triple(name, file, store)
        }
        val preparedMap = LinkedHashMap<String, PreparedFile>(prepTasks.size)
        try {
            val preppedList = PerfConfig.mapParallel(prepTasks, workers) { (name, file, store) ->
                val localBuf = ByteArray(256 * 1024)
                if (store) {
                    val (crc, len) = fileCrcAndSize(file, localBuf)
                    name to PreparedFile(true, crc, len, len, file, false)
                } else {
                    val tmpDef = File.createTempFile("uamt_def_", ".tmp", tmpParent)
                    val crc = CRC32()
                    var rawLen = 0L
                    val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
                    FileInputStream(file).use { fis ->
                        BufferedOutputStream(FileOutputStream(tmpDef), 256 * 1024).use { defOut ->
                            DeflaterOutputStream(defOut, deflater, 256 * 1024).use { dos ->
                                while (true) {
                                    val n = fis.read(localBuf)
                                    if (n <= 0) break
                                    crc.update(localBuf, 0, n)
                                    dos.write(localBuf, 0, n)
                                    rawLen += n
                                }
                            }
                        }
                    }
                    deflater.end()
                    name to PreparedFile(false, crc.value, rawLen, tmpDef.length(), tmpDef, true)
                }
            }
            for ((k, v) in preppedList) preparedMap[k] = v

            val total = keptEntries.size + newAdditions.size + newByteAdditions.size
            var done = 0
            val written = ArrayList<WrittenCdEntry>(total)
            val buf = ByteArray(BUF_SIZE)

            RandomAccessFile(sourceApk, "r").use { srcRaf ->
                BufferedOutputStream(FileOutputStream(output), BUF_SIZE).use { out ->
                    var pos = 0L

                    fun writeStoredData(
                        name: String,
                        dosTime: Int,
                        dosDate: Int,
                        externalAttr: Long,
                        size: Long,
                        crc: Long,
                        writer: () -> Unit
                    ) {
                        val nameBytes = name.toByteArray(Charsets.UTF_8)
                        val align = alignmentFor(name)
                        val base = pos + 30 + nameBytes.size
                        val rem = (base % align).toInt()
                        val padLen = if (rem == 0) 0 else align - rem
                        val flags = 0x0800 // UTF-8 filename

                        val lfh = buildLocalFileHeader(
                            flags = flags,
                            method = ZipEntry.STORED,
                            dosTime = dosTime,
                            dosDate = dosDate,
                            crc = crc,
                            compSize = size,
                            uncompSize = size,
                            nameBytes = nameBytes,
                            extraLen = padLen
                        )
                        out.write(lfh)
                        val localOff = pos
                        pos += lfh.size
                        writer()
                        pos += size
                        written += WrittenCdEntry(
                            nameBytes, flags, ZipEntry.STORED, dosTime, dosDate,
                            crc, size, size, externalAttr, localOff
                        )
                    }

                    fun writeDeflatedBytes(
                        name: String,
                        dosTime: Int,
                        dosDate: Int,
                        externalAttr: Long,
                        rawData: ByteArray
                    ) {
                        val nameBytes = name.toByteArray(Charsets.UTF_8)
                        val crc = crc32(rawData)
                        val compOut = ByteArrayOutputStream(rawData.size / 2 + 64)
                        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
                        DeflaterOutputStream(compOut, deflater).use { it.write(rawData) }
                        deflater.end()
                        val compBytes = compOut.toByteArray()
                        val flags = 0x0800
                        val lfh = buildLocalFileHeader(
                            flags, ZipEntry.DEFLATED, dosTime, dosDate, crc,
                            compBytes.size.toLong(), rawData.size.toLong(), nameBytes, 0
                        )
                        out.write(lfh)
                        val localOff = pos
                        pos += lfh.size
                        out.write(compBytes)
                        pos += compBytes.size
                        written += WrittenCdEntry(
                            nameBytes, flags, ZipEntry.DEFLATED, dosTime, dosDate,
                            crc, compBytes.size.toLong(), rawData.size.toLong(), externalAttr, localOff
                        )
                    }

                    fun writePreparedEntry(
                        name: String,
                        prep: PreparedFile,
                        dosTime: Int = 0,
                        dosDate: Int = 0x5421,
                        externalAttr: Long = 0L
                    ) {
                        if (prep.store) {
                            writeStoredData(name, dosTime, dosDate, externalAttr, prep.rawSize, prep.crc) {
                                FileInputStream(prep.sourceFile).use { fis ->
                                    while (true) {
                                        val n = fis.read(buf)
                                        if (n <= 0) break
                                        out.write(buf, 0, n)
                                    }
                                }
                            }
                        } else {
                            val nameBytes = name.toByteArray(Charsets.UTF_8)
                            val flags = 0x0800
                            val lfh = buildLocalFileHeader(
                                flags, ZipEntry.DEFLATED, dosTime, dosDate, prep.crc,
                                prep.compSize, prep.rawSize, nameBytes, 0
                            )
                            out.write(lfh)
                            val localOff = pos
                            pos += lfh.size
                            FileInputStream(prep.sourceFile).use { cis ->
                                while (true) {
                                    val n = cis.read(buf)
                                    if (n <= 0) break
                                    out.write(buf, 0, n)
                                }
                            }
                            pos += prep.compSize
                            written += WrittenCdEntry(
                                nameBytes, flags, ZipEntry.DEFLATED, dosTime, dosDate,
                                prep.crc, prep.compSize, prep.rawSize, externalAttr, localOff
                            )
                        }
                    }

                    // 1. Existing entries
                    for (entry in keptEntries) {
                        val prep = preparedMap[entry.name]
                        val repBytes = byteReplacements[entry.name]
                        when {
                            prep != null -> {
                                writePreparedEntry(entry.name, prep, entry.dosTime, entry.dosDate, entry.externalAttr)
                            }
                            repBytes != null -> {
                                if (entry.method == ZipEntry.STORED || mustBeStored(entry.name, storeNativeLibs, storeResourcesArsc)) {
                                    val crc = crc32(repBytes)
                                    writeStoredData(
                                        entry.name, entry.dosTime, entry.dosDate, entry.externalAttr,
                                        repBytes.size.toLong(), crc
                                    ) { out.write(repBytes) }
                                } else {
                                    writeDeflatedBytes(
                                        entry.name, entry.dosTime, entry.dosDate, entry.externalAttr, repBytes
                                    )
                                }
                            }
                            entry.method == ZipEntry.DEFLATED && mustBeStored(entry.name, storeNativeLibs, storeResourcesArsc) -> {
                                ZipFile(sourceApk).use { zf ->
                                    val bytes = zf.getInputStream(zf.getEntry(entry.name)).use { it.readBytes() }
                                    val crc = crc32(bytes)
                                    writeStoredData(
                                        entry.name, entry.dosTime, entry.dosDate, entry.externalAttr,
                                        bytes.size.toLong(), crc
                                    ) { out.write(bytes) }
                                }
                            }
                            else -> {
                                // FAST RAW COPY — zero decompression, zero re-compression!
                                val lfhHeader = ByteArray(30)
                                srcRaf.seek(entry.localHeaderOffset)
                                srcRaf.readFully(lfhHeader)
                                val origNameLen = ((lfhHeader[26].toInt() and 0xFF) or ((lfhHeader[27].toInt() and 0xFF) shl 8))
                                val origExtraLen = ((lfhHeader[28].toInt() and 0xFF) or ((lfhHeader[29].toInt() and 0xFF) shl 8))
                                val dataStart = entry.localHeaderOffset + 30L + origNameLen + origExtraLen

                                val keepStored = entry.method == ZipEntry.STORED
                                val padLen = if (keepStored && !entry.name.endsWith("/")) {
                                    val align = alignmentFor(entry.name)
                                    val base = pos + 30 + entry.nameBytes.size
                                    val rem = (base % align).toInt()
                                    if (rem == 0) 0 else align - rem
                                } else 0

                                val cleanFlags = entry.flags and 0x0008.inv()
                                val lfh = buildLocalFileHeader(
                                    flags = cleanFlags,
                                    method = entry.method,
                                    dosTime = entry.dosTime,
                                    dosDate = entry.dosDate,
                                    crc = entry.crc,
                                    compSize = entry.compressedSize,
                                    uncompSize = entry.size,
                                    nameBytes = entry.nameBytes,
                                    extraLen = padLen
                                )
                                out.write(lfh)
                                val localOff = pos
                                pos += lfh.size

                                srcRaf.seek(dataStart)
                                var remaining = entry.compressedSize
                                while (remaining > 0) {
                                    val chunk = minOf(remaining, buf.size.toLong()).toInt()
                                    srcRaf.readFully(buf, 0, chunk)
                                    out.write(buf, 0, chunk)
                                    remaining -= chunk
                                }
                                pos += entry.compressedSize
                                written += WrittenCdEntry(
                                    entry.nameBytes, cleanFlags, entry.method, entry.dosTime, entry.dosDate,
                                    entry.crc, entry.compressedSize, entry.size, entry.externalAttr, localOff
                                )
                            }
                        }
                        done++
                        if (done == total || done % 25 == 0) onProgress(done, total)
                    }

                    // 2. New file additions
                    for (name in newAdditions.keys) {
                        val prep = preparedMap[name] ?: continue
                        writePreparedEntry(name, prep)
                        done++
                        onProgress(done, total)
                    }

                    // 3. New byte additions
                    for ((name, bytes) in newByteAdditions) {
                        if (mustBeStored(name, storeNativeLibs, storeResourcesArsc)) {
                            writeStoredData(name, 0, 0x5421, 0L, bytes.size.toLong(), crc32(bytes)) {
                                out.write(bytes)
                            }
                        } else {
                            writeDeflatedBytes(name, 0, 0x5421, 0L, bytes)
                        }
                        done++
                        onProgress(done, total)
                    }

                    // 4. Central Directory & EOCD
                    val cdStart = pos
                    var cdSize = 0L
                    for (w in written) {
                        val cdh = buildCentralDirHeader(w)
                        out.write(cdh)
                        cdSize += cdh.size
                    }
                    val eocd = buildEocd(written.size, cdSize, cdStart)
                    out.write(eocd)
                }
            }
        } finally {
            preparedMap.values.forEach { if (it.isTempCompressed) it.sourceFile.delete() }
        }
    }

    private fun readCentralDirectory(file: File): List<CdEntry>? = runCatching {
        val len = file.length()
        if (len < 22 || len > 0xFFFFFFFFL) return@runCatching null
        RandomAccessFile(file, "r").use { raf ->
            val searchSize = minOf(len, 65557L).toInt()
            val tail = ByteArray(searchSize)
            raf.seek(len - searchSize)
            raf.readFully(tail)

            var eocdOff = -1
            for (i in searchSize - 22 downTo 0) {
                if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4B.toByte() &&
                    tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
                ) {
                    val commentLen = (tail[i + 20].toInt() and 0xFF) or ((tail[i + 21].toInt() and 0xFF) shl 8)
                    if (i + 22 + commentLen == searchSize) {
                        eocdOff = i
                        break
                    }
                }
            }
            if (eocdOff < 0) return@runCatching null

            val eBuf = ByteBuffer.wrap(tail, eocdOff, 22).order(ByteOrder.LITTLE_ENDIAN)
            val totalEntries = eBuf.getShort(10).toInt() and 0xFFFF
            val cdSize = eBuf.getInt(12).toLong() and 0xFFFFFFFFL
            val cdOffset = eBuf.getInt(16).toLong() and 0xFFFFFFFFL
            if (totalEntries == 0xFFFF || cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL) {
                return@runCatching null // ZIP64 -> fallback
            }

            val cdBytes = ByteArray(cdSize.toInt())
            raf.seek(cdOffset)
            raf.readFully(cdBytes)

            val buf = ByteBuffer.wrap(cdBytes).order(ByteOrder.LITTLE_ENDIAN)
            val entries = ArrayList<CdEntry>(totalEntries)
            var p = 0
            while (p + 46 <= cdBytes.size) {
                if (buf.getInt(p) != 0x02014B50) return@runCatching null
                val flags = buf.getShort(p + 8).toInt() and 0xFFFF
                val method = buf.getShort(p + 10).toInt() and 0xFFFF
                val dosTime = buf.getShort(p + 12).toInt() and 0xFFFF
                val dosDate = buf.getShort(p + 14).toInt() and 0xFFFF
                val crc = buf.getInt(p + 16).toLong() and 0xFFFFFFFFL
                val compSize = buf.getInt(p + 20).toLong() and 0xFFFFFFFFL
                val size = buf.getInt(p + 24).toLong() and 0xFFFFFFFFL
                val nameLen = buf.getShort(p + 28).toInt() and 0xFFFF
                val extraLen = buf.getShort(p + 30).toInt() and 0xFFFF
                val commentLen = buf.getShort(p + 32).toInt() and 0xFFFF
                val extAttr = buf.getInt(p + 38).toLong() and 0xFFFFFFFFL
                val lfhOffset = buf.getInt(p + 42).toLong() and 0xFFFFFFFFL

                if (compSize == 0xFFFFFFFFL || size == 0xFFFFFFFFL || lfhOffset == 0xFFFFFFFFL) {
                    return@runCatching null
                }
                val nameBytes = cdBytes.copyOfRange(p + 46, p + 46 + nameLen)
                val name = String(nameBytes, Charsets.UTF_8)
                entries += CdEntry(
                    name, nameBytes, flags, method, dosTime, dosDate,
                    crc, compSize, size, extAttr, lfhOffset
                )
                p += 46 + nameLen + extraLen + commentLen
            }
            entries
        }
    }.getOrNull()

    private fun buildLocalFileHeader(
        flags: Int,
        method: Int,
        dosTime: Int,
        dosDate: Int,
        crc: Long,
        compSize: Long,
        uncompSize: Long,
        nameBytes: ByteArray,
        extraLen: Int
    ): ByteArray {
        val buf = ByteBuffer.allocate(30 + nameBytes.size + extraLen).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0x04034B50)
        buf.putShort(20)
        buf.putShort(flags.toShort())
        buf.putShort(method.toShort())
        buf.putShort(dosTime.toShort())
        buf.putShort(dosDate.toShort())
        buf.putInt(crc.toInt())
        buf.putInt(compSize.toInt())
        buf.putInt(uncompSize.toInt())
        buf.putShort(nameBytes.size.toShort())
        buf.putShort(extraLen.toShort())
        buf.put(nameBytes)
        return buf.array()
    }

    private fun buildCentralDirHeader(w: WrittenCdEntry): ByteArray {
        val buf = ByteBuffer.allocate(46 + w.nameBytes.size).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0x02014B50)
        buf.putShort(20) // version made by
        buf.putShort(20) // version needed
        buf.putShort(w.flags.toShort())
        buf.putShort(w.method.toShort())
        buf.putShort(w.dosTime.toShort())
        buf.putShort(w.dosDate.toShort())
        buf.putInt(w.crc.toInt())
        buf.putInt(w.compressedSize.toInt())
        buf.putInt(w.size.toInt())
        buf.putShort(w.nameBytes.size.toShort())
        buf.putShort(0) // extra len
        buf.putShort(0) // comment len
        buf.putShort(0) // disk start
        buf.putShort(0) // internal attr
        buf.putInt(w.externalAttr.toInt())
        buf.putInt(w.localHeaderOffset.toInt())
        buf.put(w.nameBytes)
        return buf.array()
    }

    private fun buildEocd(entryCount: Int, cdSize: Long, cdOffset: Long): ByteArray {
        val buf = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0x06054B50)
        buf.putShort(0)
        buf.putShort(0)
        buf.putShort(entryCount.toShort())
        buf.putShort(entryCount.toShort())
        buf.putInt(cdSize.toInt())
        buf.putInt(cdOffset.toInt())
        buf.putShort(0)
        return buf.array()
    }

    private fun crc32(bytes: ByteArray): Long = CRC32().apply { update(bytes) }.value

    private fun fileCrcAndSize(file: File, buf: ByteArray): Pair<Long, Long> {
        val crc = CRC32()
        var total = 0L
        FileInputStream(file).use { fis ->
            while (true) {
                val n = fis.read(buf)
                if (n <= 0) break
                crc.update(buf, 0, n)
                total += n
            }
        }
        return crc.value to total
    }

    private fun rebuildStandardFallback(
        sourceApk: File,
        output: File,
        replacements: Map<String, File>,
        additions: Map<String, File>,
        byteReplacements: Map<String, ByteArray>,
        removals: Set<String>,
        storeNativeLibs: Boolean,
        storeResourcesArsc: Boolean,
        onProgress: (done: Int, total: Int) -> Unit
    ) {
        val fileOverrides = LinkedHashMap<String, File>(additions.size + replacements.size).apply {
            putAll(additions)
            putAll(replacements)
        }
        ZipFile(sourceApk).use { zf ->
            val kept = zf.entries().toList().filter { !isOldSignatureEntry(it.name) && it.name !in removals }
            val existing = kept.mapTo(HashSet()) { it.name }
            val newFiles = fileOverrides.filterKeys { it !in existing && it !in removals }
            val newBytes = byteReplacements.filterKeys { it !in existing && it !in removals }
            val total = kept.size + newFiles.size + newBytes.size
            var done = 0
            var bytesWritten = 0L
            val countingOut = object : java.io.FilterOutputStream(BufferedOutputStream(FileOutputStream(output), BUF_SIZE)) {
                override fun write(b: Int) { out.write(b); bytesWritten++ }
                override fun write(b: ByteArray, off: Int, len: Int) { out.write(b, off, len); bytesWritten += len }
            }

            ZipOutputStream(countingOut).use { zos ->
                fun putBytes(name: String, bytes: ByteArray, store: Boolean) {
                    val outEntry = ZipEntry(name)
                    if (store || mustBeStored(name, storeNativeLibs, storeResourcesArsc)) {
                        val align = alignmentFor(name)
                        val nameBytes = name.toByteArray(Charsets.UTF_8)
                        val base = bytesWritten + 30 + nameBytes.size
                        val rem = (base % align).toInt()
                        val pad = if (rem == 0) 0 else align - rem
                        outEntry.method = ZipEntry.STORED
                        outEntry.size = bytes.size.toLong()
                        outEntry.compressedSize = bytes.size.toLong()
                        outEntry.crc = crc32(bytes)
                        if (pad > 0) outEntry.extra = ByteArray(pad)
                        zos.putNextEntry(outEntry)
                        zos.write(bytes)
                        zos.closeEntry()
                    } else {
                        outEntry.method = ZipEntry.DEFLATED
                        zos.putNextEntry(outEntry)
                        zos.write(bytes)
                        zos.closeEntry()
                    }
                }

                for (e in kept) {
                    val repFile = fileOverrides[e.name]
                    val repBytes = byteReplacements[e.name]
                    when {
                        repFile != null -> putBytes(e.name, repFile.readBytes(), e.method == ZipEntry.STORED)
                        repBytes != null -> putBytes(e.name, repBytes, e.method == ZipEntry.STORED)
                        else -> {
                            val bytes = zf.getInputStream(e).use { it.readBytes() }
                            putBytes(e.name, bytes, e.method == ZipEntry.STORED)
                        }
                    }
                    done++
                    if (done == total || done % 25 == 0) onProgress(done, total)
                }
                for ((name, file) in newFiles) {
                    putBytes(name, file.readBytes(), mustBeStored(name, storeNativeLibs, storeResourcesArsc))
                    done++; onProgress(done, total)
                }
                for ((name, bytes) in newBytes) {
                    putBytes(name, bytes, mustBeStored(name, storeNativeLibs, storeResourcesArsc))
                    done++; onProgress(done, total)
                }
            }
        }
    }
}
