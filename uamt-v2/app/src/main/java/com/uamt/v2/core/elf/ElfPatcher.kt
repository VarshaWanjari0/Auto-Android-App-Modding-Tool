package com.uamt.v2.core.elf

import java.io.File
import java.io.RandomAccessFile

/**
 * Pure-Kotlin replacement for `patchelf --add-needed <lib> <file.so>`.
 * Supports little-endian ELF64 (arm64-v8a, x86_64) and ELF32 (armeabi-v7a, x86).
 *
 * Two-tier patching:
 *  - Tier 1 (in-place): reuses verified zero slack after .dynstr + spare slot in .dynamic.
 *  - Tier 2 (EOF relocation, like LIEF / patchelf): when .dynstr/.dynamic have no slack
 *    (common on libil2cpp.so), appends a 16KB-aligned PT_LOAD block at EOF containing
 *    expanded .dynstr + .dynamic, updates PT_DYNAMIC + DT_STRTAB/DT_STRSZ, and maps it via
 *    a spare Phdr slot, PT_NULL, or PT_NOTE -> PT_LOAD. Works even on stripped .so files!
 */
object ElfPatcher {

    private const val PT_NULL = 0L
    private const val PT_LOAD = 1L
    private const val PT_DYNAMIC = 2L
    private const val PT_NOTE = 4L
    private const val PT_GNU_STACK = 0x6474E551L

    private const val PF_X = 1L
    private const val PF_W = 2L
    private const val PF_R = 4L
    private const val PAGE_ALIGN = 0x4000L // 16KB aligned (compatible with 4KB & 16KB Android kernels)

    private const val SHT_DYNAMIC = 6L
    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_STRTAB = 5L
    private const val DT_STRSZ = 10L
    private const val DT_DEBUG = 21L

    private data class Phdr(
        val index: Int,
        val headerOffset: Long,
        val type: Long,
        val flags: Long,
        val offset: Long,
        val vaddr: Long,
        val paddr: Long,
        val filesz: Long,
        val memsz: Long,
        val align: Long
    )

    private data class Shdr(
        val index: Int,
        val headerOffset: Long,
        val type: Long,
        val addr: Long,
        val offset: Long,
        val size: Long,
        val link: Int
    )

    private data class DynEntry(val offset: Long, val tag: Long, val value: Long)

    private data class ElfLayout(
        val is64: Boolean,
        val dynEntrySize: Int,
        val ePhnumOffset: Long,
        val ePhnum: Int,
        val ePhentsize: Int,
        val ePhoff: Long,
        val phdrs: List<Phdr>,
        val loads: List<Phdr>,
        val ptDynamic: Phdr,
        val sections: List<Shdr>,
        val dynEntries: List<DynEntry>,
        val strtabFileOff: Long,
        val strtabVaddr: Long,
        val strtabSize: Long
    )

    private class Reader(val raf: RandomAccessFile) {
        fun u16(off: Long): Int {
            raf.seek(off); val b = ByteArray(2); raf.readFully(b)
            return (b[0].toInt() and 0xFF) or ((b[1].toInt() and 0xFF) shl 8)
        }

        fun u32(off: Long): Long {
            raf.seek(off); val b = ByteArray(4); raf.readFully(b)
            var v = 0L
            for (i in 0..3) v = v or ((b[i].toLong() and 0xFF) shl (8 * i))
            return v
        }

        fun i32(off: Long): Long = u32(off).toInt().toLong()

        fun u64(off: Long): Long {
            raf.seek(off); val b = ByteArray(8); raf.readFully(b)
            var v = 0L
            for (i in 0..7) v = v or ((b[i].toLong() and 0xFF) shl (8 * i))
            return v
        }

        fun cstring(off: Long, max: Int = 4096): String {
            if (off < 0 || off >= raf.length()) return ""
            raf.seek(off)
            val sb = StringBuilder()
            var i = 0
            while (i < max) {
                val c = raf.read()
                if (c <= 0) break
                sb.append(c.toChar())
                i++
            }
            return sb.toString()
        }

        fun bytesZero(off: Long, len: Int): Boolean {
            if (len < 0 || off < 0 || off + len > raf.length()) return false
            val buf = ByteArray(minOf(len, 8192))
            var remaining = len
            var pos = off
            while (remaining > 0) {
                val chunk = minOf(remaining, buf.size)
                raf.seek(pos); raf.readFully(buf, 0, chunk)
                for (i in 0 until chunk) if (buf[i].toInt() != 0) return false
                pos += chunk
                remaining -= chunk
            }
            return true
        }
    }

    fun getNeeded(file: File): List<String> {
        val out = mutableListOf<String>()
        RandomAccessFile(file, "r").use { raf ->
            val r = Reader(raf)
            val layout = parseElf(r, raf.length()) ?: return emptyList()
            for (e in layout.dynEntries) {
                if (e.tag == DT_NEEDED) {
                    out += r.cstring(layout.strtabFileOff + e.value)
                }
            }
        }
        return out
    }

    fun addNeeded(file: File, needed: String): Boolean {
        require(needed.isNotBlank() && !needed.contains('/')) { "needed must be a plain library filename" }
        RandomAccessFile(file, "rw").use { raf ->
            val r = Reader(raf)
            val layout = parseElf(r, raf.length()) ?: return false

            if (layout.dynEntries.any { it.tag == DT_NEEDED && r.cstring(layout.strtabFileOff + it.value) == needed }) {
                return true
            }

            val nameBytes = needed.toByteArray(Charsets.US_ASCII)

            // Tier 1: try zero-growth in-place slack first
            if (tryInPlacePatch(raf, r, layout, nameBytes)) {
                raf.fd.sync()
                return true
            }

            // Tier 2: relocate .dynstr + .dynamic to an appended 16KB-aligned PT_LOAD block
            if (tryEofRelocatePatch(raf, r, layout, nameBytes)) {
                raf.fd.sync()
                return true
            }
            return false
        }
    }

    private fun tryInPlacePatch(
        raf: RandomAccessFile,
        r: Reader,
        layout: ElfLayout,
        nameBytes: ByteArray
    ): Boolean {
        val neededLen = nameBytes.size + 1
        val dynEnd = layout.strtabFileOff + layout.strtabSize

        val candidates = mutableListOf<Pair<Long, Long>>()
        layout.sections.filter { it.offset >= dynEnd && it.size > 0 }
            .minByOrNull { it.offset }?.let { candidates += dynEnd to it.offset }
        for (load in layout.loads) {
            val segStart = load.offset
            val segEnd = load.offset + load.filesz
            if (dynEnd in segStart..segEnd) candidates += dynEnd to segEnd
        }

        var strFilePos = -1L
        var strTabOffset = -1L
        for ((start, end) in candidates) {
            if (end - start < neededLen) continue
            val inLoad = layout.loads.any { start >= it.offset && start + neededLen <= it.offset + it.filesz }
            if (!inLoad) continue
            if (r.bytesZero(start, neededLen)) {
                strFilePos = start
                strTabOffset = start - layout.strtabFileOff
                break
            }
        }
        if (strFilePos < 0) return false

        val sectionEnd = layout.ptDynamic.offset + layout.ptDynamic.filesz
        var slotOffset = -1L
        var needTerminatorAfter = false
        val debugEntry = layout.dynEntries.firstOrNull { it.tag == DT_DEBUG }
        if (debugEntry != null) {
            slotOffset = debugEntry.offset
        } else {
            val nullEntry = layout.dynEntries.firstOrNull { it.tag == DT_NULL } ?: return false
            val afterNull = nullEntry.offset + layout.dynEntrySize
            val spareEntries = ((sectionEnd - afterNull) / layout.dynEntrySize).toInt()
            if (spareEntries < 1) return false
            slotOffset = nullEntry.offset
            needTerminatorAfter = true
        }

        raf.seek(strFilePos)
        raf.write(nameBytes)
        raf.write(0)

        val newStrEnd = strTabOffset + neededLen
        val strszEntry = layout.dynEntries.firstOrNull { it.tag == DT_STRSZ }
        if (strszEntry != null && newStrEnd > strszEntry.value) {
            raf.seek(strszEntry.offset + (layout.dynEntrySize / 2))
            writeWord(raf, layout.is64, newStrEnd)
        }

        raf.seek(slotOffset)
        writeWord(raf, layout.is64, DT_NEEDED)
        writeWord(raf, layout.is64, strTabOffset)
        if (needTerminatorAfter) {
            raf.seek(slotOffset + layout.dynEntrySize)
            writeWord(raf, layout.is64, DT_NULL)
            writeWord(raf, layout.is64, 0L)
        }
        return true
    }

    private fun tryEofRelocatePatch(
        raf: RandomAccessFile,
        r: Reader,
        layout: ElfLayout,
        nameBytes: ByteArray
    ): Boolean {
        // Pick a Phdr slot for our new PT_LOAD:
        //  1) PT_NULL slot
        //  2) PT_NOTE slot (unused at runtime by Android Bionic linker)
        //  3) Free zero space right after the Phdr table (if it doesn't overlap any section/segment)
        var targetPhdrOffset = -1L
        var incrementPhnum = false

        val nullPhdr = layout.phdrs.firstOrNull { it.type == PT_NULL }
        val notePhdr = layout.phdrs.firstOrNull { it.type == PT_NOTE }
        val nonExecStackPhdr = layout.phdrs.firstOrNull {
            it.type == PT_GNU_STACK && (it.flags and PF_X) == 0L
        }
        when {
            nullPhdr != null -> targetPhdrOffset = nullPhdr.headerOffset
            notePhdr != null -> targetPhdrOffset = notePhdr.headerOffset
            else -> {
                val endOfPhdrs = layout.ePhoff + layout.ePhnum.toLong() * layout.ePhentsize
                val overlapsSection = layout.sections.any { it.offset > 0 && it.offset < endOfPhdrs + layout.ePhentsize }
                if (!overlapsSection && r.bytesZero(endOfPhdrs, layout.ePhentsize)) {
                    targetPhdrOffset = endOfPhdrs
                    incrementPhnum = true
                } else if (nonExecStackPhdr != null) {
                    targetPhdrOffset = nonExecStackPhdr.headerOffset
                }
            }
        }
        if (targetPhdrOffset < 0) return false

        val origLen = raf.length()
        if (layout.strtabFileOff < 0 || layout.strtabSize <= 0 || layout.strtabFileOff + layout.strtabSize > origLen) {
            return false
        }

        val oldDynstr = ByteArray(layout.strtabSize.toInt())
        raf.seek(layout.strtabFileOff)
        raf.readFully(oldDynstr)

        val newNeededStrOff = oldDynstr.size.toLong()
        val newDynstrSize = oldDynstr.size.toLong() + nameBytes.size + 1L

        val newSegFileOff = alignUp(origLen, PAGE_ALIGN)
        val maxVaddrEnd = layout.loads.maxOf { it.vaddr + it.memsz }
        val newSegVaddr = alignUp(maxVaddrEnd, PAGE_ALIGN)

        // Build new .dynamic entry list: insert DT_NEEDED first (matches patchelf order), update DT_STRTAB + DT_STRSZ
        val rebuiltEntries = mutableListOf<Pair<Long, Long>>()
        var insertedNeeded = false
        for (e in layout.dynEntries) {
            if (e.tag == DT_NULL) break
            if (!insertedNeeded && e.tag == DT_NEEDED) {
                rebuiltEntries += DT_NEEDED to newNeededStrOff
                insertedNeeded = true
            }
            val newVal = when (e.tag) {
                DT_STRTAB -> newSegVaddr
                DT_STRSZ -> newDynstrSize
                else -> e.value
            }
            rebuiltEntries += e.tag to newVal
        }
        if (!insertedNeeded) {
            rebuiltEntries.add(0, DT_NEEDED to newNeededStrOff)
        }
        rebuiltEntries += DT_NULL to 0L

        val dynRelOff = alignUp(newDynstrSize, 16L)
        val newDynFileOff = newSegFileOff + dynRelOff
        val newDynVaddr = newSegVaddr + dynRelOff
        val newDynSize = rebuiltEntries.size.toLong() * layout.dynEntrySize
        val newSegSize = dynRelOff + newDynSize

        // 1. Pad from origLen -> newSegFileOff and write new .dynstr
        if (newSegFileOff > origLen) {
            writeZeroPad(raf, origLen, (newSegFileOff - origLen).toInt())
        }
        raf.seek(newSegFileOff)
        raf.write(oldDynstr)
        raf.write(nameBytes)
        raf.write(0)

        // 2. Pad up to 16-byte alignment and write new .dynamic
        val gapToDyn = (newDynFileOff - (newSegFileOff + newDynstrSize)).toInt()
        if (gapToDyn > 0) writeZeroPad(raf, newSegFileOff + newDynstrSize, gapToDyn)
        raf.seek(newDynFileOff)
        for ((tag, value) in rebuiltEntries) {
            writeWord(raf, layout.is64, tag)
            writeWord(raf, layout.is64, value)
        }

        // 3. Update PT_DYNAMIC program header to point to new .dynamic
        writePhdr(
            raf = raf,
            is64 = layout.is64,
            headerOffset = layout.ptDynamic.headerOffset,
            type = PT_DYNAMIC,
            flags = layout.ptDynamic.flags,
            offset = newDynFileOff,
            vaddr = newDynVaddr,
            paddr = newDynVaddr,
            filesz = newDynSize,
            memsz = newDynSize,
            align = layout.ptDynamic.align
        )

        // 4. Install new PT_LOAD program header covering [newSegFileOff .. newSegFileOff + newSegSize]
        writePhdr(
            raf = raf,
            is64 = layout.is64,
            headerOffset = targetPhdrOffset,
            type = PT_LOAD,
            flags = PF_R or PF_W,
            offset = newSegFileOff,
            vaddr = newSegVaddr,
            paddr = newSegVaddr,
            filesz = newSegSize,
            memsz = newSegSize,
            align = PAGE_ALIGN
        )

        if (incrementPhnum) {
            raf.seek(layout.ePhnumOffset)
            writeU16(raf, layout.ePhnum + 1)
        }

        // 5. Keep section headers in sync when present (good hygiene for readelf/patchelf)
        val dynShdr = layout.sections.firstOrNull { it.type == SHT_DYNAMIC }
        if (dynShdr != null) {
            writeShdrLocation(raf, layout.is64, dynShdr.headerOffset, newDynVaddr, newDynFileOff, newDynSize)
            val strShdr = layout.sections.getOrNull(dynShdr.link)
            if (strShdr != null) {
                writeShdrLocation(raf, layout.is64, strShdr.headerOffset, newSegVaddr, newSegFileOff, newDynstrSize)
            }
        }

        return true
    }

    private fun writeZeroPad(raf: RandomAccessFile, offset: Long, count: Int) {
        if (count <= 0) return
        raf.seek(offset)
        val zeros = ByteArray(minOf(count, 8192))
        var rem = count
        while (rem > 0) {
            val chunk = minOf(rem, zeros.size)
            raf.write(zeros, 0, chunk)
            rem -= chunk
        }
    }

    private fun writeU16(raf: RandomAccessFile, value: Int) {
        raf.write(value and 0xFF)
        raf.write((value ushr 8) and 0xFF)
    }

    private fun writeU32(raf: RandomAccessFile, value: Long) {
        for (i in 0..3) raf.write((value ushr (8 * i)).toInt() and 0xFF)
    }

    private fun writeWord(raf: RandomAccessFile, is64: Boolean, value: Long) {
        val count = if (is64) 8 else 4
        for (i in 0 until count) raf.write((value ushr (8 * i)).toInt() and 0xFF)
    }

    private fun writePhdr(
        raf: RandomAccessFile,
        is64: Boolean,
        headerOffset: Long,
        type: Long,
        flags: Long,
        offset: Long,
        vaddr: Long,
        paddr: Long,
        filesz: Long,
        memsz: Long,
        align: Long
    ) {
        raf.seek(headerOffset)
        if (is64) {
            writeU32(raf, type)
            writeU32(raf, flags)
            writeWord(raf, true, offset)
            writeWord(raf, true, vaddr)
            writeWord(raf, true, paddr)
            writeWord(raf, true, filesz)
            writeWord(raf, true, memsz)
            writeWord(raf, true, align)
        } else {
            writeU32(raf, type)
            writeWord(raf, false, offset)
            writeWord(raf, false, vaddr)
            writeWord(raf, false, paddr)
            writeWord(raf, false, filesz)
            writeWord(raf, false, memsz)
            writeU32(raf, flags)
            writeWord(raf, false, align)
        }
    }

    private fun writeShdrLocation(
        raf: RandomAccessFile,
        is64: Boolean,
        headerOffset: Long,
        addr: Long,
        offset: Long,
        size: Long
    ) {
        if (is64) {
            raf.seek(headerOffset + 16)
            writeWord(raf, true, addr)
            writeWord(raf, true, offset)
            writeWord(raf, true, size)
        } else {
            raf.seek(headerOffset + 12)
            writeWord(raf, false, addr)
            writeWord(raf, false, offset)
            writeWord(raf, false, size)
        }
    }

    private fun alignUp(value: Long, align: Long): Long {
        val rem = value % align
        return if (rem == 0L) value else value + (align - rem)
    }

    private fun vaddrToFileOffset(loads: List<Phdr>, vaddr: Long): Long? {
        for (l in loads) {
            if (vaddr >= l.vaddr && vaddr < l.vaddr + l.filesz) {
                return l.offset + (vaddr - l.vaddr)
            }
        }
        return null
    }

    private fun parseElf(r: Reader, fileLen: Long): ElfLayout? {
        if (fileLen < 52) return null
        val ident = ByteArray(16)
        r.raf.seek(0)
        r.raf.readFully(ident)
        if (ident[0] != 0x7F.toByte() || ident[1] != 'E'.code.toByte() ||
            ident[2] != 'L'.code.toByte() || ident[3] != 'F'.code.toByte()
        ) return null

        val is64 = when (ident[4].toInt()) {
            2 -> true
            1 -> false
            else -> return null
        }
        if (ident[5].toInt() != 1) return null
        if (is64 && fileLen < 64) return null

        val ePhoff = if (is64) r.u64(32) else r.u32(28)
        val eShoff = if (is64) r.u64(40) else r.u32(32)
        val ePhentsize = if (is64) r.u16(54) else r.u16(42)
        val ePhnumOffset = if (is64) 56L else 44L
        val ePhnum = r.u16(ePhnumOffset)
        val eShentsize = if (is64) r.u16(58) else r.u16(46)
        val eShnum = if (is64) r.u16(60) else r.u16(48)

        if (ePhoff == 0L || ePhnum == 0) return null

        val phdrs = mutableListOf<Phdr>()
        for (i in 0 until ePhnum) {
            val off = ePhoff + i * ePhentsize.toLong()
            if (off + ePhentsize > fileLen) break
            phdrs += if (is64) {
                Phdr(
                    index = i, headerOffset = off,
                    type = r.u32(off), flags = r.u32(off + 4),
                    offset = r.u64(off + 8), vaddr = r.u64(off + 16), paddr = r.u64(off + 24),
                    filesz = r.u64(off + 32), memsz = r.u64(off + 40), align = r.u64(off + 48)
                )
            } else {
                Phdr(
                    index = i, headerOffset = off,
                    type = r.u32(off), flags = r.u32(off + 24),
                    offset = r.u32(off + 4), vaddr = r.u32(off + 8), paddr = r.u32(off + 12),
                    filesz = r.u32(off + 16), memsz = r.u32(off + 20), align = r.u32(off + 28)
                )
            }
        }

        val loads = phdrs.filter { it.type == PT_LOAD }
        val ptDynamic = phdrs.firstOrNull { it.type == PT_DYNAMIC && it.filesz > 0 } ?: return null

        val sections = mutableListOf<Shdr>()
        if (eShoff > 0 && eShnum > 0 && eShentsize > 0) {
            for (i in 0 until eShnum) {
                val off = eShoff + i * eShentsize.toLong()
                if (off + eShentsize > fileLen) break
                sections += Shdr(
                    index = i,
                    headerOffset = off,
                    type = r.u32(off + 4),
                    addr = if (is64) r.u64(off + 16) else r.u32(off + 12),
                    offset = if (is64) r.u64(off + 24) else r.u32(off + 16),
                    size = if (is64) r.u64(off + 32) else r.u32(off + 20),
                    link = r.u32(if (is64) off + 40 else off + 24).toInt()
                )
            }
        }

        val entrySize = if (is64) 16 else 8
        val count = (ptDynamic.filesz / entrySize).toInt()
        val dynEntries = mutableListOf<DynEntry>()
        for (i in 0 until count) {
            val off = ptDynamic.offset + i * entrySize.toLong()
            if (off + entrySize > fileLen) break
            val tag = if (is64) r.u64(off) else r.i32(off)
            val value = if (is64) r.u64(off + 8) else r.u32(off + 4)
            dynEntries += DynEntry(offset = off, tag = tag, value = value)
            if (tag == DT_NULL) break
        }

        val strtabVaddr = dynEntries.firstOrNull { it.tag == DT_STRTAB }?.value ?: return null
        val dynShdr = sections.firstOrNull { it.type == SHT_DYNAMIC }
        val strShdr = dynShdr?.let { sections.getOrNull(it.link) }
        val strtabFileOff = vaddrToFileOffset(loads, strtabVaddr) ?: strShdr?.offset ?: return null
        val strtabSize = dynEntries.firstOrNull { it.tag == DT_STRSZ }?.value ?: strShdr?.size ?: return null

        return ElfLayout(
            is64 = is64,
            dynEntrySize = entrySize,
            ePhnumOffset = ePhnumOffset,
            ePhnum = ePhnum,
            ePhentsize = ePhentsize,
            ePhoff = ePhoff,
            phdrs = phdrs,
            loads = loads,
            ptDynamic = ptDynamic,
            sections = sections,
            dynEntries = dynEntries,
            strtabFileOff = strtabFileOff,
            strtabVaddr = strtabVaddr,
            strtabSize = strtabSize
        )
    }

    /**
     * Inspects the ELF header and returns the Android ABI string
     * (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`), or `null` if not a valid ELF.
     */
    fun detectAbi(file: File): String? {
        if (!file.exists() || file.length() < 20L) return null
        return runCatching {
            val hdr = ByteArray(20)
            RandomAccessFile(file, "r").use { it.readFully(hdr) }
            if (hdr[0] != 0x7F.toByte() || hdr[1] != 'E'.code.toByte() ||
                hdr[2] != 'L'.code.toByte() || hdr[3] != 'F'.code.toByte()
            ) {
                return@runCatching null
            }
            val elfClass = hdr[4].toInt() and 0xFF
            val elfData = hdr[5].toInt() and 0xFF
            if (elfData != 1) return@runCatching null // little-endian only
            val machine = (hdr[18].toInt() and 0xFF) or ((hdr[19].toInt() and 0xFF) shl 8)
            when {
                elfClass == 2 && machine == 183 -> "arm64-v8a"
                elfClass == 1 && machine == 40 -> "armeabi-v7a"
                elfClass == 2 && machine == 62 -> "x86_64"
                elfClass == 1 && machine == 3 -> "x86"
                else -> null
            }
        }.getOrNull()
    }
}
