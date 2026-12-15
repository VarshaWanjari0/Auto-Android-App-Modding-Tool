package com.uamt.v2.core.axml

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Minimal, zero-dependency resolver for @string resource IDs inside resources.arsc.
 * Used to extract the real app label (e.g. for lib<AppName>.so detection) without aapt2 or apk-parser.
 */
object ArscReader {

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val RES_TABLE_TYPE_TYPE = 0x0201

    fun resolveString(arscBytes: ByteArray, resId: Int): String? = runCatching {
        val buf = ByteBuffer.wrap(arscBytes).order(ByteOrder.LITTLE_ENDIAN)
        if (arscBytes.size < 12) return@runCatching null
        if ((buf.getShort(0).toInt() and 0xFFFF) != RES_TABLE_TYPE) return@runCatching null

        val headerSize = buf.getShort(2).toInt() and 0xFFFF
        val totalSize = buf.getInt(4)
        var pos = headerSize

        var globalPool: List<String>? = null
        val targetPkg = (resId ushr 24) and 0xFF
        val targetType = (resId ushr 16) and 0xFF
        val targetEntry = resId and 0xFFFF

        var fallbackMatch: String? = null

        while (pos + 8 <= minOf(totalSize, arscBytes.size)) {
            val type = buf.getShort(pos).toInt() and 0xFFFF
            val chunkHdr = buf.getShort(pos + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(pos + 4)
            if (chunkSize < 8 || pos + chunkSize > arscBytes.size) break

            when (type) {
                RES_STRING_POOL_TYPE -> {
                    if (globalPool == null) {
                        globalPool = AxmlCodec.readStringPool(buf, pos)
                    }
                }
                RES_TABLE_PACKAGE_TYPE -> {
                    val pkgId = buf.getInt(pos + 8)
                    if (pkgId == targetPkg && globalPool != null) {
                        var subPos = pos + chunkHdr
                        val pkgEnd = pos + chunkSize
                        while (subPos + 8 <= pkgEnd) {
                            val subType = buf.getShort(subPos).toInt() and 0xFFFF
                            val subHdr = buf.getShort(subPos + 2).toInt() and 0xFFFF
                            val subSize = buf.getInt(subPos + 4)
                            if (subSize < 8 || subPos + subSize > pkgEnd) break

                            if (subType == RES_TABLE_TYPE_TYPE && subHdr >= 24) {
                                val typeId = buf.get(subPos + 8).toInt() and 0xFF
                                if (typeId == targetType) {
                                    val entryCount = buf.getInt(subPos + 12)
                                    val entriesStart = buf.getInt(subPos + 16)
                                    val offsetsStart = subPos + subHdr
                                    if (targetEntry in 0 until entryCount &&
                                        offsetsStart + (targetEntry + 1) * 4 <= subPos + subSize
                                    ) {
                                        val entryOffset = buf.getInt(offsetsStart + targetEntry * 4)
                                        if (entryOffset != -1) {
                                            val ePos = subPos + entriesStart + entryOffset
                                            if (ePos + 16 <= subPos + subSize) {
                                                val eSize = buf.getShort(ePos).toInt() and 0xFFFF
                                                val flags = buf.getShort(ePos + 2).toInt() and 0xFFFF
                                                if ((flags and 1) == 0 && ePos + eSize + 8 <= subPos + subSize) {
                                                    val valType = buf.get(ePos + eSize + 3).toInt() and 0xFF
                                                    val valData = buf.getInt(ePos + eSize + 4)
                                                    if (valType == 0x03 && valData in globalPool.indices) {
                                                        val candidate = globalPool[valData]
                                                        // Prefer default (non-localized) config when language bytes == 0
                                                        val lang0 = buf.get(subPos + 20 + 8).toInt()
                                                        val lang1 = buf.get(subPos + 20 + 9).toInt()
                                                        if (lang0 == 0 && lang1 == 0) {
                                                            return@runCatching candidate
                                                        }
                                                        if (fallbackMatch == null) fallbackMatch = candidate
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            subPos += subSize
                        }
                    }
                }
            }
            pos += chunkSize
        }
        fallbackMatch
    }.getOrNull()
}
