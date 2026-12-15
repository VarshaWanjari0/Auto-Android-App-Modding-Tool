package com.uamt.v2.core.axml

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Pure-Kotlin Binary Android XML (AXML) parser + serializer.
 *
 * Replaces read-only libraries like apk-parser while giving V2 full read/write
 * control over AndroidManifest.xml (permissions, providers, debuggable, etc.).
 */
object AxmlCodec {

    const val ANDROID_NS = "http://schemas.android.com/apk/res/android"

    const val TYPE_REFERENCE = 0x01
    const val TYPE_STRING = 0x03
    const val TYPE_INT_DEC = 0x10
    const val TYPE_INT_HEX = 0x11
    const val TYPE_INT_BOOLEAN = 0x12

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_TYPE = 0x0003
    private const val RES_XML_START_NAMESPACE_TYPE = 0x0100
    private const val RES_XML_END_NAMESPACE_TYPE = 0x0101
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_XML_END_ELEMENT_TYPE = 0x0103
    private const val RES_XML_CDATA_TYPE = 0x0104
    private const val RES_XML_RESOURCE_MAP_TYPE = 0x0180

    private const val UTF8_FLAG = 0x0100

    data class NamespaceDecl(val prefix: String, val uri: String)

    data class XmlAttr(
        var namespaceUri: String?,
        var name: String,
        var resourceId: Int?,
        var type: Int,
        var data: Int,
        var stringValue: String? = null,
        var rawValue: String? = null
    )

    data class XmlElement(
        var namespaceUri: String?,
        var name: String,
        var lineNumber: Int = 1,
        val attributes: MutableList<XmlAttr> = mutableListOf(),
        val children: MutableList<XmlElement> = mutableListOf(),
        var cdataText: String? = null
    ) {
        fun attr(ns: String?, attrName: String): XmlAttr? =
            attributes.firstOrNull { it.namespaceUri == ns && it.name == attrName }

        fun androidAttr(attrName: String): XmlAttr? = attr(ANDROID_NS, attrName)

        fun child(tagName: String): XmlElement? = children.firstOrNull { it.name == tagName }

        fun childrenNamed(tagName: String): List<XmlElement> = children.filter { it.name == tagName }
    }

    class AxmlDocument(
        val namespaces: MutableList<NamespaceDecl>,
        val root: XmlElement
    ) {
        fun encode(): ByteArray = AxmlCodec.encode(this)
    }

    fun decode(bytes: ByteArray): AxmlDocument {
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(bytes.size >= 8) { "Invalid AXML: too short" }
        val fileType = buf.getShort(0).toInt() and 0xFFFF
        require(fileType == RES_XML_TYPE) { "Invalid AXML magic: 0x${fileType.toString(16)}" }
        val headerSize = buf.getShort(2).toInt() and 0xFFFF
        val totalSize = minOf(buf.getInt(4), bytes.size)

        var strings: List<String> = emptyList()
        var resourceIds: List<Int> = emptyList()
        val namespaces = mutableListOf<NamespaceDecl>()
        val stack = ArrayDeque<XmlElement>()
        var root: XmlElement? = null

        var pos = headerSize
        while (pos + 8 <= totalSize) {
            val type = buf.getShort(pos).toInt() and 0xFFFF
            val chunkHeader = buf.getShort(pos + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(pos + 4)
            if (chunkSize < 8 || pos + chunkSize > totalSize) break

            when (type) {
                RES_STRING_POOL_TYPE -> {
                    strings = readStringPool(buf, pos)
                }
                RES_XML_RESOURCE_MAP_TYPE -> {
                    val count = (chunkSize - chunkHeader) / 4
                    val ids = ArrayList<Int>(count)
                    for (i in 0 until count) {
                        ids += buf.getInt(pos + chunkHeader + i * 4)
                    }
                    resourceIds = ids
                }
                RES_XML_START_NAMESPACE_TYPE -> {
                    val prefixIdx = buf.getInt(pos + 16)
                    val uriIdx = buf.getInt(pos + 20)
                    val prefix = strings.getOrNull(prefixIdx) ?: "android"
                    val uri = strings.getOrNull(uriIdx) ?: ANDROID_NS
                    if (namespaces.none { it.prefix == prefix && it.uri == uri }) {
                        namespaces += NamespaceDecl(prefix, uri)
                    }
                }
                RES_XML_START_ELEMENT_TYPE -> {
                    val line = buf.getInt(pos + 8)
                    val nsIdx = buf.getInt(pos + 16)
                    val nameIdx = buf.getInt(pos + 20)
                    val attrStart = buf.getShort(pos + 24).toInt() and 0xFFFF
                    val attrSize = buf.getShort(pos + 26).toInt() and 0xFFFF
                    val attrCount = buf.getShort(pos + 28).toInt() and 0xFFFF

                    val el = XmlElement(
                        namespaceUri = if (nsIdx >= 0) strings.getOrNull(nsIdx) else null,
                        name = strings.getOrNull(nameIdx) ?: "",
                        lineNumber = line
                    )

                    val attrsBase = pos + 16 + attrStart
                    for (i in 0 until attrCount) {
                        val aOff = attrsBase + i * attrSize
                        if (aOff + 20 > pos + chunkSize) break
                        val aNsIdx = buf.getInt(aOff)
                        val aNameIdx = buf.getInt(aOff + 4)
                        val aRawIdx = buf.getInt(aOff + 8)
                        val aType = buf.get(aOff + 15).toInt() and 0xFF
                        val aData = buf.getInt(aOff + 16)

                        val aNs = if (aNsIdx >= 0) strings.getOrNull(aNsIdx) else null
                        val aName = strings.getOrNull(aNameIdx) ?: ""
                        val aResId = if (aNameIdx in resourceIds.indices) resourceIds[aNameIdx] else null
                        val strVal = if (aType == TYPE_STRING && aData in strings.indices) strings[aData] else null
                        val rawVal = if (aRawIdx in strings.indices) strings[aRawIdx] else null

                        el.attributes += XmlAttr(
                            namespaceUri = aNs,
                            name = aName,
                            resourceId = aResId,
                            type = aType,
                            data = aData,
                            stringValue = strVal,
                            rawValue = rawVal
                        )
                    }

                    if (stack.isEmpty()) {
                        root = el
                    } else {
                        stack.last().children += el
                    }
                    stack.addLast(el)
                }
                RES_XML_END_ELEMENT_TYPE -> {
                    if (stack.isNotEmpty()) stack.removeLast()
                }
                RES_XML_CDATA_TYPE -> {
                    val dataIdx = buf.getInt(pos + 16)
                    val text = if (dataIdx in strings.indices) strings[dataIdx] else null
                    if (stack.isNotEmpty() && text != null) {
                        stack.last().cdataText = text
                    }
                }
            }
            pos += chunkSize
        }

        val rootEl = root ?: throw IllegalArgumentException("Manifest has no root XML element")
        if (namespaces.none { it.uri == ANDROID_NS }) {
            namespaces += NamespaceDecl("android", ANDROID_NS)
        }
        return AxmlDocument(namespaces, rootEl)
    }

    fun encode(doc: AxmlDocument): ByteArray {
        // 1. Collect resource-ID-mapped attribute names first so indices 0..N-1 align 1:1 with resourceMap
        val mappedOrder = LinkedHashMap<String, Int>()
        fun scanMapped(el: XmlElement) {
            for (attr in el.attributes) {
                val rid = attr.resourceId
                if (rid != null && rid != 0 && attr.namespaceUri == ANDROID_NS) {
                    mappedOrder.putIfAbsent(attr.name, rid)
                }
            }
            for (c in el.children) scanMapped(c)
        }
        scanMapped(doc.root)

        val stringList = ArrayList<String>()
        val mappedIndices = HashMap<String, Int>()
        val resourceIds = ArrayList<Int>(mappedOrder.size)
        for ((name, rid) in mappedOrder) {
            mappedIndices[name] = stringList.size
            stringList += name
            resourceIds += rid
        }

        val unmappedIndices = HashMap<String, Int>()
        fun internUnmapped(s: String): Int {
            // If it isn't already in unmapped pool, put it after resourceIds so it never accidentally
            // picks up an unrelated resource ID from resourceMap.
            return unmappedIndices.getOrPut(s) {
                val idx = stringList.size
                stringList += s
                idx
            }
        }

        for (ns in doc.namespaces) {
            internUnmapped(ns.prefix)
            internUnmapped(ns.uri)
        }

        fun internTreeStrings(el: XmlElement) {
            el.namespaceUri?.let { internUnmapped(it) }
            internUnmapped(el.name)
            for (attr in el.attributes) {
                attr.namespaceUri?.let { internUnmapped(it) }
                if (attr.namespaceUri == ANDROID_NS && attr.resourceId != null && attr.resourceId != 0) {
                    // already in mappedIndices
                } else {
                    internUnmapped(attr.name)
                }
                if (attr.type == TYPE_STRING) {
                    internUnmapped(attr.stringValue ?: "")
                } else {
                    attr.rawValue?.let { internUnmapped(it) }
                }
            }
            el.cdataText?.let { internUnmapped(it) }
            for (c in el.children) internTreeStrings(c)
        }
        internTreeStrings(doc.root)

        // 2. Build chunks
        val stringPoolChunk = writeStringPool(stringList)
        val resMapChunk = writeResourceMap(resourceIds)

        val body = ByteArrayOutputStream()
        for (ns in doc.namespaces) {
            writeNamespaceChunk(body, true, 1, internUnmapped(ns.prefix), internUnmapped(ns.uri))
        }

        fun writeElement(el: XmlElement) {
            val nsIdx = el.namespaceUri?.let { internUnmapped(it) } ?: -1
            val nameIdx = internUnmapped(el.name)

            // Sort attributes by resourceId (aapt2 convention) so binary/linear lookup works everywhere
            val sortedAttrs = el.attributes.sortedWith(
                compareBy<XmlAttr> { it.resourceId ?: Int.MAX_VALUE }
                    .thenBy { it.namespaceUri ?: "" }
                    .thenBy { it.name }
            )

            var idIndex = 0
            var classIndex = 0
            var styleIndex = 0
            sortedAttrs.forEachIndexed { idx, a ->
                if (a.namespaceUri == ANDROID_NS && a.name == "id") idIndex = idx + 1
                else if (a.namespaceUri == null && a.name == "class") classIndex = idx + 1
                else if (a.namespaceUri == null && a.name == "style") styleIndex = idx + 1
            }

            val startChunkSize = 36 + sortedAttrs.size * 20
            val out = ByteBuffer.allocate(startChunkSize).order(ByteOrder.LITTLE_ENDIAN)
            out.putShort(RES_XML_START_ELEMENT_TYPE.toShort())
            out.putShort(16) // ResXMLTree_node header size
            out.putInt(startChunkSize)
            out.putInt(el.lineNumber)
            out.putInt(-1) // comment
            out.putInt(nsIdx)
            out.putInt(nameIdx)
            out.putShort(20) // attributeStart
            out.putShort(20) // attributeSize
            out.putShort(sortedAttrs.size.toShort())
            out.putShort(idIndex.toShort())
            out.putShort(classIndex.toShort())
            out.putShort(styleIndex.toShort())

            for (a in sortedAttrs) {
                val aNsIdx = a.namespaceUri?.let { internUnmapped(it) } ?: -1
                val aNameIdx = if (a.namespaceUri == ANDROID_NS && a.resourceId != null && a.resourceId != 0) {
                    mappedIndices[a.name] ?: internUnmapped(a.name)
                } else {
                    internUnmapped(a.name)
                }
                val valData = if (a.type == TYPE_STRING) {
                    internUnmapped(a.stringValue ?: "")
                } else {
                    a.data
                }
                val rawIdx = when {
                    a.type == TYPE_STRING -> valData
                    a.rawValue != null -> internUnmapped(a.rawValue!!)
                    else -> -1
                }
                out.putInt(aNsIdx)
                out.putInt(aNameIdx)
                out.putInt(rawIdx)
                out.putShort(8) // Res_value size
                out.put(0) // res0
                out.put(a.type.toByte())
                out.putInt(valData)
            }
            body.write(out.array())

            if (el.cdataText != null) {
                val cdataBuf = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN)
                cdataBuf.putShort(RES_XML_CDATA_TYPE.toShort())
                cdataBuf.putShort(16)
                cdataBuf.putInt(28)
                cdataBuf.putInt(el.lineNumber)
                cdataBuf.putInt(-1)
                cdataBuf.putInt(internUnmapped(el.cdataText!!))
                cdataBuf.putShort(8)
                cdataBuf.put(0)
                cdataBuf.put(0)
                cdataBuf.putInt(0)
                body.write(cdataBuf.array())
            }

            for (child in el.children) writeElement(child)

            val endBuf = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
            endBuf.putShort(RES_XML_END_ELEMENT_TYPE.toShort())
            endBuf.putShort(16)
            endBuf.putInt(24)
            endBuf.putInt(el.lineNumber)
            endBuf.putInt(-1)
            endBuf.putInt(nsIdx)
            endBuf.putInt(nameIdx)
            body.write(endBuf.array())
        }

        writeElement(doc.root)

        for (ns in doc.namespaces.asReversed()) {
            writeNamespaceChunk(body, false, 1, internUnmapped(ns.prefix), internUnmapped(ns.uri))
        }

        val bodyBytes = body.toByteArray()
        val totalSize = 8 + stringPoolChunk.size + resMapChunk.size + bodyBytes.size
        val result = ByteArrayOutputStream(totalSize)
        val fileHdr = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
        fileHdr.putShort(RES_XML_TYPE.toShort())
        fileHdr.putShort(8)
        fileHdr.putInt(totalSize)
        result.write(fileHdr.array())
        result.write(stringPoolChunk)
        result.write(resMapChunk)
        result.write(bodyBytes)
        return result.toByteArray()
    }

    internal fun readStringPool(buf: ByteBuffer, chunkStart: Int): List<String> {
        val headerSize = buf.getShort(chunkStart + 2).toInt() and 0xFFFF
        val chunkSize = buf.getInt(chunkStart + 4)
        val stringCount = buf.getInt(chunkStart + 8)
        val flags = buf.getInt(chunkStart + 16)
        val stringsStart = buf.getInt(chunkStart + 20)
        val isUtf8 = (flags and UTF8_FLAG) != 0

        val poolLimit = chunkStart + chunkSize
        val base = chunkStart + stringsStart
        val result = ArrayList<String>(stringCount)

        for (i in 0 until stringCount) {
            val offsetSlot = chunkStart + headerSize + i * 4
            if (offsetSlot + 4 > poolLimit) {
                result += ""
                continue
            }
            var pos = base + buf.getInt(offsetSlot)
            if (pos < base || pos >= poolLimit) {
                result += ""
                continue
            }
            if (isUtf8) {
                // Skip UTF-16 char length (1 or 2 bytes)
                val c0 = buf.get(pos).toInt() and 0xFF
                pos += if ((c0 and 0x80) != 0) 2 else 1
                if (pos >= poolLimit) { result += ""; continue }
                val b0 = buf.get(pos++).toInt() and 0xFF
                val byteLen = if ((b0 and 0x80) != 0 && pos < poolLimit) {
                    val b1 = buf.get(pos++).toInt() and 0xFF
                    ((b0 and 0x7F) shl 8) or b1
                } else {
                    b0
                }
                val safeLen = minOf(byteLen, poolLimit - pos).coerceAtLeast(0)
                val bytes = ByteArray(safeLen)
                for (k in 0 until safeLen) bytes[k] = buf.get(pos + k)
                result += String(bytes, Charsets.UTF_8)
            } else {
                val u0 = buf.getShort(pos).toInt() and 0xFFFF
                pos += 2
                val charLen = if ((u0 and 0x8000) != 0 && pos + 2 <= poolLimit) {
                    val u1 = buf.getShort(pos).toInt() and 0xFFFF
                    pos += 2
                    ((u0 and 0x7FFF) shl 16) or u1
                } else {
                    u0
                }
                val safeBytes = minOf(charLen * 2, poolLimit - pos).coerceAtLeast(0)
                val bytes = ByteArray(safeBytes)
                for (k in 0 until safeBytes) bytes[k] = buf.get(pos + k)
                result += String(bytes, Charsets.UTF_16LE)
            }
        }
        return result
    }

    private fun writeStringPool(strings: List<String>): ByteArray {
        val strData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)

        for ((i, s) in strings.withIndex()) {
            offsets[i] = strData.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            writeUtf8Len(strData, s.length)
            writeUtf8Len(strData, utf8.size)
            strData.write(utf8)
            strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)

        val rawData = strData.toByteArray()
        val headerSize = 28
        val stringsStart = headerSize + strings.size * 4
        val chunkSize = stringsStart + rawData.size

        val out = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(RES_STRING_POOL_TYPE.toShort())
        out.putShort(headerSize.toShort())
        out.putInt(chunkSize)
        out.putInt(strings.size)
        out.putInt(0) // styleCount
        out.putInt(UTF8_FLAG)
        out.putInt(stringsStart)
        out.putInt(0) // stylesStart
        for (off in offsets) out.putInt(off)
        out.put(rawData)
        return out.array()
    }

    private fun writeUtf8Len(out: ByteArrayOutputStream, len: Int) {
        if (len < 0x80) {
            out.write(len)
        } else {
            out.write(((len ushr 8) and 0x7F) or 0x80)
            out.write(len and 0xFF)
        }
    }

    private fun writeResourceMap(resourceIds: List<Int>): ByteArray {
        val chunkSize = 8 + resourceIds.size * 4
        val out = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(RES_XML_RESOURCE_MAP_TYPE.toShort())
        out.putShort(8)
        out.putInt(chunkSize)
        for (id in resourceIds) out.putInt(id)
        return out.array()
    }

    private fun writeNamespaceChunk(
        outStream: ByteArrayOutputStream,
        isStart: Boolean,
        line: Int,
        prefixIdx: Int,
        uriIdx: Int
    ) {
        val buf = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort((if (isStart) RES_XML_START_NAMESPACE_TYPE else RES_XML_END_NAMESPACE_TYPE).toShort())
        buf.putShort(16)
        buf.putInt(24)
        buf.putInt(line)
        buf.putInt(-1)
        buf.putInt(prefixIdx)
        buf.putInt(uriIdx)
        outStream.write(buf.array())
    }
}
