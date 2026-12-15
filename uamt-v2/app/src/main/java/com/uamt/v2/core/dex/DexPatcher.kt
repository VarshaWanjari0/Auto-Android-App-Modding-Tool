package com.uamt.v2.core.dex

import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.DexFile
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableExceptionHandler
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableTryBlock
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.writer.io.DexDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream

/**
 * Fast in-process DEX bytecode patcher & merger powered by Google's smali-dexlib2 (DEX 035..040+).
 *
 * Optimizations for low-RAM / multi-DEX games:
 *  1) Byte-scans the raw .dex first (~10ms) to skip non-matching DEX files without parsing them.
 *  2) Streams unmodified ClassDefs directly into DexPool instead of cloning 10,000+ classes in RAM.
 *  3) Uses an in-memory DexDataStore to avoid FileDataStore's 50,000+ unbuffered flash syscalls.
 */
object DexPatcher {

    private const val ACC_STATIC = 0x0008
    private const val ACC_CONSTRUCTOR = 0x10000

    data class PatchResult(
        val patched: Boolean,
        val activityFound: Boolean,
        val detail: String = ""
    )

    private class FastMemoryDexStore(initialCapacity: Int) : DexDataStore {
        private var buf = ByteArray(initialCapacity.coerceAtLeast(65536))
        private var maxSize = 0

        private fun ensure(needed: Int) {
            if (needed <= buf.size) return
            var newCap = buf.size
            while (newCap < needed) newCap = newCap shl 1
            buf = buf.copyOf(newCap)
        }

        override fun outputAt(offset: Int): OutputStream = object : OutputStream() {
            private var pos = offset
            override fun write(b: Int) {
                ensure(pos + 1)
                buf[pos++] = b.toByte()
                if (pos > maxSize) maxSize = pos
            }

            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len <= 0) return
                ensure(pos + len)
                System.arraycopy(b, off, buf, pos, len)
                pos += len
                if (pos > maxSize) maxSize = pos
            }
        }

        override fun readAt(offset: Int): InputStream {
            val safeOff = offset.coerceIn(0, maxSize)
            return ByteArrayInputStream(buf, safeOff, maxSize - safeOff)
        }

        fun writeToFile(out: File) {
            out.parentFile?.mkdirs()
            FileOutputStream(out).use { it.write(buf, 0, maxSize) }
        }

        override fun close() {}
    }

    fun writeClassesToDex(opcodes: com.android.tools.smali.dexlib2.Opcodes, classes: Iterable<ClassDef>, output: File, sizeHint: Int = 65536) {
        val pool = DexPool(opcodes)
        for (c in classes) pool.internClass(c)
        val store = FastMemoryDexStore(sizeHint)
        pool.writeTo(store)
        store.writeToFile(output)
    }

    /**
     * Fast raw byte scan (~5-15ms) over any InputStream (e.g. directly from ZipFile without
     * extracting the .dex to disk!) to skip non-matching DEX files on big multi-dex games.
     */
    fun mayContainClassStream(input: InputStream, classNameOrDescriptor: String): Boolean {
        val desc = if (classNameOrDescriptor.startsWith("L")) {
            classNameOrDescriptor
        } else {
            "L" + classNameOrDescriptor.replace('.', '/') + ";"
        }
        if (desc.any { it.code >= 0x80 }) return true
        val needle = desc.toByteArray(Charsets.US_ASCII)
        if (needle.isEmpty()) return true

        val overlap = needle.size - 1
        val chunkSize = 128 * 1024
        val buf = ByteArray(chunkSize + overlap)
        var carry = 0
        while (true) {
            val n = input.read(buf, carry, chunkSize)
            if (n <= 0) break
            val limit = carry + n
            if (indexOfBytes(buf, limit, needle) >= 0) return true
            if (limit >= overlap && overlap > 0) {
                System.arraycopy(buf, limit - overlap, buf, 0, overlap)
                carry = overlap
            } else {
                carry = 0
            }
        }
        return false
    }

    fun mayContainClass(dexFile: File, classNameOrDescriptor: String): Boolean =
        FileInputStream(dexFile).use { mayContainClassStream(it, classNameOrDescriptor) }

    private fun indexOfBytes(haystack: ByteArray, limit: Int, needle: ByteArray): Int {
        val maxStart = limit - needle.size
        val first = needle[0]
        var i = 0
        while (i <= maxStart) {
            if (haystack[i] == first) {
                var j = 1
                while (j < needle.size && haystack[i + j] == needle[j]) j++
                if (j == needle.size) return i
            }
            i++
        }
        return -1
    }

    fun patchLoadLibrary(
        dexFile: File,
        output: File,
        activityClassName: String,
        libName: String
    ): PatchResult {
        val targetType = "L" + activityClassName.replace('.', '/') + ";"
        if (!mayContainClass(dexFile, targetType)) {
            return PatchResult(patched = false, activityFound = false, detail = "class not in this dex")
        }

        val dex: DexFile = DexFileFactory.loadDexFile(dexFile, null)
        var foundTarget = false
        var patchedOk = false
        var detailMsg = ""

        val pool = DexPool(dex.opcodes)
        for (classDef in dex.classes) {
            if (classDef.type == targetType) {
                foundTarget = true
                val (updated, msg) = injectLoadLibraryIntoClass(classDef, libName)
                patchedOk = updated != null
                detailMsg = msg
                pool.internClass(updated ?: classDef)
            } else {
                pool.internClass(classDef)
            }
        }

        if (!foundTarget) {
            return PatchResult(patched = false, activityFound = false, detail = "class not in this dex")
        }
        if (!patchedOk) {
            return PatchResult(patched = false, activityFound = true, detail = detailMsg)
        }

        val store = FastMemoryDexStore((dexFile.length() + 4096).toInt())
        pool.writeTo(store)
        store.writeToFile(output)
        return PatchResult(
            patched = output.exists() && output.length() > 0,
            activityFound = true,
            detail = detailMsg
        )
    }

    /**
     * Reusable helper for future ModFeatures (Toast, Dialog, etc.):
     * prepends a zero-arg static void call into Activity.onCreate(Bundle).
     */
    fun injectZeroArgStaticHook(
        dexFile: File,
        output: File,
        targetClassName: String,
        hookClassDescriptor: String,
        hookMethodName: String
    ): Boolean {
        val targetType = "L" + targetClassName.replace('.', '/') + ";"
        if (!mayContainClass(dexFile, targetType)) return false

        val dex: DexFile = DexFileFactory.loadDexFile(dexFile, null)
        var modified = false
        val pool = DexPool(dex.opcodes)

        for (classDef in dex.classes) {
            if (classDef.type != targetType) {
                pool.internClass(classDef)
            } else {
                val methods = classDef.methods.map { ImmutableMethod.of(it) }.toMutableList()
                val idx = methods.indexOfFirst { isBundleOnCreate(it) }
                if (idx >= 0) {
                    val m = methods[idx]
                    val impl = m.implementation
                    if (impl != null) {
                        val hookInstr = ImmutableInstruction35c(
                            Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                            ImmutableMethodReference(hookClassDescriptor, hookMethodName, emptyList(), "V")
                        )
                        val newInstrs = listOf(hookInstr) + impl.instructions
                        val newTryBlocks = shiftTryBlocks(impl.tryBlocks, 3)
                        methods[idx] = ImmutableMethod(
                            m.definingClass, m.name, m.parameters, m.returnType,
                            m.accessFlags, m.annotations, m.hiddenApiRestrictions,
                            ImmutableMethodImplementation(impl.registerCount, newInstrs, newTryBlocks, emptyList())
                        )
                        modified = true
                    }
                }
                pool.internClass(wrapClass(classDef, methods))
            }
        }
        if (!modified) return false
        val store = FastMemoryDexStore((dexFile.length() + 4096).toInt())
        pool.writeTo(store)
        store.writeToFile(output)
        return true
    }

    /**
     * Reusable helper for future ModFeatures (DocumentsProvider, ToastHelper, etc.):
     * merges classes from a compiled helper .dex into an existing .dex file.
     */
    fun mergeDexClasses(baseDex: File, extraClassesDex: File, output: File) {
        val base = DexFileFactory.loadDexFile(baseDex, null)
        val extra = DexFileFactory.loadDexFile(extraClassesDex, null)
        val seen = HashSet<String>()
        val pool = DexPool(base.opcodes)
        for (c in base.classes) {
            if (seen.add(c.type)) pool.internClass(c)
        }
        for (c in extra.classes) {
            if (seen.add(c.type)) pool.internClass(c)
        }
        val store = FastMemoryDexStore((baseDex.length() + extraClassesDex.length() + 4096).toInt())
        pool.writeTo(store)
        store.writeToFile(output)
    }

    private fun injectLoadLibraryIntoClass(classDef: ClassDef, libName: String): Pair<ImmutableClassDef?, String> {
        val methods = classDef.methods.map { ImmutableMethod.of(it) }.toMutableList()

        val onCreateIdx = methods.indexOfFirst { isBundleOnCreate(it) && it.implementation != null }
        if (onCreateIdx >= 0) {
            val patched = prependLoadLibrary(methods[onCreateIdx], libName)
            if (patched != null) {
                methods[onCreateIdx] = patched
                return wrapClass(classDef, methods) to "injected into onCreate(Bundle)"
            }
        }

        val clinitIdx = methods.indexOfFirst { it.name == "<clinit>" && it.implementation != null }
        if (clinitIdx >= 0) {
            val patched = prependLoadLibrary(methods[clinitIdx], libName)
            if (patched != null) {
                methods[clinitIdx] = patched
                return wrapClass(classDef, methods) to "injected into <clinit>()"
            }
            return null to "onCreate/<clinit> register limit exceeded"
        }

        val clinitImpl = ImmutableMethodImplementation(
            1,
            listOf(
                ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(libName)),
                ImmutableInstruction35c(
                    Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0,
                    ImmutableMethodReference(
                        "Ljava/lang/System;", "loadLibrary", listOf("Ljava/lang/String;"), "V"
                    )
                ),
                ImmutableInstruction10x(Opcode.RETURN_VOID)
            ),
            emptyList(),
            emptyList()
        )
        methods += ImmutableMethod(
            classDef.type,
            "<clinit>",
            emptyList(),
            "V",
            ACC_STATIC or ACC_CONSTRUCTOR,
            emptySet(),
            emptySet(),
            clinitImpl
        )
        return wrapClass(classDef, methods) to "added <clinit>() loadLibrary"
    }

    private fun isBundleOnCreate(method: Method): Boolean {
        if (method.name != "onCreate") return false
        val params = method.parameters
        return params.size == 1 && params[0].type == "Landroid/os/Bundle;"
    }

    private fun prependLoadLibrary(method: Method, libName: String): ImmutableMethod? {
        val impl = method.implementation ?: return null
        val isStatic = (method.accessFlags and ACC_STATIC) != 0
        var paramWords = if (isStatic) 0 else 1
        for (p in method.parameters) {
            val t = p.type
            paramWords += if (t == "J" || t == "D") 2 else 1
        }
        val regCount = impl.registerCount
        val scratch: Int
        val newRegCount: Int
        if (regCount > paramWords) {
            scratch = 0
            newRegCount = regCount
        } else {
            scratch = regCount
            newRegCount = regCount + 1
        }

        if (scratch > 255) return null

        val loadRef = ImmutableMethodReference(
            "Ljava/lang/System;", "loadLibrary", listOf("Ljava/lang/String;"), "V"
        )
        val existingInstrs = impl.instructions.toList()
        val instrs = ArrayList<Instruction>(existingInstrs.size + 2)
        instrs += ImmutableInstruction21c(Opcode.CONST_STRING, scratch, ImmutableStringReference(libName))
        val invokeCodeUnits: Int
        if (scratch <= 15) {
            instrs += ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, scratch, 0, 0, 0, 0, loadRef)
            invokeCodeUnits = 3
        } else {
            instrs += ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE, scratch, 1, loadRef)
            invokeCodeUnits = 3
        }
        val insertedUnits = 3 + invokeCodeUnits
        instrs.addAll(existingInstrs)

        val tryBlocks = shiftTryBlocks(impl.tryBlocks, insertedUnits)
        return ImmutableMethod(
            method.definingClass,
            method.name,
            method.parameters,
            method.returnType,
            method.accessFlags,
            method.annotations,
            method.hiddenApiRestrictions,
            ImmutableMethodImplementation(newRegCount, instrs, tryBlocks, emptyList())
        )
    }

    internal fun shiftTryBlocks(
        tryBlocks: Iterable<TryBlock<out ExceptionHandler>>,
        delta: Int
    ): List<ImmutableTryBlock> = tryBlocks.map { tb ->
        val shiftedHandlers = tb.exceptionHandlers.map { eh ->
            ImmutableExceptionHandler(eh.exceptionType, eh.handlerCodeAddress + delta)
        }
        ImmutableTryBlock(tb.startCodeAddress + delta, tb.codeUnitCount, shiftedHandlers)
    }

    private fun wrapClass(classDef: ClassDef, methods: List<Method>): ImmutableClassDef =
        ImmutableClassDef(
            classDef.type,
            classDef.accessFlags,
            classDef.superclass,
            classDef.interfaces,
            classDef.sourceFile,
            classDef.annotations,
            classDef.fields,
            methods
        )
}
