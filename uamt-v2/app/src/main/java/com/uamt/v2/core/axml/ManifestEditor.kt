package com.uamt.v2.core.axml

import com.uamt.v2.core.axml.AxmlCodec.ANDROID_NS
import com.uamt.v2.core.axml.AxmlCodec.AxmlDocument
import com.uamt.v2.core.axml.AxmlCodec.TYPE_INT_BOOLEAN
import com.uamt.v2.core.axml.AxmlCodec.TYPE_INT_DEC
import com.uamt.v2.core.axml.AxmlCodec.TYPE_INT_HEX
import com.uamt.v2.core.axml.AxmlCodec.TYPE_REFERENCE
import com.uamt.v2.core.axml.AxmlCodec.TYPE_STRING
import com.uamt.v2.core.axml.AxmlCodec.XmlAttr
import com.uamt.v2.core.axml.AxmlCodec.XmlElement

/**
 * High-level helper over [AxmlDocument] for reading & editing AndroidManifest.xml.
 *
 * Powers V1 manifest inspection + auto-INTERNET today, and already exposes
 * clean helpers for DocumentsProvider, debuggable, allowBackup, cleartext HTTP,
 * version/package overrides, etc. for future ModFeature plugins.
 */
class ManifestEditor(val doc: AxmlDocument) {

    companion object {
        // Standard android.R.attr resource IDs used when adding attributes not yet in the manifest
        private val KNOWN_ANDROID_ATTR_IDS = mapOf(
            "name" to 0x01010003,
            "permission" to 0x01010006,
            "exported" to 0x01010010,
            "authorities" to 0x01010018,
            "grantUriPermissions" to 0x0101001b,
            "debuggable" to 0x0101000f,
            "allowBackup" to 0x01010280,
            "usesCleartextTraffic" to 0x010104ec,
            "extractNativeLibs" to 0x010104ea,
            "label" to 0x01010001,
            "versionCode" to 0x0101021b,
            "versionName" to 0x0101021c,
            "minSdkVersion" to 0x0101020c,
            "targetSdkVersion" to 0x01010270
        )
    }

    private var modified = false
    fun isModified(): Boolean = modified

    val packageName: String?
        get() = doc.root.attr(null, "package")?.stringValue

    val versionName: String?
        get() = doc.root.androidAttr("versionName")?.stringValue

    val versionCode: Long?
        get() {
            val attr = doc.root.androidAttr("versionCode") ?: return null
            return if (attr.type == TYPE_INT_DEC || attr.type == TYPE_INT_HEX) attr.data.toLong() else null
        }

    val minSdk: Int?
        get() = doc.root.child("uses-sdk")?.androidAttr("minSdkVersion")?.let {
            if (it.type == TYPE_INT_DEC || it.type == TYPE_INT_HEX) it.data else null
        }

    val targetSdk: Int?
        get() = doc.root.child("uses-sdk")?.androidAttr("targetSdkVersion")?.let {
            if (it.type == TYPE_INT_DEC || it.type == TYPE_INT_HEX) it.data else null
        }

    val applicationElement: XmlElement?
        get() = doc.root.child("application")

    val applicationClass: String?
        get() = qualifyClassName(applicationElement?.androidAttr("name")?.stringValue)

    val debuggable: Boolean
        get() = applicationElement?.androidAttr("debuggable")?.let {
            it.type == TYPE_INT_BOOLEAN && it.data != 0
        } ?: false

    val extractNativeLibs: Boolean?
        get() = applicationElement?.androidAttr("extractNativeLibs")?.let {
            if (it.type == TYPE_INT_BOOLEAN) it.data != 0 else null
        }

    fun resolveLabel(arscBytes: ByteArray?): String? {
        val attr = applicationElement?.androidAttr("label") ?: return null
        return when (attr.type) {
            TYPE_STRING -> attr.stringValue
            TYPE_REFERENCE -> if (arscBytes != null) ArscReader.resolveString(arscBytes, attr.data) else null
            else -> null
        }
    }

    fun permissions(): List<String> = doc.root.childrenNamed("uses-permission")
        .mapNotNull { it.androidAttr("name")?.stringValue }
        .distinct()

    fun hasPermission(permission: String): Boolean =
        doc.root.childrenNamed("uses-permission").any { it.androidAttr("name")?.stringValue == permission }

    fun addPermission(permission: String): Boolean {
        if (hasPermission(permission)) return false
        val el = XmlElement(namespaceUri = null, name = "uses-permission")
        setAndroidStringAttr(el, "name", permission)
        // Insert before <application> if present
        val appIdx = doc.root.children.indexOfFirst { it.name == "application" }
        if (appIdx >= 0) doc.root.children.add(appIdx, el) else doc.root.children.add(el)
        modified = true
        return true
    }

    fun setApplicationName(className: String) {
        val app = applicationElement ?: return
        setAndroidStringAttr(app, "name", className)
        modified = true
    }

    fun setApplicationBoolAttr(attrName: String, value: Boolean) {
        val app = applicationElement ?: return
        val existing = app.androidAttr(attrName)
        val intVal = if (value) -1 else 0
        if (existing != null) {
            existing.type = TYPE_INT_BOOLEAN
            existing.data = intVal
            existing.stringValue = null
            existing.rawValue = null
            if (existing.resourceId == null) existing.resourceId = KNOWN_ANDROID_ATTR_IDS[attrName]
        } else {
            app.attributes += XmlAttr(
                namespaceUri = ANDROID_NS,
                name = attrName,
                resourceId = KNOWN_ANDROID_ATTR_IDS[attrName],
                type = TYPE_INT_BOOLEAN,
                data = intVal
            )
        }
        modified = true
    }

    fun addProvider(
        className: String,
        authorities: String,
        permission: String? = null,
        exported: Boolean = true,
        grantUriPermissions: Boolean = true,
        intentAction: String? = null
    ) {
        val app = applicationElement ?: return
        val already = app.childrenNamed("provider").any {
            it.androidAttr("name")?.stringValue == className ||
                it.androidAttr("authorities")?.stringValue == authorities
        }
        if (already) return

        val provider = XmlElement(namespaceUri = null, name = "provider")
        setAndroidStringAttr(provider, "name", className)
        setAndroidStringAttr(provider, "authorities", authorities)
        setAndroidBoolAttr(provider, "exported", exported)
        setAndroidBoolAttr(provider, "grantUriPermissions", grantUriPermissions)
        if (permission != null) setAndroidStringAttr(provider, "permission", permission)

        if (intentAction != null) {
            val filter = XmlElement(namespaceUri = null, name = "intent-filter")
            val action = XmlElement(namespaceUri = null, name = "action")
            setAndroidStringAttr(action, "name", intentAction)
            filter.children += action
            provider.children += filter
        }
        app.children += provider
        modified = true
    }

    fun findLaunchableActivity(): String? {
        val app = applicationElement ?: return null
        var firstMainActivity: String? = null

        for (tag in app.children) {
            if (tag.name != "activity" && tag.name != "activity-alias") continue
            val rawName = if (tag.name == "activity-alias") {
                tag.androidAttr("targetActivity")?.stringValue
            } else {
                tag.androidAttr("name")?.stringValue
            }
            val qualified = qualifyClassName(rawName) ?: continue

            for (filter in tag.childrenNamed("intent-filter")) {
                val actions = filter.childrenNamed("action").mapNotNull { it.androidAttr("name")?.stringValue }
                val categories = filter.childrenNamed("category").mapNotNull { it.androidAttr("name")?.stringValue }
                val hasMain = "android.intent.action.MAIN" in actions
                val hasLauncher = "android.intent.category.LAUNCHER" in categories ||
                    "android.intent.category.LEANBACK_LAUNCHER" in categories
                if (hasMain && hasLauncher) return qualified
                if (hasMain && firstMainActivity == null) firstMainActivity = qualified
            }
        }
        return firstMainActivity
    }

    fun encode(): ByteArray = doc.encode()

    private fun qualifyClassName(name: String?): String? {
        val n = name?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val pkg = packageName
        return when {
            n.startsWith(".") && !pkg.isNullOrBlank() -> "$pkg$n"
            !n.contains(".") && !pkg.isNullOrBlank() -> "$pkg.$n"
            else -> n
        }
    }

    private fun setAndroidStringAttr(el: XmlElement, name: String, value: String) {
        val existing = el.androidAttr(name)
        if (existing != null) {
            existing.type = TYPE_STRING
            existing.stringValue = value
            existing.rawValue = value
            if (existing.resourceId == null) existing.resourceId = KNOWN_ANDROID_ATTR_IDS[name]
        } else {
            el.attributes += XmlAttr(
                namespaceUri = ANDROID_NS,
                name = name,
                resourceId = KNOWN_ANDROID_ATTR_IDS[name],
                type = TYPE_STRING,
                data = 0,
                stringValue = value,
                rawValue = value
            )
        }
    }

    private fun setAndroidBoolAttr(el: XmlElement, name: String, value: Boolean) {
        val intVal = if (value) -1 else 0
        el.attributes += XmlAttr(
            namespaceUri = ANDROID_NS,
            name = name,
            resourceId = KNOWN_ANDROID_ATTR_IDS[name],
            type = TYPE_INT_BOOLEAN,
            data = intVal
        )
    }
}
