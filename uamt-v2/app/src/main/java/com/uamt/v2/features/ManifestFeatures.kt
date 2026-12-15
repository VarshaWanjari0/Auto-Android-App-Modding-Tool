package com.uamt.v2.features

import com.uamt.v2.core.pipeline.ModFeature
import com.uamt.v2.core.pipeline.ModSession

class DebuggableFeature : ModFeature {
    override val id: String = "manifest_debuggable"
    override val title: String = "Force Debuggable"
    override val description: String = "Sets android:debuggable=\"true\" in AndroidManifest.xml"

    override fun apply(session: ModSession) {
        session.manifest.setApplicationBoolAttr("debuggable", true)
        session.log("Manifest: set android:debuggable=true")
    }
}

class AllowBackupFeature : ModFeature {
    override val id: String = "manifest_backup"
    override val title: String = "Allow Backup"
    override val description: String = "Sets android:allowBackup=\"true\" for ADB/data backup"

    override fun apply(session: ModSession) {
        session.manifest.setApplicationBoolAttr("allowBackup", true)
        session.log("Manifest: set android:allowBackup=true")
    }
}

class CleartextHttpFeature : ModFeature {
    override val id: String = "manifest_cleartext"
    override val title: String = "Allow Cleartext HTTP"
    override val description: String = "Sets android:usesCleartextTraffic=\"true\" for HTTP capture"

    override fun apply(session: ModSession) {
        session.manifest.setApplicationBoolAttr("usesCleartextTraffic", true)
        session.log("Manifest: set android:usesCleartextTraffic=true")
    }
}
