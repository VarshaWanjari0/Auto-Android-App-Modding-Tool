package com.uamt.v2

import android.app.Application
import com.uamt.v2.core.storage.StorageHelper

class UamtApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Clean leftover temp directories from killed runs without touching cached gadgets or outputs
        runCatching {
            cacheDir.listFiles()?.forEach { f ->
                if (f.name.startsWith("work_") || f.name.startsWith("dl") || f.name == "picked") {
                    if (System.currentTimeMillis() - f.lastModified() > 3600_000L) {
                        f.deleteRecursively()
                    }
                }
            }
            StorageHelper.gadgetDir(this)
        }
    }
}
