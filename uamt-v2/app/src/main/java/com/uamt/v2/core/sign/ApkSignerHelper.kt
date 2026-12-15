package com.uamt.v2.core.sign

import android.content.Context
import com.android.apksig.ApkSigner
import java.io.File

/**
 * Signs aligned APKs using Google's official apksig library (v1 + v2 + v3 enabled by default).
 */
object ApkSignerHelper {

    fun sign(context: Context, inputApk: File, outputApk: File) {
        val key = KeyManager.getOrCreateKey(context)
        val signerConfig = ApkSigner.SignerConfig.Builder(
            "UAMT",
            key.privateKey,
            listOf(key.certificate)
        ).build()

        outputApk.parentFile?.mkdirs()
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(inputApk)
            .setOutputApk(outputApk)
            .setCreatedBy("UAMT V2")
            .build()
            .sign()
    }
}
