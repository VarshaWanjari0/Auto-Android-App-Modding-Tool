package com.uamt.v2.features

import com.uamt.v2.core.model.PayloadType
import com.uamt.v2.core.pipeline.ModFeature

/**
 * Central plugin registry.
 *
 * Extra ModFeatures added here automatically appear as toggleable cards in the Inject tab
 * and execute inside the single-pass PipelineRunner.
 */
object FeatureRegistry {

    private val fridaFeature = FridaInjectFeature()
    private val customSoFeature = CustomSoFeature()

    val extraFeatures: List<ModFeature> = listOf(
        DebuggableFeature(),
        AllowBackupFeature(),
        CleartextHttpFeature()
    )

    fun resolveForRun(payloadType: PayloadType, enabledExtraIds: Set<String>): List<ModFeature> {
        val list = mutableListOf<ModFeature>()
        when (payloadType) {
            PayloadType.FRIDA -> list += fridaFeature
            PayloadType.CUSTOM_SO -> list += customSoFeature
            PayloadType.NONE -> Unit
        }
        extraFeatures.filterTo(list) { it.id in enabledExtraIds }
        return list
    }
}
