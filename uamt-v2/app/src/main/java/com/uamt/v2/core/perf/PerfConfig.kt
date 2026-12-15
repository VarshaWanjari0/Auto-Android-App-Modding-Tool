package com.uamt.v2.core.perf

import android.app.ActivityManager
import android.content.Context
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Dynamically tunes thread pool sizes based on the device's CPU cores and available RAM.
 * Uses more cores on capable devices while capping heavy tasks on low-RAM phones to prevent OOM.
 */
object PerfConfig {

    data class Profile(
        val cpuCores: Int,
        val totalRamMb: Long,
        val availRamMb: Long,
        val lowMemory: Boolean,
        val ioWorkers: Int,
        val heavyWorkers: Int
    ) {
        fun summary(): String =
            "$cpuCores cores • ${availRamMb}MB/${totalRamMb}MB free RAM → $heavyWorkers heavy / $ioWorkers I/O workers"
    }

    fun profile(context: Context): Profile {
        val cores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(memInfo)

        val totalMb = (memInfo.totalMem / (1024L * 1024L)).coerceAtLeast(1024L)
        val availMb = (memInfo.availMem / (1024L * 1024L)).coerceAtLeast(256L)
        val lowMem = memInfo.lowMemory

        val ioWorkers = when {
            lowMem || availMb < 350L -> 2
            else -> cores.coerceIn(2, 6)
        }

        val heavyWorkers = when {
            lowMem || totalMb <= 3200L || availMb < 450L -> 2
            totalMb <= 6200L -> (cores / 2).coerceIn(2, 4)
            else -> (cores - 1).coerceIn(3, 6)
        }

        return Profile(
            cpuCores = cores,
            totalRamMb = totalMb,
            availRamMb = availMb,
            lowMemory = lowMem,
            ioWorkers = ioWorkers,
            heavyWorkers = heavyWorkers
        )
    }

    fun <T, R> mapParallel(items: List<T>, workers: Int, block: (T) -> R): List<R> {
        if (items.isEmpty()) return emptyList()
        if (items.size == 1 || workers <= 1) return items.map(block)

        val poolSize = minOf(workers, items.size)
        val executor: ExecutorService = Executors.newFixedThreadPool(poolSize)
        return try {
            val futures = executor.invokeAll(items.map { item -> Callable { block(item) } })
            futures.map { it.get() }
        } finally {
            executor.shutdownNow()
        }
    }
}
