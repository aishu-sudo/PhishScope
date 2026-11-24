package com.example.phishguardbridge.data

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class ScanStats(
    val totalChecked: Int = 0,
    val safeCount: Int = 0,
    val suspiciousCount: Int = 0,
    val maliciousBlocked: Int = 0,
    val lastScannedUrl: String = "",
    val lastScanResult: String = ""
)

object StatsManager {
    private const val PREFS_NAME = "phishguard_bridge_prefs"
    private const val KEY_TOTAL = "stat_total"
    private const val KEY_SAFE = "stat_safe"
    private const val KEY_SUSPICIOUS = "stat_suspicious"
    private const val KEY_BLOCKED = "stat_blocked"
    private const val KEY_LAST_URL = "stat_last_url"
    private const val KEY_LAST_RESULT = "stat_last_result"
    private const val KEY_TARGET_BROWSER = "stat_target_browser"

    private val _statsFlow = MutableStateFlow(ScanStats())
    val statsFlow: StateFlow<ScanStats> = _statsFlow.asStateFlow()

    private val _targetBrowserFlow = MutableStateFlow<String?>("CHOOSE_EVERY_TIME")
    val targetBrowserFlow: StateFlow<String?> = _targetBrowserFlow.asStateFlow()

    fun init(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        _statsFlow.value = ScanStats(
            totalChecked = prefs.getInt(KEY_TOTAL, 0),
            safeCount = prefs.getInt(KEY_SAFE, 0),
            suspiciousCount = prefs.getInt(KEY_SUSPICIOUS, 0),
            maliciousBlocked = prefs.getInt(KEY_BLOCKED, 0),
            lastScannedUrl = prefs.getString(KEY_LAST_URL, "None") ?: "None",
            lastScanResult = prefs.getString(KEY_LAST_RESULT, "Ready") ?: "Ready"
        )
        _targetBrowserFlow.value = prefs.getString(KEY_TARGET_BROWSER, "CHOOSE_EVERY_TIME")
    }

    fun setTargetBrowser(context: Context, packageName: String) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_TARGET_BROWSER, packageName).apply()
        _targetBrowserFlow.value = packageName
    }

    fun getTargetBrowser(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString(KEY_TARGET_BROWSER, "CHOOSE_EVERY_TIME") ?: "CHOOSE_EVERY_TIME"
    }

    fun recordScan(context: Context, result: UrlScanResult) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val isBlocked = result.isPhishing
        val isYellow = result.alertLevel == "YELLOW"
        val isSafe = result.alertLevel == "GREEN" && !result.isPhishing

        val current = _statsFlow.value
        val updated = current.copy(
            totalChecked = current.totalChecked + 1,
            safeCount = if (isSafe) current.safeCount + 1 else current.safeCount,
            suspiciousCount = if (isYellow) current.suspiciousCount + 1 else current.suspiciousCount,
            maliciousBlocked = if (isBlocked) current.maliciousBlocked + 1 else current.maliciousBlocked,
            lastScannedUrl = result.url,
            lastScanResult = "${result.alertLevel} (${(result.fusedScore * 100).toInt()}%) via ${result.source}"
        )

        prefs.edit()
            .putInt(KEY_TOTAL, updated.totalChecked)
            .putInt(KEY_SAFE, updated.safeCount)
            .putInt(KEY_SUSPICIOUS, updated.suspiciousCount)
            .putInt(KEY_BLOCKED, updated.maliciousBlocked)
            .putString(KEY_LAST_URL, updated.lastScannedUrl)
            .putString(KEY_LAST_RESULT, updated.lastScanResult)
            .apply()

        _statsFlow.value = updated
    }
}
