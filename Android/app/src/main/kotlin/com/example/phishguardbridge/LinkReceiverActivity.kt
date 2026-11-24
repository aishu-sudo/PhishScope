package com.example.phishguardbridge

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import com.example.phishguardbridge.data.BrowserForwarder
import com.example.phishguardbridge.data.PhishGuardScanner
import com.example.phishguardbridge.data.StatsManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Headless Link Interceptor Bridge Activity.
 * Intercepts incoming web link taps without showing any UI when the link is safe.
 * Performs fast cloud prediction with instant client-side fallback (1.8s timeout),
 * passes clean links directly to the user's browser, and triggers WarningActivity only on malicious threats.
 */
class LinkReceiverActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val targetUri: Uri? = intent?.data
        if (targetUri == null) {
            finish()
            return
        }

        val urlStr = targetUri.toString()

        CoroutineScope(Dispatchers.IO).launch {
            // Fast scan via cloud backend or instant local AI/rule engine
            val scanResult = PhishGuardScanner.scan(urlStr)

            // Save telemetry into local stats dashboard
            StatsManager.recordScan(applicationContext, scanResult)

            withContext(Dispatchers.Main) {
                if (scanResult.isPhishing) {
                    // Phishing threat identified -> display Warning screen
                    val warnIntent = Intent(this@LinkReceiverActivity, WarningActivity::class.java).apply {
                        putExtra(WarningActivity.EXTRA_URL, urlStr)
                        putExtra(WarningActivity.EXTRA_SCORE, scanResult.fusedScore)
                        putExtra(WarningActivity.EXTRA_REASON, scanResult.reason)
                        putExtra(WarningActivity.EXTRA_SOURCE, scanResult.source)
                        flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                    }
                    startActivity(warnIntent)
                } else {
                    // Safe / Benign link -> Forward straight to web browser
                    BrowserForwarder.openUrlInRealBrowser(applicationContext, urlStr)
                }
                finish()
            }
        }
    }

    private fun launchDefaultBrowser(uri: Uri) {
        val browserIntent = Intent(Intent.ACTION_VIEW, uri)

        // Find browser packages on device excluding ourselves
        val pm = packageManager
        val resolveInfos = pm.queryIntentActivities(browserIntent, PackageManager.MATCH_ALL)
            .filter { it.activityInfo.packageName != packageName }

        if (resolveInfos.isEmpty()) {
            return
        }

        val preferredPkg = StatsManager.getTargetBrowser(applicationContext)

        // If user set a specific browser and it exists on device
        if (preferredPkg != "CHOOSE_EVERY_TIME" && resolveInfos.any { it.activityInfo.packageName == preferredPkg }) {
            browserIntent.setPackage(preferredPkg)
            browserIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(browserIntent)
            return
        }

        // If only 1 browser is installed on phone, open it directly
        if (resolveInfos.size == 1) {
            browserIntent.setPackage(resolveInfos[0].activityInfo.packageName)
            browserIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(browserIntent)
            return
        }

        // Otherwise show clean Android system chooser containing all other browsers
        val targetedIntents = resolveInfos.map { info ->
            Intent(Intent.ACTION_VIEW, uri).apply {
                setPackage(info.activityInfo.packageName)
            }
        }.toMutableList()

        val chooserIntent = Intent.createChooser(targetedIntents.removeAt(0), "Open with browser").apply {
            putExtra(Intent.EXTRA_INITIAL_INTENTS, targetedIntents.toTypedArray())
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        startActivity(chooserIntent)
    }
}
