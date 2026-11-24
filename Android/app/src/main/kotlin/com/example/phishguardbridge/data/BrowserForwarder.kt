package com.example.phishguardbridge.data

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri

object BrowserForwarder {

    private val KNOWN_BROWSER_PACKAGES = listOf(
        "com.android.chrome",
        "com.sec.android.app.sbrowser",
        "org.mozilla.firefox",
        "com.microsoft.emmx",
        "com.brave.browser",
        "com.opera.browser",
        "com.duckduckgo.mobile.android",
        "com.google.android.apps.chrome"
    )

    fun openUrlInRealBrowser(context: Context, urlStr: String) {
        val uri = Uri.parse(urlStr)
        val pm = context.packageManager
        val myPackage = context.packageName

        val queryIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://google.com"))
        val resolveList = pm.queryIntentActivities(queryIntent, PackageManager.MATCH_ALL)
            .filter { it.activityInfo.packageName != myPackage }

        val preferredPkg = StatsManager.getTargetBrowser(context)

        // 1. If user set a specific target browser in the dashboard
        if (preferredPkg != "CHOOSE_EVERY_TIME" && resolveList.any { it.activityInfo.packageName == preferredPkg }) {
            val directIntent = Intent(Intent.ACTION_VIEW, uri).apply {
                setPackage(preferredPkg)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(directIntent)
            return
        }

        // 2. Look for installed browsers from the query list
        val browserPackages = resolveList.map { it.activityInfo.packageName }.distinct()

        if (browserPackages.isNotEmpty()) {
            if (browserPackages.size == 1) {
                val directIntent = Intent(Intent.ACTION_VIEW, uri).apply {
                    setPackage(browserPackages[0])
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(directIntent)
                return
            }

            // Create explicit chooser with each real browser intent
            val targetedIntents = browserPackages.map { pkg ->
                Intent(Intent.ACTION_VIEW, uri).apply {
                    setPackage(pkg)
                }
            }.toMutableList()

            val initialIntent = targetedIntents.removeAt(0)
            val chooserIntent = Intent.createChooser(initialIntent, "Open with").apply {
                if (targetedIntents.isNotEmpty()) {
                    putExtra(Intent.EXTRA_INITIAL_INTENTS, targetedIntents.toTypedArray())
                }
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(chooserIntent)
            return
        }

        // 3. Fallback: try known browser packages directly if package query was restricted
        for (pkg in KNOWN_BROWSER_PACKAGES) {
            try {
                pm.getPackageInfo(pkg, 0)
                val directIntent = Intent(Intent.ACTION_VIEW, uri).apply {
                    setPackage(pkg)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(directIntent)
                return
            } catch (_: Exception) {
                // Not installed, continue
            }
        }

        // 4. Ultimate fallback: general view intent without package
        val fallbackIntent = Intent(Intent.ACTION_VIEW, uri).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(fallbackIntent)
    }
}
