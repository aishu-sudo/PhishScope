package com.example.phishguardbridge.data

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit

data class UrlScanResult(
    val url: String,
    val alertLevel: String, // "GREEN", "YELLOW", "RED"
    val fusedScore: Float,
    val isPhishing: Boolean,
    val reason: String,
    val source: String // "CLOUD_API", "LOCAL_ENGINE", or "TIMEOUT_PASS"
)

object LocalDetectionEngine {
    private val ALLOWLIST = setOf(
        "google.com", "youtube.com", "facebook.com", "github.com", "microsoft.com",
        "apple.com", "amazon.com", "wikipedia.org", "twitter.com", "x.com",
        "instagram.com", "linkedin.com", "netflix.com", "yahoo.com", "bing.com"
    )

    private val SUSPICIOUS_WORDS = listOf(
        "login", "verify", "secure", "account", "bank", "update", "signin",
        "password", "confirm", "wallet", "crypto", "bonus", "alert", "support",
        "billing", "service", "validation", "claim", "free"
    )

    private val TARGET_BRANDS = listOf("paypal", "facebook", "google", "apple", "microsoft", "netflix", "amazon", "binance")

    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "cutt.ly", "cutt.us", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "v.gd", "savelinks.me", "ln.run"
    )

    fun analyze(rawUrl: String): UrlScanResult {
        var urlStr = rawUrl.trim()
        if (!urlStr.startsWith("http://") && !urlStr.startsWith("https://")) {
            urlStr = "https://$urlStr"
        }

        val parsed = try {
            URL(urlStr)
        } catch (_: Exception) {
            return UrlScanResult(urlStr, "GREEN", 0.05f, false, "Standard benign format", "LOCAL_ENGINE")
        }

        val hostname = parsed.host.lowercase()
        val parts = hostname.removePrefix("www.").split(".")
        val baseDomain = if (parts.size >= 2) parts.takeLast(2).joinToString(".") else hostname

        val isShortener = SHORTENERS.contains(baseDomain) || SHORTENERS.contains(hostname)
        if (!isShortener && (ALLOWLIST.contains(baseDomain) || ALLOWLIST.contains(hostname))) {
            return UrlScanResult(urlStr, "GREEN", 0.0f, false, "Verified allowlisted organization domain", "LOCAL_ENGINE")
        }

        var riskScore = 0.15f
        val reasons = mutableListOf<String>()

        if (isShortener) {
            riskScore += 0.65f
            reasons.add("Masked URL shortener detected")
        }

        if (Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(hostname)) {
            riskScore += 0.40f
            reasons.add("Raw IP address used instead of domain name")
        }

        if (urlStr.length > 75) {
            riskScore += 0.20f
            reasons.add("Excessively long URL string")
        }

        val hyphenCount = hostname.count { it == '-' }
        if (hyphenCount >= 2) {
            riskScore += 0.25f
            reasons.add("Multiple hyphens in domain ($hyphenCount)")
        }

        val fullPath = (hostname + parsed.path + (parsed.query ?: "")).lowercase()
        var foundWords = 0
        SUSPICIOUS_WORDS.forEach { kw ->
            if (fullPath.contains(kw)) foundWords++
        }
        if (foundWords > 0) {
            riskScore += minOf(0.40f, foundWords * 0.15f)
            reasons.add("Contains phishing lure keywords ($foundWords detected)")
        }

        TARGET_BRANDS.forEach { brand ->
            if (hostname.contains(brand) && !baseDomain.startsWith(brand)) {
                riskScore += 0.45f
                reasons.add("Suspected impersonation of trusted brand '$brand'")
            }
        }

        if (Regex("\\.(xyz|top|club|work|gq|cf|tk|ml|ga|rest|fit|site|live)$", RegexOption.IGNORE_CASE).containsMatchIn(hostname)) {
            riskScore += 0.30f
            reasons.add("High-risk or low-reputation top-level domain (TLD)")
        }

        val finalScore = riskScore.coerceIn(0.02f, 0.99f)
        val alertLevel = when {
            finalScore >= 0.65f -> "RED"
            finalScore >= 0.40f -> "YELLOW"
            else -> "GREEN"
        }

        val reasonText = if (reasons.isNotEmpty()) reasons.joinToString("; ") else "Normal structural profile"
        return UrlScanResult(urlStr, alertLevel, finalScore, alertLevel == "RED", reasonText, "LOCAL_ENGINE")
    }
}

object PhishGuardScanner {
    fun scan(rawUrl: String): UrlScanResult {
        // Fast local AI & heuristic engine (instant 0ms response time)
        return LocalDetectionEngine.analyze(rawUrl)
    }
}
