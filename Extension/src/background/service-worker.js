import { predictFast, investigateURL } from "../api/client";
import { setCachedResult, getCachedResult } from "../utils/storage";
import { analyzeUrlLocally } from "../utils/localDetector";

const BADGE_COLORS = {
    RED: "#dc2626",
    YELLOW: "#f59e0b",
    GREEN: "#16a34a",
    UNKNOWN: "#9ca3af",
};

const inFlight = new Map();
const bypassed = new Map();
const suppressUntil = new Map();
const SUPPRESS_WINDOW_MS = 60000; // 60s bypass to eliminate shaking/redirect loops

const SKIP_PREFIXES = [
    "chrome://", "chrome-extension://", "about:", "edge://", "brave://",
    "devtools://", "view-source:", "file://", "data:", "blob:",
    "moz-extension://", "javascript:",
];

const ALLOWLIST = [
    "google.com", "youtube.com", "facebook.com", "github.com", "microsoft.com",
    "apple.com", "amazon.com", "wikipedia.org", "twitter.com", "x.com",
    "instagram.com", "linkedin.com", "netflix.com", "yahoo.com", "bing.com",
    "cloudflare.com", "vercel.app", "whatsapp.com", "reddit.com"
];

function shouldSkip(url) {
    if (!url) return true;
    const lower = url.toLowerCase();
    if (SKIP_PREFIXES.some((p) => lower.startsWith(p))) return true;
    if (lower.includes("warning.html") || lower.includes("checking.html")) return true;
    return !(lower.startsWith("http://") || lower.startsWith("https://"));
}

function isWellFormed(url) {
    try {
        new URL(url);
        return true;
    } catch {
        return false;
    }
}

function isBypassed(tabId, url) {
    const until = suppressUntil.get(tabId);
    if (until && Date.now() < until) return true;

    const set = bypassed.get(tabId);
    if (!set) return false;

    // Check exact or base host
    try {
        const h = new URL(url).hostname;
        return set.has(url) || set.has(h);
    } catch {
        return set.has(url);
    }
}

function addBypass(tabId, url) {
    if (!bypassed.has(tabId)) bypassed.set(tabId, new Set());
    const set = bypassed.get(tabId);
    set.add(url);
    try {
        set.add(new URL(url).hostname);
    } catch {}
    if (set.size > 50) set.delete(set.values().next().value);
    suppressUntil.set(tabId, Date.now() + SUPPRESS_WINDOW_MS);
}

function setBadge(tabId, level) {
    const text = level === "RED" ? "!" : level === "YELLOW" ? "?" : "";
    chrome.action.setBadgeText({ tabId, text }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({
        tabId,
        color: BADGE_COLORS[level] || BADGE_COLORS.UNKNOWN,
    }).catch(() => {});
}

function sendToChecking(tabId, url) {
    if (shouldSkip(url)) return;
    if (!isWellFormed(url)) return;
    if (isBypassed(tabId, url)) return;
    if (inFlight.get(tabId) === url) return;

    // Fast allowlist pre-filter: Never intercept trusted sites!
    try {
        const hostname = new URL(url).hostname.toLowerCase();
        if (ALLOWLIST.some((d) => hostname === d || hostname.endsWith("." + d))) {
            addBypass(tabId, url);
            setBadge(tabId, "GREEN");
            return;
        }
    } catch {}

    inFlight.set(tabId, url);

    const checkingUrl =
        chrome.runtime.getURL("checking.html") +
        "?url=" + encodeURIComponent(url) +
        "&tabId=" + encodeURIComponent(String(tabId));

    chrome.tabs.update(tabId, { url: checkingUrl });
}

async function runFastCheck(tabId, url) {
    // 1. Check local detector first for zero latency
    const local = analyzeUrlLocally(url);

    // If verified allowlist or benign format, release tab immediately
    if (local && local.alert_level === "GREEN") {
        addBypass(tabId, url);
        setBadge(tabId, "GREEN");
        await setCachedResult(url, local);
        if (inFlight.get(tabId) === url) inFlight.delete(tabId);
        return { ok: true, safe: true, level: "GREEN", score: local.fused_score };
    }

    // 2. Query cloud API with fast 2.5s timeout
    try {
        const result = await predictFast(url, 2500);
        const level = (result && result.alert_level) || local.alert_level || "UNKNOWN";
        const score = Number(result?.fused_score) || local.fused_score;

        const normalized = { ...result, fused_score: score, alert_level: level };
        await setCachedResult(url, normalized);
        setBadge(tabId, level);

        if (level === "RED" || level === "YELLOW") {
            return { ok: true, safe: false, level, score };
        }

        addBypass(tabId, url);
        return { ok: true, safe: true, level, score };

    } catch (err) {
        // Fall back seamlessly to local AI engine verdict
        await setCachedResult(url, local);
        setBadge(tabId, local.alert_level);

        if (local.alert_level === "RED" || local.alert_level === "YELLOW") {
            return { ok: true, safe: false, level: local.alert_level, score: local.fused_score };
        }

        addBypass(tabId, url);
        return { ok: true, safe: true, level: "GREEN", score: local.fused_score };

    } finally {
        if (inFlight.get(tabId) === url) inFlight.delete(tabId);
    }
}

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    if (details.frameId !== 0) return;
    sendToChecking(details.tabId, details.url);
});

chrome.tabs.onRemoved.addListener((tabId) => {
    inFlight.delete(tabId);
    bypassed.delete(tabId);
    suppressUntil.delete(tabId);
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg && msg.type === "PG_CHECK_NOW") {
        const tabId =
            msg.tabId !== undefined && msg.tabId !== null ?
            msg.tabId :
            (sender.tab && sender.tab.id);
        if (tabId == null || !msg.url) {
            sendResponse({ ok: false, error: "missing tabId or url" });
            return true;
        }
        runFastCheck(tabId, msg.url).then(sendResponse);
        return true;
    }

    if (msg && msg.type === "PG_PROCEED_ANYWAY") {
        const tabId =
            msg.tabId !== undefined && msg.tabId !== null ?
            msg.tabId :
            (sender.tab && sender.tab.id);
        if (tabId != null && msg.url) {
            addBypass(tabId, msg.url);
            chrome.tabs.update(tabId, { url: msg.url });
        }
        sendResponse({ ok: true });
        return true;
    }

    if (msg && msg.type === "PG_INVESTIGATE") {
        investigateURL(msg.url)
            .then((data) => sendResponse({ ok: true, data }))
            .catch((e) => sendResponse({ ok: false, error: String((e && e.message) || e) }));
        return true;
    }

    return false;
});
