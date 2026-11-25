const params = new URLSearchParams(window.location.search);
const targetUrl = params.get("url");
const decodedUrl = targetUrl ? decodeURIComponent(targetUrl) : null;
const tabIdParam = params.get("tabId");
const tabId = tabIdParam !== null ? Number(tabIdParam) : null;

const checkingUrlChip = document.getElementById("checkingUrlChip");
if (checkingUrlChip && decodedUrl) {
    try {
        const u = new URL(decodedUrl);
        checkingUrlChip.textContent = u.hostname + (u.pathname !== "/" ? u.pathname : "");
        checkingUrlChip.title = decodedUrl;
    } catch {
        checkingUrlChip.textContent = decodedUrl;
    }
}

function goToWarning(level, score) {
    const warningUrl =
        chrome.runtime.getURL("warning.html") +
        "?url=" + encodeURIComponent(decodedUrl) +
        "&level=" + encodeURIComponent(level) +
        "&score=" + encodeURIComponent(String(score)) +
        "&tabId=" + encodeURIComponent(String(tabId));
    window.location.replace(warningUrl);
}

if (!decodedUrl) {
    const statusDesc = document.getElementById("statusDesc");
    if (statusDesc) statusDesc.textContent = "Invalid or empty URL parameter.";
} else {
    chrome.runtime.sendMessage({ type: "PG_CHECK_NOW", url: decodedUrl, tabId: tabId },
        function(response) {
            if (chrome.runtime.lastError || !response || !response.ok) {
                // If service worker check fails, fail-open smoothly to prevent shaking/freezing
                window.location.replace(decodedUrl);
                return;
            }

            if (response.safe) {
                // Instantly navigate to clean site
                window.location.replace(decodedUrl);
            } else {
                goToWarning(response.level, response.score);
            }
        }
    );
}
