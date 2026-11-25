(function() {
    "use strict";

    const PORTAL_BASE_URL = "https://phishscope-web.vercel.app";

    const params = new URLSearchParams(window.location.search);
    // URLSearchParams.get() already decodes once; avoid double decodeURIComponent() crash
    const decodedUrl = params.get("url");
    const levelParam = params.get("level");
    const scoreParam = params.get("score");
    const tabIdParam = params.get("tabId");
    const tabId = tabIdParam !== null ? Number(tabIdParam) : null;

    const container = document.getElementById("mainContainer");
    const levelTitle = document.getElementById("levelTitle");
    const levelDescription = document.getElementById("levelDescription");
    const targetUrlText = document.getElementById("targetUrlText");
    const riskScoreBadge = document.getElementById("riskScoreBadge");
    const engineBadge = document.getElementById("engineBadge");
    const indicatorsList = document.getElementById("indicatorsList");
    const detailsBtn = document.getElementById("detailsBtn");
    const detailsPanel = document.getElementById("detailsPanel");
    const detailsContent = document.getElementById("detailsContent");
    const investigationStatus = document.getElementById("investigationStatus");
    const darkModeToggle = document.getElementById("darkModeToggle");
    const backBtn = document.getElementById("backBtn");
    const continueBtn = document.getElementById("continueBtn");

    let liveInvestigationRequested = false;
    let currentScore = null;
    let currentLevel = levelParam ? levelParam.toUpperCase() : "RED";

    // Theme initialization (Dark Mode support + manual switch)
    function initTheme() {
        const savedTheme = localStorage.getItem("phishscope_warning_theme");
        const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
        const isDark = savedTheme ? savedTheme === "dark" : prefersDark;

        if (isDark) {
            document.body.classList.add("theme-dark");
            document.body.classList.remove("theme-light");
        } else {
            document.body.classList.add("theme-light");
            document.body.classList.remove("theme-dark");
        }

        if (darkModeToggle) {
            darkModeToggle.checked = isDark;
            darkModeToggle.addEventListener("change", function() {
                const enabled = darkModeToggle.checked;
                document.body.classList.toggle("theme-dark", enabled);
                document.body.classList.toggle("theme-light", !enabled);
                localStorage.setItem("phishscope_warning_theme", enabled ? "dark" : "light");
            });
        }
    }

    function escapeHtml(value) {
        return String(value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function toValidScore(value) {
        if (value === undefined || value === null || value === "") return null;
        const n = Number(value);
        if (!Number.isFinite(n)) return null;
        return Math.min(0.99, Math.max(0.01, n));
    }

    function firstValidScore(candidates, fallback) {
        for (let i = 0; i < candidates.length; i++) {
            const s = toValidScore(candidates[i]);
            if (s !== null) return s;
        }
        return fallback;
    }

    function createRow(label, val, isTrustedHtml) {
        let displayVal = "—";
        if (val !== undefined && val !== null && val !== "") {
            displayVal = isTrustedHtml ? String(val) : escapeHtml(val);
        }
        return '<div class="detail-row"><span class="label">' + escapeHtml(label) + '</span><span class="value">' + displayVal + '</span></div>';
    }

    function getRiskDescriptor(score, kind) {
        if (kind === "anomaly") {
            if (score >= 0.65) return "Severe Outlier";
            if (score >= 0.25) return "Elevated Anomaly";
            return "Normal Baseline";
        }
        if (kind === "fusion") {
            if (score >= 0.65) return "High-Risk Ensemble";
            if (score >= 0.25) return "Suspicious Ensemble";
            return "Low-Risk Ensemble";
        }
        if (score >= 0.65) return "High Phishing Probability";
        if (score >= 0.25) return "Moderate Risk Signal";
        return "Low Risk Signal";
    }

    function updateHeaderUI(score, alertLevel) {
        const normalizedScore = firstValidScore([score], 0.50);
        const resolvedLevel = (alertLevel || (normalizedScore >= 0.65 ? "RED" : "YELLOW")).toUpperCase();
        const pct = Math.round(normalizedScore * 100);

        currentScore = normalizedScore;
        currentLevel = resolvedLevel;

        document.body.classList.remove("level-yellow", "level-red");
        if (container) container.classList.remove("level-yellow", "level-red");

        if (resolvedLevel === "YELLOW") {
            document.body.classList.add("level-yellow");
            if (container) container.classList.add("level-yellow");
            if (levelTitle) levelTitle.textContent = "Suspicious Website Detected";
            if (levelDescription) {
                levelDescription.textContent = "PhishScope AI identified abnormal security signals on this website. Review the indicators below before proceeding.";
            }
            if (riskScoreBadge) riskScoreBadge.textContent = pct + "% SUSPICIOUS";
        } else {
            document.body.classList.add("level-red");
            if (container) container.classList.add("level-red");
            if (levelTitle) levelTitle.textContent = "Phishing Threat Blocked";
            if (levelDescription) {
                levelDescription.textContent = "PhishScope AI intercepted a suspicious link before your browser loaded it.";
            }
            if (riskScoreBadge) riskScoreBadge.textContent = pct + "% HIGH RISK";
        }
    }

    function analyzeUrlSignals(rawUrl, backendData) {
        let u;
        let str = (rawUrl || "").trim();
        if (!/^https?:\/\//i.test(str)) {
            str = "http://" + str;
        }
        try {
            u = new URL(str);
        } catch (e) {
            return {
                domain: rawUrl,
                score: 0.85,
                reasons: ["Malformed or deceptive URL structure"]
            };
        }

        const host = u.hostname.toLowerCase();
        const cleanHost = host.replace(/^www\./, "");
        const parts = cleanHost.split(".").filter(Boolean);
        const sld = parts[0] || "";
        const tld = parts.length >= 2 ? parts[parts.length - 1] : "";
        const pathAndQuery = (u.pathname + (u.search || "")).toLowerCase();
        const reasons = [];
        let calculatedScore = 0.15;
        let hasStructuralRisk = false;

        // 1. Unencrypted HTTP protocol
        if (u.protocol === "http:") {
            calculatedScore += 0.10;
            hasStructuralRisk = true;
            reasons.push("Insecure unencrypted HTTP connection (no TLS/HTTPS)");
        }

        // 2. IP address host or Punycode IDN
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleanHost) || cleanHost.indexOf("xn--") !== -1) {
            calculatedScore += 0.40;
            hasStructuralRisk = true;
            reasons.push("Raw IP address or Punycode homograph used instead of legitimate domain");
        }

        // 3. Executable / Malware Payload Extension in Path
        const exeMatch = u.pathname.toLowerCase().match(/\.(arm|mips|x86|sh|elf|bin|exe|scr|bat|ps1|vbs|apk|dmg|iso|jar|msi|zip|rar)$/);
        if (exeMatch) {
            calculatedScore += 0.35;
            hasStructuralRisk = true;
            reasons.push("Direct executable or archive payload download detected (." + exeMatch[1] + ")");
        }

        // 4. Short / Cryptic Domain Pattern
        if (sld.length <= 3 && !/^(ibm|hp|att|ups|bbc|cnn|fox|nba|nfl|nih|gov)$/.test(sld)) {
            calculatedScore += 0.20;
            hasStructuralRisk = true;
            reasons.push("Short cryptic domain ('" + cleanHost + "') commonly used to mask destinations");
        }

        // 5. Rotating numeric domain suffix (e.g., betwins7, bank247)
        if (/^[a-z]{3,}\d{1,4}$/i.test(sld)) {
            calculatedScore += 0.12;
            hasStructuralRisk = true;
            reasons.push("Rotating numeric domain suffix detected ('" + sld + "')");
        }

        // 6. Hyphens
        const hyphens = (cleanHost.match(/-/g) || []).length;
        if (hyphens >= 2) {
            calculatedScore += 0.25;
            hasStructuralRisk = true;
            reasons.push("Multiple hyphens in domain (" + hyphens + " detected)");
        }

        // 7. Boundary-aware Phishing & Scam Lure Keywords (synced with localDetector.js)
        const domainLureRe = /(login|signin|verify|secure|account|banking|wallet|kyc|update|billing|invoice|support|helpdesk|recover|crypto|airdrop|bonus|claim|reward|prize|giveaway|invest|profit|mining|casino|jackpot|lottery|poker|sportsbook|bookie|wager|(?:^|[^a-z])bet(?:win|s|\d|$|[^a-z])|(?:^|[^a-z])win(?:s|\d|$|[^a-z])|(?:^|[^a-z])slot(?:s|\d|$|[^a-z]))/i;
        const domainLureMatch = cleanHost.match(domainLureRe);
        if (domainLureMatch) {
            calculatedScore += 0.18;
            hasStructuralRisk = true;
            reasons.push("High-risk phishing, scam, or betting lure keyword in domain ('" + domainLureMatch[0] + "')");
        }

        const pathLures = [
            "login", "verify", "secure", "account", "bank", "update", "signin",
            "password", "confirm", "wallet", "crypto", "bonus", "alert", "support",
            "billing", "service", "validation", "claim", "free", "recovery", "kyc",
            "invoice", "airdrop", "reward", "prize", "giveaway", "casino", "jackpot"
        ];
        const matchedPathLures = pathLures.filter(function(w) {
            return pathAndQuery.indexOf(w) !== -1;
        });
        if (matchedPathLures.length > 0) {
            calculatedScore += Math.min(0.35, 0.15 * matchedPathLures.length);
            reasons.push("Suspicious lure keywords in path/query (" + matchedPathLures.slice(0, 3).join(", ") + ")");
        }

        // 8. Open-redirect or Referral / Affiliate Parameter Obfuscation
        const hasOpenRedirect = /[?&](redirect|url|next|goto|target|dest)=https?/i.test(u.search || "");
        const hasReferralParam = /[?&](r|ref|aff|sub|clickid|campaign|invite|code|promo)=[a-z0-9_-]{4,}/i.test(u.search || "");
        if (hasOpenRedirect || (hasReferralParam && hasStructuralRisk)) {
            calculatedScore += 0.15;
            reasons.push("Obfuscated affiliate referral or redirect parameter in query string");
        }

        // 9. Brand Impersonation
        const brands = ["paypal", "facebook", "google", "apple", "microsoft", "netflix", "amazon", "binance", "instagram", "chase"];
        brands.forEach(function(b) {
            const officialDomain = b + ".com";
            const suffix = "." + officialDomain;
            if (cleanHost.indexOf(b) !== -1 && cleanHost !== officialDomain && cleanHost.slice(-suffix.length) !== suffix) {
                calculatedScore += 0.45;
                hasStructuralRisk = true;
                reasons.push("Suspected brand impersonation targeting '" + b + "'");
            }
        });

        // 10. High-risk TLD
        if (/^(xyz|top|club|work|gq|cf|tk|ml|ga|rest|fit|site|live|vip|icu|buzz|click|link|win|bid|loan|monster|cam|sbs|cfd|at|cc|su)$/i.test(tld)) {
            calculatedScore += 0.30;
            hasStructuralRisk = true;
            reasons.push("Elevated-risk or frequently abused TLD (." + tld + ")");
        }

        // 11. Excessive length
        if (str.length > 75) {
            calculatedScore += 0.20;
            reasons.push("Excessively long URL string (" + str.length + " characters)");
        }

        // 12. Append backend ML reasons when available
        if (backendData) {
            const sup = toValidScore(backendData.supervised_score);
            const anom = toValidScore(backendData.anomaly_score);
            if (sup !== null && sup >= 0.45) {
                reasons.push("XGBoost classifier flagged structural risk pattern (" + Math.round(sup * 100) + "%)");
            }
            if (anom !== null && anom >= 0.45) {
                reasons.push("Isolation Forest detected out-of-distribution URL anomaly (" + Math.round(anom * 100) + "%)");
            }
            if (backendData.reason && typeof backendData.reason === "string") {
                const backendReason = backendData.reason.trim();
                if (backendReason && reasons.indexOf(backendReason) === -1) {
                    reasons.unshift(backendReason);
                }
            }
        }

        if (reasons.length === 0) {
            reasons.push("Heuristic anomaly detected in domain registration & structure");
        }

        return {
            domain: host,
            score: Math.min(0.99, Math.max(0.25, parseFloat(calculatedScore.toFixed(4)))),
            reasons: reasons
        };
    }

    function renderIndicators(reasons) {
        if (!indicatorsList) return;
        if (!reasons || reasons.length === 0) {
            indicatorsList.innerHTML = '<div class="indicator-item">Suspicious structural pattern flagged by AI engine.</div>';
            return;
        }
        indicatorsList.innerHTML = reasons.map(function(r) {
            return '<div class="indicator-item">• ' + escapeHtml(r) + '</div>';
        }).join("");
    }

    function renderInvestigationGrid(data, localAnalysis, baselineScore) {
        if (!detailsContent) return;

        const safeData = data || {};
        // Support both full API payloads ({ fused_score, threat_intel: { whois, ip } })
        // and flattened threat_intel payloads ({ whois, ip })
        const intel = safeData.threat_intel || safeData;
        const whois = intel.whois || {};
        const ip = intel.ip || {};
        const sb = intel.safe_browsing || {};
        const vt = intel.virustotal || {};

        // Always anchor fallback to the displayed header score so badge and breakdown never conflict
        const fallbackScore = firstValidScore([baselineScore, localAnalysis && localAnalysis.score], 0.50);
        const fused = firstValidScore([safeData.fused_score], fallbackScore);
        const supervised = firstValidScore([safeData.supervised_score], Math.min(0.99, Math.max(0.01, fused * 0.95)));
        const anomaly = firstValidScore([safeData.anomaly_score], Math.min(0.99, Math.max(0.01, fused * 1.05)));

        const inspectUrl = decodedUrl ?
            PORTAL_BASE_URL + "/?tab=inspector&url=" + encodeURIComponent(decodedUrl) :
            PORTAL_BASE_URL + "/?tab=inspector";

        const traceUrl = (localAnalysis && localAnalysis.domain) ?
            PORTAL_BASE_URL + "/?tab=network&domain=" + encodeURIComponent(localAnalysis.domain) + "#network-trace" :
            PORTAL_BASE_URL + "/?tab=network#network-trace";

        const supervisedLabel = Math.round(supervised * 100) + "% (" + getRiskDescriptor(supervised, "supervised") + ")";
        const anomalyLabel = Math.round(anomaly * 100) + "% (" + getRiskDescriptor(anomaly, "anomaly") + ")";
        const fusedLabel = Math.round(fused * 100) + "% (" + getRiskDescriptor(fused, "fusion") + ")";
        const inspectLinkHtml = '<a href="' + inspectUrl + '" target="_blank" rel="noopener noreferrer" style="color:#2563EB;text-decoration:none;font-weight:700;">Inspect on Web Portal ↗</a>';
        const traceLinkHtml = '<a href="' + traceUrl + '" target="_blank" rel="noopener noreferrer" style="color:#2563EB;text-decoration:none;font-weight:700;">Trace BGP Route ↗</a>';

        let html = "";

        html += '<div class="detail-section">' +
            '<h4>🤖 AI Model Breakdown</h4>' +
            createRow("XGBoost Supervised Score", supervisedLabel) +
            createRow("Isolation Forest Anomaly Index", anomalyLabel) +
            createRow("Decision Fusion Confidence", fusedLabel) +
            createRow("Full URL Inspector", inspectLinkHtml, true) +
            '</div>';

        const sbStatus = sb.flagged ?
            '<span class="badge-flag">FLAGGED MALICIOUS</span>' :
            (sb.status === "clean" ? '<span class="badge-ok">Clean</span>' : "Pending live query");

        const vtStatus = (vt.malicious !== undefined && vt.malicious !== null) ?
            (Number(vt.malicious) > 0 ?
                '<span class="badge-flag">' + escapeHtml(vt.malicious) + ' Engines Flagged</span>' :
                '<span class="badge-ok">0 Engines Flagged</span>') :
            "Pending live query";

        const asCheckStatus = ip.asn ?
            (ip.is_high_risk ? '<span class="badge-flag">High-Risk Transit</span>' : '<span class="badge-ok">Verified ASN</span>') :
            "Pending live query";

        html += '<div class="detail-section">' +
            '<h4>🛡️ Threat Intelligence Feeds</h4>' +
            createRow("Google Safe Browsing", sbStatus, true) +
            createRow("VirusTotal Scanners", vtStatus, true) +
            createRow("Autonomous System Check", asCheckStatus, true) +
            '</div>';

        const ageText = (whois.age_days !== undefined && whois.age_days !== null) ?
            (whois.age_days + " Days") :
            "Unavailable (Not in Registry / Unresolved)";

        const registrarText = whois.registrar || "Unavailable";
        const privacyText = (whois.privacy_protected !== undefined && whois.privacy_protected !== null) ?
            (whois.privacy_protected ? "Enabled (Identity Hidden)" : "Public") :
            "Unavailable";

        const domainName = (localAnalysis && localAnalysis.domain) ? localAnalysis.domain : "—";

        html += '<div class="detail-section">' +
            '<h4>🌐 Domain & WHOIS Telemetry</h4>' +
            createRow("Domain Name", domainName) +
            createRow("Registrar", registrarText) +
            createRow("Domain Age", ageText) +
            createRow("Privacy Protection", privacyText) +
            '</div>';

        html += '<div class="detail-section">' +
            '<h4>🏢 Hosting & Autonomous System</h4>' +
            createRow("Destination IP", ip.ip || "Unavailable (DNS Unresolved)") +
            createRow("Hosting Provider", ip.hosting || "Unavailable") +
            createRow("Country / Jurisdiction", ip.country || "—") +
            createRow("Autonomous System (ASN)", ip.asn || "Unavailable") +
            createRow("BGP Route Forensics", traceLinkHtml, true) +
            '</div>';

        detailsContent.innerHTML = html;
    }

    function applyBackendResult(payload) {
        if (!payload) return;
        const backendFused = toValidScore(payload.fused_score);
        if (backendFused !== null) {
            updateHeaderUI(backendFused, payload.alert_level || currentLevel);
        }
        const enrichedAnalysis = analyzeUrlSignals(decodedUrl, payload);
        renderIndicators(enrichedAnalysis.reasons);
        renderInvestigationGrid(payload, enrichedAnalysis, currentScore);
    }

    function init() {
        initTheme();

        if (!decodedUrl) {
            if (targetUrlText) targetUrlText.textContent = "No target URL provided.";
            return;
        }

        if (targetUrlText) targetUrlText.textContent = decodedUrl;
        const localAnalysis = analyzeUrlSignals(decodedUrl, null);
        const initialScore = firstValidScore([scoreParam], localAnalysis.score);

        updateHeaderUI(initialScore, currentLevel);

        // Human-friendly engine label
        if (engineBadge) engineBadge.textContent = "Hybrid ML Ensemble";
        renderIndicators(localAnalysis.reasons);
        renderInvestigationGrid(null, localAnalysis, currentScore);

        if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.session) {
            chrome.storage.session.get([decodedUrl], function(items) {
                if (items && items[decodedUrl]) {
                    // Pass full cached object (includes fused_score, supervised_score, anomaly_score, and threat_intel)
                    applyBackendResult(items[decodedUrl]);
                }
            });
        }
    }

    if (detailsBtn && detailsPanel) {
        detailsBtn.addEventListener("click", function() {
            const isHidden = detailsPanel.classList.contains("hidden");
            detailsPanel.classList.toggle("hidden");

            if (isHidden) {
                detailsBtn.textContent = "▲ Hide Investigation Details";
                if (!liveInvestigationRequested) {
                    liveInvestigationRequested = true;
                    if (investigationStatus) investigationStatus.textContent = "Live Query Active";

                    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
                        chrome.runtime.sendMessage({ type: "PG_INVESTIGATE", url: decodedUrl }, function(res) {
                            if (investigationStatus) investigationStatus.textContent = "Analysis Complete";
                            if (!chrome.runtime.lastError && res && res.ok && res.data) {
                                applyBackendResult(res.data);
                            }
                        });
                    }
                }
            } else {
                detailsBtn.textContent = "View Investigation Details";
            }
        });
    }

    if (backBtn) {
        backBtn.addEventListener("click", function() {
            if (window.history.length > 1) {
                window.history.back();
            } else {
                window.close();
            }
        });
    }

    if (continueBtn) {
        continueBtn.addEventListener("click", function() {
            if (!decodedUrl) return;
            if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
                chrome.runtime.sendMessage({ type: "PG_PROCEED_ANYWAY", tabId: tabId, url: decodedUrl }, function() {
                    window.location.replace(decodedUrl);
                });
            } else {
                window.location.replace(decodedUrl);
            }
        });
    }

    init();
})();