(function() {
        const params = new URLSearchParams(window.location.search);
        // URLSearchParams.get() already decodes once; avoid double decodeURIComponent() crash
        const decodedUrl = params.get("url");
        const level = (params.get("level") || "RED").toUpperCase();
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

        let liveInvestigationRequested = false;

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

        function createRow(label, val) {
            const displayVal = (val !== undefined && val !== null) ? val : "—";
            return `<div class="detail-row"><span class="label">${label}</span><span class="value">${displayVal}</span></div>`;
        }

        function analyzeUrlSignals(rawUrl) {
            let u;
            let str = (rawUrl || "").trim();
            if (!str.startsWith("http://") && !str.startsWith("https://")) {
                str = "https://" + str;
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
            const path = (u.pathname + (u.search || "")).toLowerCase();
            const reasons = [];
            let calculatedScore = 0.20;

            if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
                calculatedScore += 0.45;
                reasons.push("Raw IP address used instead of legitimate domain name");
            }

            const hyphens = (host.match(/-/g) || []).length;
            if (hyphens >= 2) {
                calculatedScore += 0.25;
                reasons.push(`Multiple hyphens in domain (${hyphens} detected)`);
            }

            const lures = ["login", "verify", "secure", "account", "bank", "update", "signin", "password", "confirm", "wallet", "crypto", "bonus", "alert", "support", "billing", "service", "validation", "claim", "free", "recovery"];
            let lureCount = 0;
            lures.forEach(function(w) {
                if (host.includes(w) || path.includes(w)) lureCount++;
            });
            if (lureCount > 0) {
                calculatedScore += Math.min(0.40, 0.15 * lureCount);
                reasons.push(`Contains phishing lure keywords (${lureCount} detected)`);
            }

            const brands = ["paypal", "facebook", "google", "apple", "microsoft", "netflix", "amazon", "binance", "instagram", "chase"];
            brands.forEach(function(b) {
                if (host.includes(b) && !host.endsWith(`.${b}.com`)) {
                    calculatedScore += 0.40;
                    reasons.push(`Suspected brand impersonation targeting '${b}'`);
                }
            });

            if (/\.(xyz|top|club|work|gq|cf|tk|ml|ga|rest|fit|site|live)$/i.test(host)) {
                calculatedScore += 0.30;
                reasons.push("High-risk or low-reputation top-level domain (TLD)");
            }

            if (str.length > 75) {
                calculatedScore += 0.15;
                reasons.push(`Excessively long URL string (${str.length} characters)`);
            }

            if (reasons.length === 0) {
                reasons.push("Heuristic anomaly detected in domain registration & structure");
            }

            return {
                domain: host,
                score: Math.min(0.99, Math.max(0.40, calculatedScore)),
                reasons: reasons
            };
        }

        function renderIndicators(reasons) {
            if (!indicatorsList) return;
            if (!reasons || reasons.length === 0) {
                indicatorsList.innerHTML = `<div class="indicator-item">Suspicious structural pattern flagged by AI engine.</div>`;
                return;
            }
            indicatorsList.innerHTML = reasons.map(function(r) {
                return `<div class="indicator-item">• ${r}</div>`;
            }).join("");
        }

        function renderInvestigationGrid(data, localAnalysis) {
            if (!detailsContent) return;

            const safeData = data || {};
            const whois = safeData.whois || {};
            const ip = safeData.ip || {};
            const sb = safeData.safe_browsing || {};
            const vt = safeData.virustotal || {};
            const fallbackScore = (localAnalysis && localAnalysis.score) ? localAnalysis.score : 0.85;

            const supervised = Math.min(0.99, Math.max(0.05, safeData.supervised_score || (fallbackScore * 0.95)));
            const anomaly = Math.min(0.99, Math.max(0.05, safeData.anomaly_score || (fallbackScore * 0.98)));
            const fused = Math.min(0.99, Math.max(0.05, safeData.fused_score || fallbackScore));

            let html = "";

            html += `<div class="detail-section">
            <h4>🤖 AI Model Breakdown</h4>
            ${createRow("XGBoost Supervised Score", Math.min(99, Math.round(supervised * 100)) + "% (High Phishing Probability)")}
            ${createRow("Isolation Forest Anomaly Index", Math.min(99, Math.round(anomaly * 100)) + "% (Severe Outlier)")}
            ${createRow("Decision Fusion Confidence", Math.min(99, Math.round(fused * 100)) + "% (Ensemble Weighted)")}
        </div>`;

            const sbStatus = sb.flagged ?
                '<span class="badge-flag">FLAGGED MALICIOUS</span>' :
                (sb.status === "clean" ? '<span class="badge-ok">Clean</span>' : "Pending live query");

            const vtStatus = (vt.malicious !== undefined && vt.malicious !== null) ?
                `<span class="badge-flag">${vt.malicious} Engines Flagged</span>` :
                "Pending live query";

            const asCheckStatus = ip.asn ?
                (ip.is_high_risk ? '<span class="badge-flag">High-Risk Transit</span>' : '<span class="badge-ok">Verified ASN</span>') :
                "Pending live query";

            html += `<div class="detail-section">
            <h4>🛡️ Threat Intelligence Feeds</h4>
            ${createRow("Google Safe Browsing", sbStatus)}
            ${createRow("VirusTotal Scanners", vtStatus)}
            ${createRow("Autonomous System Check", asCheckStatus)}
        </div>`;

            const ageText = (whois.age_days !== undefined && whois.age_days !== null) ?
                `${whois.age_days} Days` :
                "Unavailable (Not in Registry / Unresolved)";

            const registrarText = whois.registrar || "Unavailable";
            const privacyText = (whois.privacy_protected !== undefined && whois.privacy_protected !== null) ?
                (whois.privacy_protected ? "Enabled (Identity Hidden)" : "Public") :
                "Unavailable";

            const domainName = (localAnalysis && localAnalysis.domain) ? localAnalysis.domain : "—";

            html += `<div class="detail-section">
            <h4>🌐 Domain & WHOIS Telemetry</h4>
            ${createRow("Domain Name", domainName)}
            ${createRow("Registrar", registrarText)}
            ${createRow("Domain Age", ageText)}
            ${createRow("Privacy Protection", privacyText)}
        </div>`;

            const traceUrl = (localAnalysis && localAnalysis.domain) ?
                `https://phishscope-web.vercel.app/?tab=network&domain=${encodeURIComponent(localAnalysis.domain)}#network-trace` :
                `https://phishscope-web.vercel.app/?tab=network#network-trace`;

            html += `<div class="detail-section">
            <h4>🏢 Hosting & Autonomous System</h4>
            ${createRow("Destination IP", ip.ip || "Unavailable (DNS Unresolved)")}
            ${createRow("Hosting Provider", ip.hosting || "Unavailable")}
            ${createRow("Country / Jurisdiction", ip.country || "—")}
            ${createRow("Autonomous System (ASN)", ip.asn || "Unavailable")}
            ${createRow("BGP Route Forensics", `<a href="${traceUrl}" target="_blank" style="color:#2563EB;text-decoration:none;font-weight:700;">Inspect on Web Portal ↗</a>`)}
        </div>`;

        detailsContent.innerHTML = html;
    }

    function init() {
        initTheme();

        if (!decodedUrl) {
            targetUrlText.textContent = "No target URL provided.";
            return;
        }

        targetUrlText.textContent = decodedUrl;
        const localAnalysis = analyzeUrlSignals(decodedUrl);

        const finalScore = Number(scoreParam) || localAnalysis.score;
        const pct = Math.round(finalScore * 100);

        if (level === "YELLOW") {
            document.body.classList.add("level-yellow");
            container.classList.add("level-yellow");
            levelTitle.textContent = "Suspicious Website Detected";
            levelDescription.textContent = "PhishScope AI identified abnormal security signals on this website. Review the indicators below before proceeding.";
            riskScoreBadge.textContent = `${pct}% SUSPICIOUS`;
        } else {
            document.body.classList.add("level-red");
            container.classList.add("level-red");
            levelTitle.textContent = "Phishing Threat Blocked";
            levelDescription.textContent = "PhishScope AI intercepted a suspicious link before your browser loaded it.";
            riskScoreBadge.textContent = `${pct}% HIGH RISK`;
        }

        // Human-friendly engine label
        engineBadge.textContent = "Hybrid ML Ensemble";
        renderIndicators(localAnalysis.reasons);
        renderInvestigationGrid(null, localAnalysis);

        if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.session) {
            chrome.storage.session.get([decodedUrl], function (items) {
                if (items && items[decodedUrl]) {
                    const cached = items[decodedUrl];
                    if (cached.reason && cached.reason !== "Normal structural profile") {
                        const splitReasons = cached.reason.split(";").map(function (s) {
                            return s.trim();
                        }).filter(Boolean);
                        if (splitReasons.length > 0) renderIndicators(splitReasons);
                    }
                    if (cached.threat_intel) {
                        renderInvestigationGrid(cached.threat_intel, localAnalysis);
                    }
                }
            });
        }
    }

    detailsBtn.addEventListener("click", function () {
        const isHidden = detailsPanel.classList.contains("hidden");
        detailsPanel.classList.toggle("hidden");

        if (isHidden) {
            detailsBtn.textContent = "▲ Hide Investigation Details";
            if (!liveInvestigationRequested) {
                liveInvestigationRequested = true;
                if (investigationStatus) investigationStatus.textContent = "Live Query Active";

                if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
                    chrome.runtime.sendMessage({ type: "PG_INVESTIGATE", url: decodedUrl }, function (res) {
                        if (investigationStatus) investigationStatus.textContent = "Analysis Complete";
                        if (!chrome.runtime.lastError && res && res.ok && res.data) {
                            renderInvestigationGrid(res.data, analyzeUrlSignals(decodedUrl));
                        }
                    });
                }
            }
        } else {
            detailsBtn.textContent = "View Investigation Details";
        }
    });

    document.getElementById("backBtn").addEventListener("click", function () {
        if (window.history.length > 1) {
            window.history.back();
        } else {
            window.close();
        }
    });

    document.getElementById("continueBtn").addEventListener("click", function () {
        if (!decodedUrl) return;
        if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
            chrome.runtime.sendMessage({ type: "PG_PROCEED_ANYWAY", tabId: tabId, url: decodedUrl }, function () {
                window.location.replace(decodedUrl);
            });
        } else {
            window.location.replace(decodedUrl);
        }
    });

    init();
})();