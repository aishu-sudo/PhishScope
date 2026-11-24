import { useState } from "react";
import { useTabState } from "./hooks/useTabState";

export default function App() {
  const { tabUrl, result, loading, error, analyzeUrl } = useTabState();
  const [manualUrl, setManualUrl] = useState("");

  const isDanger = result?.alert_level === "RED" || result?.is_phishing;
  const isWarn = result?.alert_level === "YELLOW";
  
  // Clean safe percentages avoiding NaN
  const fusedPct = Math.round((Number(result?.fused_score) || 0.05) * 100);
  const xgbPct = Math.round((Number(result?.supervised_score) || Number(result?.fused_score) || 0.04) * 100);
  const anomPct = Math.round((Number(result?.anomaly_score) || Number(result?.fused_score) || 0.03) * 100);

  function handleManualCheck() {
    const url = manualUrl.trim();
    if (url) analyzeUrl(url.startsWith("http") ? url : "https://" + url);
  }

  function openWebPortal() {
    chrome.tabs.create({ url: "https://phishscope-web.vercel.app/" });
  }

  function openTraceroute() {
    let targetDomain = "";
    const activeUrl = (manualUrl || tabUrl || "").trim();
    if (activeUrl) {
      try {
        const u = new URL(activeUrl.startsWith("http") ? activeUrl : "https://" + activeUrl);
        targetDomain = u.hostname;
      } catch {
        targetDomain = activeUrl.replace(/^https?:\/\//, "").split("/")[0];
      }
    }
    const finalUrl = targetDomain
      ? `https://phishscope-web.vercel.app/?tab=network&domain=${encodeURIComponent(targetDomain)}#network-trace`
      : `https://phishscope-web.vercel.app/?tab=network#network-trace`;
    chrome.tabs.create({ url: finalUrl });
  }

  const themeColor = isDanger ? "#DC2626" : isWarn ? "#D97706" : "#16A34A";
  const themeBg = isDanger ? "#FEF2F2" : isWarn ? "#FFFBEB" : "#F0FDF4";
  const themeBorder = isDanger ? "#FECACA" : isWarn ? "#FDE68A" : "#BBF7D0";

  return (
    <div style={{
      width: 350,
      fontFamily: "-apple-system, BlinkMacSystemFont, 'Plus Jakarta Sans', 'Segoe UI', Roboto, sans-serif",
      background: "#F8FAFC",
      color: "#0F172A",
      margin: 0,
      padding: 0,
      userSelect: "none"
    }}>
      {/* Executive Clean Header */}
      <div style={{
        background: "#101B2D",
        padding: "12px 16px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        borderBottom: "1px solid rgba(255,255,255,0.08)"
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <img
            src="icons/icon48.png"
            alt="PhishScope"
            style={{ width: 24, height: 24, borderRadius: 6, display: "block" }}
          />
          <div style={{ display: "flex", alignItems: "baseline", gap: 6 }}>
            <span style={{ fontWeight: 800, fontSize: 15, color: "#FFFFFF", letterSpacing: -0.2 }}>
              PhishScope
            </span>
            <span style={{
              fontSize: 9,
              fontWeight: 700,
              padding: "1px 5px",
              borderRadius: 4,
              background: "rgba(255,255,255,0.12)",
              color: "#93C5FD",
              letterSpacing: 0.5
            }}>
              SOC
            </span>
          </div>
        </div>

        <button
          onClick={openWebPortal}
          style={{
            background: "transparent",
            border: "1px solid rgba(255,255,255,0.2)",
            borderRadius: 6,
            color: "#93C5FD",
            padding: "4px 8px",
            fontSize: 11,
            fontWeight: 600,
            cursor: "pointer",
            display: "flex",
            alignItems: "center",
            gap: 4
          }}
        >
          Portal ↗
        </button>
      </div>

      <div style={{ padding: "14px 16px" }}>
        {/* Active URL Chip */}
        {tabUrl && (
          <div style={{
            background: "#FFFFFF",
            border: "1px solid #E2E8F0",
            borderRadius: 8,
            padding: "8px 10px",
            fontSize: 11,
            color: "#475569",
            fontFamily: "monospace",
            wordBreak: "break-all",
            marginBottom: 12,
            lineHeight: 1.35,
            boxShadow: "0 1px 2px rgba(0,0,0,0.02)"
          }}>
            {tabUrl}
          </div>
        )}

        {/* Loading Spinner */}
        {loading && (
          <div style={{
            textAlign: "center",
            padding: "24px 0",
            color: "#64748B",
            fontSize: 12,
            fontWeight: 500
          }}>
            Scanning destination heuristics...
          </div>
        )}

        {/* Clean Security Verdict Card */}
        {!loading && result && (
          <div style={{
            background: "#FFFFFF",
            border: `1.5px solid ${themeBorder}`,
            borderRadius: 12,
            padding: "14px 14px",
            marginBottom: 12,
            boxShadow: "0 2px 8px rgba(16,27,45,0.04)"
          }}>
            {/* Top Verdict Strip */}
            <div style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: 10
            }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <span style={{
                  display: "inline-block",
                  width: 8,
                  height: 8,
                  borderRadius: "50%",
                  background: themeColor,
                  boxShadow: `0 0 6px ${themeColor}`
                }} />
                <span style={{
                  fontSize: 13,
                  fontWeight: 800,
                  color: themeColor,
                  letterSpacing: 0.3
                }}>
                  {isDanger ? "THREAT DETECTED" : isWarn ? "SUSPICIOUS DOMAIN" : "VERIFIED SAFE"}
                </span>
              </div>
              <span style={{
                fontSize: 13,
                fontWeight: 800,
                color: themeColor,
                background: themeBg,
                padding: "2px 8px",
                borderRadius: 6
              }}>
                {fusedPct}% Risk
              </span>
            </div>

            {/* Progress Bar */}
            <div style={{
              height: 5,
              background: "#F1F5F9",
              borderRadius: 3,
              overflow: "hidden",
              marginBottom: 12
            }}>
              <div style={{
                width: `${fusedPct}%`,
                height: "100%",
                background: themeColor,
                borderRadius: 3
              }} />
            </div>

            {/* Metrics Grid */}
            <div style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr 1fr",
              gap: 8,
              textAlign: "center",
              paddingTop: 8,
              borderTop: "1px solid #F1F5F9"
            }}>
              <div style={{ background: "#F8FAFC", borderRadius: 6, padding: "6px 4px" }}>
                <div style={{ fontSize: 13, fontWeight: 800, color: "#101B2D" }}>{xgbPct}%</div>
                <div style={{ fontSize: 10, color: "#64748B", fontWeight: 600 }}>XGBoost</div>
              </div>
              <div style={{ background: "#F8FAFC", borderRadius: 6, padding: "6px 4px" }}>
                <div style={{ fontSize: 13, fontWeight: 800, color: "#101B2D" }}>{anomPct}%</div>
                <div style={{ fontSize: 10, color: "#64748B", fontWeight: 600 }}>Anomaly</div>
              </div>
              <div style={{ background: "#F8FAFC", borderRadius: 6, padding: "6px 4px" }}>
                <div style={{ fontSize: 13, fontWeight: 800, color: themeColor }}>{fusedPct}%</div>
                <div style={{ fontSize: 10, color: "#64748B", fontWeight: 600 }}>Fused Score</div>
              </div>
            </div>
          </div>
        )}

        {/* Manual Target Inspection Input */}
        <div style={{ display: "flex", gap: 6, marginBottom: 10 }}>
          <input
            style={{
              flex: 1,
              border: "1px solid #CBD5E1",
              borderRadius: 8,
              padding: "7px 10px",
              fontSize: 12,
              outline: "none",
              background: "#FFFFFF",
              color: "#0F172A"
            }}
            placeholder="Inspect another link..."
            value={manualUrl}
            onChange={(e) => setManualUrl(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && handleManualCheck()}
          />
          <button
            onClick={handleManualCheck}
            style={{
              background: "#101B2D",
              color: "#FFFFFF",
              border: "none",
              borderRadius: 8,
              padding: "7px 14px",
              fontSize: 12,
              fontWeight: 700,
              cursor: "pointer"
            }}
          >
            Check
          </button>
        </div>

        {/* Bottom SOC Strip */}
        <div style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          fontSize: 10,
          color: "#64748B",
          paddingTop: 8,
          borderTop: "1px solid #E2E8F0"
        }}>
          <span>AI Autonomous System Defense</span>
          <span
            onClick={openTraceroute}
            style={{ color: "#2563EB", fontWeight: 700, cursor: "pointer" }}
          >
            BGP Trace ↗
          </span>
        </div>
      </div>
    </div>
  );
}
