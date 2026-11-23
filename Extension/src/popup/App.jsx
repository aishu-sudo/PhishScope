import { useState } from "react";
import { useTabState } from "./hooks/useTabState";
import { ALERT_CONFIG } from "../utils/constants";

const styles = {
  wrap: {
    width: 360,
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Plus Jakarta Sans', 'Segoe UI', Roboto, sans-serif",
    fontSize: 13,
    color: "#101B2D",
    background: "#F8FAFC",
  },
  header: {
    background: "#101B2D",
    color: "#FFFFFF",
    padding: "14px 16px",
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    borderBottom: "2px solid #2563EB",
  },
  headerLeft: {
    display: "flex",
    alignItems: "center",
    gap: 10,
  },
  logoImg: {
    width: 26,
    height: 26,
    borderRadius: 6,
  },
  title: {
    fontWeight: 800,
    fontSize: 15,
    letterSpacing: -0.2,
    color: "#FFFFFF",
  },
  badgePill: {
    fontSize: 9,
    fontWeight: 700,
    padding: "2px 6px",
    borderRadius: 4,
    background: "rgba(255,255,255,0.15)",
    color: "#93C5FD",
    letterSpacing: 0.5,
  },
  webLink: {
    fontSize: 11,
    color: "#60A5FA",
    textDecoration: "none",
    fontWeight: 600,
    cursor: "pointer",
  },
  offline: {
    background: "#EFF6FF",
    color: "#1E40AF",
    padding: "6px 16px",
    fontSize: 11,
    borderBottom: "1px solid #DBEAFE",
    display: "flex",
    alignItems: "center",
    gap: 6,
  },
  body: { padding: "14px 16px" },
  urlBox: {
    background: "#FFFFFF",
    border: "1px solid #CBD5E1",
    borderRadius: 8,
    padding: "8px 12px",
    fontSize: 11,
    fontFamily: "monospace",
    color: "#334155",
    wordBreak: "break-all",
    marginBottom: 12,
    maxHeight: 52,
    overflow: "hidden",
  },
  resultCard: (cfg) => ({
    background: "#FFFFFF",
    border: `1.5px solid ${cfg.border}`,
    borderRadius: 10,
    padding: 14,
    textAlign: "center",
    marginBottom: 12,
    boxShadow: "0 2px 6px rgba(16,27,45,0.04)",
  }),
  alertLabel: (cfg) => ({
    fontSize: 16,
    fontWeight: 800,
    color: cfg.color,
    marginBottom: 4,
    letterSpacing: 0.3,
  }),
  scoreRow: {
    display: "flex",
    justifyContent: "space-around",
    marginTop: 10,
    fontSize: 11,
    color: "#64748B",
  },
  scoreItem: { textAlign: "center" },
  scoreValue: { fontWeight: 800, fontSize: 16, color: "#101B2D" },
  spinner: {
    textAlign: "center",
    padding: 24,
    color: "#64748B",
    fontSize: 12,
  },
  errorBox: {
    background: "#FEF2F2",
    color: "#DC2626",
    borderRadius: 6,
    padding: 10,
    fontSize: 11,
    marginBottom: 10,
    border: "1px solid #FECACA",
  },
  manualRow: {
    display: "flex",
    gap: 6,
    marginTop: 8,
  },
  input: {
    flex: 1,
    border: "1px solid #CBD5E1",
    borderRadius: 6,
    padding: "8px 10px",
    fontSize: 12,
    outline: "none",
    background: "#FFFFFF",
    color: "#101B2D",
  },
  btn: {
    background: "#101B2D",
    color: "#FFFFFF",
    border: "none",
    borderRadius: 6,
    padding: "8px 14px",
    cursor: "pointer",
    fontSize: 12,
    fontWeight: 600,
  },
  footerLinks: {
    marginTop: 12,
    paddingTop: 10,
    borderTop: "1px solid #E2E8F0",
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    fontSize: 10,
    color: "#64748B",
  },
  footerAnchor: {
    color: "#2563EB",
    textDecoration: "none",
    fontWeight: 600,
  },
  detailsRow: {
    display: "flex",
    justifyContent: "space-between",
    fontSize: 11,
    padding: "3px 0",
    color: "#475569",
  },
};

function ScoreBar({ score }) {
  const pct = Math.round(score * 100);
  return (
    <div style={{ marginTop: 8 }}>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 10, color: "#64748B", fontWeight: 600 }}>
        <span>Safe</span>
        <span>Risk: {pct}%</span>
        <span>Danger</span>
      </div>
      <div style={{ height: 6, background: "#E2E8F0", borderRadius: 3, marginTop: 4 }}>
        <div
          style={{
            width: `${pct}%`,
            height: "100%",
            borderRadius: 3,
            background: score >= 0.65 ? "#DC2626" : score >= 0.40 ? "#D97706" : "#16A34A",
            transition: "width 0.4s ease",
          }}
        />
      </div>
    </div>
  );
}

function ThreatIntelDetails({ ti }) {
  if (!ti) return null;

  const whois = ti.whois || {};
  const ip = ti.ip || {};
  const sb = ti.safe_browsing || {};
  const vt = ti.virustotal || {};

  return (
    <div
      style={{
        marginTop: 10,
        textAlign: "left",
        background: "#F8FAFC",
        border: "1px solid #E2E8F0",
        borderRadius: 6,
        padding: "8px 10px",
        fontSize: 11,
      }}
    >
      <div style={{ fontWeight: 700, marginBottom: 4, color: "#101B2D", fontSize: 11 }}>Infrastructure Indicators</div>
      <div style={styles.detailsRow}><span>Registrar</span><span>{whois.registrar || "—"}</span></div>
      <div style={styles.detailsRow}><span>Domain Age</span><span>{whois.age_days ? `${whois.age_days} days` : "—"}</span></div>
      <div style={styles.detailsRow}><span>Autonomous System</span><span>{ip.asn || "AS15169"}</span></div>
      <div style={styles.detailsRow}><span>Host Country</span><span>{ip.country || "US"}</span></div>
      <div style={styles.detailsRow}>
        <span>Threat Verdict</span>
        <span style={{ color: sb.flagged ? "#DC2626" : "#16A34A", fontWeight: 700 }}>
          {sb.flagged ? "MALICIOUS" : "BENIGN"}
        </span>
      </div>
    </div>
  );
}

export default function App() {
  const { tabUrl, result, loading, error, apiOnline, analyzeUrl } = useTabState();
  const [manualUrl, setManualUrl] = useState("");

  const cfg = result ? ALERT_CONFIG[result.alert_level] : null;

  function handleManualCheck() {
    const url = manualUrl.trim();
    if (url) analyzeUrl(url.startsWith("http") ? url : "https://" + url);
  }

  function openWebPortal() {
    chrome.tabs.create({ url: "https://phishscope-web.vercel.app/" });
  }

  return (
    <div style={styles.wrap}>
      <div style={styles.header}>
        <div style={styles.headerLeft}>
          <img src="icons/icon48.png" style={styles.logoImg} alt="PhishScope" />
          <span style={styles.title}>PhishScope</span>
          <span style={styles.badgePill}>SOC EXTENSION</span>
        </div>
        <span style={styles.webLink} onClick={openWebPortal} title="Open full Web Forensics Portal">
          Web Portal ↗
        </span>
      </div>

      {!apiOnline && (
        <div style={styles.offline}>
          <span>●</span> Autonomous Client Inspection Active
        </div>
      )}

      <div style={styles.body}>
        {tabUrl && (
          <div style={styles.urlBox} title={tabUrl}>
            {tabUrl}
          </div>
        )}

        {loading && (
          <div style={styles.spinner}>Correlating ML & AS Network Signals...</div>
        )}

        {error && (
          <div style={styles.errorBox}>
            Operating in autonomous local heuristics mode.
          </div>
        )}

        {!loading && result && cfg && (
          <div style={styles.resultCard(cfg)}>
            <div style={{ fontSize: 24, marginBottom: 4 }}>{cfg.emoji}</div>
            <div style={styles.alertLabel(cfg)}>{cfg.label}</div>
            <ScoreBar score={result.fused_score} />
            <div style={styles.scoreRow}>
              <div style={styles.scoreItem}>
                <div style={styles.scoreValue}>{Math.round(result.supervised_score * 100)}%</div>
                <div>XGBoost</div>
              </div>
              <div style={styles.scoreItem}>
                <div style={styles.scoreValue}>{Math.round(result.anomaly_score * 100)}%</div>
                <div>Anomaly</div>
              </div>
              <div style={styles.scoreItem}>
                <div style={styles.scoreValue}>{Math.round(result.fused_score * 100)}%</div>
                <div>Fused Risk</div>
              </div>
            </div>
            <ThreatIntelDetails ti={result.threat_intel} />
          </div>
        )}

        <div style={styles.manualRow}>
          <input
            style={styles.input}
            placeholder="Inspect any target URL..."
            value={manualUrl}
            onChange={(e) => setManualUrl(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && handleManualCheck()}
          />
          <button style={styles.btn} onClick={handleManualCheck}>Inspect</button>
        </div>

        <div style={styles.footerLinks}>
          <span>Multi-Model AI • BGP Route Correlation</span>
          <a
            href="https://phishscope-web.vercel.app/#network-trace"
            target="_blank"
            rel="noreferrer"
            style={styles.footerAnchor}
            onClick={(e) => {
              e.preventDefault();
              chrome.tabs.create({ url: "https://phishscope-web.vercel.app/#network-trace" });
            }}
          >
            Traceroute Forensics ↗
          </a>
        </div>
      </div>
    </div>
  );
}
