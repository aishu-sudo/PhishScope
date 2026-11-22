export const PRIMARY_CLOUD_API = "https://phishguard-rl19.onrender.com";
export const SECONDARY_CLOUD_API = "https://emily-romantic-baltimore-reviewing.trycloudflare.com";
export const API_BASE = PRIMARY_CLOUD_API;
export const RED_THRESHOLD = 0.65;
export const YELLOW_THRESHOLD = 0.40;

export const ALERT_CONFIG = {
  RED: {
    label: "PHISHING DETECTED",
    color: "#dc2626",
    bg: "#fef2f2",
    border: "#fca5a5",
    emoji: "🚨",
  },
  YELLOW: {
    label: "SUSPICIOUS SITE",
    color: "#d97706",
    bg: "#fffbeb",
    border: "#fde68a",
    emoji: "⚠️",
  },
  GREEN: {
    label: "SAFE WEBSITE",
    color: "#16a34a",
    bg: "#f0fdf4",
    border: "#bbf7d0",
    emoji: "✅",
  },
  UNKNOWN: {
    label: "ANALYSIS PENDING",
    color: "#64748b",
    bg: "#f8fafc",
    border: "#e2e8f0",
    emoji: "❓",
  },
};
