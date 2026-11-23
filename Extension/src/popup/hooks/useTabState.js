import { useState, useEffect } from "react";
import { predictFast, checkHealth } from "../../api/client";
import { getCachedResult, setCachedResult } from "../../utils/storage";
import { analyzeUrlLocally } from "../../utils/localDetector";

export function useTabState() {
  const [tabUrl, setTabUrl] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [apiOnline, setApiOnline] = useState(true);

  useEffect(() => {
    checkHealth()
      .then(setApiOnline)
      .catch(() => setApiOnline(false));

    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      const tab = tabs[0];
      if (tab && tab.url) {
        let cleanUrl = tab.url;

        // If currently on checking.html or warning.html, extract the real target URL parameter!
        if (cleanUrl.includes("checking.html") || cleanUrl.includes("warning.html")) {
          try {
            const parsed = new URL(cleanUrl);
            const target = parsed.searchParams.get("url");
            if (target) cleanUrl = target;
          } catch {}
        }

        setTabUrl(cleanUrl);
        analyzeUrl(cleanUrl);
      }
    });
  }, []);

  async function analyzeUrl(url) {
    if (!url || url.startsWith("chrome://") || url.startsWith("about:")) {
      setResult(null);
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const cached = await getCachedResult(url);
      if (cached && cached.alert_level && cached.alert_level !== "UNKNOWN") {
        setResult(cached);
        setLoading(false);
        return;
      }

      // Try fast cloud API first with 3s timeout
      try {
        const data = await predictFast(url, 3000);
        if (data && data.alert_level) {
          setCachedResult(url, data);
          setResult(data);
          setLoading(false);
          return;
        }
      } catch (cloudErr) {
        // Fall back gracefully to instant local detection
      }

      // Instant Local ML & Heuristic Engine Fallback
      const localData = analyzeUrlLocally(url);
      setCachedResult(url, localData);
      setResult(localData);

    } catch (e) {
      // In case of any parsing fault, guarantee a clean local verdict
      const fallback = analyzeUrlLocally(url);
      setResult(fallback);
    } finally {
      setLoading(false);
    }
  }

  return { tabUrl, result, loading, error, apiOnline, analyzeUrl };
}
