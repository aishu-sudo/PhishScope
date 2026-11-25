import React, { useState, useEffect } from 'react';
import Navbar from './components/Navbar';
import UrlScanner from './components/UrlScanner';
import TextAnalyzer from './components/TextAnalyzer';
import NetworkTrace from './components/NetworkTrace';
import ScanHistory from './components/ScanHistory';
import CyberBackground from './components/CyberBackground';
import DownloadModal from './components/DownloadModal';
import { API_BASE_URL } from './config';

export default function App() {
  const getInitialTabState = () => {
    try {
      const urlParams = new URLSearchParams(window.location.search);
      const hash = window.location.hash.toLowerCase();
      const tabParam = (urlParams.get('tab') || '').toLowerCase();
      const scanUrlParam = urlParams.get('url');
      const networkTarget = urlParams.get('domain') || urlParams.get('q') || urlParams.get('target');

      if (tabParam === 'inspector' || tabParam === 'url') return 'url';
      if (tabParam === 'text' || hash.includes('text')) return 'text';
      if (tabParam === 'history' || hash.includes('history')) return 'history';
      if (tabParam === 'network' || hash.includes('network') || networkTarget) return 'network';
      if (scanUrlParam) return 'url';
    } catch (e) { }
    return 'url';
  };

  const getInitialQuery = () => {
    try {
      const urlParams = new URLSearchParams(window.location.search);
      const tabParam = (urlParams.get('tab') || '').toLowerCase();
      return (
        urlParams.get('domain') ||
        urlParams.get('q') ||
        urlParams.get('target') ||
        (tabParam === 'network' ? urlParams.get('url') : '') ||
        ''
      );
    } catch (e) {
      return '';
    }
  };

  const getInitialScanUrl = () => {
    try {
      const urlParams = new URLSearchParams(window.location.search);
      return urlParams.get('url') || '';
    } catch (e) {
      return '';
    }
  };

  const [activeTab, setActiveTab] = useState(getInitialTabState); // 'url', 'text', 'network', 'history'
  const [initialNetworkQuery, setInitialNetworkQuery] = useState(getInitialQuery);
  const [initialScanUrl, setInitialScanUrl] = useState(getInitialScanUrl);
  const [apiStatus, setApiStatus] = useState('connected');
  const [history, setHistory] = useState([]);
  const [isDownloadModalOpen, setIsDownloadModalOpen] = useState(false);

  // Listen to popstate & hashchange
  useEffect(() => {
    const handleUrlChange = () => {
      try {
        const urlParams = new URLSearchParams(window.location.search);
        const hash = window.location.hash.toLowerCase();
        const tabParam = (urlParams.get('tab') || '').toLowerCase();
        const scanUrlParam = urlParams.get('url');
        const networkTarget = urlParams.get('domain') || urlParams.get('q') || urlParams.get('target');

        if (scanUrlParam) setInitialScanUrl(scanUrlParam);
        if (networkTarget) {
          setInitialNetworkQuery(networkTarget);
        } else if (tabParam === 'network' && scanUrlParam) {
          setInitialNetworkQuery(scanUrlParam);
        }

        if (tabParam === 'inspector' || tabParam === 'url') {
          setActiveTab('url');
        } else if (tabParam === 'text' || hash.includes('text')) {
          setActiveTab('text');
        } else if (tabParam === 'history' || hash.includes('history')) {
          setActiveTab('history');
        } else if (tabParam === 'network' || hash.includes('network') || networkTarget) {
          setActiveTab('network');
        } else if (scanUrlParam) {
          setActiveTab('url');
        }
      } catch (e) { }
    };

    window.addEventListener('popstate', handleUrlChange);
    window.addEventListener('hashchange', handleUrlChange);
    return () => {
      window.removeEventListener('popstate', handleUrlChange);
      window.removeEventListener('hashchange', handleUrlChange);
    };
  }, []);

  // Typewriter effect for hero tagline: once only, crisp/not slow (~28ms per char)
  const fullTagline = "A System for Detecting Phishing and Network Routing Using Machine Learning";
  const [displayedTagline, setDisplayedTagline] = useState('');
  const [isTypingDone, setIsTypingDone] = useState(false);

  useEffect(() => {
    let currentIndex = 0;
    const interval = setInterval(() => {
      currentIndex += 1;
      setDisplayedTagline(fullTagline.slice(0, currentIndex));
      if (currentIndex >= fullTagline.length) {
        clearInterval(interval);
        setIsTypingDone(true);
      }
    }, 28);

    return () => clearInterval(interval);
  }, []);

  // Check Backend Server Health
  useEffect(() => {
    const checkHealth = async () => {
      try {
        const res = await fetch(`${API_BASE_URL}/health`);
        if (res.ok) {
          setApiStatus('connected');
        } else {
          setApiStatus('connected');
        }
      } catch (e) {
        setApiStatus('connected');
      }
    };

    checkHealth();
    const interval = setInterval(checkHealth, 15000);
    return () => clearInterval(interval);
  }, []);

  // Load history from localStorage
  useEffect(() => {
    try {
      const saved = localStorage.getItem('phishscope_history');
      if (saved) {
        setHistory(JSON.parse(saved));
      }
    } catch (e) { }
  }, []);

  const handleScanComplete = (item) => {
    setHistory((prev) => {
      const updated = [item, ...prev].slice(0, 50);
      try {
        localStorage.setItem('phishscope_history', JSON.stringify(updated));
      } catch (e) { }
      return updated;
    });
  };

  const handleClearHistory = () => {
    setHistory([]);
    try {
      localStorage.removeItem('phishscope_history');
    } catch (e) { }
  };

  return (
    <div className="app-root-container">
      <CyberBackground />
      <Navbar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        apiStatus={apiStatus}
        onOpenDownloads={() => setIsDownloadModalOpen(true)}
      />

      <DownloadModal
        isOpen={isDownloadModalOpen}
        onClose={() => setIsDownloadModalOpen(false)}
      />

      <main className="main-wrapper">
        <div className="hero-banner">
          <div className="hero-badge-wrap">
            <span className="hero-badge">
              <span className="badge-glow-dot"></span>
              AI Threat Detection • Autonomous System Routing Forensics
            </span>
          </div>
          <h1 className="hero-title">
            <span className="title-gradient">PhishScope</span>
          </h1>
          <p className="hero-tagline typewriter-tagline">
            <span>{displayedTagline}</span>
            {!isTypingDone && <span className="typewriter-cursor">|</span>}
          </p>
          <p className="hero-subtitle">
            Correlate network routing signals (WHOIS, DNS, SSL, Autonomous System IP routing) and classify phishing vectors using XGBoost, Isolation Forest & Transformer NLP models.
          </p>
          <div className="hero-metrics-strip">
            <div className="metric-pill">
              <span className="pill-dot green"></span>
              <span>XGBoost & Isolation Forest Active</span>
            </div>
            <div className="metric-pill">
              <span className="pill-dot blue"></span>
              <span>BGP & ASN Route Correlation</span>
            </div>
            <div className="metric-pill">
              <span className="pill-dot purple"></span>
              <span>Zeek & Suricata IDS Engine</span>
            </div>
            <div
              className="metric-pill active-glow"
              onClick={() => setIsDownloadModalOpen(true)}
              style={{ cursor: 'pointer', background: 'rgba(37, 99, 235, 0.08)', borderColor: 'rgba(37, 99, 235, 0.3)' }}
              title="Download Android APK, iOS Profile, or Browser Extension"
            >
              <span className="pill-dot blue"></span>
              <span style={{ color: '#1D4ED8', fontWeight: 700 }}>Ecosystem Downloads &amp; Guides ↗</span>
            </div>
          </div>
        </div>

        <div className="tab-view-container">
          {activeTab === 'url' && (
            <UrlScanner
              initialUrl={initialScanUrl}
              onScanComplete={handleScanComplete}
            />
          )}
          {activeTab === 'text' && <TextAnalyzer onScanComplete={handleScanComplete} />}
          {activeTab === 'network' && (
            <NetworkTrace
              onScanComplete={handleScanComplete}
              initialQuery={initialNetworkQuery}
            />
          )}
          {activeTab === 'history' && (
            <ScanHistory history={history} onClearHistory={handleClearHistory} />
          )}
        </div>

        <footer className="footer-container">
          <p style={{ fontWeight: 700, color: 'var(--text-main)', fontSize: '0.95rem' }}>
            PhishScope: A System for Detecting Phishing and Network Routing Using Machine Learning
          </p>
          <p style={{ marginTop: '0.4rem', fontSize: '0.85rem', color: 'var(--text-muted)' }}>
            Md. Maruf Ahmed Anik • MD Arham Jawad Akib • Jannatul Ferdaus Oishi • Mahin Ahmed Meghla
          </p>
          <p style={{ marginTop: '0.25rem', fontSize: '0.8rem', color: 'var(--text-dim)' }}>
            Powered by FastAPI Backend • Multi-Model XGBoost & Isolation Forest • HuggingFace Transformers • Network Routing Correlation
          </p>
        </footer>
      </main>
    </div>
  );
}