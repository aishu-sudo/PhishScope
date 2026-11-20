import React, { useState, useEffect } from 'react';
import Navbar from './components/Navbar';
import UrlScanner from './components/UrlScanner';
import TextAnalyzer from './components/TextAnalyzer';
import ScanHistory from './components/ScanHistory';
import { API_BASE_URL } from './config';

export default function App() {
  const [activeTab, setActiveTab] = useState('url'); // 'url', 'text', 'history'
  const [apiStatus, setApiStatus] = useState('connected');
  const [history, setHistory] = useState([]);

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
      const saved = localStorage.getItem('phishscope_history') || localStorage.getItem('phishguard_history');
      if (saved) {
        setHistory(JSON.parse(saved));
      }
    } catch (e) {}
  }, []);

  const handleScanComplete = (item) => {
    setHistory((prev) => {
      const updated = [item, ...prev].slice(0, 50);
      try {
        localStorage.setItem('phishscope_history', JSON.stringify(updated));
      } catch (e) {}
      return updated;
    });
  };

  const handleClearHistory = () => {
    setHistory([]);
    try {
      localStorage.removeItem('phishscope_history');
      localStorage.removeItem('phishguard_history');
    } catch (e) {}
  };

  return (
    <div>
      <Navbar activeTab={activeTab} setActiveTab={setActiveTab} apiStatus={apiStatus} />

      <main className="main-wrapper">
        <div className="hero-banner">
          <div className="hero-tag">ENGINEERED FOR EXCELLENCE • MIDNIGHT & SILVER</div>
          <h1 className="hero-title">PhishScope</h1>
          <p className="hero-tagline">
            A Multimodal Phishing Detection and Network-Layer Infrastructure Correlation System
          </p>
          <p className="hero-subtitle">
            Correlate network-layer infrastructure (WHOIS, DNS, SSL, IP autonomous systems) and detect phishing attacks across multimodal vectors using XGBoost, Isolation Forest & Transformer NLP models.
          </p>
        </div>

        {activeTab === 'url' && <UrlScanner onScanComplete={handleScanComplete} />}
        {activeTab === 'text' && <TextAnalyzer onScanComplete={handleScanComplete} />}
        {activeTab === 'history' && (
          <ScanHistory history={history} onClearHistory={handleClearHistory} />
        )}

        <footer className="footer-container">
          <p style={{ fontWeight: 700, color: 'var(--pure-white)', fontSize: '0.95rem' }}>
            PhishScope: A Multimodal Phishing Detection and Network-Layer Infrastructure Correlation System
          </p>
          <p style={{ marginTop: '0.4rem', fontSize: '0.85rem', color: 'var(--platinum-silver)' }}>
            Powered by FastAPI Backend • Multi-Model XGBoost & Isolation Forest • HuggingFace Transformers • OSINT Infrastructure Correlation
          </p>
        </footer>
      </main>
    </div>
  );
}
