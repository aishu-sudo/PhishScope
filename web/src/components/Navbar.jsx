import React from 'react';
import { Shield, Globe, MessageSquare, History } from 'lucide-react';

export default function Navbar({ activeTab, setActiveTab, apiStatus }) {
  return (
    <header className="header-container">
      <a href="#" className="brand-logo">
        <div className="brand-icon">
          <Shield size={22} />
        </div>
        <div className="brand-text-block">
          <div className="brand-title">
            PhishScope
            <span className="brand-pill">SYSTEM</span>
          </div>
          <span className="brand-sub">
            Multimodal Phishing Detection & Network-Layer Infrastructure Correlation
          </span>
        </div>
      </a>

      <div className="tabs-nav">
        <button
          className={`tab-btn ${activeTab === 'url' ? 'active' : ''}`}
          onClick={() => setActiveTab('url')}
        >
          <Globe size={18} />
          URL Inspector
        </button>
        <button
          className={`tab-btn ${activeTab === 'text' ? 'active' : ''}`}
          onClick={() => setActiveTab('text')}
        >
          <MessageSquare size={18} />
          Email / Text Scanner
        </button>
        <button
          className={`tab-btn ${activeTab === 'history' ? 'active' : ''}`}
          onClick={() => setActiveTab('history')}
        >
          <History size={18} />
          Scan History
        </button>
      </div>

      <div className="badge-status">
        <div className="pulse-dot"></div>
        <span>API Online</span>
      </div>
    </header>
  );
}
