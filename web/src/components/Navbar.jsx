import React from 'react';
import { Globe, MessageSquare, History, Network, Download } from 'lucide-react';
import logoSvg from '../assets/logo.svg';

export default function Navbar({ activeTab, setActiveTab, apiStatus, onOpenDownloads }) {
  return (
    <header className="header-container">
      <a href="#" className="brand-logo">
        <img src={logoSvg} alt="PhishScope Logo" className="brand-icon-img" />
        <div className="brand-text-block">
          <div className="brand-title">
            PhishScope
            <span className="brand-pill">SYSTEM</span>
          </div>
          <span className="brand-sub">
            A System for Detecting Phishing & Network Routing Using Machine Learning
          </span>
        </div>
      </a>

      <div className="tabs-nav">
        <button
          className={`tab-btn ${activeTab === 'url' ? 'active' : ''}`}
          onClick={() => setActiveTab('url')}
        >
          <Globe size={18} />
          <span>URL Inspector</span>
        </button>
        <button
          className={`tab-btn ${activeTab === 'text' ? 'active' : ''}`}
          onClick={() => setActiveTab('text')}
        >
          <MessageSquare size={18} />
          <span>Email Scanner</span>
        </button>
        <button
          className={`tab-btn ${activeTab === 'network' ? 'active' : ''}`}
          onClick={() => setActiveTab('network')}
        >
          <Network size={18} />
          <span>Network Trace</span>
        </button>
        <button
          className={`tab-btn ${activeTab === 'history' ? 'active' : ''}`}
          onClick={() => setActiveTab('history')}
        >
          <History size={18} />
          <span>Scan History</span>
        </button>
      </div>

      <div className="nav-actions">
        <button
          className="navbar-download-btn"
          onClick={onOpenDownloads}
          title="Download PhishScope for Android, iPhone (iOS), and Browser Extension"
        >
          <Download size={15} />
          <span>Get App</span>
        </button>

        <div className="badge-status">
          <div className="pulse-dot"></div>
          <span className="badge-status-text">API Online</span>
        </div>
      </div>
    </header>
  );
}
