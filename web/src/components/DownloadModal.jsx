import React, { useState } from 'react';
import { Download, CheckCircle, X, Shield, ArrowRight } from 'lucide-react';
import androidIcon from '../assets/android-logo.png';
import appleIcon from '../assets/apple-logo.png';
import extensionIcon from '../assets/extension-puzzle-logo.png';

export default function DownloadModal({ isOpen, onClose }) {
  const [activePlatform, setActivePlatform] = useState('android'); // 'android', 'ios', 'extension'

  if (!isOpen) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        {/* Modal Header */}
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div className="modal-icon-badge">
              <Download size={20} color="#2563EB" />
            </div>
            <div>
              <h2 style={{ fontSize: '1.25rem', fontWeight: 800, color: 'var(--color-primary)' }}>
                PhishScope Security Ecosystem
              </h2>
              <p style={{ fontSize: '0.82rem', color: 'var(--color-accent)' }}>
                Download & setup guides for Android, iPhone (iOS), and Browser Extension
              </p>
            </div>
          </div>
          <button className="modal-close-btn" onClick={onClose} title="Close">
            <X size={20} />
          </button>
        </div>

        {/* Platform Selector Tabs */}
        <div className="modal-platform-tabs">
          <button
            className={`platform-tab-btn ${activePlatform === 'android' ? 'active' : ''}`}
            onClick={() => setActivePlatform('android')}
          >
            <img src={androidIcon} alt="Android" className="brand-tab-icon" />
            Android APK
          </button>
          <button
            className={`platform-tab-btn ${activePlatform === 'ios' ? 'active' : ''}`}
            onClick={() => setActivePlatform('ios')}
          >
            <img src={appleIcon} alt="Apple iOS" className="brand-tab-icon" />
            iPhone (iOS DNS)
          </button>
          <button
            className={`platform-tab-btn ${activePlatform === 'extension' ? 'active' : ''}`}
            onClick={() => setActivePlatform('extension')}
          >
            <img src={extensionIcon} alt="Browser Extension" className="brand-tab-icon" />
            Browser Extension
          </button>
        </div>

        {/* Modal Content Body */}
        <div className="modal-body">
          {/* ANDROID TAB */}
          {activePlatform === 'android' && (
            <div className="platform-content">
              <div className="platform-hero-box">
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px' }}>
                  <div className="platform-hero-icon-wrap">
                    <img src={androidIcon} alt="Android" style={{ width: 28, height: 28, objectFit: 'contain' }} />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--color-primary)' }}>
                      Android OS Link Interceptor Bridge
                    </h3>
                    <p style={{ fontSize: '0.85rem', color: 'var(--color-secondary)', marginTop: '4px' }}>
                      Zero-latency gateway that inspects links clicked in WhatsApp, SMS, and Messenger before your browser opens them.
                    </p>
                  </div>
                </div>
                <a
                  href="/phishscope-android.apk"
                  download="phishscope-android.apk"
                  className="download-action-btn"
                >
                  <Download size={16} />
                  Download APK (v1.2)
                </a>
              </div>

              <div className="tutorial-steps">
                <div className="step-item">
                  <div className="step-num">1</div>
                  <div className="step-text">
                    <strong>Download & Install APK</strong>
                    <p>Tap the download button above and open the downloaded <code>.apk</code> on your Android device.</p>
                  </div>
                </div>
                <div className="step-item">
                  <div className="step-num">2</div>
                  <div className="step-text">
                    <strong>Set as Default Link Handler</strong>
                    <p>When prompted by Android to "Open with", select <strong>PhishScope</strong> and tap <strong>"Always"</strong>.</p>
                  </div>
                </div>
                <div className="step-item">
                  <div className="step-num">3</div>
                  <div className="step-text">
                    <strong>Automatic 24/7 Protection</strong>
                    <p>Clean links pass to your browser in 0ms; dangerous phishing links trigger the full-screen Warning screen.</p>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* IPHONE TAB */}
          {activePlatform === 'ios' && (
            <div className="platform-content">
              <div className="platform-hero-box">
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px' }}>
                  <div className="platform-hero-icon-wrap">
                    <img src={appleIcon} alt="Apple iOS" style={{ width: 28, height: 28, objectFit: 'contain' }} />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--color-primary)' }}>
                      iPhone (iOS) Encrypted DNS Shim
                    </h3>
                    <p style={{ fontSize: '0.85rem', color: 'var(--color-secondary)', marginTop: '4px' }}>
                      System-wide protection for iOS across WhatsApp, SMS, and Safari using Apple's Encrypted DNS over HTTPS protocol.
                    </p>
                  </div>
                </div>
                <a
                  href="/PhishScope-DNS-Profile.mobileconfig"
                  download="PhishScope-DNS-Profile.mobileconfig"
                  className="download-action-btn"
                >
                  <Download size={16} />
                  Get iOS Profile
                </a>
              </div>

              <div className="tutorial-steps">
                <div className="step-item">
                  <div className="step-num">1</div>
                  <div className="step-text">
                    <strong>Download Profile in Safari</strong>
                    <p>Open this page on your iPhone using <strong>Safari</strong> and tap <strong>Get iOS Profile</strong>. Tap <strong>Allow</strong> on the prompt.</p>
                  </div>
                </div>
                <div className="step-item">
                  <div className="step-num">2</div>
                  <div className="step-text">
                    <strong>Install in Settings</strong>
                    <p>Open iPhone <strong>Settings</strong> ➔ Tap <strong>"Profile Downloaded"</strong> at the top ➔ Tap <strong>Install</strong> (enter your passcode).</p>
                  </div>
                </div>
                <div className="step-item">
                  <div className="step-num">3</div>
                  <div className="step-text">
                    <strong>Verify Active Protection</strong>
                    <p>Go to <strong>Settings ➔ General ➔ VPN &amp; Device Management ➔ DNS</strong> and verify <strong>PhishScope Encrypted DNS</strong> is active.</p>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* BROWSER EXTENSION TAB */}
          {activePlatform === 'extension' && (
            <div className="platform-content">
              <div className="platform-hero-box">
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px' }}>
                  <div className="platform-hero-icon-wrap">
                    <img src={extensionIcon} alt="Browser Extension" style={{ width: 28, height: 28, objectFit: 'contain' }} />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--color-primary)' }}>
                      Universal Browser Extension (Manifest V3)
                    </h3>
                    <p style={{ fontSize: '0.85rem', color: 'var(--color-secondary)', marginTop: '4px' }}>
                      Real-time desktop browser telemetry, pre-navigation link inspection, and instant threat warnings across Chrome, Brave, Edge, Opera, and other Chromium browsers.
                    </p>
                  </div>
                </div>
                <a
                  href="/phishscope-browser-extension.zip"
                  download="phishscope-browser-extension.zip"
                  className="download-action-btn"
                >
                  <Download size={16} />
                  Download Extension (ZIP)
                </a>
              </div>

              <div className="tutorial-steps">
                <div className="step-item">
                  <div className="step-num">1</div>
                  <div className="step-text">
                    <strong>Download &amp; Extract ZIP</strong>
                    <p>Download the extension ZIP archive and extract it to a folder on your computer.</p>
                  </div>
                </div>
                <div className="step-item">
                  <div className="step-num">2</div>
                  <div className="step-text">
                    <strong>Open Extensions Manager</strong>
                    <p>In your browser's address bar, navigate to the extensions page (e.g. <code>chrome://extensions</code>, <code>edge://extensions</code>, or <code>brave://extensions</code>) and toggle <strong>Developer mode</strong>.</p>
                  </div>
                </div>
                <div className="step-item">
                  <div className="step-num">3</div>
                  <div className="step-text">
                    <strong>Load Unpacked Extension</strong>
                    <p>Click <strong>"Load unpacked"</strong> and select the extracted folder containing <code>manifest.json</code>. PhishScope is now actively shielding your browser!</p>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="modal-footer">
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.78rem', color: 'var(--color-accent)' }}>
            <CheckCircle size={14} color="#16A34A" />
            <span>Open-source security research project • No external tracking</span>
          </div>
          <button className="btn-secondary" onClick={onClose} style={{ padding: '0.45rem 1rem', fontSize: '0.85rem' }}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
