# 🛡️ PhishScope: A System for Detecting Phishing and Network Routing Using Machine Learning

**PhishScope** is an advanced, multimodal cybersecurity intelligence platform engineered to detect phishing threats, brand impersonation attacks, and deceptive social engineering lures in real time. It correlates network routing and infrastructure signals (DNS records, WHOIS registrant footprints, SSL certificate transparency, autonomous system IP routing) with supervised machine learning, unsupervised anomaly detection, and transformer-based NLP.

---

## 🌟 Core Architecture & Multi-Model Engine

```
                                  +-------------------------------------------------------------+
                                  |                     PhishScope Frontend                     |
                                  |      Web Portal (React + Vite) & Chrome Extension (MV3)     |
                                  +------------------------------+------------------------------+
                                                                 |
                                                                 v
                                  +-------------------------------------------------------------+
                                  |                  FastAPI Intelligence Engine                |
                                  |           Decision Fusion • Multi-Tier Orchestrator         |
                                  +------------------------------+------------------------------+
                                                                 |
               +----------------------------------+--------------+-------------------+----------------------------------+
               |                                  |                                  |                                  |
               v                                  v                                  v                                  v
    +--------------------+             +--------------------+             +--------------------+             +--------------------+
    |  XGBoost Classifier|             |  Isolation Forest  |             |  Transformer NLP   |             |  Network Routing   |
    |  Lexical & Domain  |             |  Unsupervised      |             |  Deceptive Intent  |             |  Correlation       |
    |  Supervised Risk   |             |  Anomaly Scoring   |             |  Semantic Analysis |             |  DNS • WHOIS • IP  |
    +--------------------+             +--------------------+             +--------------------+             +--------------------+
```

---

## 🚀 Key Capabilities & Modules

1. **Multimodal Analysis & Network Routing Engine**:
   - **Network Routing & Infrastructure Correlation**: Real-time cross-validation of target domain WHOIS data, creation age, SSL certificate validity/issuers, DNS resolving records, IP addresses, and Autonomous System Numbers (ASN).
   - **Lexical & Structural URL Feature Extraction**: Evaluates 30+ lexical indicators including Shannon entropy, brand token distance, masked URL shorteners, subdomains, and suspicious Top-Level Domains (TLDs).
   - **Semantic & Social Engineering Text Classifier**: Evaluates email lures, SMS alerts, and spear-phishing content using transformer NLP attention mechanisms.
   - **Unsupervised Anomaly Detection**: Isolation Forest identifies novel, zero-day phishing patterns that diverge from baseline legitimate web traffic distributions.

2. **Official "Midnight & Silver" Executive UI**:
   - Built with modern React and Tailwind-grade custom CSS following the executive Midnight Navy (`#101B2D`), Deep Navy (`#17263D`), Steel Blue (`#34465F`), and Platinum Silver (`#BFC7D5`) design language.
   - Real-time score gauges, network routing tables, and 1-click test scenarios (Phishing Lure, Safe Facebook, Suspicious IP).

3. **Chrome Extension (Manifest V3)**:
   - High-speed pre-navigation inspection and background heuristic scoring.
   - Non-intrusive modal alerts for high-risk domains and credential harvesting forms.

---

## 📁 Repository Structure

```text
phishscope/
├── Backend/                    # FastAPI Intelligence Backend
│   ├── app/
│   │   ├── api/routes/         # REST API endpoints (/predict/fast, /predict/url, /predict/text, /investigate)
│   │   ├── services/           # Fusion engine, WHOIS, DNS, SSL, IP, and NLP services
│   │   ├── config.py           # Configuration parameters and API keys
│   │   └── main.py             # FastAPI application entrypoint
│   └── requirements.txt        # Python backend dependencies
├── web/                        # React + Vite Web Portal
│   ├── src/
│   │   ├── components/         # UrlScanner, TextAnalyzer, ScanHistory, Navbar
│   │   ├── utils/              # Client-side heuristic fallback (localAnalysis.js)
│   │   ├── config.js           # API endpoints and safeFetch architecture
│   │   ├── index.css           # Midnight & Silver executive styling
│   │   └── App.jsx             # Main application layout
│   ├── package.json            # Web frontend dependencies
│   └── vite.config.js          # Vite build configuration
├── Extension/                  # Chrome Extension (Manifest V3)
│   ├── src/                    # Background service worker, content scripts, and popup UI
│   ├── dist/                   # Production-compiled extension ready to load unpacked
│   └── manifest.json           # Extension manifest configuration
├── Research/                   # ML models, training pipelines, and feature extractors
│   └── models/                 # Pretrained XGBoost, Isolation Forest & TF-IDF vectors
├── start_phishguard_tunnel.bat # Automated local launcher (Backend + Tunnel)
└── README.md                   # System documentation
```

---

## ⚙️ Quick Start Guide

### 1. Backend Setup
```bash
cd Backend
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Web Portal Setup
```bash
cd web
npm install
npm run dev
```
Open **`http://localhost:5173`** in your browser.

### 3. Chrome Extension Installation
1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Enable **Developer mode** in the top-right corner.
3. Click **Load unpacked** and select the `Extension/dist/` directory from this repository.

---

## 👥 Authors & Research Team
* **Md. Maruf Ahmed Anik** — [@marufahmedanik](https://github.com/marufahmedanik)
* **MD Arham Jawad Akib** — [@its-akib](https://github.com/its-akib)
* **Jannatul Ferdaus Oishi** — [@aishu-sudo](https://github.com/aishu-sudo)
* **Mahin Ahmed Meghla** — [@britishmeghla](https://github.com/britishmeghla)


*Capstone Research Project: PhishScope: A System for Detecting Phishing and Network Routing Using Machine Learning*
