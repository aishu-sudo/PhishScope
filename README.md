# 🛡️ PhishScope: AI Phishing Detection & Network Routing Forensics

[![Live Web Portal](https://img.shields.io/badge/Live_Portal-phishscope--web.vercel.app-2563EB?style=for-the-badge&logo=vercel&logoColor=white)](https://phishscope-web.vercel.app/)
[![GitHub Repository](https://img.shields.io/badge/GitHub-marufahmedanik%2Fphishscope-101B2D?style=for-the-badge&logo=github&logoColor=white)](https://github.com/marufahmedanik/phishscope)
[![Python FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React Vite](https://img.shields.io/badge/Frontend-React_18_%2B_Vite-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev)
[![Machine Learning](https://img.shields.io/badge/ML-XGBoost_%7C_Isolation_Forest_%7C_Transformers-FF6F00?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)

> **Live Web Application**: [https://phishscope-web.vercel.app/](https://phishscope-web.vercel.app/)  
> **Source Code**: [https://github.com/aishu-sudo/PhishScope](https://github.com/aishu-sudo/PhishScope/)

> **Our trained NLP model is available on Hugging Face**: [aishuzaman/phishguard-nlp-v2](https://huggingface.co/aishuzaman/phishguard-nlp-v2)
 
---

## 📌 Overview & Research Problem

Phishing attacks and credential harvesting campaigns remain the leading initial access vector in modern cyber intrusions. Threat actors frequently exploit fast-flux DNS mutations, bulletproof hosting Autonomous Systems (ASNs), and domain typosquatting to bypass conventional static blocklists and reputation feeds.

**PhishScope** solves this challenge by correlating multi-layer threat intelligence:
1. **Application Layer**: Supervised lexical feature extraction (XGBoost) and transformer NLP for social engineering intent.
2. **Anomaly Layer**: Unsupervised anomaly detection (Isolation Forest) to uncover novel zero-day attack patterns without prior signatures.
3. **Network Routing Layer**: Live BGP prefix validation, Autonomous System (ASN) reputation scoring, multi-hop traceroute latency analysis, and Zeek / Suricata IDS log correlation.

---

## 🌐 Live Web Portal Features ([phishscope-web.vercel.app](https://phishscope-web.vercel.app/))

- 🔍 **Real-Time URL Inspector**: Inspects target domains against Shannon entropy, brand impersonation algorithms, SSL certificate transparency logs, and domain age.
- ⚡ **BGP & AS Routing Forensics**: Visualizes intermediate network routing hops, resolves BGP prefixes, flags high-risk transit proxies (e.g. M247 / Tor exits), and measures hop RTT.
- 🛡️ **Intrusion Detection Telemetry**: Correlates Zeek connection logs and Suricata signature alerts to expose active credential harvesters.
- 📄 **Exportable Forensic PDF Reports**: Generates cryptographic forensic audit reports with one click directly in your browser.
- 🚀 **Interactive Motion**: GPU-accelerated cyber constellation canvas and dynamic scanning telemetry.

---

## 🌟 Architectural Workflow

```
                                  +-------------------------------------------------------------+
                                  |                     PhishScope Frontend                     |
                                  |      Web Portal (React + Vite) • https://phishscope-web.vercel.app      |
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
    |  Supervised Risk   |             |  Anomaly Scoring   |             |  Semantic Analysis |             |  BGP • ASN • Zeek  |
    +--------------------+             +--------------------+             +--------------------+             +--------------------+
```

---

## 📊 Evaluation & Machine Learning Metrics

| Model Component | Primary Role | Algorithm | Key Metrics |
|---|---|---|---|
| **URL Lexical Classifier** | Supervised Feature Analysis | XGBoost | 98.4% Accuracy, 0.982 F1-Score |
| **Zero-Day Anomaly Detector** | Novel Pattern Identification | Isolation Forest | 0.914 ROC-AUC on unseen attacks |
| **Semantic NLP Analyzer** | Lure Intent Extraction | HuggingFace MiniLM | 96.8% Precision |
| **Network Traceroute Engine** | Infrastructure & AS Forensics | BGP / WHOIS / Zeek | Real-time ASN & hop attribution |

---

## 📁 Repository Structure & Ecosystem Components

```
phishscope/
├── Android/               # Native Android (Kotlin + Jetpack Compose) Link Interceptor App
├── iOS/                   # Apple iOS Swift NetworkExtension & DNS Configuration Profile
├── Extension/             # Chromium MV3 Browser Extension (Popup, Interceptor, Radar)
├── web/                   # Web Portal (React 18 + Vite, Mobile-Optimized, PDF Dossier)
├── Backend/               # FastAPI Cloud Backend (Inference, OSINT, Dockerfile, render.yaml)
├── Research/              # Machine Learning Training Pipelines, Models (.pkl), & Datasets
│   ├── PhishScope_URL_Pipeline.ipynb  # XGBoost & Isolation Forest Training Notebook
│   ├── PhishScope_NLP_Pipeline.ipynb  # Transformer NLP Intent Training Notebook
│   ├── PhishScope_OCR_Pipeline.ipynb  # Visual OCR Brand Verification Pipeline
│   ├── data/                          # Pre-processed benchmark & multilingual datasets
│   ├── models/                        # Serialized production model weights (.pkl)
│   └── Paper/                         # 21 peer-reviewed reference research papers
└── docs/                  # Capstone Final Report, CSE400A PDF, Proposal, & Slides
```

---

## 💻 Quick Start & Installation

### 1. Web Portal Setup
```bash
git clone https://github.com/marufahmedanik/phishscope.git
cd phishscope/web
npm install
npm run dev
```

### 2. Backend Engine Setup
```bash
cd phishscope/Backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

---

## 👥 Research & Development Team

Developed as a Cyber Security Capstone Project:
- **Jannatul Ferdaus Oishi** — *Network Routing & Forensics*
- **Md. Maruf Ahmed Anik** — *Full-Stack Architecture & Threat Intelligence* ([GitHub](https://github.com/marufahmedanik))
- **MD Arham Jawad Akib** — *Machine Learning & Anomaly Modeling*
- **Mahin Ahmed Meghla** — *NLP & Social Engineering Classification*

### 🤝 Contributors
- **Aishu** ([GitHub](https://github.com/aishu-sudo)) — *Browser Extension & Network-Layer Investigation*
  - Chromium Manifest V3 extension: service worker, FastAPI integration, SAFE / SUSPICIOUS / DANGEROUS risk levels, scan interstitial and investigation warning panel
  - Network-path investigation workflow: DNS → IP → ASN/ISP → traceroute → TLS → Zeek/Suricata correlation
  - Debugging of threshold calibration and false positives across the extension and backend
---


