# PhishScope — AI Research & Model Training Hub

This directory contains the machine learning pipelines, datasets, trained model artifacts, evaluation benchmarks, and reference literature for the **PhishScope** security engine.

---

## 1. Machine Learning Pipelines (Jupyter Notebooks)

| Notebook | Focus | Primary Algorithms | Output Models |
| :--- | :--- | :--- | :--- |
| **`PhishScope_URL_Pipeline.ipynb`** | URL Lexical & Structural Detection | XGBoost Classifier, Isolation Forest | `xgboost_url_model.pkl`, `isolation_forest_url_model.pkl`, `tfidf_vectorizer.pkl` |
| **`PhishScope_NLP_Pipeline.ipynb`** | Email & SMS Lure Intent Classification | Multilingual Transformer (Bangla + English) | HuggingFace Transformer (`aishuzaman/phishguard-nlp-v2`) |
| **`PhishScope_OCR_Pipeline.ipynb`** | Visual Brand Impersonation & Screen OCR | EasyOCR / Tesseract, Heuristic Logo Matching | Visual Brand Verification Pipeline |

---

## 2. Trained Model Artifacts (`Research/models/`)

The production weights and vectorizers loaded directly by the FastAPI backend:
* **`xgboost_url_model.pkl`** (~1.59 MB): Supervised gradient boosted decision tree classifier trained on lexical, domain, and character-level anomaly features.
* **`isolation_forest_url_model.pkl`** (~1.86 MB): Unsupervised anomaly detector for zero-day phishing patterns.
* **`tfidf_vectorizer.pkl`** (~21.5 MB): N-gram TF-IDF feature extractor for URL lexical tokens.
* **`url_feature_names.pkl`** & **`url_meta.pkl`**: Serialized feature schemas and normalization scalers.

---

## 3. Training & Validation Datasets (`Research/data/`)

Included in this repository:
* **`PhiUSIIL_Phishing_URL_Dataset.csv.gz`** (15.5 MB compressed): Benchmark dataset containing over 235,000 legitimate and phishing URLs.
* **`Top Sites.csv`** (2.14 MB): Curated benign Alexa/Tranco top domains for true-negative regularization.
* **`bangla_phishing_dataset_v2_20260307_0954.csv`** (320 KB): Native Bengali social engineering and SMS phishing lures.
* **`bangla_phishing_dataset_v2_20260307_0956.csv`** (652 KB): Extended Bengali scam and promotional dataset.
* **`spam_dataset.csv`** (321 KB): Financial lure and credential harvesting text corpus.
* **`testDataset.csv`** & **`testDataset_utf8.csv`** (514 KB): Smishing and credential validation benchmarks.
* **`phishing_url_dataset_unique.csv`** (1.88 MB): De-duplicated malicious URLs for cross-validation.
* **`Phishing_Legitimate_full.csv`** (1.40 MB): Balanced feature-extracted web benchmark.
* **`dataset_phishing.csv`** (3.66 MB): Multi-source verified phishing campaign dataset.
* **`Malicious URL v3.csv`** (3.72 MB): Diverse malware, defacement, and phishing links.

---

## 4. Evaluation & Research Benchmarks

* **`roc_curves.png`**: ROC-AUC curve demonstrating >0.98 ROC performance across validation folds.
* **`xgboost_confusion_matrix.png`**: Multi-class accuracy matrix for supervised classification.
* **`isolation_forest_confusion_matrix.png`**: Outlier anomaly scoring evaluation.
* **`Paper/`**: 21 peer-reviewed research papers and comparative analysis tables detailing the state of the art in ML-driven cybersecurity and BGP network forensics.
