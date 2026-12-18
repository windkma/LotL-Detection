<div align="center">

# LotL-Detection

### Living-off-the-Land Attacks Detection System by Machine Learning

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Telemetry](https://img.shields.io/badge/Telemetry-Sysmon%20ID%201%20%7C%20Event%204688-0078D6?style=for-the-badge&logo=windows&logoColor=white)]()
[![Model](https://img.shields.io/badge/Model-IsolationForest%20%2B%20FastText-28A745?style=for-the-badge&logo=scikitlearn&logoColor=white)]()
[![Learning](https://img.shields.io/badge/Paradigm-Unsupervised%20Anomaly%20Detection-F57C00?style=for-the-badge)]()

</div>

---

## Overview

**Living-off-the-Land** attacks abuse legitimate, pre-installed operating system utilities (`powershell.exe`, `cmd.exe`, `certutil.exe`, `mshta.exe`, `rundll32.exe`, `schtasks.exe`, `wmic.exe`, etc.) to execute payloads, maintain persistence, and evade signature-based defenses.

**LotL-Detection** implements an end-to-end unsupervised detection pipeline for Windows process creation telemetry (**Sysmon Event ID 1** and **Windows Security Event ID 4688**), Rather than relying on opaque raw-text classifiers or labeled malware samples during training, the system:

- Reconstructs parent–child process pairs directly from multi-format Windows logs.
- Filters pairs for Microsoft-signed binaries using SHA256 hash attribution against local and online threat-intelligence catalogs.
- Extracts 44 explicit behavioral and contextual features, including 1D `FastText` character n-gram path embeddings.
- Trains a 200-tree **`IsolationForest`** exclusively on real benign enterprise telemetry—requiring zero attack labels at training time.

---

## Architecture

```mermaid
flowchart LR
    A["Raw Telemetry<br/>(Sysmon ID 1 / 4688)"] --> B["1. Pair Join &<br/>Microsoft Identity Filter"]
    B -->|"Eligible"| C1["CLI Behavioral Features<br/>Child & Parent F1–F18 (36)"]
    B -->|"Eligible"| C2["FastText & Context<br/>F19–F26 (8)"]
    B -->|"Non-Microsoft /<br/>Unresolved"| S["Excluded"]

    subgraph C ["2. 44-Feature Extraction"]
        C1
        C2
    end

    C1 --> D["3. IsolationForest<br/>(200 trees, unscaled)"]
    C2 --> D
    D --> E{"4. Anomaly Score > 0"}

    E -->|"Yes (-1)"| F["ATTACK"]
    E -->|"No (+1)"| G["BENIGN"]

    classDef bad fill:#3b181e,stroke:#f85149,stroke-width:1.5px,color:#ff7b72;
    classDef good fill:#142d1f,stroke:#2ea043,stroke-width:1.5px,color:#56d364;
    classDef neutral fill:#21262d,stroke:#8b949e,stroke-width:1px,color:#c9d1d9;

    class F bad;
    class G good;
    class S neutral;
```

## Datasets & Experimental Results

### Training Set

- **Source:** [Nextron Systems `evtx-baseline` v0.8.5](https://github.com/NextronSystems/evtx-baseline) (`2,239` Windows event logs)
- **Extracted pairs:** `8,971` raw parent–child pairs → **`6,978` SHA256-verified Microsoft pairs**.

### Evaluation Benchmarks

| Dataset                |      Attack |     Benign | Total |   Precision |     Recall |   F1-score | Confusion Matrix (`TP / FP / FN / TN`) |
| ---------------------- | ----------: | ---------: | ----: | ----------: | ---------: | ---------: | :------------------------------------: |
| **BOTS v2**            |  13 (40.6%) | 19 (59.4%) |    32 | **100.00%** |     84.62% | **91.67%** |           `11 / 0 / 2 / 19`            |
| **BOTS v3**            |  32 (37.6%) | 53 (62.4%) |    85 |  **96.67%** | **90.63%** | **93.55%** |           `29 / 1 / 3 / 52`            |
| **Splunk Attack Data** | 125 (60.7%) | 81 (39.3%) |   206 |      84.07% |     76.00% |     79.83% |          `95 / 18 / 30 / 63`           |

---

## Quick Start

### 1. Installation

**Prerequisites:** Python `3.11+`

```powershell
git clone https://github.com/<your-username>/LotL-Detection.git
cd LotL-Detection
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the 4-Step Pipeline

```powershell
# Step 1: Extract parent-child process pairs from raw EVTX/JSON/XML logs
python scripts/01_extract_pairs.py `
  --input data/raw/nextron_evtx_baseline `
  --output data/raw/nextron_pairs.csv.gz

# Step 2: Resolve Microsoft hashes, fit corpus/FastText extractor, and extract 44 features
python scripts/02_extract_features.py `
  --input data/raw/nextron_pairs.csv.gz `
  --output data/processed/train/nextron.csv.gz `
  --extractor models/nextron_features.joblib `
  --offline

# Step 3: Train the IsolationForest detector on benign 44-feature vectors
python scripts/03_train.py `
  --input data/processed/train/nextron.csv.gz `
  --extractor models/nextron_features.joblib `
  --output models/nextron.joblib

# Step 4: Evaluate on labeled test datasets
python scripts/04_evaluate.py `
  --input data/test/benchmarks `
  --model models/nextron.joblib `
  --output reports/eval_nextron_benchmarks `
  --allow-inferred-microsoft
```

### 3. Hash Coverage & Benchmark Scripts

```powershell
# Audit SHA256 Microsoft coverage across local catalogs (offline mode)
python -B scripts/05_lookup_hashes.py --offline

# Rebuild Table 12 benchmark subsets and run integrity checks
python scripts/build_benchmarks_table12.py
pytest scripts/test_table12_rebuild.py

# Run expanded evaluation (requires matplotlib for saving confusion matrix plots)
python scripts/evaluate_expanded_with_ambiguous.py
```

---

## Project Structure

```text
LotL-Detection/
├── README.md
├── requirements.txt
├── .gitignore
│
├── docs/
│   ├── features.md                        # Detailed definitions of all 44 features (F1–F26)
│   └── system_workflow_explained.md       # End-to-end architecture & data flow notes
│
├── data/
│   ├── README.md                          # Dataset overview & layout conventions
│   ├── external/                          # Curated reference dictionaries (LOLBAS docs, FileSec, LOTS, metadata)
│   ├── raw/                               # Raw telemetry inputs (gitignored; see data/raw/README.md)
│   ├── processed/                         # Extracted 44-feature matrices (gitignored; see data/processed/README.md)
│   └── test/                              # Evaluation benchmarks (gitignored; see data/test/README.md)
│
├── scripts/
│   ├── 01_extract_pairs.py                # Stage 1: Raw logs -> parent-child process pairs
│   ├── 02_extract_features.py             # Stage 2: Hash resolution & 44-feature extraction
│   ├── 03_train.py                        # Stage 3: IsolationForest training & serialization
│   ├── 04_evaluate.py                     # Stage 4: Evaluation metrics & prediction export
│   ├── 05_lookup_hashes.py                # Local/online catalog refresh & hash coverage audit
│   ├── build_benchmarks_table12.py        # Reproducible Table 12 benchmark construction
│   ├── build_splunk_attack_dataset.py     # Splunk Attack Data subset builder
│   ├── evaluate_expanded_with_ambiguous.py# Expanded benchmark evaluation (BOTS v2/v3, Splunk Attack Data)
│   ├── table12_label_policy.py            # Shared single-pair annotation & dedup policy
│   └── test_table12_rebuild.py            # Benchmark integrity & reproducibility checks
│
└── src/
    ├── __init__.py
    ├── data_loader.py                     # Multi-format event parser & in-memory parent-child join
    ├── data_policy.py                     # Production/synthetic training data guardrails
    ├── dataset.py                         # Pair schema & 44-feature dataset builder
    ├── echotrail.py                       # Optional EchoTrail API client & local cache
    ├── enricher.py                        # ReferenceDatabase, CorpusEnricher, FastText ImageEmbedder
    ├── evaluate.py                        # Confusion matrix & Precision/Recall/F1/FPR engine
    ├── features.py                        # 44-dimensional explicit feature extractor (F1–F26)
    ├── knowledge_base.py                  # CIRCL/NSRL lookup & Microsoft publisher rules
    ├── log_reader.py                      # Streaming reader for EVTX, XML, JSON, ZIP, GZ
    ├── model.py                           # Unscaled IsolationForest wrapper & LOLBinDetector
    ├── raw_dataset.py                     # SQLite-backed streaming pair extraction
    └── train.py                           # Training & optional quantile calibration orchestrator
```

---

## References

1. Utz Nisslmueller, _LOLBin detection through unsupervised learning: An approach based on explicit featurization of the command line and parent-child relationships_, Master's Thesis, TU Delft, 2022.
2. **LOLBAS Project:** https://lolbas-project.github.io/
3. **Nextron Systems EVTX Baseline:** https://github.com/NextronSystems/evtx-baseline
4. **Splunk BOTS Datasets (v2 / v3) & Attack Data:** https://github.com/splunk/attack_data
5. **Strontic xCyclopedia:** https://strontic.github.io/xcyclopedia/
6. **Winbindex:** https://github.com/m417z/winbindex
7. **LOTS Project:** https://lots-project.com/
8. **FileSec:** https://filesec.io/
9. **CIRCL Hashlookup & NIST NSRL:** https://hashlookup.circl.lu/
