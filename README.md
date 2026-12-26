<div align="center">

# STRATUS

### Dual-Engine AWS Terraform Security Analysis & Offline Cyber Threat Intelligence

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![PyTorch](https://img.shields.io/badge/PyTorch-CodeBERT_124.6M-EE4C2C?style=flat-square&logo=pytorch&logoColor=white)](https://pytorch.org/)
[![Safetensors](https://img.shields.io/badge/Weights-Safetensors_(Offline)-1E5B57?style=flat-square)](https://huggingface.co/docs/safetensors/)
[![Checkov](https://img.shields.io/badge/Static_Engine-Checkov-465893?style=flat-square)](https://www.checkov.io/)
[![FastAPI](https://img.shields.io/badge/Console-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/CTI-MITRE_ATT%26CK_Cloud-B34942?style=flat-square)](https://attack.mitre.org/matrices/enterprise/cloud/)

*Catch AWS Terraform misconfigurations before deployment—combining deterministic static analysis, an independently fine-tuned CodeBERT model, and offline MITRE ATT&CK threat intelligence in ~2.2 seconds on CPU.*

</div>

---

## Why STRATUS?

Cloud teams deploy AWS environments through Terraform code, where a single open security group, wildcard IAM policy, or unencrypted EBS volume can expose production assets within seconds.

- **Static scanners alone** (e.g., Checkov) pinpoint exact rule violations and line numbers, but provide flat pass/fail alerts with no semantic risk scoring or adversary kill-chain context.
- **Cloud LLM scanners** require uploading private infrastructure blueprints to external third-party APIs—unacceptable for security-sensitive or regulated teams.

**STRATUS runs 100% offline.** It executes **Checkov** and our independently fine-tuned **STRATUS AI model** (`microsoft/codebert-base`, `safetensors`) concurrently in parallel, consolidates and corroborates their findings without fabricating line numbers, enriches every risk via an offline AWS CTI engine, and generates both executive PDF reports and an interactive web console.

---

## System Architecture

```mermaid
flowchart LR
    A["Terraform Input<br/>(.tf / .zip / Folder / HCL)"] --> B["Checkov Static Engine<br/>(AST Rules & Exact Lines)"]
    A --> C["STRATUS AI Model<br/>(Fine-Tuned CodeBERT, 6 Categories)"]
    B --> D["Consolidation & Deduplication<br/>(Corroborated / Checkov / AI-Only)"]
    C --> D
    D --> E["Consolidated Report<br/>(JSON + PDF)"]
    D --> F["Offline AWS CTI Engine<br/>(MITRE ATT&CK / CIS / CWE)"]
    F --> G["Final Threat Intelligence<br/>Report (JSON + PDF)"]
    G --> H["FastAPI Security<br/>Operations Console"]
```

---

## Key Capabilities

- **True Dual-Engine Parallel Scanning:** Runs Checkov and the fine-tuned STRATUS model concurrently via `ThreadPoolExecutor`—never feeding Checkov output into the neural network.
- **Evidence-Honest Consolidation:** Tags every finding as `BOTH_CORROBORATED`, `CHECKOV_ONLY`, or `AI_ONLY`. AI predictions stay strictly `FILE_LEVEL` with calibrated confidence scores—never fabricating line numbers.
- **6 Verified AWS Risk Categories:** `IAM_RISK`, `PUBLIC_EXPOSURE`, `NETWORK_RISK`, `MISSING_ENCRYPTION`, `LOGGING_MONITORING_RISK`, and `INSTANCE_HARDENING` (mapped from 62 verified Aqua AVD rules covering **97.60%** of non-hygiene AWS findings).
- **Offline Cyber Threat Intelligence Engine:** Automatically maps findings to **MITRE ATT&CK for Cloud (AWS)** techniques, **CWE** weaknesses, **CIS AWS Foundations** controls, composite risk scores (elevated on dual-engine corroboration), AWS kill-chain narratives, and copy-ready Terraform HCL fixes.
- **Executive Reporting & Web Console:** Generates both **Consolidated Security PDF** and **Final Threat Intelligence PDF** reports (~600 ms via ReportLab) alongside a clean 5-tab FastAPI console (`New Scan`, `Overview`, `Findings`, `Threat Intel`, `Reports`).

---

## Dataset Engineering & Model Evaluation

We audited all **124,812** Terraform projects in [`galcan/terraform_sec`](https://huggingface.co/datasets/galcan/terraform_sec), removed scan errors and non-AWS repositories (**62,716** AWS projects retained), and purged **816,553 exact duplicate boilerplate `.tf` files** by SHA-256 hash. Splits were grouped strictly by `project_id` with **zero project-ID overlap and zero code-hash overlap**:

| Split | Files | Projects | Composition |
| :--- | ---: | ---: | :--- |
| **Train (2:1 Balanced)** | 45,744 | 15,628 | 15,248 positive + 30,496 clean *(212,936 excess clean downsampled from training only)* |
| **Validation (Unmodified)** | 32,351 | 2,814 | 1,832 positive (5.7%) + 30,519 clean *(used for PR-AUC selection & threshold tuning)* |
| **Held-Out Test (Unmodified)** | 34,712 | 2,815 | 1,884 positive (5.4%) + 32,828 clean *(untouched real-world evaluation)* |

### Held-Out Test Performance (`34,712` Unique Unseen Files)

| Category | Threshold | Precision | Recall | F1 | PR-AUC | ROC-AUC | Support |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `IAM_RISK` | 0.8809 | 0.1696 | 0.5227 | 0.2561 | 0.1864 | **0.9631** | 352 |
| `PUBLIC_EXPOSURE` | 0.8960 | 0.2600 | 0.5993 | 0.3627 | 0.3141 | **0.9634** | 574 |
| `NETWORK_RISK` | 0.7749 | 0.2683 | 0.7927 | 0.4009 | 0.3356 | **0.9695** | 685 |
| `MISSING_ENCRYPTION` | 0.8892 | 0.2368 | 0.5560 | 0.3321 | 0.2824 | **0.9440** | 982 |
| `LOGGING_MONITORING_RISK` | 0.8828 | 0.2727 | 0.7234 | 0.3961 | 0.3086 | **0.9581** | 893 |
| `INSTANCE_HARDENING` | 0.8994 | 0.2562 | 0.6316 | 0.3646 | 0.3084 | **0.9608** | 779 |
| **Macro Average** | — | **0.2439** | **0.6376** | **0.3521** | **0.2893** | **0.9598** | **34,712** |

### Live Benchmark & Validation Highlights

- **50-File Checkov Comparison:** **86% inter-engine agreement** (`43 / 50` unseen files: `30` both flagged, `13` neither flagged, `7` Checkov-only, `0` AI-only at validation-tuned thresholds).
- **Controlled Multi-Resource Validation (`main.tf`, 13 AWS resources):** **48 findings** (`39 BOTH_CORROBORATED` = **81.3%**), mapped to **15 MITRE ATT&CK techniques**, **16 CWEs**, and **15 CIS AWS controls** in **2.18 seconds total** on laptop CPU (including both PDFs).

> **Methodological Note:** Raw test precision/F1 reflects the natural `5.4%` positive base rate (`1.0%–2.8%` per class) and weak-supervision scanner-clean label noise from `tfsec`. High Macro ROC-AUC (**0.9598**) confirms strong ranking discrimination; pairing STRATUS AI with Checkov controls false-positive noise operationally.

---

## Quick Start

### 1. Clone & Install Dependencies
```bash
git clone https://github.com/<your-username>/STRATUS.git
cd STRATUS

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\pip.exe install torch --index-url https://download.pytorch.org/whl/cpu
.\.venv\Scripts\pip.exe install -r requirements.txt
```

### 2. Model Weights (`models/final/`)
Because `model.safetensors` (~475 MB) exceeds GitHub's 100 MB file limit, download the exported v2 weights (or train reproducibly using [`notebooks/STRATUS_AI_v2_Colab.ipynb`](notebooks/STRATUS_AI_v2_Colab.ipynb)) and place `model.safetensors` and `tokenizer.json` inside `models/final/` alongside the tracked `config.json`, `thresholds.json`, and `rule_mapping.json`.

### 3. Launch the Web Console
```powershell
# One-click Windows launcher (starts server & opens browser):
.\start_stratus.bat

# Or manually:
.\.venv\Scripts\python.exe run_dashboard.py
```
Open **http://127.0.0.1:8000** in your browser.

### 4. Run via CLI or Automated Tests
```powershell
# Direct CLI scan (outputs Consolidated JSON/PDF + Final CTI JSON/PDF under reports/<scan_id>/)
.\.venv\Scripts\python.exe -m src.pipeline samples\insecure_aws_stack

# Full end-to-end verification suite
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Repository Structure

```text
STRATUS/
├── src/
│   ├── inference.py               # Offline STRATUS CodeBERT safetensors engine (Head+Tail + dynamic batching)
│   ├── taxonomy.py                # 6 canonical AWS risk categories & Checkov rule mapping
│   ├── pipeline.py                # End-to-end CLI & Python orchestrator
│   ├── scanners/checkov_scanner.py# Thread-safe in-process Checkov runner (with Windows cross-drive fix)
│   ├── engine/consolidator.py     # Parallel ThreadPool runner & BOTH/CHECKOV/AI deduplication
│   ├── cti/                       # Offline AWS MITRE ATT&CK, CWE, CIS & composite risk engine
│   ├── reports/pdf_generator.py   # ReportLab Consolidated & Final Threat Intelligence PDF generators
│   ├── api/server.py              # FastAPI backend (loads model once at startup)
│   └── dashboard/static/          # 5-tab Security Operations Console (HTML/CSS/JS)
├── notebooks/
│   └── STRATUS_AI_v2_Colab.ipynb  # Reproducible end-to-end audit, dedup, training & evaluation notebook
├── models/final/                  # Model config, validation-tuned thresholds, & 62-rule taxonomy
├── evaluation/                    # Full dataset audit, held-out metrics, & Checkov benchmark JSON/MD
├── samples/                       # Insecure & hardened AWS Terraform demo stacks
├── tests/test_stratus_e2e.py      # Automated end-to-end pytest verification suite
├── deliverables/                  # Final academic reports & presentation slides
├── start_stratus.bat              # One-click Windows launcher
└── run_dashboard.py               # FastAPI server entrypoint
```

---

## Authors

- **Muhammad Raees Ul Abadien** (242354) — Dataset Audit, Model Fine-Tuning, Consolidation Engine & FastAPI Backend
- **Sana Sadiq** (242374) — Checkov Integration, Web Console UX, PDF Reporting & QA Verification
- **Faisal Farooq** (249512) — Offline CTI Engine, MITRE ATT&CK / CIS / CWE Mapping & Threat Evaluation

*National Cyber Security Academy (NCSA), Air University, Islamabad.*
