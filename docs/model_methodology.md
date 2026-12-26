# STRATUS AI Model Methodology & Dual-Engine Design

## 1. Problem Formulation
STRATUS frames AWS Terraform misconfiguration detection as **file-level multi-label classification** across **6 canonical AWS security categories**:
1. `IAM_RISK`
2. `PUBLIC_EXPOSURE`
3. `NETWORK_RISK`
4. `MISSING_ENCRYPTION`
5. `LOGGING_MONITORING_RISK`
6. `INSTANCE_HARDENING`

Rather than replacing deterministic static analysis, STRATUS CodeBERT runs **independently in parallel** with **Checkov**. This dual-engine architecture preserves exact resource-and-line traceability from Checkov while adding semantic, file-level ML corroboration and broader pattern recognition from CodeBERT.

---

## 2. Dataset & Leakage Prevention (v2 Verified on Colab)
- **Source Corpus:** `galcan/terraform_sec` (`124,812` total projects audited via streaming).
- **AWS Filtering:** `62,716` AWS projects (`33,858` secure, `28,858` insecure).
- **Taxonomy Coverage:** `62` verified `AVD-AWS-*` rules mapped across the 6 categories, covering **97.60%** (`269,836 / 276,458`) of real AWS security findings.
- **Deduplication & Zero-Leakage Split:** `325,743` unique `.tf` files retained after boilerplate deduplication; split strictly by `project_id` with **zero `project_id` overlap and zero `code_hash` overlap**:
  - **Train:** `45,744` files (2:1 balanced)
  - **Validation:** `32,351` files (real-world distribution, used exclusively for threshold tuning and early stopping)
  - **Test:** `34,712` files (held-out real-world distribution)

---

## 3. Model Architecture & Inference Engineering
- **Backbone:** `microsoft/codebert-base` via `AutoModelForSequenceClassification` (`problem_type="multi_label_classification"`).
- **Head+Tail Tokenization:** Preserves both file headers/resource declarations and trailing blocks (`384` head tokens + `126` tail tokens + `<s>`/`</s>` = `512` tokens).
- **Training Objective:** Binary Cross-Entropy with smoothed `pos_weight` (`sqrt(neg/pos)`), FP16 mixed precision, AdamW (`lr=3e-5`, zero weight decay on biases and LayerNorm), linear warmup + cosine decay, and checkpoint selection on threshold-independent **Validation Macro PR-AUC**.
- **Threshold Calibration:** Per-category decision thresholds tuned strictly on `val.jsonl` (`models/final/thresholds.json`).
- **Local Production Inference (`src/inference.py`):**
  - Strictly offline (`local_files_only=True`, zero Hugging Face network calls).
  - Native `model.safetensors` loading from `models/final/`.
  - Loaded once in memory at API startup with dynamic batched padding for fast CPU execution.

---

## 4. Verified Held-Out Test Evaluation (`STRATUS-CodeBERT-v2.0`)
Evaluated on **`34,712` completely unseen, deduplicated AWS Terraform files** (zero `project_id` overlap, zero `code_hash` overlap; `94.6%` scanner-clean real-world distribution):

- **Macro ROC-AUC:** `0.9598` *(per-category ROC-AUC ranges from `0.9440` to `0.9695`)*
- **Macro PR-AUC:** `0.2893`
- **Micro F1:** `0.3603` (Precision `0.2498`, Recall `0.6460`)
- **Macro F1:** `0.3521` (Precision `0.2439`, Recall `0.6376`)

| Category | Threshold | Precision | Recall | F1 | PR-AUC | ROC-AUC | Support |
|---|---:|---:|---:|---:|---:|---:|---:|
| `IAM_RISK` | 0.8809 | 0.1696 | 0.5227 | 0.2561 | 0.1864 | 0.9631 | 352 |
| `PUBLIC_EXPOSURE` | 0.8960 | 0.2600 | 0.5993 | 0.3627 | 0.3141 | 0.9634 | 574 |
| `NETWORK_RISK` | 0.7749 | 0.2683 | 0.7927 | 0.4009 | 0.3356 | 0.9695 | 685 |
| `MISSING_ENCRYPTION` | 0.8892 | 0.2368 | 0.5560 | 0.3321 | 0.2824 | 0.9440 | 982 |
| `LOGGING_MONITORING_RISK` | 0.8828 | 0.2727 | 0.7234 | 0.3961 | 0.3086 | 0.9581 | 893 |
| `INSTANCE_HARDENING` | 0.8994 | 0.2562 | 0.6316 | 0.3646 | 0.3084 | 0.9608 | 779 |

### Checkov vs. STRATUS CodeBERT Benchmark (`evaluation/checkov_vs_ai_benchmark.json`)
On `50` unseen held-out test files (`35` vulnerable + `15` clean):
- **Both Flagged:** `30`
- **Neither Flagged (Clean Agreement):** `13`
- **Checkov-Only:** `7`
- **AI-Only (False Alarms on Clean):** `0`
- **Overall Agreement with Checkov:** **86% (`43 / 50`)**

### Methodological Note on Raw Precision / F1 vs. ROC-AUC
After removing `816,553` duplicate boilerplate files, the unmodified held-out test set has a `5.4%` positive base rate (`94.6%` scanner-clean). Because `galcan/terraform_sec` derives labels from `tfsec` scans (weak supervision), many scanner-clean files are partial modules where `tfsec` emitted zero findings despite unhardened resources. At a `5.4%` base rate, raw precision is heavily penalized by weak-supervision label noise even though the model's true ranking discrimination is **`0.9598` ROC-AUC** (confirmed independently by manual sanity checks and `86%` agreement with Checkov). This is why STRATUS combines Checkov and CodeBERT in parallel and elevates risk when both corroborate.
