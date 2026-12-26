# STRATUS AI v2 — Development Progress

## Completed Checkpoints
- [x] **Checkpoint 1:** Environment & Tesla T4 GPU verified (PyTorch + Transformers + Safetensors + Checkov).
- [x] **Checkpoint 2:** Full-dataset streaming audit of `galcan/terraform_sec` (62,716 AWS projects: 33,858 secure, 28,858 insecure).
- [x] **Checkpoint 3:** Verified 6-category taxonomy (54+ AWS rules), zero false-clean poisoning, unambiguous path matching, and boilerplate deduplication.
- [x] **Checkpoint 4:** Project-grouped 80/10/10 split with verified zero project-ID and zero code-hash leakage.
- [x] **Checkpoint 5:** `AutoModelForSequenceClassification` (CodeBERT) with Head+Tail tokenization, dynamic padding, and smoothed `pos_weight`.
- [x] **Checkpoint 6:** Fine-tuned with FP16, cosine warmup schedule, early stopping on Val Macro F1, saved as **`models/final/model.safetensors`**.
- [x] **Checkpoint 7:** Validation-tuned per-category thresholds + held-out test evaluation (Micro F1: 0.3603, Macro F1: 0.3521, Macro PR-AUC: 0.2893).
- [x] **Checkpoint 8:** Production offline `src/inference.py` with CTI JSON schema, 7 manual sanity checks, and Checkov vs. AI benchmark.

## Final Artifacts Ready for Local STRATUS Pipeline
- `models/final/` (`model.safetensors`, `config.json`, `thresholds.json`, `rule_mapping.json`, `training_config.json`, tokenizer files)
- `src/inference.py`
- `evaluation/dataset_audit.md` & `.json`
- `evaluation/model_evaluation.md` & `.json`
- `evaluation/checkov_vs_ai_benchmark.json`
