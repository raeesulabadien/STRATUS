# STRATUS AI v2 — Model Evaluation Report

## Overall Held-Out Test Metrics
- **Test Files Evaluated:** 34,712 (zero project-ID & code-hash overlap with training)
- **Micro F1-Score:** 0.3603 (Precision: 0.2498, Recall: 0.6460)
- **Macro F1-Score:** 0.3521 (Precision: 0.2439, Recall: 0.6376)
- **Macro PR-AUC:** 0.2893
- **Macro ROC-AUC:** 0.9598

## Per-Category Performance & Confusion Matrices
| Category | Threshold | Precision | Recall | F1 | PR-AUC | ROC-AUC | Support | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `IAM_RISK` | 0.881 | 0.1696 | 0.5227 | 0.2561 | 0.1864 | 0.9631 | 352 | 184 | 901 | 168 | 33459 |
| `PUBLIC_EXPOSURE` | 0.896 | 0.2600 | 0.5993 | 0.3627 | 0.3141 | 0.9634 | 574 | 344 | 979 | 230 | 33159 |
| `NETWORK_RISK` | 0.775 | 0.2683 | 0.7927 | 0.4009 | 0.3356 | 0.9695 | 685 | 543 | 1481 | 142 | 32546 |
| `MISSING_ENCRYPTION` | 0.889 | 0.2368 | 0.5560 | 0.3321 | 0.2824 | 0.9440 | 982 | 546 | 1760 | 436 | 31970 |
| `LOGGING_MONITORING_RISK` | 0.883 | 0.2727 | 0.7234 | 0.3961 | 0.3086 | 0.9581 | 893 | 646 | 1723 | 247 | 32096 |
| `INSTANCE_HARDENING` | 0.899 | 0.2562 | 0.6316 | 0.3646 | 0.3084 | 0.9608 | 779 | 492 | 1428 | 287 | 32505 |

## Cybersecurity Trade-off Note
- Decision thresholds were tuned on the **validation set** to balance Precision and Recall.
- High **False Positives** create alert fatigue for DevSecOps engineers; high **False Negatives** miss real AWS misconfigurations.
- Because STRATUS runs **Checkov** alongside **STRATUS CodeBERT**, corroborated findings receive elevated risk priority in the downstream CTI engine.
