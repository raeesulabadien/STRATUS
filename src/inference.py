"""STRATUS Offline Multi-Label AWS Terraform Security Inference Engine.

Loads the fine-tuned CodeBERT v2 model strictly offline from `models/final/`
(`model.safetensors` + `config.json` + `thresholds.json` + tokenizer), using
Head+Tail (384+126) tokenization and dynamic batched inference for fast CPU/GPU scans.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import torch
import transformers
from transformers import AutoModelForSequenceClassification, AutoTokenizer

os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
transformers.logging.set_verbosity_error()

HEAD_TOKENS = 384
TAIL_TOKENS = 126
MAX_LENGTH = 512
DEFAULT_BATCH_SIZE = 8


def _default_model_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "models" / "final"


def encode_head_tail_ids(
    text: str,
    tokenizer: Any,
    max_length: int = MAX_LENGTH,
) -> Tuple[List[int], List[int]]:
    """Tokenize Terraform code preserving both head (384) and tail (126) tokens."""
    if len(text) > 20000:
        text = text[:12000] + "\n" + text[-6000:]
    ids = tokenizer.encode(text, add_special_tokens=False)
    max_body = max_length - 2
    if len(ids) > max_body:
        ids = ids[:HEAD_TOKENS] + ids[-TAIL_TOKENS:]
    input_ids = [tokenizer.cls_token_id] + ids + [tokenizer.sep_token_id]
    attention_mask = [1] * len(input_ids)
    return input_ids, attention_mask


class STRATUSPredictor:
    """Offline-capable multi-label AWS Terraform security classifier (CodeBERT v2 safetensors)."""

    def __init__(
        self,
        model_dir: Optional[Union[str, Path]] = None,
        device: Optional[str] = None,
        thresholds_override: Optional[Dict[str, float]] = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
    ) -> None:
        self.model_dir = Path(model_dir) if model_dir else _default_model_dir()
        if not self.model_dir.is_dir():
            raise FileNotFoundError(
                f"STRATUS model directory not found: {self.model_dir}. "
                "Place exported v2 safetensors artifacts under models/final/."
            )

        self.device = torch.device(device or ("cuda" if torch.cuda.is_available() else "cpu"))
        self.batch_size = max(1, int(batch_size))

        self.tokenizer = AutoTokenizer.from_pretrained(
            str(self.model_dir), local_files_only=True
        )
        self.model = AutoModelForSequenceClassification.from_pretrained(
            str(self.model_dir), local_files_only=True
        ).to(self.device)
        self.model.eval()

        id2label = self.model.config.id2label
        self.categories: List[str] = [
            id2label.get(i, id2label.get(str(i))) for i in range(len(id2label))
        ]

        thresh_path = self.model_dir / "thresholds.json"
        if thresh_path.is_file():
            self.thresholds: Dict[str, float] = json.loads(
                thresh_path.read_text(encoding="utf-8")
            )
        else:
            self.thresholds = {cat: 0.5 for cat in self.categories}

        if thresholds_override:
            for k, v in thresholds_override.items():
                if k in self.thresholds:
                    self.thresholds[k] = float(v)

        self.model_version = "2.0"
        cfg_path = self.model_dir / "training_config.json"
        if cfg_path.is_file():
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.model_version = str(cfg.get("model_version", "2.0"))

        self.is_v2 = (self.model_dir / "model.safetensors").is_file()
        self.model_format = "safetensors" if self.is_v2 else "pytorch"

    def get_model_info(self) -> Dict[str, Any]:
        return {
            "name": "STRATUS-CodeBERT",
            "version": self.model_version,
            "is_v2": self.is_v2,
            "format": self.model_format,
            "device": str(self.device),
            "categories": list(self.categories),
            "thresholds": dict(self.thresholds),
            "model_dir": str(self.model_dir),
        }

    def _infer_batch(self, texts: List[str]) -> List[Dict[str, float]]:
        """Run dynamic-padded batched inference over a list of Terraform file strings."""
        if not texts:
            return []

        pad_id = self.tokenizer.pad_token_id if self.tokenizer.pad_token_id is not None else 1
        all_scores: List[Dict[str, float]] = []

        for start in range(0, len(texts), self.batch_size):
            chunk = texts[start : start + self.batch_size]
            encoded = [encode_head_tail_ids(t, self.tokenizer) for t in chunk]
            max_len = max(len(ids) for ids, _ in encoded)

            input_ids_batch = [
                ids + [pad_id] * (max_len - len(ids)) for ids, _ in encoded
            ]
            mask_batch = [
                mask + [0] * (max_len - len(mask)) for _, mask in encoded
            ]

            input_ids_t = torch.tensor(input_ids_batch, dtype=torch.long, device=self.device)
            mask_t = torch.tensor(mask_batch, dtype=torch.long, device=self.device)

            with torch.inference_mode():
                logits = self.model(input_ids=input_ids_t, attention_mask=mask_t).logits
                probs_batch = torch.sigmoid(logits).cpu().numpy()

            for probs in probs_batch:
                all_scores.append(
                    {cat: round(float(p), 4) for cat, p in zip(self.categories, probs)}
                )
        return all_scores

    def _scores_to_predictions(
        self, filename: str, scores: Dict[str, float]
    ) -> List[Dict[str, Any]]:
        preds: List[Dict[str, Any]] = []
        for cat in self.categories:
            prob = scores[cat]
            thresh = float(self.thresholds.get(cat, 0.5))
            if prob >= thresh:
                preds.append(
                    {
                        "file": filename,
                        "category": cat,
                        "confidence": round(float(prob), 4),
                        "threshold": round(thresh, 4),
                        "source": "STRATUS_AI",
                        "evidence_scope": "FILE_LEVEL",
                    }
                )
        return preds

    def predict_code(self, tf_code: str, filename: str = "inline.tf") -> Dict[str, Any]:
        """Run inference on a single raw Terraform HCL string."""
        t0 = time.perf_counter()
        scores = self._infer_batch([tf_code])[0]
        predictions = self._scores_to_predictions(filename, scores)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "file": filename,
            "analyzed_chars": len(tf_code),
            "latency_ms": latency_ms,
            "scores": scores,
            "predictions": predictions,
        }

    def predict_path(self, target_path: Union[str, Path]) -> Dict[str, Any]:
        """Run independent file-level CodeBERT inference on a .tf file or project directory."""
        t0 = time.perf_counter()
        target = Path(target_path)
        if not target.exists():
            raise FileNotFoundError(f"Target path not found: {target}")

        if target.is_file():
            tf_files = [target]
            input_type = "terraform_file"
            base_dir = target.parent
        else:
            tf_files = sorted(target.rglob("*.tf"))
            input_type = "terraform_project"
            base_dir = target

        rel_paths: List[str] = []
        codes: List[str] = []
        for tf_file in tf_files:
            code = tf_file.read_text(encoding="utf-8", errors="ignore")
            if not code.strip():
                continue
            rel_paths.append(tf_file.relative_to(base_dir).as_posix())
            codes.append(code)

        batch_scores = self._infer_batch(codes)

        file_scores: Dict[str, Dict[str, float]] = {}
        all_predictions: List[Dict[str, Any]] = []
        for rel_path, scores in zip(rel_paths, batch_scores):
            file_scores[rel_path] = scores
            all_predictions.extend(self._scores_to_predictions(rel_path, scores))

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "model": {
                "name": "STRATUS-CodeBERT",
                "version": self.model_version,
                "is_v2": self.is_v2,
                "format": self.model_format,
                "device": str(self.device),
            },
            "analysis": {
                "input_type": input_type,
                "target": str(target),
                "files_scanned": len(file_scores),
                "files_analyzed": len(file_scores),
                "total_predictions": len(all_predictions),
                "latency_ms": latency_ms,
            },
            "predictions": all_predictions,
            "file_scores": file_scores,
            "per_file_scores": file_scores,
        }

    # Alias for Colab / external consumers
    analyze_path = predict_path
