"""STRATUS Consolidation & Deduplication Engine.

Runs Checkov and STRATUS CodeBERT independently and concurrently on a Terraform
file or directory, then correlates and deduplicates findings into a unified,
evidence-honest Consolidated Security Analysis JSON report.

Detection tags:
    - BOTH_CORROBORATED : Deterministic Checkov rule hit corroborated by CodeBERT
                          file-level category prediction on the same file & category.
    - CHECKOV_ONLY      : Deterministic Checkov rule hit without an AI threshold crossing.
    - AI_ONLY           : CodeBERT file-level category prediction (`evidence_scope: "FILE_LEVEL"`,
                          `line_range: null` — never fabricating line numbers).
"""

from __future__ import annotations

import hashlib
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from src.inference import STRATUSPredictor
from src.scanners.checkov_scanner import CheckovScanner
from src.taxonomy import CATEGORY_METADATA, SEVERITY_ORDER, STRATUS_CATEGORIES


def _make_finding_id(seed_parts: Tuple[Any, ...]) -> str:
    raw = "|".join(str(p) for p in seed_parts).encode("utf-8")
    return "STR-" + hashlib.sha1(raw).hexdigest()[:10].upper()


def _ai_severity(category: str, confidence: float) -> str:
    meta = CATEGORY_METADATA.get(category)
    base = meta.default_severity if meta else "MEDIUM"
    if confidence >= 0.85 and base == "HIGH":
        return "HIGH"
    if confidence < 0.60 and base == "CRITICAL":
        return "HIGH"
    return base


def consolidate_results(
    target_name: str,
    target_path: str,
    checkov_result: Dict[str, Any],
    ai_result: Dict[str, Any],
    scan_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Correlate and deduplicate independent Checkov and STRATUS CodeBERT results."""
    t0 = time.perf_counter()
    scan_id = scan_id or f"scan-{uuid.uuid4().hex[:10]}"

    checkov_findings: List[Dict[str, Any]] = list(checkov_result.get("findings") or [])
    ai_predictions: List[Dict[str, Any]] = list(ai_result.get("predictions") or [])
    file_scores: Dict[str, Dict[str, float]] = dict(ai_result.get("file_scores") or {})

    # Index AI predictions by (file, category)
    ai_index: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for pred in ai_predictions:
        key = (pred["file"], pred["category"])
        existing = ai_index.get(key)
        if existing is None or pred["confidence"] > existing["confidence"]:
            ai_index[key] = pred

    corroborated_ai_keys: set[Tuple[str, str]] = set()
    unified_findings: List[Dict[str, Any]] = []

    # 1. Process Checkov deterministic findings and check AI corroboration
    for ck in checkov_findings:
        key = (ck["file"], ck["category"])
        ai_match = ai_index.get(key)
        raw_ai_prob = file_scores.get(ck["file"], {}).get(ck["category"])
        cat_meta = CATEGORY_METADATA.get(ck["category"])

        if ai_match is not None:
            corroborated_ai_keys.add(key)
            detection_source = "BOTH_CORROBORATED"
            ai_evidence: Optional[Dict[str, Any]] = {
                "confidence": ai_match["confidence"],
                "threshold": ai_match["threshold"],
                "evidence_scope": "FILE_LEVEL",
                "flagged": True,
            }
        else:
            detection_source = "CHECKOV_ONLY"
            ai_evidence = (
                {
                    "confidence": raw_ai_prob,
                    "threshold": None,
                    "evidence_scope": "FILE_LEVEL",
                    "flagged": False,
                }
                if raw_ai_prob is not None
                else None
            )

        finding_id = _make_finding_id(
            (ck["file"], ck["check_id"], ck["resource"], ck["line_range"])
        )
        unified_findings.append(
            {
                "finding_id": finding_id,
                "detection_source": detection_source,
                "file": ck["file"],
                "category": ck["category"],
                "category_label": cat_meta.label if cat_meta else ck["category"],
                "severity": ck["severity"],
                "title": ck["check_name"],
                "evidence_scope": "RESOURCE_LINE",
                "checkov": {
                    "check_id": ck["check_id"],
                    "check_name": ck["check_name"],
                    "resource": ck["resource"],
                    "line_range": ck["line_range"],
                    "guideline": ck.get("guideline"),
                },
                "ai": ai_evidence,
            }
        )

    # 2. Emit remaining AI-only file-level predictions (never fabricating line numbers)
    for key, pred in ai_index.items():
        if key in corroborated_ai_keys:
            continue
        cat_meta = CATEGORY_METADATA.get(pred["category"])
        sev = _ai_severity(pred["category"], pred["confidence"])
        finding_id = _make_finding_id(("AI_ONLY", pred["file"], pred["category"]))
        unified_findings.append(
            {
                "finding_id": finding_id,
                "detection_source": "AI_ONLY",
                "file": pred["file"],
                "category": pred["category"],
                "category_label": cat_meta.label if cat_meta else pred["category"],
                "severity": sev,
                "title": f"AI-Detected {cat_meta.label if cat_meta else pred['category']} (File-Level)",
                "evidence_scope": "FILE_LEVEL",
                "checkov": None,
                "ai": {
                    "confidence": pred["confidence"],
                    "threshold": pred["threshold"],
                    "evidence_scope": "FILE_LEVEL",
                    "flagged": True,
                },
            }
        )

    # Sort findings: BOTH_CORROBORATED first, then severity, then confidence, then file
    source_rank = {"BOTH_CORROBORATED": 3, "CHECKOV_ONLY": 2, "AI_ONLY": 1}
    unified_findings.sort(
        key=lambda f: (
            source_rank.get(f["detection_source"], 0),
            SEVERITY_ORDER.get(f["severity"], 0),
            (f["ai"]["confidence"] if f.get("ai") and f["ai"].get("confidence") is not None else 0.0),
            f["file"],
        ),
        reverse=True,
    )

    # Build aggregations
    by_source = {"BOTH_CORROBORATED": 0, "CHECKOV_ONLY": 0, "AI_ONLY": 0}
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_category: Dict[str, Dict[str, int]] = {
        cat: {"total": 0, "BOTH_CORROBORATED": 0, "CHECKOV_ONLY": 0, "AI_ONLY": 0}
        for cat in STRATUS_CATEGORIES
    }
    files_map: Dict[str, Dict[str, Any]] = {}

    for fname, scores in file_scores.items():
        files_map[fname] = {
            "file": fname,
            "total_findings": 0,
            "BOTH_CORROBORATED": 0,
            "CHECKOV_ONLY": 0,
            "AI_ONLY": 0,
            "ai_scores": scores,
        }

    for f in unified_findings:
        src = f["detection_source"]
        sev = f["severity"]
        cat = f["category"]
        fname = f["file"]

        by_source[src] = by_source.get(src, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
        if cat not in by_category:
            by_category[cat] = {"total": 0, "BOTH_CORROBORATED": 0, "CHECKOV_ONLY": 0, "AI_ONLY": 0}
        by_category[cat]["total"] += 1
        by_category[cat][src] += 1

        if fname not in files_map:
            files_map[fname] = {
                "file": fname,
                "total_findings": 0,
                "BOTH_CORROBORATED": 0,
                "CHECKOV_ONLY": 0,
                "AI_ONLY": 0,
                "ai_scores": file_scores.get(fname, {}),
            }
        files_map[fname]["total_findings"] += 1
        files_map[fname][src] += 1

    consolidation_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "schema_version": "stratus.consolidated.v2",
        "scan_id": scan_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "target": {
            "name": target_name,
            "path": target_path,
            "files_scanned": len(files_map) or ai_result.get("analysis", {}).get("files_scanned", 0),
        },
        "engines": {
            "checkov": {
                "status": checkov_result.get("status", "unknown"),
                "version": checkov_result.get("version", "unknown"),
                "latency_ms": checkov_result.get("latency_ms", 0.0),
                "summary": checkov_result.get("summary", {}),
                "error": checkov_result.get("error"),
            },
            "stratus_ai": {
                "model": ai_result.get("model", {}),
                "latency_ms": ai_result.get("analysis", {}).get("latency_ms", 0.0),
                "total_predictions": ai_result.get("analysis", {}).get("total_predictions", 0),
            },
            "consolidation_ms": consolidation_ms,
        },
        "summary": {
            "total_findings": len(unified_findings),
            "by_source": by_source,
            "by_severity": by_severity,
            "by_category": by_category,
            "corroboration_rate": round(
                (by_source["BOTH_CORROBORATED"] / len(unified_findings)) * 100.0, 1
            )
            if unified_findings
            else 0.0,
        },
        "files": sorted(files_map.values(), key=lambda x: x["total_findings"], reverse=True),
        "findings": unified_findings,
    }


class DualEngineRunner:
    """Executes Checkov and STRATUS CodeBERT independently in parallel."""

    def __init__(
        self,
        predictor: STRATUSPredictor,
        checkov_scanner: Optional[CheckovScanner] = None,
    ) -> None:
        self.predictor = predictor
        self.checkov = checkov_scanner or CheckovScanner()

    def run(
        self,
        target: Union[str, Path],
        display_name: Optional[str] = None,
        scan_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run Checkov and CodeBERT concurrently on `target`, then consolidate."""
        path = Path(target).resolve()
        if not path.exists():
            raise FileNotFoundError(f"Scan target does not exist: {target}")

        t_total = time.perf_counter()
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_checkov = pool.submit(self.checkov.scan_path, path)
            fut_ai = pool.submit(self.predictor.predict_path, path)
            checkov_res = fut_checkov.result()
            ai_res = fut_ai.result()

        consolidated = consolidate_results(
            target_name=display_name or path.name,
            target_path=str(path),
            checkov_result=checkov_res,
            ai_result=ai_res,
            scan_id=scan_id,
        )
        consolidated["engines"]["parallel_wall_ms"] = round(
            (time.perf_counter() - t_total) * 1000.0, 2
        )
        return consolidated
