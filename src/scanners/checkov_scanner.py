"""Independent Checkov Terraform Scanner for STRATUS.

Pre-loads Checkov's Terraform `Runner` once in memory for sub-second CPU scans
(with automatic CLI subprocess fallback), runs completely independently of
STRATUS CodeBERT, normalizes relative file paths, extracts exact rule IDs,
resources, and line ranges, and maps each rule to the 6 STRATUS categories.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from src.taxonomy import map_checkov_to_category, normalize_severity


def _resolve_checkov_executable() -> List[str]:
    """Locate the Checkov CLI inside the active Python environment."""
    py_dir = Path(sys.executable).resolve().parent
    for candidate_name in ("checkov.exe", "checkov.cmd", "checkov"):
        candidate = py_dir / candidate_name
        if candidate.is_file():
            return [str(candidate)]
    found = shutil.which("checkov")
    if found:
        return [found]
    return [sys.executable, "-m", "checkov.main"]


def _normalize_rel_path(raw_path: str, base_root: Path, is_single_file: bool) -> str:
    """Normalize Checkov's `file_path` (often prefixed with `/`) to match STRATUS relative paths."""
    if is_single_file:
        return base_root.name
    cleaned = (raw_path or "").replace("\\", "/")
    try:
        p = Path(raw_path)
        if p.is_absolute():
            return p.resolve().relative_to(base_root.resolve()).as_posix()
    except Exception:
        pass
    return cleaned.lstrip("/") or "unknown.tf"


def _extract_json_payload(stdout: str) -> Any:
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        candidates = [i for i in (text.find("{"), text.find("[")) if i != -1]
        if not candidates:
            return None
        try:
            return json.loads(text[min(candidates) :])
        except json.JSONDecodeError:
            return None


class CheckovScanner:
    """Runs Checkov independently against a Terraform file or project directory."""

    def __init__(self, timeout_seconds: int = 120, preload_in_process: bool = True) -> None:
        self.timeout_seconds = timeout_seconds
        self.cmd_prefix = _resolve_checkov_executable()
        self._lock = threading.Lock()
        self._runner: Any = None
        self._runner_filter_cls: Any = None
        self._checkov_version: str = "installed"

        if preload_in_process:
            self._init_in_process()

    def _init_in_process(self) -> None:
        try:
            os.environ.setdefault("LOG_LEVEL", "CRITICAL")
            os.environ.setdefault("BC_SKIP_MAPPING", "TRUE")
            os.environ.setdefault("CHECKOV_RUN_METADATA_INTEGRATION", "FALSE")
            logging.getLogger("checkov").setLevel(logging.CRITICAL)

            import checkov
            from checkov.runner_filter import RunnerFilter
            from checkov.terraform.runner import Runner

            self._checkov_version = getattr(checkov, "__version__", "installed")
            self._runner_filter_cls = RunnerFilter
            self._runner_cls = Runner
            self._runner = Runner()
        except Exception:
            self._runner_cls = None
            self._runner = None

    def scan_path(self, target: Union[str, Path]) -> Dict[str, Any]:
        """Scan a `.tf` file or directory with Checkov and return structured findings."""
        path = Path(target).resolve()
        if not path.exists():
            raise FileNotFoundError(f"Target path does not exist: {target}")

        if self._runner is not None:
            return self._scan_in_process(path)
        return self._scan_subprocess(path)

    def _scan_in_process(self, path: Path) -> Dict[str, Any]:
        is_single_file = path.is_file()
        t0 = time.perf_counter()

        try:
            runner_filter = self._runner_filter_cls(framework=["terraform"])
            # Always chdir to target's drive/folder inside the lock to prevent Windows
            # cross-drive ValueError ('path is on mount C:, start on mount D:') in Checkov's os.path.relpath
            scan_cwd = path.parent if is_single_file else path
            with self._lock:
                orig_cwd = os.getcwd()
                try:
                    os.chdir(str(scan_cwd))
                    runner = self._runner_cls() if getattr(self, "_runner_cls", None) else self._runner
                    if is_single_file:
                        report = runner.run(
                            root_folder=None,
                            files=[str(path)],
                            runner_filter=runner_filter,
                        )
                    else:
                        report = runner.run(
                            root_folder=str(path),
                            runner_filter=runner_filter,
                        )
                finally:
                    os.chdir(orig_cwd)
        except Exception:
            return self._scan_subprocess(path)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        failed_checks = getattr(report, "failed_checks", None) or []
        passed_checks = getattr(report, "passed_checks", None) or []
        skipped_checks = getattr(report, "skipped_checks", None) or []
        resources = getattr(report, "resources", None) or set()

        findings: List[Dict[str, Any]] = []
        for chk in failed_checks:
            check_id = str(getattr(chk, "check_id", "UNKNOWN") or "UNKNOWN")
            check_name = str(getattr(chk, "check_name", "Unnamed Checkov Rule") or "Unnamed Checkov Rule")
            resource = str(getattr(chk, "resource", "unknown_resource") or "unknown_resource")
            raw_fp = str(
                getattr(chk, "file_abs_path", None)
                or getattr(chk, "file_path", None)
                or ""
            )
            rel_file = _normalize_rel_path(raw_fp, path, is_single_file)

            line_range = getattr(chk, "file_line_range", None)
            if isinstance(line_range, (list, tuple)) and len(line_range) == 2:
                parsed_lines: Optional[List[int]] = [int(line_range[0]), int(line_range[1])]
            else:
                parsed_lines = None

            category = map_checkov_to_category(check_id, check_name, resource)
            raw_sev = getattr(chk, "severity", None)
            if raw_sev is not None and hasattr(raw_sev, "name"):
                raw_sev = raw_sev.name
            severity = normalize_severity(raw_sev, category)

            findings.append(
                {
                    "check_id": check_id,
                    "check_name": check_name,
                    "resource": resource,
                    "file": rel_file,
                    "line_range": parsed_lines,
                    "severity": severity,
                    "category": category,
                    "guideline": getattr(chk, "guideline", None),
                    "source": "CHECKOV",
                    "evidence_scope": "RESOURCE_LINE",
                }
            )

        deduped = self._dedupe_findings(findings)
        return {
            "engine": "Checkov",
            "version": self._checkov_version,
            "status": "success",
            "error": None,
            "latency_ms": elapsed_ms,
            "summary": {
                "passed": len(passed_checks),
                "failed": len(deduped),
                "skipped": len(skipped_checks),
                "resource_count": len(resources),
            },
            "findings": deduped,
        }

    def _scan_subprocess(self, path: Path) -> Dict[str, Any]:
        is_single_file = path.is_file()
        t0 = time.perf_counter()

        cmd = list(self.cmd_prefix) + [
            "-f" if is_single_file else "-d",
            str(path),
            "--framework",
            "terraform",
            "-o",
            "json",
            "--quiet",
            "--compact",
            "--skip-download",
        ]

        env = os.environ.copy()
        env["LOG_LEVEL"] = "CRITICAL"
        env["BC_SKIP_MAPPING"] = "TRUE"
        env["CHECKOV_RUN_METADATA_INTEGRATION"] = "FALSE"
        env["PYTHONUTF8"] = "1"

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                env=env,
                cwd=str(path.parent if is_single_file else path),
            )
        except subprocess.TimeoutExpired:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "engine": "Checkov",
                "version": self._checkov_version,
                "status": "timeout",
                "error": f"Checkov timed out after {self.timeout_seconds}s",
                "latency_ms": elapsed_ms,
                "summary": {"passed": 0, "failed": 0, "skipped": 0, "resource_count": 0},
                "findings": [],
            }
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "engine": "Checkov",
                "version": self._checkov_version,
                "status": "error",
                "error": str(exc),
                "latency_ms": elapsed_ms,
                "summary": {"passed": 0, "failed": 0, "skipped": 0, "resource_count": 0},
                "findings": [],
            }

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        payload = _extract_json_payload(proc.stdout)

        reports: List[Dict[str, Any]] = []
        if isinstance(payload, list):
            reports = [r for r in payload if isinstance(r, dict)]
        elif isinstance(payload, dict):
            reports = [payload]

        findings: List[Dict[str, Any]] = []
        total_passed = 0
        total_skipped = 0
        total_resources = 0
        checkov_version: Optional[str] = None

        for report in reports:
            summary = report.get("summary") or {}
            total_passed += int(summary.get("passed", 0) or 0)
            total_skipped += int(summary.get("skipped", 0) or 0)
            total_resources += int(summary.get("resource_count", 0) or 0)
            if not checkov_version and summary.get("checkov_version"):
                checkov_version = str(summary["checkov_version"])

            results = report.get("results") or {}
            for chk in results.get("failed_checks") or []:
                check_id = str(chk.get("check_id") or "UNKNOWN")
                check_name = str(chk.get("check_name") or "Unnamed Checkov Rule")
                resource = str(chk.get("resource") or "unknown_resource")
                raw_fp = str(chk.get("file_abs_path") or chk.get("file_path") or chk.get("repo_file_path") or "")
                rel_file = _normalize_rel_path(raw_fp, path, is_single_file)

                line_range = chk.get("file_line_range")
                if isinstance(line_range, list) and len(line_range) == 2:
                    parsed_lines: Optional[List[int]] = [int(line_range[0]), int(line_range[1])]
                else:
                    parsed_lines = None

                category = map_checkov_to_category(check_id, check_name, resource)
                severity = normalize_severity(chk.get("severity"), category)

                findings.append(
                    {
                        "check_id": check_id,
                        "check_name": check_name,
                        "resource": resource,
                        "file": rel_file,
                        "line_range": parsed_lines,
                        "severity": severity,
                        "category": category,
                        "guideline": chk.get("guideline"),
                        "source": "CHECKOV",
                        "evidence_scope": "RESOURCE_LINE",
                    }
                )

        deduped = self._dedupe_findings(findings)
        return {
            "engine": "Checkov",
            "version": checkov_version or self._checkov_version,
            "status": "success" if payload is not None or proc.returncode in (0, 1) else "error",
            "error": None if payload is not None or proc.returncode in (0, 1) else (proc.stderr or "").strip()[:500],
            "latency_ms": elapsed_ms,
            "summary": {
                "passed": total_passed,
                "failed": len(deduped),
                "skipped": total_skipped,
                "resource_count": total_resources,
            },
            "findings": deduped,
        }

    @staticmethod
    def _dedupe_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        seen: set[Tuple[Any, ...]] = set()
        deduped: List[Dict[str, Any]] = []
        for f in findings:
            key = (
                f["file"],
                f["check_id"],
                f["resource"],
                tuple(f["line_range"]) if f["line_range"] else None,
            )
            if key not in seen:
                seen.add(key)
                deduped.append(f)
        return deduped
