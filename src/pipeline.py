"""STRATUS End-to-End Local Security & CTI Pipeline.

Executes the full automated architecture:
    Terraform Input (.tf file or project directory)
       ├── Checkov Scanner (independent) ────────┐
       └── STRATUS CodeBERT AI (independent) ────┼──> Consolidation & Deduplication Engine
                                                            │
                                                            ├──> Consolidated Report (JSON + PDF)
                                                            │         (automatically fed)
                                                            ▼
                                                       CTI Engine (Offline AWS KB)
                                                            │
                                                            ▼
                                            Final Threat Intelligence Report (JSON + PDF)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Optional, Union

from src.cti.cti_engine import CTIEngine
from src.engine.consolidator import DualEngineRunner
from src.inference import STRATUSPredictor
from src.reports.pdf_generator import generate_consolidated_pdf, generate_cti_pdf
from src.scanners.checkov_scanner import CheckovScanner


def _default_reports_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "reports"


class STRATUSPipeline:
    """High-level orchestrator keeping CodeBERT loaded once in memory."""

    def __init__(
        self,
        predictor: Optional[STRATUSPredictor] = None,
        reports_dir: Optional[Union[str, Path]] = None,
    ) -> None:
        self.predictor = predictor or STRATUSPredictor()
        self.checkov = CheckovScanner()
        self.dual_runner = DualEngineRunner(self.predictor, self.checkov)
        self.cti_engine = CTIEngine()
        self.reports_dir = Path(reports_dir) if reports_dir else _default_reports_dir()
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run_scan(
        self,
        target: Union[str, Path],
        display_name: Optional[str] = None,
        scan_id: Optional[str] = None,
        generate_pdfs: bool = True,
    ) -> Dict[str, Any]:
        """Run full dual-engine scan, consolidation, automatic CTI enrichment, and PDF generation."""
        t0 = time.perf_counter()
        sid = scan_id or f"scan-{uuid.uuid4().hex[:10]}"
        scan_out_dir = self.reports_dir / sid
        scan_out_dir.mkdir(parents=True, exist_ok=True)

        # 1. Independent parallel Checkov + CodeBERT execution & Consolidation
        consolidated = self.dual_runner.run(
            target=target,
            display_name=display_name,
            scan_id=sid,
        )

        # 2. Automatic feed of Consolidated JSON into CTI Engine
        cti_report = self.cti_engine.enrich(consolidated)

        # 3. Persist JSON deliverables
        consolidated_json_path = scan_out_dir / "consolidated_report.json"
        cti_json_path = scan_out_dir / "cti_report.json"

        consolidated_json_path.write_text(
            json.dumps(consolidated, indent=2), encoding="utf-8"
        )
        cti_json_path.write_text(
            json.dumps(cti_report, indent=2), encoding="utf-8"
        )

        # 4. Generate Executive PDFs
        pdf_t0 = time.perf_counter()
        consolidated_pdf_path: Optional[Path] = None
        cti_pdf_path: Optional[Path] = None
        if generate_pdfs:
            consolidated_pdf_path = generate_consolidated_pdf(
                consolidated, scan_out_dir / "consolidated_report.pdf"
            )
            cti_pdf_path = generate_cti_pdf(
                cti_report, scan_out_dir / "threat_intelligence_report.pdf"
            )
        pdf_ms = round((time.perf_counter() - pdf_t0) * 1000.0, 2)
        total_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        timings = {
            "checkov_ms": consolidated["engines"]["checkov"]["latency_ms"],
            "ai_ms": consolidated["engines"]["stratus_ai"]["latency_ms"],
            "parallel_wall_ms": consolidated["engines"].get("parallel_wall_ms", 0.0),
            "consolidation_ms": consolidated["engines"]["consolidation_ms"],
            "cti_ms": cti_report["engines"]["cti_enrichment_ms"],
            "pdf_ms": pdf_ms,
            "total_ms": total_ms,
        }

        artifacts = {
            "output_dir": str(scan_out_dir),
            "consolidated_json": str(consolidated_json_path),
            "consolidated_pdf": str(consolidated_pdf_path) if consolidated_pdf_path else None,
            "cti_json": str(cti_json_path),
            "cti_pdf": str(cti_pdf_path) if cti_pdf_path else None,
        }

        result = {
            "scan_id": sid,
            "target": consolidated["target"],
            "timings": timings,
            "artifacts": artifacts,
            "consolidated": consolidated,
            "cti": cti_report,
        }
        (scan_out_dir / "bundle_meta.json").write_text(
            json.dumps(
                {
                    "scan_id": sid,
                    "timestamp_utc": consolidated["timestamp_utc"],
                    "target": consolidated["target"],
                    "timings": timings,
                    "posture_grade": cti_report["executive_summary"]["posture_grade"],
                    "overall_risk_score": cti_report["executive_summary"]["overall_risk_score"],
                    "total_findings": consolidated["summary"]["total_findings"],
                    "by_source": consolidated["summary"]["by_source"],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return result


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="STRATUS Dual-Engine Terraform Security & CTI Pipeline"
    )
    parser.add_argument("target", help="Path to a .tf file or Terraform project directory")
    parser.add_argument("--name", default=None, help="Optional display name for the scan target")
    parser.add_argument("--reports-dir", default=None, help="Directory to store output JSON & PDF reports")
    parser.add_argument("--no-pdf", action="store_true", help="Skip PDF report generation")
    args = parser.parse_args(argv)

    pipeline = STRATUSPipeline(reports_dir=args.reports_dir)
    res = pipeline.run_scan(
        target=args.target,
        display_name=args.name,
        generate_pdfs=not args.no_pdf,
    )
    es = res["cti"]["executive_summary"]
    print(f"\n[STRATUS] Scan ID: {res['scan_id']}")
    print(f"  Target        : {res['target']['name']} ({res['target']['files_scanned']} file(s))")
    print(f"  Model         : CodeBERT v{res['consolidated']['engines']['stratus_ai']['model']['version']}")
    print(f"  Risk Posture  : {es['posture_grade']} ({es['overall_risk_score']}/100)")
    print(
        f"  Findings      : {es['total_findings']} total "
        f"(Corroborated: {es['corroborated_findings']}, "
        f"Checkov-Only: {es['checkov_only_findings']}, "
        f"AI-Only: {es['ai_only_findings']})"
    )
    print(
        f"  Latency       : Checkov {res['timings']['checkov_ms']}ms | "
        f"AI {res['timings']['ai_ms']}ms | "
        f"Parallel Wall {res['timings']['parallel_wall_ms']}ms | "
        f"CTI {res['timings']['cti_ms']}ms | "
        f"PDF {res['timings']['pdf_ms']}ms | "
        f"Total {res['timings']['total_ms']}ms"
    )
    print(f"  Artifacts Dir : {res['artifacts']['output_dir']}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
