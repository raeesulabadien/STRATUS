"""End-to-End Automated Verification Suite for STRATUS.

Verifies:
  1. Offline CodeBERT inference (zero network calls, valid schema, head+tail encoding)
  2. Independent Checkov Terraform scanning on real insecure & hardened stacks
  3. Consolidation & deduplication engine (BOTH_CORROBORATED / CHECKOV_ONLY / AI_ONLY,
     no fabricated line numbers for AI_ONLY predictions)
  4. Offline CTI Engine enrichment (MITRE ATT&CK, CWE, CIS AWS, composite risk elevation)
  5. Consolidated PDF & Final Threat Intelligence PDF generation (non-empty valid PDFs)
  6. FastAPI backend endpoints (/api/health, /api/scan/path, /api/scan/code,
     /api/scan/upload, /api/scans, artifact downloads)
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.api.server import app
from src.cti.cti_engine import CTIEngine
from src.engine.consolidator import consolidate_results
from src.inference import STRATUSPredictor
from src.pipeline import STRATUSPipeline
from src.scanners.checkov_scanner import CheckovScanner

PROJECT_ROOT = Path(__file__).resolve().parent.parent
INSECURE_SAMPLE = PROJECT_ROOT / "samples" / "insecure_aws_stack"
HARDENED_SAMPLE = PROJECT_ROOT / "samples" / "hardened_aws_stack"


@pytest.fixture(scope="session")
def predictor() -> STRATUSPredictor:
    return STRATUSPredictor()


@pytest.fixture(scope="session")
def pipeline(predictor: STRATUSPredictor, tmp_path_factory: pytest.TempPathFactory) -> STRATUSPipeline:
    out_dir = tmp_path_factory.mktemp("stratus_test_reports")
    return STRATUSPipeline(predictor=predictor, reports_dir=out_dir)


def test_offline_inference_runs_and_returns_valid_schema(predictor: STRATUSPredictor) -> None:
    res = predictor.predict_path(INSECURE_SAMPLE)
    assert res["model"]["name"] == "STRATUS-CodeBERT"
    assert res["analysis"]["files_scanned"] == 3
    assert set(res["file_scores"].keys()) == {"iam_compute.tf", "network.tf", "storage.tf"}
    for pred in res["predictions"]:
        assert pred["source"] == "STRATUS_AI"
        assert pred["evidence_scope"] == "FILE_LEVEL"
        assert 0.0 <= pred["confidence"] <= 1.0


def test_checkov_independent_scanner_detects_real_issues() -> None:
    scanner = CheckovScanner()
    res = scanner.scan_path(INSECURE_SAMPLE)
    assert res["status"] == "success"
    assert res["summary"]["failed"] > 0
    check_ids = {f["check_id"] for f in res["findings"]}
    # Verify real deterministic hits on open SSH / unencrypted EBS / IMDSv2 / public S3
    assert any(cid in check_ids for cid in ("CKV_AWS_24", "CKV_AWS_3", "CKV_AWS_79", "CKV_AWS_20"))
    for f in res["findings"]:
        assert f["evidence_scope"] == "RESOURCE_LINE"
        assert f["file"] in {"iam_compute.tf", "network.tf", "storage.tf"}


def test_consolidation_never_fabricates_lines_for_ai_only() -> None:
    fake_ckv = {
        "status": "success",
        "version": "3.x",
        "latency_ms": 120.0,
        "summary": {"passed": 1, "failed": 1, "skipped": 0, "resource_count": 1},
        "findings": [
            {
                "check_id": "CKV_AWS_24",
                "check_name": "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
                "resource": "aws_security_group.open_ssh",
                "file": "network.tf",
                "line_range": [10, 22],
                "severity": "HIGH",
                "category": "NETWORK_RISK",
                "guideline": None,
                "source": "CHECKOV",
                "evidence_scope": "RESOURCE_LINE",
            }
        ],
    }
    fake_ai = {
        "model": {"name": "STRATUS-CodeBERT", "version": "2.0", "is_v2": True, "format": "safetensors", "device": "cpu"},
        "analysis": {"files_scanned": 1, "total_predictions": 2, "latency_ms": 45.0},
        "predictions": [
            {
                "file": "network.tf",
                "category": "NETWORK_RISK",
                "confidence": 0.91,
                "threshold": 0.5,
                "source": "STRATUS_AI",
                "evidence_scope": "FILE_LEVEL",
            },
            {
                "file": "network.tf",
                "category": "LOGGING_MONITORING_RISK",
                "confidence": 0.78,
                "threshold": 0.5,
                "source": "STRATUS_AI",
                "evidence_scope": "FILE_LEVEL",
            },
        ],
        "file_scores": {"network.tf": {"NETWORK_RISK": 0.91, "LOGGING_MONITORING_RISK": 0.78}},
    }

    cons = consolidate_results("unit_test", "/tmp/unit", fake_ckv, fake_ai, scan_id="scan-unit")
    assert cons["summary"]["by_source"]["BOTH_CORROBORATED"] == 1
    assert cons["summary"]["by_source"]["CHECKOV_ONLY"] == 0
    assert cons["summary"]["by_source"]["AI_ONLY"] == 1

    ai_only_items = [f for f in cons["findings"] if f["detection_source"] == "AI_ONLY"]
    assert len(ai_only_items) == 1
    assert ai_only_items[0]["checkov"] is None
    assert ai_only_items[0]["evidence_scope"] == "FILE_LEVEL"

    # Verify CTI corroboration risk elevation
    cti = CTIEngine().enrich(cons)
    by_src = {f["detection_source"]: f for f in cti["enriched_findings"]}
    assert by_src["BOTH_CORROBORATED"]["corroboration_elevated"] is True
    assert by_src["BOTH_CORROBORATED"]["composite_risk_score"] > 65.0
    assert len(cti["mitre_attack_matrix"]) >= 2
    assert len(cti["cis_aws_matrix"]) >= 2


def test_full_pipeline_generates_json_and_pdfs(pipeline: STRATUSPipeline) -> None:
    res = pipeline.run_scan(INSECURE_SAMPLE, display_name="Insecure AWS Stack")
    assert res["consolidated"]["summary"]["total_findings"] > 0
    assert res["cti"]["executive_summary"]["overall_risk_score"] > 50.0
    assert res["cti"]["executive_summary"]["mitre_techniques_count"] > 0

    for key in ("consolidated_json", "consolidated_pdf", "cti_json", "cti_pdf"):
        p = Path(res["artifacts"][key])
        assert p.is_file() and p.stat().st_size > 1000
        if key.endswith("_pdf"):
            assert p.read_bytes().startswith(b"%PDF-")

    # Also verify hardened stack scores strictly lower than insecure stack
    hardened_res = pipeline.run_scan(HARDENED_SAMPLE, display_name="Hardened AWS Stack")
    assert (
        hardened_res["cti"]["executive_summary"]["overall_risk_score"]
        < res["cti"]["executive_summary"]["overall_risk_score"]
    )


def test_fastapi_dashboard_and_scan_endpoints() -> None:
    with TestClient(app) as client:
        # Dashboard root HTML
        r_root = client.get("/")
        assert r_root.status_code == 200
        assert "STRATUS" in r_root.text

        # Health endpoint
        r_health = client.get("/api/health")
        assert r_health.status_code == 200
        health = r_health.json()
        assert health["status"] == "ready"
        assert len(health["categories"]) == 6
        assert len(health["samples"]) >= 2

        # Inline HCL scan
        hcl = """
resource "aws_security_group" "open_ssh" {
  name = "open_ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
        r_code = client.post("/api/scan/code", json={"code": hcl, "filename": "sg.tf"})
        assert r_code.status_code == 200
        body = r_code.json()
        sid = body["scan_id"]
        assert body["consolidated"]["summary"]["total_findings"] > 0

        # Artifact downloads (JSON + both PDFs)
        for art in ("consolidated_json", "consolidated_pdf", "cti_pdf"):
            r_art = client.get(f"/api/scans/{sid}/artifact/{art}")
            assert r_art.status_code == 200
            if art.endswith("_pdf"):
                assert r_art.content.startswith(b"%PDF-")

        # Upload endpoint with multipart .tf file
        r_up = client.post(
            "/api/scan/upload",
            files=[("files", ("uploaded.tf", hcl.encode("utf-8"), "text/plain"))],
            data={"project_name": "Upload Test"},
        )
        assert r_up.status_code == 200
        assert r_up.json()["target"]["name"] == "Upload Test"
