"""STRATUS FastAPI Backend Server.

Loads STRATUS CodeBERT once at startup (strictly offline) and serves:
  - REST API for live dual-engine Terraform scanning (file upload, zip, folder path, inline HCL)
  - Scan history & artifact retrieval (Consolidated JSON/PDF, Final CTI JSON/PDF)
  - The bespoke STRATUS Cloud/IaC Security Operations Web Dashboard
"""

from __future__ import annotations

import json
import shutil
import tempfile
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.pipeline import STRATUSPipeline
from src.taxonomy import CATEGORY_METADATA, STRATUS_CATEGORIES

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
STATIC_DIR = PROJECT_ROOT / "src" / "dashboard" / "static"
SAMPLES_DIR = PROJECT_ROOT / "samples"
REPORTS_DIR = PROJECT_ROOT / "reports"


class _AppState:
    pipeline: Optional[STRATUSPipeline] = None


state = _AppState()


def get_pipeline() -> STRATUSPipeline:
    if state.pipeline is None:
        state.pipeline = STRATUSPipeline(reports_dir=REPORTS_DIR)
    return state.pipeline


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Preload CodeBERT once at startup so scans execute with zero model-load latency
    print("  [STRATUS] Preloading CodeBERT v2 (safetensors) & Checkov offline...", flush=True)
    get_pipeline()
    print("  [STRATUS] All engines ready!", flush=True)
    yield


app = FastAPI(
    title="STRATUS IaC Security & CTI Platform",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class PathScanRequest(BaseModel):
    path: str = Field(..., description="Absolute or workspace-relative path to a .tf file or folder")
    display_name: Optional[str] = None


class CodeScanRequest(BaseModel):
    code: str = Field(..., min_length=1, description="Raw Terraform HCL code")
    filename: str = Field(default="main.tf", description="Filename to display in reports")
    display_name: Optional[str] = None


def _attach_artifact_urls(result: Dict[str, Any]) -> Dict[str, Any]:
    sid = result["scan_id"]
    return {
        "scan_id": sid,
        "target": result["target"],
        "timings": result["timings"],
        "consolidated": result["consolidated"],
        "cti": result["cti"],
        "downloads": {
            "consolidated_json": f"/api/scans/{sid}/artifact/consolidated_json",
            "consolidated_pdf": f"/api/scans/{sid}/artifact/consolidated_pdf",
            "cti_json": f"/api/scans/{sid}/artifact/cti_json",
            "cti_pdf": f"/api/scans/{sid}/artifact/cti_pdf",
        },
    }


def _list_samples() -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    if not SAMPLES_DIR.is_dir():
        return items
    for entry in sorted(SAMPLES_DIR.iterdir()):
        if entry.is_dir():
            tf_count = len(list(entry.rglob("*.tf")))
            if tf_count > 0:
                items.append(
                    {
                        "id": entry.name,
                        "name": entry.name.replace("_", " ").title(),
                        "path": str(entry),
                        "tf_files": tf_count,
                    }
                )
    return items


@app.get("/")
def serve_dashboard():
    index_path = STATIC_DIR / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    return FileResponse(index_path)


@app.get("/api/health")
def health_check() -> Dict[str, Any]:
    pipe = get_pipeline()
    return {
        "status": "ready",
        "model": pipe.predictor.get_model_info(),
        "categories": [
            {
                "id": c,
                "label": CATEGORY_METADATA[c].label,
                "short_label": CATEGORY_METADATA[c].short_label,
                "default_severity": CATEGORY_METADATA[c].default_severity,
            }
            for c in STRATUS_CATEGORIES
        ],
        "samples": _list_samples(),
    }


@app.post("/api/scan/path")
def scan_path(req: PathScanRequest) -> Dict[str, Any]:
    raw = Path(req.path)
    target = raw if raw.is_absolute() else (PROJECT_ROOT / raw)
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"Target path not found: {req.path}")

    if target.is_dir() and not list(target.rglob("*.tf")):
        raise HTTPException(status_code=400, detail="Directory contains no .tf files")
    if target.is_file() and target.suffix.lower() != ".tf":
        raise HTTPException(status_code=400, detail="Selected file must have a .tf extension")

    pipe = get_pipeline()
    res = pipe.run_scan(target=target, display_name=req.display_name or target.name)
    return _attach_artifact_urls(res)


@app.post("/api/scan/code")
def scan_inline_code(req: CodeScanRequest) -> Dict[str, Any]:
    fname = Path(req.filename).name
    if not fname.endswith(".tf"):
        fname += ".tf"

    pipe = get_pipeline()
    with tempfile.TemporaryDirectory(prefix="stratus_code_") as tmpdir:
        tf_file = Path(tmpdir) / fname
        tf_file.write_text(req.code, encoding="utf-8")
        res = pipe.run_scan(
            target=tf_file,
            display_name=req.display_name or fname,
        )
    return _attach_artifact_urls(res)


@app.post("/api/scan/upload")
async def scan_upload(
    files: List[UploadFile] = File(...),
    project_name: Optional[str] = Form(default=None),
) -> Dict[str, Any]:
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded")

    pipe = get_pipeline()
    with tempfile.TemporaryDirectory(prefix="stratus_upload_") as tmpdir:
        stage_dir = Path(tmpdir)
        saved_tf_count = 0

        for upload in files:
            orig_name = (upload.filename or "uploaded.tf").replace("\\", "/")
            content = await upload.read()
            if orig_name.lower().endswith(".zip"):
                zip_path = stage_dir / "_archive.zip"
                zip_path.write_bytes(content)
                with zipfile.ZipFile(zip_path, "r") as zf:
                    for member in zf.infolist():
                        if member.is_dir() or not member.filename.lower().endswith(".tf"):
                            continue
                        safe_rel = Path(*[p for p in Path(member.filename).parts if p not in ("", ".", "..")])
                        dest = stage_dir / safe_rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(zf.read(member))
                        saved_tf_count += 1
                zip_path.unlink(missing_ok=True)
            elif orig_name.lower().endswith(".tf"):
                safe_rel = Path(*[p for p in Path(orig_name).parts if p not in ("", ".", "..")])
                dest = stage_dir / safe_rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(content)
                saved_tf_count += 1

        if saved_tf_count == 0:
            raise HTTPException(
                status_code=400,
                detail="No .tf files found in upload. Upload one or more .tf files or a .zip archive.",
            )

        target_path: Path = stage_dir
        if saved_tf_count == 1:
            single = next(stage_dir.rglob("*.tf"))
            target_path = single

        label = project_name or (
            target_path.name if target_path.is_file() else f"Uploaded Workspace ({saved_tf_count} files)"
        )
        res = pipe.run_scan(target=target_path, display_name=label)
    return _attach_artifact_urls(res)


@app.get("/api/scans")
def list_recent_scans(limit: int = Query(default=20, ge=1, le=100)) -> Dict[str, Any]:
    scans: List[Dict[str, Any]] = []
    if REPORTS_DIR.is_dir():
        for meta_file in REPORTS_DIR.glob("*/bundle_meta.json"):
            try:
                scans.append(json.loads(meta_file.read_text(encoding="utf-8")))
            except Exception:
                continue
    scans.sort(key=lambda x: x.get("timestamp_utc", ""), reverse=True)
    return {"scans": scans[:limit]}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str) -> Dict[str, Any]:
    scan_dir = REPORTS_DIR / Path(scan_id).name
    cons_path = scan_dir / "consolidated_report.json"
    cti_path = scan_dir / "cti_report.json"
    meta_path = scan_dir / "bundle_meta.json"
    if not cons_path.is_file() or not cti_path.is_file():
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    consolidated = json.loads(cons_path.read_text(encoding="utf-8"))
    cti = json.loads(cti_path.read_text(encoding="utf-8"))
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
    return _attach_artifact_urls(
        {
            "scan_id": scan_id,
            "target": consolidated["target"],
            "timings": meta.get("timings", {}),
            "consolidated": consolidated,
            "cti": cti,
        }
    )


@app.get("/api/scans/{scan_id}/artifact/{artifact_type}")
def download_artifact(
    scan_id: str,
    artifact_type: str,
    preview: bool = Query(default=False),
):
    scan_dir = REPORTS_DIR / Path(scan_id).name
    mapping = {
        "consolidated_json": ("consolidated_report.json", "application/json"),
        "consolidated_pdf": ("consolidated_report.pdf", "application/pdf"),
        "cti_json": ("cti_report.json", "application/json"),
        "cti_pdf": ("threat_intelligence_report.pdf", "application/pdf"),
    }
    if artifact_type not in mapping:
        raise HTTPException(status_code=400, detail="Invalid artifact type")

    filename, media_type = mapping[artifact_type]
    file_path = scan_dir / filename
    if not file_path.is_file():
        raise HTTPException(status_code=404, detail=f"Artifact '{filename}' not found for scan '{scan_id}'")

    disposition = "inline" if preview else "attachment"
    return FileResponse(
        path=str(file_path),
        media_type=media_type,
        headers={"Content-Disposition": f'{disposition}; filename="{scan_id}_{filename}"'},
    )
