"""STRATUS Cyber Threat Intelligence (CTI) Enrichment Engine.

Automatically consumes the Consolidated Security Analysis JSON and enriches it
with offline AWS threat intelligence:
  - Composite per-finding risk scores (elevated when BOTH_CORROBORATED)
  - Project-level Composite Risk Score (0-100) and Risk Posture Grade
  - MITRE ATT&CK for Cloud (AWS) technique & tactic matrix
  - CWE weakness & CIS AWS Foundations Benchmark compliance mappings
  - Realistic AWS attack kill-chain scenarios
  - Prioritized Terraform HCL remediation roadmap
"""

from __future__ import annotations

import math
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

from src.cti.knowledge_base import get_category_profile, get_remediation_hcl
from src.taxonomy import CATEGORY_METADATA, STRATUS_CATEGORIES


_SEVERITY_BASE_SCORE: Dict[str, float] = {
    "CRITICAL": 80.0,
    "HIGH": 65.0,
    "MEDIUM": 45.0,
    "LOW": 25.0,
}


def compute_finding_risk_score(finding: Dict[str, Any]) -> float:
    """Compute a calibrated 0-100 composite risk score for a single consolidated finding."""
    severity = str(finding.get("severity") or "MEDIUM").upper()
    source = str(finding.get("detection_source") or "CHECKOV_ONLY")
    ai_block = finding.get("ai") or {}
    ai_conf = float(ai_block.get("confidence") or 0.0)

    base = _SEVERITY_BASE_SCORE.get(severity, 45.0)
    if source == "BOTH_CORROBORATED":
        # Corroboration by two independent engines elevates confidence & priority
        score = min(100.0, base + 15.0 + (ai_conf * 5.0))
    elif source == "CHECKOV_ONLY":
        score = min(90.0, base)
    else:  # AI_ONLY (file-level)
        score = min(88.0, base * (0.65 + 0.35 * ai_conf))
    return round(score, 1)


def _posture_grade(score: float) -> str:
    if score >= 80.0:
        return "CRITICAL"
    if score >= 60.0:
        return "HIGH"
    if score >= 35.0:
        return "MODERATE"
    if score > 0.0:
        return "LOW"
    return "HEALTHY"


class CTIEngine:
    """Offline-first CTI enrichment engine consuming Consolidated JSON."""

    def enrich(self, consolidated_report: Dict[str, Any]) -> Dict[str, Any]:
        """Consume a Consolidated JSON report and produce the full CTI Intelligence Report."""
        t0 = time.perf_counter()

        raw_findings: List[Dict[str, Any]] = list(consolidated_report.get("findings") or [])
        enriched_findings: List[Dict[str, Any]] = []

        mitre_index: Dict[str, Dict[str, Any]] = {}
        cwe_index: Dict[str, Dict[str, Any]] = {}
        cis_index: Dict[str, Dict[str, Any]] = {}
        active_categories: Dict[str, List[Dict[str, Any]]] = {}

        for finding in raw_findings:
            cat = finding["category"]
            profile = get_category_profile(cat)
            check_id = (finding.get("checkov") or {}).get("check_id")
            risk_score = compute_finding_risk_score(finding)
            remediation_hcl = get_remediation_hcl(cat, check_id)

            enriched = {
                **finding,
                "composite_risk_score": risk_score,
                "corroboration_elevated": finding["detection_source"] == "BOTH_CORROBORATED",
                "cti": {
                    "threat_summary": profile["threat_summary"],
                    "mitre_attack": profile["mitre_attack"],
                    "cwe": profile["cwe"],
                    "cis_aws": profile["cis_aws"],
                    "attack_scenario": profile["attack_scenario"],
                    "remediation_summary": profile["remediation_summary"],
                    "remediation_hcl": remediation_hcl,
                },
            }
            enriched_findings.append(enriched)
            active_categories.setdefault(cat, []).append(enriched)

            # Aggregate MITRE ATT&CK techniques
            for tech in profile["mitre_attack"]:
                tid = tech["technique_id"]
                if tid not in mitre_index:
                    mitre_index[tid] = {
                        **tech,
                        "finding_count": 0,
                        "corroborated_count": 0,
                        "categories": set(),
                        "max_risk_score": 0.0,
                    }
                mitre_index[tid]["finding_count"] += 1
                if finding["detection_source"] == "BOTH_CORROBORATED":
                    mitre_index[tid]["corroborated_count"] += 1
                mitre_index[tid]["categories"].add(cat)
                mitre_index[tid]["max_risk_score"] = max(
                    mitre_index[tid]["max_risk_score"], risk_score
                )

            # Aggregate CWE weaknesses
            for cwe in profile["cwe"]:
                cid = cwe["id"]
                if cid not in cwe_index:
                    cwe_index[cid] = {**cwe, "finding_count": 0, "categories": set()}
                cwe_index[cid]["finding_count"] += 1
                cwe_index[cid]["categories"].add(cat)

            # Aggregate CIS AWS controls
            for cis in profile["cis_aws"]:
                ctrl = cis["control"]
                if ctrl not in cis_index:
                    cis_index[ctrl] = {**cis, "finding_count": 0, "categories": set()}
                cis_index[ctrl]["finding_count"] += 1
                cis_index[ctrl]["categories"].add(cat)

        # Sort enriched findings by composite risk score descending
        enriched_findings.sort(
            key=lambda x: (x["composite_risk_score"], x["corroboration_elevated"]),
            reverse=True,
        )

        # Compute project-level Composite Risk Score (0-100)
        if not enriched_findings:
            overall_score = 0.0
        else:
            peak_score = max(f["composite_risk_score"] for f in enriched_findings)
            # Weighted exposure density across findings & corroborated hits
            weighted_sum = sum(
                (f["composite_risk_score"] / 100.0)
                * (1.35 if f["corroboration_elevated"] else 1.0)
                for f in enriched_findings
            )
            density_component = 100.0 * (1.0 - math.exp(-0.32 * weighted_sum))
            breadth_bonus = min(10.0, len(active_categories) * 2.0)
            overall_score = min(
                100.0,
                round(0.55 * peak_score + 0.35 * density_component + breadth_bonus, 1),
            )

        posture = _posture_grade(overall_score)

        # Finalize sorted matrices (converting sets to sorted lists)
        mitre_matrix = sorted(
            [
                {**v, "categories": sorted(v["categories"])}
                for v in mitre_index.values()
            ],
            key=lambda x: (x["max_risk_score"], x["finding_count"]),
            reverse=True,
        )
        cwe_matrix = sorted(
            [
                {**v, "categories": sorted(v["categories"])}
                for v in cwe_index.values()
            ],
            key=lambda x: x["finding_count"],
            reverse=True,
        )
        cis_matrix = sorted(
            [
                {**v, "categories": sorted(v["categories"])}
                for v in cis_index.values()
            ],
            key=lambda x: x["finding_count"],
            reverse=True,
        )

        # Build prioritized Category Threat Briefings & Remediation Roadmap
        threat_briefings: List[Dict[str, Any]] = []
        for cat in STRATUS_CATEGORIES:
            items = active_categories.get(cat)
            if not items:
                continue
            profile = get_category_profile(cat)
            meta = CATEGORY_METADATA[cat]
            max_risk = max(i["composite_risk_score"] for i in items)
            corr_count = sum(1 for i in items if i["corroboration_elevated"])
            affected_files = sorted({i["file"] for i in items})
            threat_briefings.append(
                {
                    "category": cat,
                    "label": meta.label,
                    "finding_count": len(items),
                    "corroborated_count": corr_count,
                    "max_risk_score": max_risk,
                    "priority": "P0 - Immediate" if max_risk >= 85 else ("P1 - High" if max_risk >= 65 else "P2 - Scheduled"),
                    "affected_files": affected_files,
                    "threat_summary": profile["threat_summary"],
                    "attack_scenario": profile["attack_scenario"],
                    "mitre_techniques": [t["technique_id"] for t in profile["mitre_attack"]],
                    "cwe_ids": [c["id"] for c in profile["cwe"]],
                    "cis_controls": [c["control"] for c in profile["cis_aws"]],
                    "remediation_summary": profile["remediation_summary"],
                    "remediation_hcl": profile["remediation_hcl"],
                }
            )
        threat_briefings.sort(key=lambda x: (x["max_risk_score"], x["corroborated_count"]), reverse=True)

        # Executive narrative
        summary_block = consolidated_report.get("summary") or {}
        by_src = summary_block.get("by_source") or {}
        total_f = len(enriched_findings)
        if total_f == 0:
            exec_narrative = (
                f"STRATUS completed independent Checkov and CodeBERT analysis of "
                f"'{consolidated_report['target']['name']}' ({consolidated_report['target']['files_scanned']} file(s)) "
                f"with zero security findings detected. Infrastructure posture is currently HEALTHY."
            )
        else:
            top_cats = ", ".join(b["label"] for b in threat_briefings[:3])
            exec_narrative = (
                f"STRATUS analyzed '{consolidated_report['target']['name']}' "
                f"({consolidated_report['target']['files_scanned']} Terraform file(s)) and identified "
                f"{total_f} consolidated security finding(s): {by_src.get('BOTH_CORROBORATED', 0)} corroborated by both "
                f"Checkov and CodeBERT, {by_src.get('CHECKOV_ONLY', 0)} deterministic Checkov-only, and "
                f"{by_src.get('AI_ONLY', 0)} file-level AI-only risk signal(s). "
                f"Overall Cloud Risk Posture is {posture} ({overall_score}/100), led by {top_cats}. "
                f"Findings map to {len(mitre_matrix)} MITRE ATT&CK for Cloud (AWS) technique(s) and "
                f"{len(cis_matrix)} CIS AWS Foundations control(s)."
            )

        cti_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "schema_version": "stratus.cti.v2",
            "scan_id": consolidated_report.get("scan_id"),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "target": consolidated_report.get("target"),
            "engines": {
                **consolidated_report.get("engines", {}),
                "cti_enrichment_ms": cti_ms,
            },
            "executive_summary": {
                "overall_risk_score": overall_score,
                "posture_grade": posture,
                "total_findings": total_f,
                "corroborated_findings": by_src.get("BOTH_CORROBORATED", 0),
                "checkov_only_findings": by_src.get("CHECKOV_ONLY", 0),
                "ai_only_findings": by_src.get("AI_ONLY", 0),
                "active_categories_count": len(threat_briefings),
                "mitre_techniques_count": len(mitre_matrix),
                "cwe_count": len(cwe_matrix),
                "cis_controls_count": len(cis_matrix),
                "narrative": exec_narrative,
            },
            "mitre_attack_matrix": mitre_matrix,
            "cwe_matrix": cwe_matrix,
            "cis_aws_matrix": cis_matrix,
            "threat_briefings": threat_briefings,
            "enriched_findings": enriched_findings,
        }
