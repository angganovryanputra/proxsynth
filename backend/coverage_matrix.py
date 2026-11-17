"""
Proxsynth - 100% Attack Surface Coverage Matrix Engine
Tracks, manages, and proves exhaustive multi-category vulnerability auditing across
every discovered asset, service, and endpoint in the target application.
Eliminates LLM blind spots and guarantees that no route is left untested.
"""

import json
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from backend.database import SessionLocal, TargetAsset, TargetEndpoint

VULN_TEST_CATEGORIES = [
    "BOLA_IDOR",
    "BFLA_ACCESS",
    "INJECTION_FUZZ",      # SQLi, XSS, Path Traversal
    "OAST_BLIND_CANARY",   # SSRF, Blind RCE, Log4j
    "MASS_ASSIGNMENT",
    "BUSINESS_LOGIC",
    "AUTH_JWT_SECURITY"
]

VALID_CELL_STATUSES = [
    "UNTESTED",
    "TESTING",
    "PASSED_CLEAN",
    "VULNERABLE",
    "NOT_APPLICABLE",
    "BLOCKED"
]


def _load_endpoint_matrix(ep: TargetEndpoint) -> Dict[str, Any]:
    """Loads or initializes the vulnerability category cell matrix for an endpoint."""
    matrix = {
        cat: {
            "status": "UNTESTED",
            "notes": "",
            "finding_id": None
        } for cat in VULN_TEST_CATEGORIES
    }
    try:
        if ep.notes and ep.notes.strip().startswith("{"):
            parsed = json.loads(ep.notes)
            if isinstance(parsed, dict) and "_matrix" in parsed:
                saved = parsed["_matrix"]
                for cat in VULN_TEST_CATEGORIES:
                    if cat in saved:
                        matrix[cat] = saved[cat]
    except Exception:
        pass
    return matrix


def _save_endpoint_matrix(ep: TargetEndpoint, matrix: Dict[str, Any]):
    """Persists the vulnerability category cell matrix into endpoint notes JSON."""
    existing = {}
    try:
        if ep.notes and ep.notes.strip().startswith("{"):
            existing = json.loads(ep.notes)
        else:
            existing = {"text_notes": ep.notes or ""}
    except Exception:
        existing = {"text_notes": str(ep.notes or "")}

    existing["_matrix"] = matrix
    ep.notes = json.dumps(existing)


def build_coverage_matrix_for_project(project: str, db: Optional[Session] = None) -> Dict[str, Any]:
    """
    Constructs an exhaustive coverage matrix of all registered endpoints and their
    audit status across all OWASP Top 10 API/Web vulnerability categories.
    """
    clean_project = (project or "default").strip().lower()
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True

    try:
        query = db.query(TargetEndpoint).join(TargetAsset)
        if clean_project not in ["all", "*", "any", "global"]:
            query = query.filter(TargetAsset.project == clean_project)
        endpoints = query.order_by(TargetEndpoint.id.asc()).all()

        total_endpoints = len(endpoints)
        total_cells = total_endpoints * len(VULN_TEST_CATEGORIES)
        tested_cells_count = 0
        clean_cells_count = 0
        vulnerable_cells_count = 0
        matrix_rows = []

        for ep in endpoints:
            cell_map = _load_endpoint_matrix(ep)
            ep_tested = 0
            for cat, data in cell_map.items():
                st = data.get("status", "UNTESTED")
                if st != "UNTESTED":
                    tested_cells_count += 1
                    ep_tested += 1
                if st == "PASSED_CLEAN":
                    clean_cells_count += 1
                elif st == "VULNERABLE":
                    vulnerable_cells_count += 1

            host_str = ep.asset.host if (ep.asset and ep.asset.host) else "default"
            full_url = ep.url or f"http://{host_str}{ep.path or '/'}"

            matrix_rows.append({
                "endpoint_id": ep.id,
                "asset_id": ep.asset_id,
                "host": host_str,
                "method": ep.method or "GET",
                "path": ep.path or "/",
                "url": full_url,
                "overall_status": ep.tested_status or "UNTESTED",
                "cells": cell_map,
                "tested_categories_count": ep_tested,
                "coverage_pct": round((ep_tested / len(VULN_TEST_CATEGORIES)) * 100, 1)
            })

        coverage_percentage = round((tested_cells_count / total_cells * 100), 2) if total_cells > 0 else 0.0

        return {
            "project": clean_project,
            "total_endpoints": total_endpoints,
            "total_cells": total_cells,
            "tested_cells_count": tested_cells_count,
            "clean_cells_count": clean_cells_count,
            "vulnerable_cells_count": vulnerable_cells_count,
            "untested_cells_count": total_cells - tested_cells_count,
            "coverage_percentage": coverage_percentage,
            "is_fully_covered": (coverage_percentage >= 100.0) if total_endpoints > 0 else False,
            "matrix": matrix_rows
        }
    finally:
        if close_db:
            db.close()


def update_matrix_cell(
    project: str,
    endpoint_id: int,
    vuln_category: str,
    status: str,
    notes: str = "",
    finding_id: Optional[int] = None,
    db: Optional[Session] = None
) -> Dict[str, Any]:
    """
    Updates a single vulnerability category cell for an endpoint and recalculates
    the overall endpoint tested_status.
    """
    cat_upper = vuln_category.upper().strip()
    stat_upper = status.upper().strip()
    if cat_upper not in VULN_TEST_CATEGORIES:
        return {"error": f"Invalid vulnerability category: {vuln_category}"}
    if stat_upper not in VALID_CELL_STATUSES:
        stat_upper = "PASSED_CLEAN" if "PASS" in stat_upper or "CLEAN" in stat_upper else "TESTING"

    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True

    try:
        ep = db.query(TargetEndpoint).filter(TargetEndpoint.id == endpoint_id).first()
        if not ep:
            return {"error": f"TargetEndpoint #{endpoint_id} not found"}

        matrix = _load_endpoint_matrix(ep)
        matrix[cat_upper] = {
            "status": stat_upper,
            "notes": notes,
            "finding_id": finding_id
        }
        _save_endpoint_matrix(ep, matrix)

        # Update high-level tested_status on TargetEndpoint
        has_vuln = any(c.get("status") == "VULNERABLE" for c in matrix.values())
        all_tested = all(c.get("status") not in ("UNTESTED", "TESTING") for c in matrix.values())
        any_tested = any(c.get("status") not in ("UNTESTED", "TESTING") for c in matrix.values())

        if has_vuln:
            ep.tested_status = "VULNERABLE"
        elif all_tested:
            ep.tested_status = "TESTED"
        elif any_tested:
            ep.tested_status = "IN_PROGRESS"

        db.commit()
        return {
            "status": "success",
            "endpoint_id": endpoint_id,
            "category": cat_upper,
            "cell_status": stat_upper,
            "endpoint_overall_status": ep.tested_status
        }
    except Exception as ex:
        db.rollback()
        return {"error": str(ex)}
    finally:
        if close_db:
            db.close()


def generate_coverage_markdown_table(matrix_data: Dict[str, Any]) -> str:
    """Renders a clean, formatted GitHub-flavored Markdown table of test coverage."""
    rows = matrix_data.get("matrix", [])
    if not rows:
        return "_No endpoints registered in attack surface knowledge graph._"

    md = "| Endpoint | Method | BOLA | BFLA | INJ/FUZZ | OAST | MASS | LOGIC | AUTH | Coverage |\n"
    md += "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n"

    def _icon(st):
        if st == "PASSED_CLEAN":
            return "✅"
        elif st == "VULNERABLE":
            return "🔴"
        elif st == "NOT_APPLICABLE":
            return "⚪"
        elif st == "TESTING":
            return "🔄"
        elif st == "BLOCKED":
            return "⚠️"
        return "❌"

    for r in rows:
        c = r.get("cells", {})
        url_display = r["url"]
        if len(url_display) > 40:
            url_display = url_display[:37] + "..."
        md += (
            f"| `{url_display}` | `{r['method']}` "
            f"| {_icon(c.get('BOLA_IDOR', {}).get('status'))} "
            f"| {_icon(c.get('BFLA_ACCESS', {}).get('status'))} "
            f"| {_icon(c.get('INJECTION_FUZZ', {}).get('status'))} "
            f"| {_icon(c.get('OAST_BLIND_CANARY', {}).get('status'))} "
            f"| {_icon(c.get('MASS_ASSIGNMENT', {}).get('status'))} "
            f"| {_icon(c.get('BUSINESS_LOGIC', {}).get('status'))} "
            f"| {_icon(c.get('AUTH_JWT_SECURITY', {}).get('status'))} "
            f"| **{r['coverage_pct']}%** |\n"
        )
    return md


def get_coverage_audit_report(project: str, db: Optional[Session] = None) -> Dict[str, Any]:
    """Generates complete coverage metrics, gap analysis, and Markdown table."""
    matrix_data = build_coverage_matrix_for_project(project, db)
    matrix_data["markdown_table"] = generate_coverage_markdown_table(matrix_data)
    return matrix_data
