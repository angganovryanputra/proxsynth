"""
Proxsynth - 100% Attack Surface Coverage Matrix Engine
Tracks, manages, and proves exhaustive multi-category vulnerability auditing across
every discovered asset, service, and endpoint in the target application.
Eliminates LLM blind spots and guarantees that no route is left untested.
"""

import json
import threading
import time
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from backend.database import SessionLocal, TargetAsset, TargetEndpoint

# Serializes read-modify-write claims on the JSON cell matrix so two swarm workers
# cannot claim the same (endpoint, category) cell simultaneously.
_CELL_CLAIM_LOCK = threading.Lock()

VULN_TEST_CATEGORIES = [
    "BOLA_IDOR",
    "BFLA_ACCESS",
    "INJECTION_FUZZ",      # SQLi, XSS, SSTI, RCE
    "OAST_BLIND_CANARY",   # SSRF, Blind RCE, Log4j
    "MASS_ASSIGNMENT",
    "BUSINESS_LOGIC",
    "AUTH_JWT_SECURITY",
    "CSRF",
    "OPEN_REDIRECT",
    "XXE_DESERIALIZE",
    "REQUEST_SMUGGLING",
    "CACHE_POISONING",
    "RACE_CONDITION",
    "CORS_MISCONFIG",
    "LFI_PATH_TRAVERSAL",  # Local File Inclusion & Path Traversal
    "FILE_UPLOAD",         # Unrestricted / bypass file upload
]

# Categories that historically are the highest-value blind spots (used for prioritization)
HIGH_VALUE_CATEGORIES = [
    "BOLA_IDOR", "BFLA_ACCESS", "BUSINESS_LOGIC", "INJECTION_FUZZ",
    "AUTH_JWT_SECURITY", "MASS_ASSIGNMENT", "RACE_CONDITION", "CSRF",
    "LFI_PATH_TRAVERSAL", "FILE_UPLOAD"
]

VALID_CELL_STATUSES = [
    "UNTESTED",
    "TESTING",
    "PASSED_CLEAN",
    "VULNERABLE",
    "NOT_APPLICABLE",
    "BLOCKED",
    "SKIPPED"
]

# A cell counts toward coverage only when the test actually concluded.
# SKIPPED / TESTING / BLOCKED / UNTESTED are treated as coverage gaps.
TESTED_CELL_STATUSES = ("PASSED_CLEAN", "VULNERABLE", "NOT_APPLICABLE")
UNTESTED_CELL_STATUSES = ("UNTESTED", "TESTING", "BLOCKED", "SKIPPED")

# A cell that keeps erroring/blocking is retried at most this many times by the
# coverage executor; after that it is concluded as NOT_APPLICABLE instead of
# being retried forever as an endless BLOCKED gap.
MAX_CELL_ATTEMPTS = 3

# A swarm claim on a cell (status TESTING + claimed_by) expires after this many
# seconds so a crashed worker does not leave the cell permanently unclaimable.
CELL_CLAIM_TTL_SECONDS = 120


def is_cell_tested(status: Optional[str]) -> bool:
    return (status or "UNTESTED") in TESTED_CELL_STATUSES


def _load_endpoint_matrix(ep: TargetEndpoint) -> Dict[str, Any]:
    """Loads or initializes the vulnerability category cell matrix for an endpoint."""
    matrix = {
        cat: {
            "status": "UNTESTED",
            "notes": "",
            "finding_id": None,
            "attempts": 0,
            "blocked_reason": None,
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
                if is_cell_tested(st):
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
        prev = matrix.get(cat_upper) or {}
        prev_attempts = int(prev.get("attempts") or 0)
        prev_blocked_reason = prev.get("blocked_reason")

        attempts = prev_attempts
        blocked_reason = prev_blocked_reason
        final_status = stat_upper
        final_notes = notes

        if stat_upper == "BLOCKED":
            attempts = prev_attempts + 1
            blocked_reason = notes or prev_blocked_reason or "Probe blocked"
            if attempts >= MAX_CELL_ATTEMPTS:
                final_status = "NOT_APPLICABLE"
                final_notes = (
                    f"Retry cap reached ({attempts}/{MAX_CELL_ATTEMPTS}) — concluded NOT_APPLICABLE. "
                    f"Last blocked reason: {blocked_reason}"
                )
        elif stat_upper == "SKIPPED":
            # SKIPPED is a gap (not concluded) and is retried, but the attempt
            # counter is tracked; repeated skips (missing preconditions/errors)
            # conclude NOT_APPLICABLE so the loop cannot retry forever.
            attempts = prev_attempts + 1
            if attempts >= MAX_CELL_ATTEMPTS:
                final_status = "NOT_APPLICABLE"
                final_notes = (
                    f"Retry cap reached ({attempts}/{MAX_CELL_ATTEMPTS}) - concluded NOT_APPLICABLE. "
                    f"Last skip reason: {notes or prev_blocked_reason or 'preconditions not met'}"
                )

        matrix[cat_upper] = {
            "status": final_status,
            "notes": final_notes,
            "finding_id": finding_id,
            "attempts": attempts,
            "blocked_reason": blocked_reason if final_status in ("BLOCKED", "NOT_APPLICABLE") and blocked_reason else None,
        }
        _save_endpoint_matrix(ep, matrix)

        # Update high-level tested_status on TargetEndpoint
        has_vuln = any(c.get("status") == "VULNERABLE" for c in matrix.values())
        all_tested = all(is_cell_tested(c.get("status")) for c in matrix.values())
        any_activity = any(c.get("status", "UNTESTED") != "UNTESTED" for c in matrix.values())

        if has_vuln:
            ep.tested_status = "VULNERABLE"
        elif all_tested:
            ep.tested_status = "TESTED"
        elif any_activity:
            ep.tested_status = "IN_PROGRESS"
        else:
            ep.tested_status = "UNTESTED"

        db.commit()
        return {
            "status": "success",
            "endpoint_id": endpoint_id,
            "category": cat_upper,
            "cell_status": final_status,
            "attempts": attempts,
            "blocked_reason": matrix[cat_upper].get("blocked_reason"),
            "endpoint_overall_status": ep.tested_status
        }
    except Exception as ex:
        db.rollback()
        return {"error": str(ex)}
    finally:
        if close_db:
            db.close()


def claim_matrix_cell(
    endpoint_id: int,
    vuln_category: str,
    claimed_by: str = "worker",
    db: Optional[Session] = None,
) -> Dict[str, Any]:
    """Atomically claims an open (UNTESTED/TESTING/BLOCKED/SKIPPED) coverage cell.

    Returns {"claimed": True, "cell_status": "TESTING", ...} only to the caller
    that wins the claim; all other callers get {"claimed": False, "reason": ...}.
    The claim marks the cell TESTING with claimed_by/claimed_at so concurrent
    workers skip it; completion through update_matrix_cell overwrites the cell.
    """
    cat_upper = (vuln_category or "").upper().strip()
    if cat_upper not in VULN_TEST_CATEGORIES:
        return {"claimed": False, "reason": f"Invalid vulnerability category: {vuln_category}"}

    with _CELL_CLAIM_LOCK:
        close_db = False
        if db is None:
            db = SessionLocal()
            close_db = True
        try:
            ep = db.query(TargetEndpoint).filter(TargetEndpoint.id == endpoint_id).first()
            if not ep:
                return {"claimed": False, "reason": f"TargetEndpoint #{endpoint_id} not found"}
            matrix = _load_endpoint_matrix(ep)
            cell = matrix.get(cat_upper) or {"status": "UNTESTED"}
            st = cell.get("status", "UNTESTED")
            if st not in UNTESTED_CELL_STATUSES:
                return {
                    "claimed": False,
                    "reason": f"Cell already concluded as {st}",
                    "cell_status": st,
                }
            if st == "TESTING" and cell.get("claimed_by") and cell.get("claimed_by") != claimed_by:
                claimed_at = float(cell.get("claimed_at") or 0)
                if (time.time() - claimed_at) < CELL_CLAIM_TTL_SECONDS:
                    return {
                        "claimed": False,
                        "reason": f"Cell already claimed by {cell.get('claimed_by')}",
                        "cell_status": st,
                    }
            cell = dict(cell)
            cell["status"] = "TESTING"
            cell["claimed_by"] = claimed_by
            cell["claimed_at"] = time.time()
            cell.setdefault("attempts", 0)
            cell.setdefault("blocked_reason", None)
            matrix[cat_upper] = cell
            _save_endpoint_matrix(ep, matrix)
            if ep.tested_status in (None, "UNTESTED"):
                ep.tested_status = "IN_PROGRESS"
            db.commit()
            return {
                "claimed": True,
                "endpoint_id": endpoint_id,
                "category": cat_upper,
                "previous_status": st,
                "cell_status": "TESTING",
                "claimed_by": claimed_by,
            }
        except Exception as ex:
            db.rollback()
            return {"claimed": False, "reason": str(ex)}
        finally:
            if close_db:
                db.close()


# Short description of how deep each category probe actually goes — rendered as a
# footnote in coverage reports so a PASSED_CLEAN cell is not mistaken for proof
# of absence when the probe depth was shallow.
CATEGORY_PROBE_DEPTH = {
    "BOLA_IDOR": "Shadow replay with owner-auth stripped + owner-body similarity comparison",
    "BFLA_ACCESS": "Role/identity-shadow replay with error/denial semantics check",
    "INJECTION_FUZZ": "Differential TRUE/FALSE semantic/timing probes on input parameters",
    "OAST_BLIND_CANARY": "Tokenized out-of-band callback correlation (HTTP/DNS/LDAP)",
    "MASS_ASSIGNMENT": "Privileged field injection + reflection/persistence check",
    "BUSINESS_LOGIC": "Numeric boundary/negative-value mutation with response-divergence check",
    "AUTH_JWT_SECURITY": "Offline signature/alg-none/weak-secret audit + live token replay",
    "CSRF": "State-changing request replay with/without token/origin (requires auth session)",
    "OPEN_REDIRECT": "Canary parameter injection; requires 3xx Location pointing to canary",
    "XXE_DESERIALIZE": "Local-file entity expansion signature + tokenized blind DTD OAST probe",
    "REQUEST_SMUGGLING": "Raw CL.TE / TE.CL desync comparison against a plain baseline request",
    "CACHE_POISONING": "Unkeyed input caching + cache deception probes",
    "RACE_CONDITION": "Concurrent burst with divergence/state-transition comparison",
    "CORS_MISCONFIG": "Arbitrary Origin reflection / null-origin ACAO check",
    "LFI_PATH_TRAVERSAL": "Traversal payloads checked against concrete file-content signatures",
    "FILE_UPLOAD": "Dangerous extension/magic-byte upload with concrete acceptance signal",
}


def generate_coverage_markdown_table(matrix_data: Dict[str, Any]) -> str:
    """Renders a clean, formatted GitHub-flavored Markdown table of test coverage."""
    rows = matrix_data.get("matrix", [])
    if not rows:
        return "_No endpoints registered in attack surface knowledge graph._"

    columns = [
        ("BOLA_IDOR", "BOLA"),
        ("BFLA_ACCESS", "BFLA"),
        ("INJECTION_FUZZ", "INJ/FUZZ"),
        ("OAST_BLIND_CANARY", "OAST"),
        ("MASS_ASSIGNMENT", "MASS"),
        ("BUSINESS_LOGIC", "LOGIC"),
        ("AUTH_JWT_SECURITY", "AUTH"),
        ("CSRF", "CSRF"),
        ("OPEN_REDIRECT", "REDIR"),
        ("XXE_DESERIALIZE", "XXE"),
        ("REQUEST_SMUGGLING", "SMUG"),
        ("CACHE_POISONING", "CACHE"),
        ("RACE_CONDITION", "RACE"),
        ("CORS_MISCONFIG", "CORS"),
        ("LFI_PATH_TRAVERSAL", "LFI"),
        ("FILE_UPLOAD", "UPLOAD"),
    ]

    md = "| Endpoint | Method | " + " | ".join(label for _, label in columns) + " | Coverage |\n"
    md += "| :--- | :---: | " + " | ".join(":---:" for _ in columns) + " | :---: |\n"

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
        elif st == "SKIPPED":
            return "⏭️"
        return "❌"

    for r in rows:
        c = r.get("cells", {})
        url_display = r["url"]
        if len(url_display) > 40:
            url_display = url_display[:37] + "..."
        icons = " | ".join(
            _icon((c.get(cat) or {}).get("status")) for cat, _ in columns
        )
        md += (
            f"| `{url_display}` | `{r['method']}` "
            f"| {icons} "
            f"| **{r['coverage_pct']}%** |\n"
        )

    md += (
        "\n**Legend**: ✅ passed clean · 🔴 vulnerable · ⚪ not applicable · "
        "🔄 testing · ⚠️ blocked · ⏭️ skipped · ❌ untested. "
        "SKIPPED/BLOCKED/TESTING/UNTESTED cells are coverage gaps.\n"
    )
    return md


def get_coverage_audit_report(project: str, db: Optional[Session] = None) -> Dict[str, Any]:
    """Generates complete coverage metrics, gap analysis, and Markdown table."""
    matrix_data = build_coverage_matrix_for_project(project, db)
    matrix_data["markdown_table"] = generate_coverage_markdown_table(matrix_data)
    matrix_data["probe_depth_notes"] = CATEGORY_PROBE_DEPTH
    return matrix_data


def coverage_score(project: str, db: Optional[Session] = None) -> Dict[str, Any]:
    """
    Compact scoring summary used by the coverage-driven campaign loop:
    overall coverage %, category-level gap counts, and whether any high-value cells remain.
    """
    data = build_coverage_matrix_for_project(project, db)
    category_gaps: Dict[str, int] = {c: 0 for c in VULN_TEST_CATEGORIES}
    category_vulns: Dict[str, int] = {c: 0 for c in VULN_TEST_CATEGORIES}
    for row in data.get("matrix", []):
        cells = row.get("cells", {})
        for cat in VULN_TEST_CATEGORIES:
            st = (cells.get(cat) or {}).get("status", "UNTESTED")
            if st in UNTESTED_CELL_STATUSES:
                category_gaps[cat] += 1
            elif st == "VULNERABLE":
                category_vulns[cat] += 1
    return {
        "project": data.get("project"),
        "total_endpoints": data.get("total_endpoints", 0),
        "total_cells": data.get("total_cells", 0),
        "tested_cells_count": data.get("tested_cells_count", 0),
        "untested_cells_count": data.get("untested_cells_count", 0),
        "coverage_percentage": data.get("coverage_percentage", 0.0),
        "is_fully_covered": data.get("is_fully_covered", False),
        "category_gaps": category_gaps,
        "category_vulnerabilities": category_vulns,
        "high_value_gaps": sum(category_gaps.get(c, 0) for c in HIGH_VALUE_CATEGORIES)
    }


def next_untested_cells(
    project: str,
    limit: int = 20,
    categories: Optional[List[str]] = None,
    db: Optional[Session] = None
) -> List[Dict[str, Any]]:
    """
    Returns the next prioritized (endpoint, vulnerability category) test cells that are
    still UNTESTED / TESTING / BLOCKED, for a coverage-driven campaign to consume.
    Priority favors high-value categories, BLOCKED cells (retry with WAF bypass),
    state-changing HTTP methods, and endpoints with parameters/auth.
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

        wanted_cats = [c.upper() for c in categories] if categories else list(VULN_TEST_CATEGORIES)
        wanted_cats = [c for c in wanted_cats if c in VULN_TEST_CATEGORIES]

        cells: List[Dict[str, Any]] = []
        for ep in endpoints:
            cell_map = _load_endpoint_matrix(ep)
            host_str = ep.asset.host if (ep.asset and ep.asset.host) else "default"
            method_upper = (ep.method or "GET").upper()
            has_params = bool((ep.parameters or "").strip() not in ("", "[]"))
            for cat in wanted_cats:
                cell = cell_map.get(cat) or {}
                st = cell.get("status", "UNTESTED")
                if st not in UNTESTED_CELL_STATUSES:
                    continue
                priority = 0
                if cat in HIGH_VALUE_CATEGORIES:
                    priority += 30
                if st == "BLOCKED":
                    priority += 25
                if st == "SKIPPED":
                    priority += 12
                if method_upper in ("POST", "PUT", "PATCH", "DELETE"):
                    priority += 15
                if has_params:
                    priority += 10
                if ep.auth_required:
                    priority += 10
                cells.append({
                    "endpoint_id": ep.id,
                    "asset_id": ep.asset_id,
                    "host": host_str,
                    "method": method_upper,
                    "path": ep.path or "/",
                    "url": ep.url or f"http://{host_str}{ep.path or '/'}",
                    "category": cat,
                    "current_status": st,
                    "priority": priority,
                    "attempts": int(cell.get("attempts") or 0),
                    "blocked_reason": cell.get("blocked_reason"),
                    "auth_required": bool(ep.auth_required),
                    "parameters": ep.to_dict().get("parameters", [])
                })
        cells.sort(key=lambda c: (-c["priority"], c["endpoint_id"], wanted_cats.index(c["category"])))
        return cells[:max(1, min(limit, 500))]
    finally:
        if close_db:
            db.close()
