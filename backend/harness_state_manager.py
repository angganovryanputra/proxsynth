"""
PROXSYNTH AI HARNESS: STATEFUL PENTEST LEDGER & CONTEXT COMPACTOR
Maintains attack frontier, tested parameters, asset coverage, and verified findings in SQLite.
Enables AI pentesting agents to retain zero-prompt context bloat across long-running campaigns.
"""

import json
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.database import TargetAsset, TargetEndpoint, Finding, HttpLog


def get_agent_ledger_summary(project: str, db: Session) -> Dict[str, Any]:
    """
    Produces a high-density, ~150-token state ledger of the pentest attack surface.
    Allows LLM agents to make optimal testing decisions without maintaining
    verbose conversational histories.
    """
    clean_proj = (project or "default").strip()
    
    # 1. Assets
    asset_query = db.query(TargetAsset)
    if clean_proj != "all":
        asset_query = asset_query.filter(TargetAsset.project == clean_proj)
    assets = asset_query.all()
    asset_ids = [a.id for a in assets]
    total_assets = len(assets)

    # 2. Endpoints
    total_endpoints = 0
    tested_count = 0
    untested_count = 0
    vulnerable_count = 0
    next_endpoints: List[Dict[str, Any]] = []

    if asset_ids:
        endpoints = db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).all()
        total_endpoints = len(endpoints)
        
        for ep in endpoints:
            st = (ep.tested_status or "UNTESTED").upper()
            if st in ("TESTED", "SAFE"):
                tested_count += 1
            elif st in ("VULNERABLE", "EXPLOITED"):
                vulnerable_count += 1
                tested_count += 1
            else:
                untested_count += 1
                if len(next_endpoints) < 5:
                    next_endpoints.append({
                        "id": ep.id,
                        "method": ep.method or "GET",
                        "path": ep.path,
                        "url": ep.url,
                        "tested_status": ep.tested_status
                    })

    # 3. Findings
    f_query = db.query(Finding).join(HttpLog, HttpLog.id == Finding.log_id)
    if clean_proj != "all":
        f_query = f_query.filter(HttpLog.project == clean_proj)
    findings = f_query.all()
    total_findings = len(findings)
    crit_high = sum(1 for f in findings if (f.severity or "").upper() in ("CRITICAL", "HIGH"))

    # 4. Dense Agent Markdown Block (~100-150 tokens)
    top_asset_names = ", ".join([f"`{a.host}`" for a in assets[:3]]) if assets else "None"
    if len(assets) > 3:
        top_asset_names += f" (+{len(assets) - 3} more)"

    coverage_pct = round((tested_count / total_endpoints * 100), 1) if total_endpoints > 0 else 0.0
    
    prompt_lines = [
        f"### 🛡️ HARNESS PENTEST LEDGER [Project: `{clean_proj}`]",
        f"- **Assets**: {total_assets} ({top_asset_names})",
        f"- **Endpoints Coverage**: {coverage_pct}% ({tested_count}/{total_endpoints} tested, {untested_count} remaining)",
        f"- **Discovered Findings**: {total_findings} total ({crit_high} Critical/High)"
    ]

    if next_endpoints:
        next_ep = next_endpoints[0]
        prompt_lines.append(f"- **Next Priority Target**: `{next_ep['method']} {next_ep['path']}` (Endpoint #{next_ep['id']})")
    else:
        prompt_lines.append("- **Status**: Surface fully mapped and audited. Ready for verification / export.")

    compact_prompt = "\n".join(prompt_lines)

    return {
        "status": "success",
        "project": clean_proj,
        "total_assets": total_assets,
        "total_endpoints": total_endpoints,
        "tested_count": tested_count,
        "untested_count": untested_count,
        "vulnerable_count": vulnerable_count,
        "total_findings": total_findings,
        "critical_high_findings": crit_high,
        "coverage_percent": coverage_pct,
        "next_priority_endpoints": next_endpoints,
        "compact_agent_prompt": compact_prompt
    }


def record_endpoint_test_result(
    endpoint_id: int,
    status: str = "TESTED",
    parameter: Optional[str] = None,
    db: Optional[Session] = None,
    notes: str = ""
) -> bool:
    """
    Updates the testing state of a specific target endpoint so the AI harness
    avoids duplicate testing or redundant token consumption.
    """
    if not endpoint_id:
        return False
        
    endpoint = db.query(TargetEndpoint).filter(TargetEndpoint.id == endpoint_id).first()
    if not endpoint:
        return False

    endpoint.tested_status = status.upper()
    
    if parameter:
        try:
            params = json.loads(endpoint.parameters) if endpoint.parameters else []
        except Exception:
            params = []
        if parameter not in params:
            params.append(parameter)
        endpoint.parameters = json.dumps(params)

    return True
