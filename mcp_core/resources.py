"""
Proxsynth MCP - Native MCP Resources
Exposes live runtime telemetry, findings, attack surface, and payload vault as read-only MCP resources.
"""

import json
from typing import Optional, Dict, Any, List
from backend.database import SessionLocal, HttpLog, Finding, desc
from backend.target_manager import get_attack_surface_graph
from backend.payload_database import get_payload_vault_stats
from mcp_core.gateway import _resolve_project


def register_resources(mcp):
    """Registers native MCP resources onto the FastMCP server instance."""

    @mcp.resource("resource://traffic/latest", description="Latest 20 captured HTTP proxy traffic logs")
    def get_latest_traffic_resource() -> str:
        db = SessionLocal()
        try:
            logs = db.query(HttpLog).order_by(desc(HttpLog.id)).limit(20).all()
            items = []
            for l in logs:
                items.append({
                    "id": l.id,
                    "method": l.method,
                    "url": l.url,
                    "status_code": l.status_code,
                    "duration_ms": l.duration_ms,
                    "flag_status": l.flag_status,
                    "project": l.project,
                    "timestamp": l.timestamp.isoformat() if l.timestamp else None
                })
            return json.dumps({"count": len(items), "logs": items}, indent=2)
        finally:
            db.close()

    @mcp.resource("resource://findings/confirmed", description="Confirmed and oracle-verified security vulnerability findings")
    def get_confirmed_findings_resource() -> str:
        db = SessionLocal()
        try:
            findings = (
                db.query(Finding)
                .filter(Finding.verification_status.in_(["VERIFIED_BY_ORACLE", "CONFIRMED"]))
                .order_by(desc(Finding.id))
                .limit(100)
                .all()
            )
            items = []
            for f in findings:
                items.append({
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "category": f.category,
                    "verification_status": f.verification_status,
                    "oracle_name": f.oracle_name,
                    "remediation": f.remediation,
                    "linked_log_id": f.log_id
                })
            return json.dumps({"total_findings": len(items), "findings": items}, indent=2)
        finally:
            db.close()

    @mcp.resource("resource://attack_surface/graph", description="Attack surface mapping graph with hosts, services, and endpoints")
    def get_attack_surface_graph_resource() -> str:
        proj = _resolve_project(None, allow_all=True) or "all"
        graph = get_attack_surface_graph(project=proj)
        return json.dumps(graph, indent=2)

    @mcp.resource("resource://payloads/vault", description="Curated security payload vault statistics and categories (Swissky 266+ vectors)")
    def get_payload_vault_resource() -> str:
        stats = get_payload_vault_stats()
        return json.dumps(stats, indent=2)
