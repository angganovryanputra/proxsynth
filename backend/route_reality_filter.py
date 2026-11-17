"""
PROXSYNTH AI HARNESS: PRE-FLIGHT ROUTE REALITY FILTER (ANTI-HALLUCINATION)
Validates whether a target URL was genuinely discovered by recon/spider/OpenAPI/proxy logs.
Blocks LLM hallucinated, faked, or non-existent endpoints before any network round-trip,
preventing wasted agent turns and context token depletion.
"""

import re
import urllib.parse
from typing import Tuple, Optional
from sqlalchemy.orm import Session

from backend.database import TargetAsset, TargetEndpoint, HttpLog


def _normalize_path(path: str) -> str:
    """Normalizes path by stripping trailing slashes and collapsing query noise."""
    p = (path or "").strip()
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/") if len(p) > 1 else p


def _paths_match(observed_path: str, candidate_path: str) -> bool:
    """
    Checks if a candidate path matches an observed route, supporting parameterized tokens
    such as {id}, :id, or variable numeric/UUID path segments.
    """
    norm_obs = _normalize_path(observed_path)
    norm_cand = _normalize_path(candidate_path)

    if norm_obs.lower() == norm_cand.lower():
        return True

    # Parameterized matching: convert {param} or :param to regex wildcard
    pattern = re.sub(r'\{[a-zA-Z0-9_-]+\}', r'[^/]+', norm_obs)
    pattern = re.sub(r':([a-zA-Z0-9_-]+)', r'[^/]+', pattern)
    
    # Also handle numeric/uuid resource paths e.g. /users/102 vs /users/101
    pattern = re.sub(r'/(?:[0-9]+|[a-f0-9-]{8,36})(?:/|$)', r'/[^/]+/', pattern)
    if not pattern.endswith("$"):
        pattern = f"^{pattern}$"

    try:
        if re.match(pattern, norm_cand, re.IGNORECASE):
            return True
    except Exception:
        pass

    return False


def is_endpoint_observed_in_graph(
    url: str,
    project: str = "default",
    db: Optional[Session] = None
) -> Tuple[bool, Optional[str]]:
    """
    Deterministically verifies if a target URL has been observed in the project attack graph.
    Returns (True, None) if route exists or if project has zero recorded endpoints.
    Returns (False, reason) if target endpoint is an unobserved hallucination.
    """
    if not url:
        return False, "Target URL cannot be empty."

    try:
        parsed = urllib.parse.urlparse(url)
        cand_host = (parsed.netloc or "").split(":")[0].strip().lower()
        cand_path = parsed.path or "/"
    except Exception as ex:
        return False, f"Malformed URL syntax: {str(ex)}"

    if not db:
        return True, None

    clean_proj = (project or "default").strip()

    # 1. Check if project has any endpoints at all
    # If the attack surface is completely empty, allow requests so initial recon/send can populate it.
    asset_query = db.query(TargetAsset)
    if clean_proj != "all":
        asset_query = asset_query.filter(TargetAsset.project == clean_proj)
    assets = asset_query.all()
    if not assets:
        return True, None

    asset_ids = [a.id for a in assets]
    known_hosts = set()
    for a in assets:
        if a.host:
            known_hosts.add(a.host.strip().lower())
        if a.ip:
            known_hosts.add(a.ip.strip().lower())

    # Host check: If target host is completely foreign to registered assets in this project
    if cand_host and known_hosts and cand_host not in known_hosts:
        return False, f"Host '{cand_host}' not observed in attack graph assets for project '{clean_proj}'."

    # 2. Check TargetEndpoint table
    ep_query = db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids))
    endpoints = ep_query.all()
    if not endpoints:
        # Check HttpLog table as fallback
        log_count = db.query(HttpLog).filter(HttpLog.project == clean_proj).count()
        if log_count == 0:
            return True, None

    for ep in endpoints:
        if _paths_match(ep.path, cand_path):
            return True, None
        if ep.url and _paths_match(urllib.parse.urlparse(ep.url).path, cand_path):
            return True, None

    # 3. Check HttpLog table for dynamic observed traffic
    recent_logs = db.query(HttpLog.path).filter(HttpLog.project == clean_proj).limit(200).all()
    for (l_path,) in recent_logs:
        if l_path and _paths_match(l_path, cand_path):
            return True, None

    return False, f"Target route '{cand_path}' not observed in attack graph for project '{clean_proj}'. Run proxsynth_recon first."
