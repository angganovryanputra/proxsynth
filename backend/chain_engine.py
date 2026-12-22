"""
Proxsynth - Forward-Chaining Capability Rule Engine for Exploit Chain Synthesis
Extracts normalized capabilities from verified findings and applies ordered
ChainRule records (requires -> produces) to derive multi-hop exploit chains.
"""

import json
import logging
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import joinedload

from backend.database import SessionLocal, ChainRule, Finding, HttpLog, TargetAsset, TargetEndpoint

logger = logging.getLogger("proxsynth.chain_engine")

# Capability extraction patterns: capability -> regex patterns matched against
# category/title/description/evidence of a finding.
CAPABILITY_PATTERNS: Dict[str, List[str]] = {
    "SSRF": [r"\bssrf\b", r"server[- ]side request forgery", r"url fetch", r"external call"],
    "CLOUD_METADATA": [r"169\.254\.169\.254", r"cloud metadata", r"imds", r"iam credentials", r"metadata service"],
    "BOLA_IDOR": [r"\bbola\b", r"\bidor\b", r"broken object", r"insecure direct object", r"object reference"],
    "BFLA": [r"\bbfla\b", r"broken function", r"verb tamper", r"privilege escalation", r"admin endpoint"],
    "AUTH_BYPASS": [r"auth(entication)? bypass", r"missing auth", r"unauth(orized)? access", r"jwt bypass", r"broken auth"],
    "XSS": [r"\bxss\b", r"cross[- ]site scripting", r"reflected script", r"stored script"],
    "SESSION_HIJACK": [r"session hijack", r"session fixation", r"session token", r"cookie theft"],
    "MASS_ASSIGNMENT": [r"mass assignment", r"over[- ]?posting", r"object property tamper"],
    "SQLI": [r"\bsqli\b", r"sql injection", r"sql error", r"union select"],
    "FILE_WRITE": [r"file upload", r"arbitrary file write", r"unrestricted upload", r"webshell"],
    "FILE_READ": [r"path traversal", r"directory traversal", r"\blfi\b", r"local file inclusion", r"arbitrary file read"],
    "RCE": [r"\brce\b", r"remote code execution", r"command injection", r"os command", r"template injection"],
    "OPEN_REDIRECT": [r"open redirect", r"url redirect", r"redirect parameter"],
    "CSRF": [r"\bcsrf\b", r"cross[- ]site request forgery", r"missing csrf"],
    "RACE_CONDITION": [r"race condition", r"toctou", r"concurrent request"],
    "TOKEN_EXPOSURE": [r"jwt", r"bearer token", r"api[_-]?key", r"secret leak", r"token exposed", r"hardcoded credential"],
    "DESERIALIZATION": [r"deserializ", r"pickle", r"yaml load", r"object injection"],
    "LOGIC_FLAW": [r"business logic", r"negative amount", r"price tamper", r"workflow bypass", r"state machine bypass", r"logic flaw"],
    "INFO_DISCLOSURE": [r"info(rmation)? disclosure", r"stack trace", r"debug endpoint", r"verbose error"],
    "ADMIN_ACCESS": [r"admin access", r"administrator", r"superuser", r"admin panel", r"management console"],
}

# Capability names that denote a terminal high-impact state
CROWN_CAPABILITIES = {
    "CLOUD_METADATA", "RCE", "ADMIN_ACCESS", "FILE_WRITE", "FILE_READ", "SQLI"
}

# Default forward-chaining rules seeded into ChainRule when none exist.
DEFAULT_CHAIN_RULES: List[Dict[str, Any]] = [
    {
        "name": "SSRF_TO_CLOUD_METADATA",
        "description": "SSRF foothold pivots into cloud instance metadata service to steal IAM credentials.",
        "requires": ["SSRF"],
        "produces": ["CLOUD_METADATA"],
        "severity": "CRITICAL",
        "category": "SSRF_CLOUD_PIVOT",
        "crown_jewel_target": "Cloud IAM Credentials & Infrastructure Compromise",
        "priority": 10,
        "hop_template": [
            {"hop_type": "INITIAL_FOOTHOLD", "title": "SSRF Foothold", "status": "CONFIRMED"},
            {"hop_type": "CLOUD_METADATA_PROBE", "title": "Cloud Metadata Service Probe", "status": "VIABLE"},
            {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": "IAM Role Takeover", "status": "VIABLE"},
        ],
    },
    {
        "name": "SSRF_TO_INTERNAL_ADMIN",
        "description": "SSRF reaches an internal-only administrative endpoint.",
        "requires": ["SSRF", "BFLA"],
        "produces": ["ADMIN_ACCESS"],
        "severity": "CRITICAL",
        "category": "SSRF_INTERNAL_PIVOT",
        "crown_jewel_target": "Internal Admin Console Compromise",
        "priority": 20,
        "hop_template": [
            {"hop_type": "INITIAL_FOOTHOLD", "title": "SSRF Foothold", "status": "CONFIRMED"},
            {"hop_type": "INTERNAL_ENUMERATION", "title": "Internal Admin Endpoint Access", "status": "VIABLE"},
            {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": "Administrative Privilege Takeover", "status": "VIABLE"},
        ],
    },
    {
        "name": "BOLA_TO_BFLA_ADMIN",
        "description": "Object-level authorization flaw chains into function-level authorization bypass.",
        "requires": ["BOLA_IDOR", "BFLA"],
        "produces": ["ADMIN_ACCESS"],
        "severity": "CRITICAL",
        "category": "BOLA_BFLA_PRIVILEGE_ESCALATION",
        "crown_jewel_target": "Administrative Access via Broken Object & Function Authorization",
        "priority": 30,
        "hop_template": [
            {"hop_type": "INITIAL_FOOTHOLD", "title": "BOLA Object Reference Access", "status": "CONFIRMED"},
            {"hop_type": "PRIVILEGE_ESCALATION", "title": "BFLA Verb Tampering", "status": "VIABLE"},
            {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": "Admin Capability Access", "status": "VIABLE"},
        ],
    },
    {
        "name": "AUTH_BYPASS_TO_ADMIN",
        "description": "Authentication bypass exposes administrative functions directly.",
        "requires": ["AUTH_BYPASS", "INFO_DISCLOSURE"],
        "produces": ["ADMIN_ACCESS"],
        "severity": "HIGH",
        "category": "AUTH_BYPASS_ADMIN",
        "crown_jewel_target": "Administrative Console via Authentication Bypass",
        "priority": 40,
        "hop_template": [
            {"hop_type": "INITIAL_FOOTHOLD", "title": "Authentication Bypass", "status": "CONFIRMED"},
            {"hop_type": "INFO_ENUMERATION", "title": "Admin Surface Enumeration", "status": "VIABLE"},
            {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": "Admin Access", "status": "VIABLE"},
        ],
    },
    {
        "name": "MASS_ASSIGNMENT_TO_ADMIN",
        "description": "Mass assignment elevates a user object into an administrator role.",
        "requires": ["MASS_ASSIGNMENT"],
        "produces": ["ADMIN_ACCESS"],
        "severity": "CRITICAL",
        "category": "MASS_ASSIGNMENT_PRIVILEGE_ESCALATION",
        "crown_jewel_target": "Administrator Role via Over-Posting",
        "priority": 50,
        "hop_template": [
            {"hop_type": "INITIAL_FOOTHOLD", "title": "Mass Assignment Injection", "status": "CONFIRMED"},
            {"hop_type": "PRIVILEGE_ESCALATION", "title": "Role Property Tampering", "status": "VIABLE"},
            {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": "Administrator Account Takeover", "status": "VIABLE"},
        ],
    },
    {
        "name": "XSS_TO_SESSION_HIJACK",
        "description": "Cross-site scripting steals session cookies and hijacks an authenticated session.",
        "requires": ["XSS"],
        "produces": ["SESSION_HIJACK"],
        "severity": "HIGH",
        "category": "XSS_SESSION_HIJACK",
        "crown_jewel_target": "Authenticated Session Takeover",
        "priority": 60,
        "hop_template": [
            {"hop_type": "INITIAL_FOOTHOLD", "title": "Cross-Site Scripting", "status": "CONFIRMED"},
            {"hop_type": "PAYLOAD_DELIVERY", "title": "Cookie Exfiltration Script", "status": "VIABLE"},
            {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": "Session Hijack", "status": "VIABLE"},
        ],
    },
    {
        "name": "INFO_DISCLOSURE_TO_TOKEN_PIVOT",
        "description": "Information disclosure leaks tokens/credentials enabling privilege pivot.",
        "requires": ["INFO_DISCLOSURE", "TOKEN_EXPOSURE"],
        "produces": ["ADMIN_ACCESS"],
        "severity": "HIGH",
        "category": "TOKEN_PIVOT",
        "crown_jewel_target": "Credential Replay against Admin API",
        "priority": 70,
        "hop_template": [
            {"hop_type": "INITIAL_FOOTHOLD", "title": "Credential Disclosure", "status": "CONFIRMED"},
            {"hop_type": "TOKEN_REPLAY", "title": "Replay Extracted Token", "status": "VIABLE"},
            {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": "Privileged API Access", "status": "VIABLE"},
        ],
    },
    {
        "name": "FILE_READ_TO_RCE",
        "description": "Arbitrary file read reveals secrets or configuration enabling code execution.",
        "requires": ["FILE_READ", "SQLI"],
        "produces": ["RCE"],
        "severity": "CRITICAL",
        "category": "FILE_READ_RCE",
        "crown_jewel_target": "Remote Code Execution",
        "priority": 80,
        "hop_template": [
            {"hop_type": "INITIAL_FOOTHOLD", "title": "Arbitrary File Read", "status": "CONFIRMED"},
            {"hop_type": "CREDENTIAL_HARVEST", "title": "Configuration/Secret Harvest", "status": "VIABLE"},
            {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": "Remote Code Execution", "status": "VIABLE"},
        ],
    },
    {
        "name": "LOGIC_FLAW_TO_BFLA",
        "description": "Business logic flaw bypasses workflow authorization checks.",
        "requires": ["LOGIC_FLAW"],
        "produces": ["BFLA"],
        "severity": "HIGH",
        "category": "LOGIC_WORKFLOW_BYPASS",
        "crown_jewel_target": "Workflow State Machine Bypass",
        "priority": 90,
        "hop_template": [
            {"hop_type": "INITIAL_FOOTHOLD", "title": "Business Logic Flaw", "status": "CONFIRMED"},
            {"hop_type": "WORKFLOW_BYPASS", "title": "Skipped State Transition", "status": "VIABLE"},
            {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": "Unauthorized Workflow Action", "status": "VIABLE"},
        ],
    },
]


def _extract_finding_url(f: Any, is_dict: bool) -> str:
    if is_dict:
        return str(f.get("url") or f.get("target_url") or f.get("log_url") or "")
    try:
        log = getattr(f, "log", None)
        if log is not None and getattr(log, "url", None):
            return str(log.url)
    except Exception:
        pass
    return str(getattr(f, "url", "") or "")


def _extract_finding_parameter(url: str, blob: str) -> str:
    # Prefer an explicit parameter mentioned in finding text
    m = re.search(r"parameter\s*['\"`]?([A-Za-z0-9_\-\[\]]+)", blob, re.IGNORECASE)
    if m:
        return m.group(1)
    # Fall back to the first query parameter of the finding URL
    try:
        q = url.split("?", 1)[1] if "?" in url else ""
        if q:
            first = q.split("&", 1)[0].split("=", 1)[0]
            if first:
                return first
    except Exception:
        pass
    return "url"


def extract_capabilities(findings: List[Any]) -> Dict[str, List[Dict[str, Any]]]:
    """
    Maps findings onto normalized capability names. Returns capability -> list of
    finding summaries supporting that capability, including the source URL and
    parameter so downstream chains are executable/verifiable.
    """
    caps: Dict[str, List[Dict[str, Any]]] = {}
    for f in findings:
        is_dict = isinstance(f, dict)
        category = (f.get("category") if is_dict else f.category) or ""
        title = (f.get("title") if is_dict else f.title) or ""
        desc = (f.get("description") if is_dict else f.description) or ""
        evidence = (f.get("evidence") if is_dict else f.evidence) or ""
        fid = f.get("id") if is_dict else f.id
        sev = (f.get("severity") if is_dict else f.severity) or "HIGH"
        url = _extract_finding_url(f, is_dict)
        blob_orig = f"{category} {title} {desc} {evidence}"
        blob = blob_orig.lower()
        parameter = (
            (f.get("parameter") or f.get("param")) if is_dict else None
        ) or _extract_finding_parameter(url, blob_orig)
        for cap, patterns in CAPABILITY_PATTERNS.items():
            for pat in patterns:
                if re.search(pat, blob, re.IGNORECASE):
                    caps.setdefault(cap, []).append({
                        "finding_id": fid,
                        "title": title,
                        "category": category,
                        "severity": sev,
                        "url": url,
                        "parameter": parameter,
                    })
                    break
    return caps


def load_rules(project: str = "default", db=None) -> List[Dict[str, Any]]:
    """
    Loads enabled ChainRule records applicable to a project (GLOBAL + project rules),
    ordered by priority ascending. Falls back to DEFAULT_CHAIN_RULES if no DB rules exist.
    """
    clean_project = (project or "default").strip().lower()
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        rows = db.query(ChainRule).filter(
            ChainRule.enabled == True,
            (ChainRule.project == "GLOBAL") | (ChainRule.project == clean_project)
        ).order_by(ChainRule.priority.asc()).all()
        if rows:
            return [r.to_dict() for r in rows]
        # Seed defaults on first use
        seeded = seed_default_chain_rules(db)
        if seeded:
            rows = db.query(ChainRule).filter(
                ChainRule.enabled == True,
                (ChainRule.project == "GLOBAL") | (ChainRule.project == clean_project)
            ).order_by(ChainRule.priority.asc()).all()
            if rows:
                return [r.to_dict() for r in rows]
        return [dict(r, name=r["name"], **{"id": None}) for r in DEFAULT_CHAIN_RULES]
    finally:
        if close_db:
            db.close()


def seed_default_chain_rules(db=None) -> int:
    """Inserts missing DEFAULT_CHAIN_RULES rows into the chain_rules table. Returns count added."""
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    added = 0
    try:
        existing = {r.name for r in db.query(ChainRule).all()}
        for rule in DEFAULT_CHAIN_RULES:
            if rule["name"] in existing:
                continue
            db.add(ChainRule(
                name=rule["name"],
                project="GLOBAL",
                enabled=True,
                priority=rule.get("priority", 100),
                description=rule.get("description", ""),
                requires_json=json.dumps(rule.get("requires", [])),
                produces_json=json.dumps(rule.get("produces", [])),
                severity=rule.get("severity", "HIGH"),
                category=rule.get("category", "CHAIN"),
                crown_jewel_target=rule.get("crown_jewel_target", ""),
                hop_template_json=json.dumps(rule.get("hop_template", [])),
            ))
            added += 1
        if added:
            db.commit()
        return added
    except Exception as ex:
        db.rollback()
        logger.warning(f"Failed seeding default chain rules: {ex}")
        return 0
    finally:
        if close_db:
            db.close()


def synthesize_chains_from_rules(
    project: str = "default",
    min_confidence: float = 0.5,
    max_iterations: int = 4,
    findings: Optional[List[Any]] = None
) -> Dict[str, Any]:
    """
    Forward-chains capability rules over the project's findings:
    1. Extract capabilities from findings.
    2. Repeatedly apply rules whose `requires` are all satisfied to derive `produces`.
    3. Every applied rule yields a candidate exploit chain with hops from its hop_template.
    """
    clean_project = (project or "default").strip().lower()
    db = SessionLocal()
    try:
        if findings is None:
            q = db.query(Finding).join(HttpLog)
            if clean_project not in ("all", "*", "any", "global"):
                q = q.filter(HttpLog.project == clean_project)
            findings = q.options(joinedload(Finding.log)).all()

        caps = extract_capabilities(findings)
        derived: Set[str] = set(caps.keys())
        rules = load_rules(clean_project, db=db)

        chains: List[Dict[str, Any]] = []
        applied_rule_names: Set[str] = set()

        for iteration in range(max_iterations):
            progressed = False
            for rule in rules:
                requires = rule.get("requires", []) or []
                produces = rule.get("produces", []) or []
                if not requires or not produces:
                    continue
                if not all(cap in derived for cap in requires):
                    continue
                # Avoid re-emitting the same rule chain repeatedly
                signature = f"{rule['name']}|" + ",".join(sorted(requires))
                if signature in applied_rule_names:
                    continue
                applied_rule_names.add(signature)

                # Confidence based on how strongly required capabilities are evidenced
                support = sum(len(caps.get(cap, [])) for cap in requires)
                matched_frac = sum(1 for cap in requires if cap in caps) / max(1, len(requires))
                confidence = round(min(0.99, 0.55 * matched_frac + 0.05 * min(support, 8)), 2)

                # Only emit if a terminal crown capability is reachable/produced
                terminal = any(p in CROWN_CAPABILITIES for p in produces) or any(p in CROWN_CAPABILITIES for p in derived)
                if not terminal:
                    progressed = progressed or any(p not in derived for p in produces)
                    derived.update(produces)
                    continue

                template = rule.get("hop_template", []) or [
                    {"hop_type": "INITIAL_FOOTHOLD", "title": requires[0], "status": "CONFIRMED"},
                    {"hop_type": "ESCALATION", "title": rule.get("category", "CHAIN"), "status": "VIABLE"},
                    {"hop_type": "CROWN_JEWEL_COMPROMISE", "title": rule.get("crown_jewel_target", "Impact"), "status": "VIABLE"},
                ]
                first_support = caps.get(requires[0], [])
                foothold_url = next((s.get("url") for s in first_support if s.get("url")), "")
                foothold_param = next((s.get("parameter") for s in first_support if s.get("parameter")), "url")
                hops = []
                for idx, hop in enumerate(template):
                    hop_copy = dict(hop)
                    hop_copy["hop_index"] = idx + 1
                    if idx == 0:
                        if first_support:
                            hop_copy["finding_id"] = first_support[0].get("finding_id")
                    else:
                        # Attach the supporting capability's finding/URL when the rule requires multiple caps
                        cap_for_hop = requires[idx] if idx < len(requires) else None
                        cap_support = caps.get(cap_for_hop, []) if cap_for_hop else []
                        if cap_support and cap_support[0].get("finding_id"):
                            hop_copy.setdefault("finding_id", cap_support[0].get("finding_id"))
                        hop_url = next((s.get("url") for s in cap_support if s.get("url")), "")
                        hop_param = next((s.get("parameter") for s in cap_support if s.get("parameter")), "")
                    if not hop_copy.get("target_url"):
                        hop_copy["target_url"] = (
                            hop_url if idx > 0 and hop_url else foothold_url
                        )
                    if not hop_copy.get("parameter"):
                        hop_copy["parameter"] = (
                            hop_param if idx > 0 and hop_param else foothold_param
                        )
                    hops.append(hop_copy)

                chain_id = f"rule_{rule['name'].lower()}_{len(chains) + 1}"
                try:
                    from backend.exploit_chainer import _generate_chain_poc_script
                    poc_script = _generate_chain_poc_script(chain_id, rule.get("category", "CHAIN"), hops)
                except Exception:
                    poc_script = ""
                chains.append({
                    "chain_id": chain_id,
                    "rule_name": rule["name"],
                    "name": rule.get("description") or rule["name"],
                    "category": rule.get("category", "CHAIN"),
                    "severity": rule.get("severity", "HIGH"),
                    "confidence_score": confidence,
                    "project": clean_project,
                    "crown_jewel_target": rule.get("crown_jewel_target", "Crown Jewel Impact"),
                    "total_hops": len(hops),
                    "hops": hops,
                    "required_capabilities": requires,
                    "derived_capabilities": produces,
                    "poc_script": poc_script,
                    "status": "VIABLE",
                    "source": "RULE_ENGINE",
                    "created_at": datetime.now().isoformat(),
                })

                for p in produces:
                    if p not in derived:
                        derived.add(p)
                        progressed = True

            if not progressed:
                break

        filtered = [c for c in chains if c["confidence_score"] >= min_confidence]
        return {
            "status": "success",
            "project": clean_project,
            "capabilities": {k: len(v) for k, v in caps.items()},
            "capability_evidence": {k: v[:3] for k, v in caps.items()},
            "derived_capabilities": sorted(derived),
            "rules_evaluated": len(rules),
            "chains": filtered,
            "synthesized_chains_count": len(filtered),
        }
    finally:
        db.close()
