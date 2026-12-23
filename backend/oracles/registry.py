"""Oracle registry — platform/category keyed deterministic verifiers."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Callable, Dict, Optional

from backend.database import SessionLocal, Finding, EvidenceRecord, HttpLog
from backend.evidence_store import verify_evidence
from backend.oracles.base import OracleResult, normalize_oracle_result

# (platform, category) -> callable(finding, evidence, db) -> OracleResult | dict
# category "*" is the domain default oracle.
_ORACLES: Dict[tuple, Callable[..., Any]] = {}


def register_oracle(platform: str, category: str, fn: Callable[..., Any]) -> None:
    _ORACLES[((platform or "").upper(), (category or "*").upper())] = fn


def get_oracle(platform: str, category: str):
    p = (platform or "").upper()
    c = (category or "").upper()
    return _ORACLES.get((p, c)) or _ORACLES.get((p, "*"))


def registered_oracles() -> Dict[str, Any]:
    return {f"{p}:{c}": getattr(fn, "__name__", str(fn)) for (p, c), fn in _ORACLES.items()}


def _set_finding_verification(db, finding: Finding, result: Dict[str, Any]) -> None:
    verdict = str(result.get("verdict") or "INCONCLUSIVE").upper()
    finding.oracle_name = (result.get("oracle_name") or "DOMAIN_ORACLE")[:128]
    finding.oracle_verdict = verdict[:64]
    finding.oracle_meta = json.dumps(result, default=str)[:8000] if result.get("meta") is not None else json.dumps(
        {k: v for k, v in result.items() if k != "meta"}, default=str
    )[:8000]
    finding.verified_at = datetime.now()
    if verdict in ("VERIFIED", "VERIFIED_BY_ORACLE", "TRUE_POSITIVE", "CONFIRMED"):
        finding.verification_status = "VERIFIED_BY_ORACLE"
    elif verdict in ("REFUTED", "FALSE_POSITIVE"):
        finding.verification_status = "FALSE_POSITIVE"
    else:
        finding.verification_status = "MANUAL_REVIEW_REQUIRED"
    db.commit()


def verify_finding(
    finding_id: Optional[int] = None,
    *,
    finding: Optional[Finding] = None,
    project: Optional[str] = None,
    db=None,
) -> Dict[str, Any]:
    """Runs the registered oracle for a finding and persists the verdict."""
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        if finding is None:
            if not finding_id:
                return {"verdict": "INCONCLUSIVE", "reason": "MISSING_FINDING_ID"}
            finding = db.query(Finding).filter(Finding.id == int(finding_id)).first()
            if not finding:
                return {"verdict": "INCONCLUSIVE", "reason": "FINDING_NOT_FOUND"}
        platform = (getattr(finding, "platform", None) or "WEB").upper()
        category = (getattr(finding, "category", None) or "*").upper()
        evidence_id = getattr(finding, "evidence_id", None) or ""

        # WEB findings backed by a same-project HttpLog are verified deterministically
        # through the registered WEB oracles (unified OracleResult contract).
        if platform == "WEB" and not evidence_id:
            log_id = getattr(finding, "log_id", None)
            if log_id:
                log = db.query(HttpLog).filter(HttpLog.id == int(log_id)).first()
                if not log:
                    res = OracleResult(
                        verdict="INCONCLUSIVE", oracle_name="WEB_HTTP_DEFAULT_ORACLE",
                        evidence_id="", meta={"reason": "LOG_NOT_FOUND", "log_id": log_id},
                    ).to_dict()
                    _set_finding_verification(db, finding, res)
                    return {"finding_id": finding.id, **res}
                # Enforce same-project log binding when a concrete project is known.
                expected_project = ""
                if project and str(project).strip().lower() not in ("all", "*", "any", "global"):
                    expected_project = str(project).strip().lower()
                elif getattr(finding, "project", None):
                    expected_project = str(finding.project).strip().lower()
                log_project = (getattr(log, "project", "") or "default").strip().lower()
                if expected_project and log_project != expected_project:
                    res = OracleResult(
                        verdict="INCONCLUSIVE", oracle_name="WEB_HTTP_DEFAULT_ORACLE",
                        evidence_id="",
                        meta={"reason": "LOG_PROJECT_MISMATCH",
                              "expected_project": expected_project,
                              "log_project": log_project, "log_id": log_id},
                    ).to_dict()
                    _set_finding_verification(db, finding, res)
                    return {"finding_id": finding.id, **res}
                try:
                    from backend.oracles import http_oracle as _http_oracle
                    raw = _http_oracle.verify_http_log_finding(finding, log, db=db)
                    res = normalize_oracle_result(raw, default_name="WEB_HTTP_DEFAULT_ORACLE")
                except Exception as ex:
                    res = OracleResult(
                        verdict="INCONCLUSIVE", oracle_name="WEB_HTTP_DEFAULT_ORACLE",
                        evidence_id="", meta={"reason": f"ORACLE_ERROR: {ex}", "log_id": log_id},
                    ).to_dict()
                res["evidence_id"] = res.get("evidence_id") or evidence_id
                _set_finding_verification(db, finding, res)
                return {"finding_id": finding.id, **res}
            # No evidence and no same-project log: preserve legacy delegation response.
            return {
                "verdict": "DELEGATED_TO_HTTP_GATE",
                "oracle_name": "HTTP_ORACLE",
                "finding_id": finding.id,
                "evidence_id": "",
            }

        ev_check = verify_evidence(evidence_id, db=db) if evidence_id else {"valid": False, "reason": "NO_EVIDENCE"}
        if not evidence_id:
            res = OracleResult(verdict="INCONCLUSIVE", oracle_name=f"{platform}_EVIDENCE_ORACLE",
                               evidence_id="", meta={"reason": "MISSING_EVIDENCE_ID"}).to_dict()
            _set_finding_verification(db, finding, res)
            return {"finding_id": finding.id, **res}
        if not ev_check.get("valid"):
            res = OracleResult(verdict="INCONCLUSIVE", oracle_name=f"{platform}_EVIDENCE_ORACLE",
                               evidence_id=evidence_id, meta={"reason": ev_check.get("reason")}).to_dict()
            _set_finding_verification(db, finding, res)
            return {"finding_id": finding.id, **res}

        ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == evidence_id).first()
        fn = get_oracle(platform, category)
        if fn is not None:
            try:
                raw = fn(finding, ev, db)
            except TypeError:
                try:
                    raw = fn(finding, ev)
                except Exception as ex:
                    raw = OracleResult(verdict="INCONCLUSIVE", oracle_name=getattr(fn, "__name__", "oracle"),
                                       evidence_id=evidence_id, meta={"reason": f"ORACLE_ERROR: {ex}"}).to_dict()
            except Exception as ex:
                raw = OracleResult(verdict="INCONCLUSIVE", oracle_name=getattr(fn, "__name__", "oracle"),
                                   evidence_id=evidence_id, meta={"reason": f"ORACLE_ERROR: {ex}"}).to_dict()
            res = normalize_oracle_result(raw, default_name=getattr(fn, "__name__", f"{platform}_ORACLE"))
        else:
            res = OracleResult(
                verdict="VERIFIED",
                oracle_name=f"{platform}_EVIDENCE_ORACLE",
                evidence_id=evidence_id,
                proof_artifact=(ev.path if ev else ""),
                meta={"reason": "HASH_VERIFIED_EVIDENCE", "kind": (ev.kind if ev else "")},
            ).to_dict()
        res["evidence_id"] = res.get("evidence_id") or evidence_id
        _set_finding_verification(db, finding, res)
        return {"finding_id": finding.id, **res}
    finally:
        if close_db:
            db.close()
