"""
FIRMWARE domain deterministic offline oracle pack.

Registers a verifier for every FIRMWARE coverage category plus the ``*`` default.
The oracle validates the evidence record, requires platform=FIRMWARE and a suitable
evidence kind, and verifies positive/negative markers stored in the evidence summary
(or raw JSON excerpt). Offline, deterministic, no network or tool execution.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Tuple

from backend.oracles.base import OracleResult
from backend.oracles.registry import register_oracle

try:  # pragma: no cover - optional import guard at module import time
    from backend.evidence_store import verify_evidence
except Exception:  # pragma: no cover
    def verify_evidence(evidence_id: str, db=None):  # type: ignore
        return {"valid": False, "reason": "EVIDENCE_STORE_UNAVAILABLE"}

try:
    from backend.database import FirmwareVulnerability
except Exception:  # pragma: no cover
    FirmwareVulnerability = None  # type: ignore

_CATEGORIES = (
    "HARDCODED_CREDS", "DEFAULT_CREDS", "PRIVATE_KEY", "WEAK_CRYPTO",
    "UPDATE_MECHANISM", "SECURE_BOOT", "DEBUG_INTERFACE", "OUTDATED_COMPONENT_CVE",
    "BUSYBOX_CVE", "KERNEL_CVE", "BINARY_HARDENING", "CONFIG_SERVICE_AUDIT",
)

_ALLOWED_KINDS = {
    "TOOL_OUTPUT", "FILE_ARTIFACT", "BINARY_SNIPPET", "FIRMWARE_EXTRACT",
    "CONFIG_SNIPPET", "CONFIG_FILE", "DOCUMENT", "TEXT_OUTPUT",
}

_CVE_CATEGORIES = {"OUTDATED_COMPONENT_CVE", "BUSYBOX_CVE", "KERNEL_CVE"}

_ORACLE_NAMES = {
    "HARDCODED_CREDS": "FIRMWARE_SECRET_ORACLE",
    "DEFAULT_CREDS": "FIRMWARE_SECRET_ORACLE",
    "PRIVATE_KEY": "FIRMWARE_SECRET_ORACLE",
    "WEAK_CRYPTO": "FIRMWARE_SECRET_ORACLE",
    "UPDATE_MECHANISM": "FIRMWARE_UPDATE_ORACLE",
    "SECURE_BOOT": "FIRMWARE_SECURE_BOOT_ORACLE",
    "DEBUG_INTERFACE": "FIRMWARE_DEBUG_ORACLE",
    "OUTDATED_COMPONENT_CVE": "FIRMWARE_CVE_ORACLE",
    "BUSYBOX_CVE": "FIRMWARE_CVE_ORACLE",
    "KERNEL_CVE": "FIRMWARE_CVE_ORACLE",
    "BINARY_HARDENING": "FIRMWARE_HARDENING_ORACLE",
    "CONFIG_SERVICE_AUDIT": "FIRMWARE_CONFIG_ORACLE",
}

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _parse_json_obj(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            val = json.loads(raw)
            if isinstance(val, dict):
                return val
        except Exception:
            return {}
    return {}


def _summary_of(ev: Any) -> Dict[str, Any]:
    raw = _get(ev, "summary_json", None)
    if raw is None or raw == "":
        raw = _get(ev, "summary", None)
    return _parse_json_obj(raw)


def _raw_text_of(ev: Any) -> str:
    raw = _get(ev, "raw_excerpt", "")
    if raw is None:
        raw = ""
    if not isinstance(raw, str):
        try:
            raw = json.dumps(raw, default=str)
        except Exception:
            raw = str(raw)
    return raw


def _result(verdict: str, category: str, ev: Any, finding: Any, reason: str, extra: Optional[Dict[str, Any]] = None) -> OracleResult:
    name = _ORACLE_NAMES.get(category, "FIRMWARE_ORACLE")
    meta: Dict[str, Any] = {"category": category, "reason": reason}
    if extra:
        meta.update(extra)
    proof = str(_get(ev, "path", "") or "")
    return OracleResult(
        verdict=verdict,
        oracle_name=name,
        reproducible=True,
        evidence_id=str(_get(ev, "evidence_id", "") or getattr(finding, "evidence_id", "") or ""),
        proof_artifact=proof,
        meta=meta,
    )


def _cve_in_db(db, cve_id: str, project: str) -> Any:
    if db is None or FirmwareVulnerability is None or not cve_id:
        return None
    try:
        q = db.query(FirmwareVulnerability).filter(FirmwareVulnerability.cve_id == cve_id)
        if project:
            q = q.filter(FirmwareVulnerability.project == project.strip().lower())
        row = q.first()
        if row is None and project:
            row = db.query(FirmwareVulnerability).filter(FirmwareVulnerability.cve_id == cve_id).first()
        return row
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        return None


def _evaluate(category: str, finding: Any, ev: Any, db=None) -> OracleResult:
    cat = (category or "*").upper()
    platform = str(_get(ev, "platform", "") or "").upper()
    kind = str(_get(ev, "kind", "") or "").upper()
    summary = _summary_of(ev)
    raw_text = _raw_text_of(ev)
    raw_lower = raw_text.lower()
    raw_doc = _parse_json_obj(raw_text)

    if platform != "FIRMWARE":
        return _result("INCONCLUSIVE", cat, ev, finding, "PLATFORM_NOT_FIRMWARE",
                       {"platform": platform})
    if kind and kind not in _ALLOWED_KINDS:
        return _result("INCONCLUSIVE", cat, ev, finding, "EVIDENCE_KIND_NOT_SUPPORTED",
                       {"kind": kind})

    # Independently validate the evidence hash when a DB session is available.
    ev_id = str(_get(ev, "evidence_id", "") or "")
    if db is not None and ev_id:
        try:
            v = verify_evidence(ev_id, db=db)
            if not v.get("valid"):
                return _result("INCONCLUSIVE", cat, ev, finding,
                               f"EVIDENCE_INVALID:{v.get('reason', 'INVALID')}")
        except Exception:
            pass

    def g(key: str, default: Any = None) -> Any:
        if key in summary:
            return summary[key]
        if key in raw_doc:
            return raw_doc[key]
        return default

    # Explicit negative markers (generic).
    if g("verified") is False:
        return _result("REFUTED", cat, ev, finding, "EXPLICIT_VERIFIED_FALSE")
    if g("vulnerable") is False:
        return _result("REFUTED", cat, ev, finding, "EXPLICIT_VULNERABLE_FALSE")
    if g("refuted") is True:
        return _result("REFUTED", cat, ev, finding, "EXPLICIT_REFUTED_TRUE")
    if g("false_positive") is True:
        return _result("REFUTED", cat, ev, finding, "EXPLICIT_FALSE_POSITIVE_TRUE")
    for neg in ('"verified": false', '"verified":false', '"vulnerable": false', '"vulnerable":false'):
        if neg in raw_lower:
            return _result("REFUTED", cat, ev, finding, "NEGATIVE_RAW_MARKER")

    verified = g("verified") is True
    secret_kind_raw = g("secret_kind")
    secret_kind = str(secret_kind_raw or "").strip().lower()
    debug_flag = g("debug_interface")
    insecure_http = g("insecure_http")
    cve_id = str(g("cve_id") or "").strip()
    component = str(g("component") or "").strip()

    if cat == "PRIVATE_KEY":
        if secret_kind_raw not in (None, ""):
            if secret_kind == "private_key":
                return _result("VERIFIED", cat, ev, finding, "PRIVATE_KEY_SECRET_MARKER",
                               {"secret_kind": secret_kind, "location": g("location", "")})
            return _result("REFUTED", cat, ev, finding, "SECRET_KIND_NOT_PRIVATE_KEY",
                           {"secret_kind": secret_kind})
        if verified:
            return _result("VERIFIED", cat, ev, finding, "VERIFIED_MARKER")
        if "private key" in raw_lower or "begin rsa private" in raw_lower:
            return _result("VERIFIED", cat, ev, finding, "PRIVATE_KEY_RAW_MARKER")
        return _result("INCONCLUSIVE", cat, ev, finding, "NO_PRIVATE_KEY_MARKER")

    if cat == "HARDCODED_CREDS":
        if secret_kind and secret_kind != "private_key":
            return _result("VERIFIED", cat, ev, finding, "SECRET_MARKER",
                           {"secret_kind": secret_kind, "location": g("location", "")})
        if g("default_creds") is True:
            return _result("VERIFIED", cat, ev, finding, "DEFAULT_CREDS_MARKER")
        if verified:
            return _result("VERIFIED", cat, ev, finding, "VERIFIED_MARKER")
        if secret_kind == "private_key":
            return _result("REFUTED", cat, ev, finding, "SECRET_KIND_IS_PRIVATE_KEY",
                           {"secret_kind": secret_kind})
        return _result("INCONCLUSIVE", cat, ev, finding, "NO_SECRET_MARKER")

    if cat == "DEFAULT_CREDS":
        if g("default_creds") is False:
            return _result("REFUTED", cat, ev, finding, "DEFAULT_CREDS_FALSE")
        if g("default_creds") is True or secret_kind or verified:
            return _result("VERIFIED", cat, ev, finding, "DEFAULT_CREDS_MARKER")
        return _result("INCONCLUSIVE", cat, ev, finding, "NO_DEFAULT_CREDS_MARKER")

    if cat == "UPDATE_MECHANISM":
        if insecure_http is False and not verified:
            return _result("REFUTED", cat, ev, finding, "INSECURE_HTTP_FALSE")
        transport = str(g("transport") or "").strip().lower()
        url = str(g("url") or "").strip()
        if insecure_http is True or transport == "http" or url.lower().startswith("http://"):
            return _result("VERIFIED", cat, ev, finding, "INSECURE_UPDATE_TRANSPORT",
                           {"url": url, "transport": transport or "http"})
        if verified:
            return _result("VERIFIED", cat, ev, finding, "VERIFIED_MARKER")
        return _result("INCONCLUSIVE", cat, ev, finding, "NO_UPDATE_MARKER")

    if cat == "DEBUG_INTERFACE":
        if debug_flag is False and not verified:
            return _result("REFUTED", cat, ev, finding, "DEBUG_INTERFACE_FALSE")
        if debug_flag is True:
            return _result("VERIFIED", cat, ev, finding, "DEBUG_INTERFACE_MARKER",
                           {"marker": g("marker", ""), "location": g("location", "")})
        if verified:
            return _result("VERIFIED", cat, ev, finding, "VERIFIED_MARKER")
        return _result("INCONCLUSIVE", cat, ev, finding, "NO_DEBUG_MARKER")

    if cat == "SECURE_BOOT":
        secure_boot = g("secure_boot")
        if secure_boot is True:
            return _result("REFUTED", cat, ev, finding, "SECURE_BOOT_ENABLED")
        if secure_boot is False or g("disabled") is True or str(g("marker") or "") == "no_secure_boot_indicators":
            return _result("VERIFIED", cat, ev, finding, "MISSING_SECURE_BOOT_MARKER",
                           {"secure_boot": False})
        if verified:
            return _result("VERIFIED", cat, ev, finding, "VERIFIED_MARKER")
        return _result("INCONCLUSIVE", cat, ev, finding, "NO_SECURE_BOOT_MARKER")

    if cat in _CVE_CATEGORIES:
        if not cve_id:
            m = _CVE_RE.search(raw_text) or _CVE_RE.search(str(_get(finding, "title", "") or ""))
            if m:
                cve_id = m.group(0).upper()
        if not cve_id:
            return _result("INCONCLUSIVE", cat, ev, finding, "MISSING_CVE_ID")
        project = str(g("project") or _get(ev, "project", "") or "")
        vor = _cve_in_db(db, cve_id.upper(), project)
        if vor is None:
            return _result("INCONCLUSIVE", cat, ev, finding, "CVE_NOT_IN_FIRMWARE_VULNERABILITIES",
                           {"cve_id": cve_id, "component": component})
        if not component:
            component = str(_get(vor, "component_name", "") or "")
        if not verified and g("verified") is None and not component:
            return _result("INCONCLUSIVE", cat, ev, finding, "NO_CVE_EVIDENCE_MARKER",
                           {"cve_id": cve_id})
        return _result("VERIFIED", cat, ev, finding, "CVE_CORRELATED_IN_SBOM",
                       {"cve_id": cve_id, "component": component})

    # Remaining categories: WEAK_CRYPTO, BINARY_HARDENING, CONFIG_SERVICE_AUDIT.
    if verified:
        return _result("VERIFIED", cat, ev, finding, "VERIFIED_MARKER")
    return _result("INCONCLUSIVE", cat, ev, finding, "NO_POSITIVE_MARKER")


def _make_oracle(category: str):
    cat = (category or "*").upper()

    def _oracle(finding, evidence_record, db=None):
        effective = cat
        if effective == "*":
            finding_cat = str(_get(finding, "category", "") or "").upper()
            effective = finding_cat if finding_cat in _CATEGORIES else "*"
        try:
            return _evaluate(effective, finding, evidence_record, db=db)
        except Exception as ex:  # deterministic failure, never crash verification
            return _result("INCONCLUSIVE", effective, evidence_record, finding, f"ORACLE_ERROR:{ex}")

    _oracle.__name__ = f"firmware_{cat.lower().replace('*', 'default')}_oracle"
    return _oracle


for _cat in _CATEGORIES:
    register_oracle("FIRMWARE", _cat, _make_oracle(_cat))
register_oracle("FIRMWARE", "*", _make_oracle("*"))
