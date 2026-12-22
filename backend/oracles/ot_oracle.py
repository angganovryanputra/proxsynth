"""
Proxsynth OT Oracle — deterministic, offline verification of OT findings from
hash-verified evidence summaries.  No network calls.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from backend.database import OTPointMap, CveRecord, FirmwareVulnerability
from backend.oracles.base import OracleResult
from backend.oracles.registry import register_oracle

OT_CATEGORIES = [
    "UNAUTH_READ", "UNAUTH_WRITE", "DEFAULT_CREDS", "IDENTIFICATION_EXPOSURE",
    "PLAINTEXT_PROTOCOL", "FIRMWARE_VERSION_CVE", "ENGINEERING_STATION_EXPOSURE",
    "PURDUE_SEGMENTATION", "UNSAFE_FUNCTION_CODE", "SAFETY_FUNCTION_DESIGN",
    "PCAP_ANOMALY",
]

_UNSAFE_WRITE_FCS = {5, 6, 15, 16}


def _evidence_summary(ev: Any) -> Dict[str, Any]:
    if ev is None:
        return {}
    raw = getattr(ev, "summary_json", None)
    if isinstance(raw, dict):
        summary = raw
    else:
        try:
            summary = json.loads(raw or "{}")
        except Exception:
            summary = {}
    if not isinstance(summary, dict):
        summary = {}
    merged: Dict[str, Any] = dict(summary)
    parsed = summary.get("parsed")
    if isinstance(parsed, dict):
        merged.update(parsed)
    return merged


def _result(finding: Any, ev: Any, category: str, verdict: str,
            reason: str, *, before: Any = None, after: Any = None,
            extra: Optional[Dict[str, Any]] = None) -> OracleResult:
    name = f"OT_{category}_ORACLE" if category and category != "*" else "OT_DEFAULT_ORACLE"
    ev_id = getattr(ev, "evidence_id", "") if ev is not None else ""
    path = getattr(ev, "path", "") if ev is not None else ""
    meta: Dict[str, Any] = {
        "category": category,
        "reason": reason,
        "finding_id": getattr(finding, "id", None),
    }
    if extra:
        meta.update(extra)
    return OracleResult(
        verdict=verdict,
        oracle_name=name,
        reproducible=True,
        evidence_id=ev_id,
        before=before,
        after=after,
        proof_artifact=path,
        meta=meta,
    )


def _as_int(value: Any) -> Optional[int]:
    try:
        if isinstance(value, bool):
            return None
        return int(value)
    except Exception:
        return None


def _point_map_allowed(db, project: str, register: Any, function: Any) -> Optional[bool]:
    """Returns True/False when relevant OTPointMap rows exist, else None."""
    if db is None:
        return None
    try:
        rows = db.query(OTPointMap).filter(OTPointMap.project == project).all()
    except Exception:
        return None
    reg = _as_int(register)
    fn = str(function or "").strip().lower()
    if fn in ("write", "modbus_write", "write_register"):
        fn = ""
    candidates = []
    for row in rows:
        try:
            lo = int(row.address_start or 0)
            hi = int(row.address_end if row.address_end is not None else lo)
            if hi < lo:
                lo, hi = hi, lo
        except Exception:
            continue
        if reg is not None and not (lo <= reg <= hi):
            continue
        if fn and (row.function or "").lower() != fn:
            continue
        candidates.append(row)
    if not candidates:
        return None
    return any(bool(r.scope_allowed) for r in candidates)


def _v_unauth_write(data: Dict[str, Any], ev: Any, db) -> Tuple[str, str, Dict[str, Any]]:
    before = data.get("before")
    after = data.get("after")
    wc = data.get("write_confirmed")
    reg = data.get("register", data.get("address"))
    func = (data.get("register_type") or data.get("register_function")
            or data.get("function") or data.get("target_function"))
    extra: Dict[str, Any] = {"before": before, "after": after, "register": reg}
    if wc is False:
        return "REFUTED", "write_confirmed is False", extra
    if before is not None and after is not None and before == after:
        return "REFUTED", "before equals after (write not observable)", extra
    if wc is True and before is not None and after is not None and before != after:
        project = getattr(ev, "project", "default") if ev is not None else "default"
        pm = _point_map_allowed(db, project, reg, func)
        extra["point_map_allowed"] = pm
        if pm is False:
            return "REFUTED", "OTPointMap scope_allowed is False for register", extra
        return "VERIFIED", "write_confirmed with observed before/after state change", extra
    if before is not None and after is not None and before != after:
        return "INCONCLUSIVE", "state change observed but write_confirmed not set", extra
    return "INCONCLUSIVE", "missing write_confirmed/before/after evidence", extra


def _v_unauth_read(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    keys = ("unauth_read", "read_success")
    present = [k for k in keys if k in data and data.get(k) is not None]
    for k in keys:
        if data.get(k) is True:
            return "VERIFIED", f"{k} is True", {k: True}
    if present:
        return "REFUTED", "read markers present but false", {k: data.get(k) for k in present}
    return "INCONCLUSIVE", "no unauth_read/read_success marker", {}


def _v_plaintext(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    tokens = (
        "MODBUS", "DNP3", "S7", "BACNET", "ENIP", "EIP", "ETHERNET/IP",
        "CIP", "OPCUA", "OPC UA", "ISO-ON-TCP", "ISO/COP",
    )
    for key in ("plaintext_protocol", "protocol", "protocol_name"):
        protocol = data.get(key)
        if isinstance(protocol, bool):
            if protocol:
                return "VERIFIED", f"{key} is True", {key: True}
            return "REFUTED", f"{key} is False", {key: False}
        if protocol:
            up = str(protocol).upper()
            if any(t in up for t in tokens):
                return "VERIFIED", f"plaintext protocol {protocol}", {key: protocol}
            return "REFUTED", f"protocol {protocol} is not plaintext OT protocol", {key: protocol}
    protocols = data.get("protocols")
    if isinstance(protocols, (list, tuple)) and protocols:
        ups = [str(p).upper() for p in protocols]
        if any(any(t in u for t in tokens) for u in ups):
            return "VERIFIED", "plaintext OT protocol in protocols list", {"protocols": list(protocols)}
        return "REFUTED", "no plaintext OT protocol in protocols list", {"protocols": list(protocols)}
    if data.get("plaintext") is True:
        return "VERIFIED", "plaintext is True", {}
    if data.get("plaintext") is False:
        return "REFUTED", "plaintext is False", {}
    return "INCONCLUSIVE", "no protocol marker", {}


def _v_pcap_anomaly(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    anomalies = data.get("anomalies")
    if isinstance(anomalies, (list, tuple)):
        if anomalies:
            return "VERIFIED", "anomaly list non-empty", {"anomalies": list(anomalies)}
        return "REFUTED", "anomaly list is empty", {"anomalies": []}
    anomaly = data.get("anomaly")
    if isinstance(anomaly, str):
        if anomaly.strip():
            return "VERIFIED", f"anomaly {anomaly}", {"anomaly": anomaly}
        return "REFUTED", "anomaly string empty", {}
    count = _as_int(data.get("anomaly_count"))
    if count is not None:
        if count > 0:
            return "VERIFIED", f"anomaly_count={count}", {"anomaly_count": count}
        return "REFUTED", "anomaly_count=0", {"anomaly_count": count}
    return "INCONCLUSIVE", "no anomaly marker", {}


def _v_purdue(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    if data.get("violation") is True or data.get("segmentation_violation") is True:
        return "VERIFIED", "segmentation violation True", {"violation": True}
    violations = data.get("violations")
    if isinstance(violations, (list, tuple)):
        if violations:
            return "VERIFIED", "violations list non-empty", {"violations": list(violations)[:8]}
        if data.get("violation") is False:
            return "REFUTED", "violation False and no violations", {}
        return "REFUTED", "violations list empty", {}
    if data.get("violation") is False:
        return "REFUTED", "violation is False", {}
    return "INCONCLUSIVE", "no Purdue violation marker", {}


def _v_unsafe_fc(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    fc = _as_int(data.get("function_code"))
    if fc is not None:
        if fc in _UNSAFE_WRITE_FCS:
            return "VERIFIED", f"unsafe function code {fc}", {"function_code": fc}
        return "REFUTED", f"function code {fc} is a safe/read function", {"function_code": fc}
    fcs = data.get("function_codes")
    if isinstance(fcs, (list, tuple)) and fcs:
        ints = [x for x in (_as_int(v) for v in fcs) if x is not None]
        bad = [x for x in ints if x in _UNSAFE_WRITE_FCS]
        if bad:
            return "VERIFIED", f"unsafe function codes {bad}", {"function_codes": bad}
        return "REFUTED", "no unsafe function code in list", {"function_codes": ints}
    if data.get("unsafe") is True:
        return "VERIFIED", "unsafe is True", {}
    if data.get("unsafe") is False:
        return "REFUTED", "unsafe is False", {}
    return "INCONCLUSIVE", "no function_code marker", {}


def _v_identification(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    if "device_id" in data and data.get("device_id") is not None:
        val = str(data.get("device_id") or "").strip()
        if val:
            return "VERIFIED", f"device_id exposed: {val}", {"device_id": val}
        return "REFUTED", "device_id is empty", {}
    ident = data.get("identification")
    if isinstance(ident, dict):
        if any(str(v or "").strip() for v in ident.values()):
            return "VERIFIED", "device identification exposed", {"identification": ident}
        return "REFUTED", "identification empty", {}
    if isinstance(data.get("device_identification"), str):
        val = str(data.get("device_identification") or "").strip()
        if val:
            return "VERIFIED", f"device_identification exposed: {val}", {"device_identification": val}
        return "REFUTED", "device_identification is empty", {}
    if data.get("device_identification") is True:
        return "VERIFIED", "device_identification True", {}
    if data.get("device_identification") is False:
        return "REFUTED", "device_identification False", {}
    for key in ("product_name", "model", "vendor", "revision"):
        val = str(data.get(key) or "").strip()
        if val:
            extra = {key: val}
            if data.get("revision") is not None:
                extra["revision"] = data.get("revision")
            return "VERIFIED", f"{key} exposed: {val}", extra
    return "INCONCLUSIVE", "no device_id marker", {}


def _v_default_creds(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    for key in ("default_creds", "default_credentials", "credential_valid",
                "default_creds_found", "default"):
        if key in data and data.get(key) is not None:
            if data.get(key):
                extra = {key: data.get(key)}
                if data.get("username"):
                    extra["username"] = data.get("username")
                return "VERIFIED", f"{key} True", extra
            return "REFUTED", f"{key} False", {key: data.get(key)}
    return "INCONCLUSIVE", "no default creds marker", {}


def _v_firmware_cve(data: Dict[str, Any], db) -> Tuple[str, str, Dict[str, Any]]:
    cve_id = data.get("cve_id")
    cves_key = None
    cves = None
    for key in ("cves", "cve_list", "cve_ids"):
        if key in data and data.get(key) is not None:
            cves_key = key
            cves = data.get(key)
            break
    candidate: Optional[str] = None
    if isinstance(cve_id, str) and cve_id.strip():
        candidate = cve_id.strip()
    elif isinstance(cves, (list, tuple)) and cves:
        first = cves[0]
        if isinstance(first, dict):
            candidate = str(first.get("cve_id") or first.get("id") or "").strip() or None
        else:
            candidate = str(first or "").strip() or None
    if candidate is None:
        if "cve_id" in data and data.get("cve_id") == "":
            return "REFUTED", "cve_id is empty", {}
        if isinstance(cves, (list, tuple)) and not cves:
            return "REFUTED", "cve list is empty", {}
        if cves_key is not None and isinstance(cves, str) and not cves.strip():
            return "REFUTED", "cve list is empty", {}
        return "INCONCLUSIVE", "no cve_id marker", {}

    extra: Dict[str, Any] = {"cve_id": candidate}
    if db is not None:
        try:
            rec = db.query(CveRecord).filter(CveRecord.cve_id == candidate).first()
            extra["cve_record_found"] = bool(rec)
        except Exception:
            extra["cve_record_found"] = False
        try:
            fv = db.query(FirmwareVulnerability).filter(
                FirmwareVulnerability.cve_id == candidate
            ).first()
            extra["firmware_vuln_found"] = bool(fv)
        except Exception:
            extra["firmware_vuln_found"] = False
    return "VERIFIED", f"CVE identified: {candidate}", extra


def _v_engineering_exposure(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    for key in ("exposed_ports", "engineering_ports", "ports", "services"):
        if key in data and data.get(key) is not None:
            val = data.get(key)
            if isinstance(val, dict):
                items = list(val.keys())
            elif isinstance(val, (list, tuple, set)):
                items = list(val)
            else:
                items = [val]
            if items:
                return "VERIFIED", f"exposed engineering ports: {items[:12]}", {key: items[:12]}
            return "REFUTED", f"{key} list is empty", {key: []}
    if data.get("engineering_station") is True:
        return "VERIFIED", "engineering_station True", {}
    if data.get("engineering_station") is False:
        return "REFUTED", "engineering_station False", {}
    return "INCONCLUSIVE", "no engineering station port marker", {}


def _v_safety_function(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    if "safety_function" in data and data.get("safety_function") is not None:
        val = data.get("safety_function")
        if val is False:
            return "VERIFIED", "safety_function is False", {"safety_function": False}
        return "REFUTED", "safety_function is enabled/True", {"safety_function": val}
    if "safety_function_configured" in data and data.get("safety_function_configured") is not None:
        val = data.get("safety_function_configured")
        if val is False:
            return "VERIFIED", "safety_function_configured is False", {}
        return "REFUTED", "safety_function_configured is True", {}
    return "INCONCLUSIVE", "no safety_function marker", {}


def _v_default(data: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    if data.get("verified") is True:
        return "VERIFIED", "generic evidence verified flag", {}
    if data.get("verified") is False:
        return "REFUTED", "generic evidence verified flag False", {}
    return "INCONCLUSIVE", "no category-specific or generic marker", {}


def _make_oracle(category: str):
    def oracle(finding, evidence_record, db=None):
        ev = evidence_record
        data = _evidence_summary(ev)
        if not data:
            return _result(finding, ev, category, "INCONCLUSIVE", "empty evidence summary")
        if category == "UNAUTH_WRITE":
            verdict, reason, extra = _v_unauth_write(data, ev, db)
        elif category == "UNAUTH_READ":
            verdict, reason, extra = _v_unauth_read(data)
        elif category == "PLAINTEXT_PROTOCOL":
            verdict, reason, extra = _v_plaintext(data)
        elif category == "PCAP_ANOMALY":
            verdict, reason, extra = _v_pcap_anomaly(data)
        elif category == "PURDUE_SEGMENTATION":
            verdict, reason, extra = _v_purdue(data)
        elif category == "UNSAFE_FUNCTION_CODE":
            verdict, reason, extra = _v_unsafe_fc(data)
        elif category == "IDENTIFICATION_EXPOSURE":
            verdict, reason, extra = _v_identification(data)
        elif category == "DEFAULT_CREDS":
            verdict, reason, extra = _v_default_creds(data)
        elif category == "FIRMWARE_VERSION_CVE":
            verdict, reason, extra = _v_firmware_cve(data, db)
        elif category == "ENGINEERING_STATION_EXPOSURE":
            verdict, reason, extra = _v_engineering_exposure(data)
        elif category == "SAFETY_FUNCTION_DESIGN":
            verdict, reason, extra = _v_safety_function(data)
        else:
            verdict, reason, extra = _v_default(data)
        before = extra.get("before")
        after = extra.get("after")
        return _result(finding, ev, category, verdict, reason,
                       before=before, after=after, extra=extra)
    oracle.__name__ = f"ot_{category.lower()}_oracle" if category != "*" else "ot_default_oracle"
    return oracle


def register_ot_oracles() -> None:
    for _cat in OT_CATEGORIES:
        register_oracle("OT", _cat, _make_oracle(_cat))
    register_oracle("OT", "*", _make_oracle("*"))


register_ot_oracles()
