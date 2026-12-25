"""
Proxsynth OT Domain — Modbus/TCP fallback, discovery, guarded writes, audit,
Purdue mapping, role execution, and campaign planning.

Offline-first: fixtures drive deterministic evidence/findings; live probing is
opt-in via ``PROXSYNTH_OT_LIVE=1``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import struct
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from backend.database import (
    SessionLocal,
    OTDevice,
    OTEndpoint,
    OTPointMap,
    OTFlow,
    CveRecord,
    FirmwareVulnerability,
)
from backend import scope_policy
from backend.evidence_store import EVIDENCE_ROOT, store_blob, store_exchange, verify_evidence
from backend.finding_store import record_finding
from backend.coverage_taxonomy import DOMAIN_CATEGORIES, std_control
from backend.domain_coverage import ensure_cells, update_domain_cell

# Ensure OT oracle registration.
import backend.oracles  # noqa: F401
from backend.oracles.registry import verify_finding
import backend.ot_pcap as ot_pcap

CATEGORIES = list(DOMAIN_CATEGORIES.get("OT", []))

OT_PORTS = {502, 102, 44818, 47808, 20000}
HMI_PORTS = {80, 443, 8000, 8080}
ENGINEERING_PORTS = {135, 139, 445, 1433, 3389}
SENSITIVE_SERVICE_PORTS = {135, 3389, 445, 1433, 102, 23}
PROTOCOL_TO_PORT = {
    "MODBUS": 502,
    "S7": 102,
    "DNP3": 20000,
    "ENIP": 44818,
    "BACNET": 47808,
    "OPCUA": 4840,
}


def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _live_enabled() -> bool:
    from backend.worker_exec import is_live_mode
    return is_live_mode(domain="ot")


DEFAULT_CREDS_TABLE: List[Tuple[str, str]] = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "1234"),
    ("root", "root"),
    ("operator", "operator"),
    ("siemens", "siemens"),
    ("schneider", "schneider"),
    ("user", "user"),
]


def _out_of_scope_result(chk: Dict[str, Any], **extra: Any) -> Dict[str, Any]:
    out = {
        "status": "OUT_OF_SCOPE",
        "reason": chk.get("reason", "OUT_OF_SCOPE"),
        "allowed": False,
        "findings": [],
        "evidence_id": "",
    }
    out.update(extra)
    return out


def _skipped_offline(reason: str = "NO_FIXTURE_AND_LIVE_DISABLED", **extra: Any) -> Dict[str, Any]:
    out = {
        "status": "SKIPPED_OFFLINE",
        "reason": reason,
        "findings": [],
        "evidence_id": "",
    }
    out.update(extra)
    return out


def _probe_error(reason: str, **extra: Any) -> Dict[str, Any]:
    out = {
        "status": "ERROR",
        "reason": str(reason)[:240],
        "findings": [],
        "evidence_id": "",
    }
    out.update(extra)
    return out


def _run_python_in_worker(
    script: str,
    payload: Dict[str, Any],
    timeout: int = 20,
    module: Optional[str] = None,
) -> Dict[str, Any]:
    """Runs a small Python probe script inside the docker worker with a JSON payload file.

    When ``module`` is given, the interpreter is chosen from the system python or
    any pipx venv (``/root/.local/share/pipx/venvs/*/bin/python``) that can import
    that module — so pipx-installed packages (asyncua, pymodbus, ...) work.

    Returns {"ok": bool, "result": dict|None, "error": str, "provider": str}.
    Never raises; falls back to a disabled result when the worker is not available.
    """
    payload_path = None
    script_path = None
    try:
        from backend import worker_exec
        provider = worker_exec.resolve_provider()
        if provider != "docker":
            return {"ok": False, "result": None, "error": "WORKER_NOT_DOCKER",
                    "provider": provider}
        out_dir = Path(EVIDENCE_ROOT) / "_worker_out"
        out_dir.mkdir(parents=True, exist_ok=True)
        token = uuid.uuid4().hex[:12]
        payload_path = out_dir / f"ot_payload_{token}.json"
        script_path = out_dir / f"ot_script_{token}.py"
        payload_path.write_text(json.dumps(payload, default=str), encoding="utf-8")
        script_path.write_text(script, encoding="utf-8")
        worker_path = worker_exec.to_worker_path(str(payload_path))
        worker_script = worker_exec.to_worker_path(str(script_path))
        if not worker_path or not worker_script:
            return {"ok": False, "result": None, "error": "PAYLOAD_STAGE_FAILED",
                    "provider": provider}
        workdir = worker_exec.workdir()
        if module and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", module):
            sh_cmd = (
                f"PY=python3; "
                f"for p in /usr/bin/python3 /usr/local/bin/python3 "
                f"/root/.local/share/pipx/venvs/*/bin/python /root/.local/pipx/venvs/*/bin/python; do "
                f"[ -x \"$p\" ] || continue; "
                f"if \"$p\" -c \"import {module}\" >/dev/null 2>&1; then PY=\"$p\"; break; fi; done; "
                f"exec \"$PY\" \"{worker_script}\" \"{worker_path}\""
            )
            res = worker_exec.run(
                ["sh", "-lc", sh_cmd],
                timeout=max(3, int(timeout)),
                provider="docker",
            )
        else:
            res = worker_exec.run(
                ["python3", worker_script, worker_path],
                timeout=max(3, int(timeout)),
                provider="docker",
            )
        if not res.get("ok"):
            return {"ok": False, "result": None,
                    "error": (res.get("stderr") or res.get("stdout") or "WORKER_RUN_FAILED")[:240],
                    "provider": provider}
        stdout = (res.get("stdout") or "").strip()
        parsed: Any = None
        if stdout:
            try:
                parsed = json.loads(stdout.strip().splitlines()[-1])
            except Exception:
                for line in reversed(stdout.splitlines()):
                    try:
                        parsed = json.loads(line)
                        break
                    except Exception:
                        continue
        if not isinstance(parsed, dict):
            return {"ok": False, "result": None, "error": "WORKER_BAD_JSON",
                    "provider": provider}
        return {"ok": bool(parsed.get("ok")), "result": parsed,
                "error": str(parsed.get("error") or "")[:240],
                "provider": provider}
    except Exception as ex:
        return {"ok": False, "result": None, "error": str(ex)[:240], "provider": "none"}
    finally:
        for _p in (payload_path, script_path):
            if _p is not None:
                try:
                    _p.unlink(missing_ok=True)
                except Exception:
                    pass


def _mark_vulnerable_cells(proj: str, campaign_id: str, target: str,
                           vulnerable_categories: set, evidence_id: str,
                           notes: str, db) -> None:
    """Seeds all OT cells for the target and marks only this probe's vulnerable categories."""
    try:
        ensure_cells(proj, campaign_id, "OT", target, target_kind="device", db=db)
    except Exception:
        pass
    for cat in sorted(vulnerable_categories):
        try:
            update_domain_cell(
                project=proj, domain="OT", target_id=target, category=cat,
                status="VULNERABLE", evidence_id=evidence_id, notes=notes, db=db,
            )
        except Exception:
            continue


def _probe_persist(
    proj: str,
    host: str,
    port: int,
    protocol: str,
    dev_fixture: Dict[str, Any],
    payload: Dict[str, Any],
    summary: Dict[str, Any],
    finding_specs: List[Dict[str, str]],
    campaign_id: str,
    db,
) -> Tuple[str, int, List[Dict[str, Any]]]:
    """Shared evidence/device/finding/cell persistence used by the OT protocol probes."""
    ev_id = _store_json_evidence(
        proj, payload, f"{protocol.lower()}_probe_{host}_{port}.json",
        campaign_id, summary, db,
    )
    verify_evidence(ev_id, db=db)
    dev = _upsert_device(
        db, proj, host, fixture=dev_fixture, port=port,
        evidence_id=ev_id, extra_protocols=[protocol],
    )
    db.flush()
    _upsert_endpoint(db, proj, dev.id, host, int(port), protocol)
    db.commit()

    ev_text = json.dumps(payload, default=str, sort_keys=True)
    findings: List[Dict[str, Any]] = []
    for spec in finding_specs:
        findings.append(_record_and_verify(
            proj, spec["category"], spec["title"], spec.get("severity", "MEDIUM"),
            ev_id, ev_text, db,
        ))
    vulnerable = {f["category"] for f in findings if f.get("status") == "created"}
    _mark_vulnerable_cells(
        proj, campaign_id, host, vulnerable, ev_id,
        notes=f"{protocol.lower()} probe {host}:{port}", db=db,
    )
    return ev_id, dev.id, findings


def _cve_finding_payload(host: str, protocol: str, fixture: Dict[str, Any],
                         cves: List[Dict[str, Any]]) -> Dict[str, Any]:
    cve_ids = [str(c.get("cve_id")) for c in cves if c.get("cve_id")]
    return {
        "verified": True,
        "protocol": protocol,
        "cve_id": cve_ids[0] if cve_ids else "",
        "cves": cves,
        "cve_ids": cve_ids,
        "firmware_version": str(fixture.get("firmware_version") or ""),
        "device_id": str(fixture.get("device_id") or fixture.get("model") or ""),
        "vendor": str(fixture.get("vendor") or ""),
        "host": host,
    }


def _store_cve_finding(proj: str, host: str, protocol: str,
                       fixture: Dict[str, Any], cves: List[Dict[str, Any]],
                       campaign_id: str, db) -> Optional[Dict[str, Any]]:
    if not cves:
        return None
    summary = _cve_finding_payload(host, protocol, fixture, cves)
    ev_id = _store_json_evidence(
        proj, summary, f"{protocol.lower()}_cve_{host}.json", campaign_id, summary, db,
    )
    sev = "HIGH"
    for c in cves:
        if str(c.get("severity", "")).upper() == "CRITICAL":
            sev = "CRITICAL"
            break
    fw = summary.get("firmware_version") or "unknown"
    f = _record_and_verify(
        proj, "FIRMWARE_VERSION_CVE",
        f"OT firmware {fw} affected by {', '.join(summary['cve_ids'])}",
        sev, ev_id, json.dumps(summary, default=str), db,
    )
    if f.get("status") == "created":
        try:
            ensure_cells(proj, campaign_id, "OT", host, target_kind="device", db=db)
            update_domain_cell(
                project=proj, domain="OT", target_id=host,
                category="FIRMWARE_VERSION_CVE", status="VULNERABLE",
                evidence_id=ev_id, notes=f"{protocol.lower()} CVE match", db=db,
            )
        except Exception:
            pass
    return f


def _loads(raw: Any, fallback: Any) -> Any:
    if raw is None:
        return fallback
    if isinstance(raw, (list, dict)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return fallback


# ---------------------------------------------------------------------------
# Port / register helpers
# ---------------------------------------------------------------------------

def _normalize_ports(services: Any) -> set:
    """Extract integer port numbers from a variety of service representations."""
    ports: set = set()
    if services is None:
        return ports
    if isinstance(services, str):
        try:
            parsed = json.loads(services)
            if isinstance(parsed, (list, dict)):
                return _normalize_ports(parsed)
        except Exception:
            pass
        for m in re.findall(r"\d+", services):
            try:
                val = int(m)
                if 0 < val <= 65535:
                    ports.add(val)
            except Exception:
                pass
        return ports
    if isinstance(services, int):
        if 0 < services <= 65535:
            ports.add(int(services))
        return ports
    if isinstance(services, dict):
        for key, val in services.items():
            if str(key).isdigit():
                ports.add(int(key))
            if key in ("port", "dport", "service_port", "local_port") and str(val).isdigit():
                ports.add(int(val))
            elif isinstance(val, (list, dict)):
                ports |= _normalize_ports(val)
            elif isinstance(val, str):
                ports |= _normalize_ports(val)
        return ports
    if isinstance(services, (list, tuple, set)):
        for item in services:
            if isinstance(item, int):
                if 0 < item <= 65535:
                    ports.add(int(item))
            elif isinstance(item, str):
                if item.strip().isdigit():
                    val = int(item.strip())
                    if 0 < val <= 65535:
                        ports.add(val)
                else:
                    ports |= _normalize_ports(item)
            elif isinstance(item, dict):
                ports |= _normalize_ports(item)
        return ports
    return ports


def _infer_ports_from_protocols(protocols: Any) -> set:
    ports: set = set()
    items = _loads(protocols, [])
    if isinstance(items, str):
        items = [items]
    for p in items or []:
        key = str(p or "").upper().strip()
        if key in PROTOCOL_TO_PORT:
            ports.add(PROTOCOL_TO_PORT[key])
    return ports


def _register_allowed(scope: Dict[str, Any], address: int, function: str = "holding_register") -> bool:
    ranges = scope.get("ot_register_ranges") or []
    for r in ranges:
        try:
            if isinstance(r, dict):
                fn = r.get("function")
                if fn and str(fn).lower() != str(function).lower():
                    continue
                lo = int(r.get("start", 0))
                hi = int(r.get("end", lo))
            else:
                parts = str(r).split("-")
                lo = int(parts[0])
                hi = int(parts[1]) if len(parts) > 1 else lo
            if lo <= int(address) <= hi:
                return True
        except Exception:
            continue
    return False


def _build_modbus_request(function_code: int, address: int, value_or_count: int,
                          unit_id: int = 1, transaction_id: int = 1) -> bytes:
    fc = int(function_code)
    pdu = struct.pack(">BHH", fc, int(address) & 0xFFFF, int(value_or_count) & 0xFFFF)
    mbap = struct.pack(">HHHB", int(transaction_id) & 0xFFFF, 0, len(pdu) + 1, int(unit_id) & 0xFF)
    return mbap + pdu


def _build_modbus_read_response(unit_id: int, values: List[Any],
                                function_code: int = 3, transaction_id: int = 1) -> bytes:
    regs = []
    for v in values:
        try:
            regs.append(int(v) & 0xFFFF)
        except Exception:
            regs.append(0)
    body = b"".join(struct.pack(">H", r) for r in regs)
    pdu = bytes([int(function_code) & 0xFF, len(body)]) + body
    mbap = struct.pack(">HHHB", int(transaction_id) & 0xFFFF, 0, len(pdu) + 1, int(unit_id) & 0xFF)
    return mbap + pdu


# ---------------------------------------------------------------------------
# Raw Modbus/TCP fallback (offline-safe socket)
# ---------------------------------------------------------------------------

def modbus_raw_fallback(
    host: str,
    port: int = 502,
    unit_id: int = 1,
    function_code: int = 3,
    address: int = 0,
    count: int = 1,
    timeout: float = 2,
) -> Dict[str, Any]:
    """Minimal pure-Python Modbus/TCP request. Never raises; returns ok=False on error."""
    fc = int(function_code)
    out: Dict[str, Any] = {
        "ok": False,
        "function_code": fc,
        "address": int(address),
        "raw_hex": "",
    }
    sock = None
    try:
        t = max(0.1, float(timeout))
        req = _build_modbus_request(fc, address, count if fc in (1, 2, 3, 4) else count, unit_id)
        out["request_hex"] = req.hex()
        sock = socket.create_connection((str(host), int(port)), timeout=t)
        sock.settimeout(t)
        sock.sendall(req)
        resp = sock.recv(512)
        out["raw_hex"] = resp[:512].hex()
        if len(resp) < 7:
            out["error"] = "SHORT_RESPONSE"
            return out
        tx, proto, length = struct.unpack(">HHH", resp[:6])
        resp_unit = resp[6]
        pdu = resp[7:7 + max(0, length - 1)] if length > 1 else resp[7:]
        if not pdu:
            out["error"] = "EMPTY_PDU"
            return out
        resp_fc = pdu[0]
        if resp_fc & 0x80:
            out["function_code"] = resp_fc & 0x7F
            out["error"] = f"MODBUS_EXCEPTION_{pdu[1] if len(pdu) > 1 else 'UNKNOWN'}"
            return out
        out["function_code"] = int(resp_fc)
        out["unit_id"] = int(resp_unit)
        out["transaction_id"] = int(tx)
        if resp_fc in (3, 4):
            byte_count = pdu[1] if len(pdu) > 1 else 0
            data = pdu[2:2 + byte_count]
            regs = []
            for i in range(0, len(data) - 1, 2):
                regs.append(struct.unpack(">H", data[i:i + 2])[0])
            out["registers"] = regs
            out["ok"] = True
            return out
        if resp_fc in (1, 2):
            byte_count = pdu[1] if len(pdu) > 1 else 0
            data = pdu[2:2 + byte_count]
            bits = []
            for byte in data:
                for bit in range(8):
                    bits.append((byte >> bit) & 1)
            out["coils"] = bits
            out["ok"] = True
            return out
        if resp_fc in (5, 6, 15, 16) and len(pdu) >= 5:
            reg, val = struct.unpack(">HH", pdu[1:5])
            out["register"] = int(reg)
            out["value"] = int(val)
            out["ok"] = True
            return out
        out["ok"] = True
        return out
    except Exception as ex:
        out["error"] = str(ex)[:200]
        return out
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Shared persistence helpers
# ---------------------------------------------------------------------------

def _upsert_device(db, project: str, ip: str, fixture: Optional[Dict[str, Any]] = None,
                   port: Optional[int] = None, evidence_id: str = "",
                   extra_protocols: Optional[List[str]] = None) -> OTDevice:
    fixture = fixture or {}
    dev = db.query(OTDevice).filter(OTDevice.project == project, OTDevice.ip == ip).first()
    if not dev:
        dev = OTDevice(project=project, ip=ip)
        db.add(dev)

    device_id = str(fixture.get("device_id") or fixture.get("model") or "")
    vendor = str(fixture.get("vendor") or "")
    if not vendor and device_id:
        vendor = device_id.split()[0]
    model = str(fixture.get("model") or device_id or "")
    fw = str(fixture.get("firmware_version") or "")
    mac = str(fixture.get("mac") or "")

    if mac:
        dev.mac = mac
    if vendor:
        dev.vendor = vendor
    if model:
        dev.model = model
    if fw:
        dev.firmware_version = fw

    existing_protos = _loads(dev.protocols, [])
    if not isinstance(existing_protos, list):
        existing_protos = []
    fixture_protos = fixture.get("protocols") or []
    if isinstance(fixture_protos, str):
        fixture_protos = [fixture_protos]
    protos = sorted({str(p).upper() for p in existing_protos if p}
                    | {str(p).upper() for p in fixture_protos if p}
                    | {str(p).upper() for p in (extra_protocols or []) if p})
    dev.protocols = json.dumps(protos)

    existing_ports = _normalize_ports(dev.services_json)
    fixture_ports = _normalize_ports(fixture.get("services")) | _normalize_ports(fixture.get("open_ports"))
    all_ports = set(existing_ports) | set(fixture_ports)
    if port:
        try:
            all_ports.add(int(port))
        except Exception:
            pass
    dev.services_json = json.dumps(sorted(int(p) for p in all_ports if p))
    if evidence_id:
        dev.evidence_id = evidence_id
    return dev


def _upsert_endpoint(db, project: str, device_id: int, ip: str, port: int, protocol: str) -> None:
    ep = db.query(OTEndpoint).filter(
        OTEndpoint.project == project,
        OTEndpoint.ip == ip,
        OTEndpoint.port == int(port),
        OTEndpoint.protocol == protocol,
    ).first()
    if not ep:
        db.add(OTEndpoint(project=project, device_id=device_id or 0, ip=ip,
                          port=int(port), protocol=protocol))
    elif device_id and ep.device_id != device_id:
        ep.device_id = device_id


def _record_and_verify(project: str, category: str, title: str, severity: str,
                       evidence_id: str, evidence_text: str, db) -> Dict[str, Any]:
    res = record_finding(
        project=project,
        title=title,
        severity=severity,
        category=category,
        platform="OT",
        evidence_id=evidence_id,
        evidence_text=evidence_text,
        control_ref=std_control("OT", category),
        iec62443_ref=std_control("OT", category),
        db=db,
    )
    out: Dict[str, Any] = {
        "category": category,
        "title": title,
        "severity": severity,
        "evidence_id": evidence_id,
    }
    if res.get("status") == "created":
        fid = res["finding"]["id"]
        vres = verify_finding(finding_id=fid, db=db)
        out.update({
            "id": fid,
            "status": "created",
            "verdict": vres.get("verdict"),
            "oracle_name": vres.get("oracle_name"),
            "verification_status": vres.get("verification_status", ""),
        })
    else:
        out.update({"status": res.get("status"), "error": res.get("error_code", "")})
    return out


def _update_cells(project: str, campaign_id: str, target_id: str, target_kind: str,
                  vulnerable_categories: set, evidence_id: str, notes: str, db) -> None:
    ensure_cells(project, campaign_id, "OT", target_id, target_kind=target_kind, db=db)
    for cat in CATEGORIES:
        status = "VULNERABLE" if cat in vulnerable_categories else "TESTED"
        try:
            update_domain_cell(
                project=project, domain="OT", target_id=target_id, category=cat,
                status=status,
                evidence_id=evidence_id,
                notes=notes if status == "VULNERABLE" else "tested; no finding",
                db=db,
            )
        except Exception:
            continue


def _store_json_evidence(project: str, payload: Dict[str, Any], filename: str,
                         campaign_id: str, summary: Dict[str, Any], db) -> str:
    content = json.dumps(payload, sort_keys=True, default=str)
    ev = store_blob(
        project=project,
        kind="TOOL_OUTPUT",
        content=content,
        filename=filename,
        campaign_id=campaign_id or "",
        platform="OT",
        target_ref=filename,
        summary=summary,
        raw_excerpt=content,
        tool="domain_ot",
        tool_version="1.0",
        created_by="adapter",
        mime="application/json",
        db=db,
    )
    return ev.get("evidence_id", "")


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

_MODBUS_LIVE_SCRIPT = r'''
import json, socket, struct, sys

def main():
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        p = json.load(fh)
    host = p.get("host")
    port = int(p.get("port", 502))
    unit = int(p.get("unit_id", 1))
    timeout = float(p.get("timeout", 2))
    out = {"ok": False, "registers": [], "raw_hex": "", "protocol": "MODBUS"}
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    try:
        req = struct.pack(">HHHB", 1, 0, 6, unit & 0xFF) + struct.pack(">BHH", 3, 0, 1)
        s.sendall(req)
        resp = s.recv(512)
        out["raw_hex"] = resp[:512].hex()
        if len(resp) >= 11 and resp[7] == 3:
            out["registers"] = [struct.unpack(">H", resp[9:11])[0]]
        try:
            mei = struct.pack(">HHHB", 2, 0, 5, unit & 0xFF) + bytes([0x2B, 0x0E, 0x01, 0x00])
            s.sendall(mei)
            r2 = s.recv(1024)
            out["mei_hex"] = r2[:1024].hex()
            if len(r2) >= 13:
                pdu = r2[7:]
                if len(pdu) >= 7 and pdu[0] == 0x2B and pdu[1] == 0x0E:
                    num = pdu[6]
                    pos = 7
                    objs = {}
                    for _ in range(num):
                        if pos + 2 > len(pdu):
                            break
                        oid = pdu[pos]
                        ln = pdu[pos + 1]
                        pos += 2
                        val = pdu[pos:pos + ln]
                        pos += ln
                        objs[oid] = val.decode("ascii", "replace").strip("\x00 ")
                    out["objects"] = objs
                    out["vendor"] = objs.get(0, "")
                    out["product"] = objs.get(1, "")
                    out["firmware_version"] = objs.get(2, "")
                    out["device_id"] = objs.get(1, "") or objs.get(0, "")
        except Exception as ex:
            out["mei_error"] = str(ex)[:120]
        if out["registers"] or out.get("objects"):
            out["ok"] = True
    finally:
        s.close()
    print(json.dumps(out))

try:
    main()
except Exception as ex:
    print(json.dumps({"ok": False, "error": str(ex)[:200]}))
'''


def _modbus_live_worker(host: str, port: int = 502, unit_id: int = 1,
                        timeout: float = 1.0) -> Dict[str, Any]:
    res = _run_python_in_worker(
        _MODBUS_LIVE_SCRIPT,
        {"host": host, "port": int(port), "unit_id": int(unit_id), "timeout": float(timeout)},
        timeout=max(5, int(timeout) + 12),
    )
    if res.get("ok") and isinstance(res.get("result"), dict):
        parsed = dict(res["result"])
        parsed.setdefault("ok", True)
        return parsed
    return {"ok": False, "error": res.get("error") or "WORKER_MODBUS_FAILED"}


def discover_modbus(
    project: str,
    host: str,
    port: int = 502,
    unit_id: int = 1,
    registers: Optional[Any] = None,
    fixture: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    host = str(host or "").strip()
    chk = scope_policy.check(proj, host, "ot", port=port)
    if not chk.get("allowed"):
        return {
            "status": "OUT_OF_SCOPE",
            "reason": chk.get("reason", "OUT_OF_SCOPE"),
            "allowed": False,
            "findings": [],
            "evidence_id": "",
        }

    is_live = False
    if fixture is None:
        if not _live_enabled():
            return {
                "status": "SKIPPED_OFFLINE",
                "reason": "NO_FIXTURE_AND_LIVE_DISABLED",
                "findings": [],
                "evidence_id": "",
            }
        is_live = True
        live = None
        try:
            from backend import worker_exec as _we
            prov = _we.resolve_provider()
        except Exception:
            prov = "local"
        if prov == "docker":
            try:
                from backend.tool_provisioner import ensure as _ensure_modbus
                _cap = _ensure_modbus("ot.modbus", project=proj)
            except Exception:
                _cap = {}
            if (_cap or {}).get("status") in ("ready", "installed"):
                wr = _modbus_live_worker(host, port=port, unit_id=unit_id, timeout=0.5)
                if wr.get("ok"):
                    live = wr
        if live is None:
            live = modbus_raw_fallback(host, port=port, unit_id=unit_id, function_code=3,
                                       address=0, count=1, timeout=0.5)
        if not live.get("ok"):
            return {
                "status": "SKIPPED_OFFLINE",
                "reason": live.get("error", "LIVE_PROBE_FAILED"),
                "findings": [],
                "evidence_id": "",
            }
        vals = live.get("registers") or [0]
        fixture = {"registers": {0: vals[0]}, "unauth_read": True}
        if live.get("device_id") or live.get("product"):
            fixture["device_id"] = live.get("device_id") or live.get("product")
        if live.get("vendor"):
            fixture["vendor"] = live.get("vendor")
        if live.get("firmware_version"):
            fixture["firmware_version"] = live.get("firmware_version")

    fixture = dict(fixture or {})
    device_id_str = str(fixture.get("device_id") or fixture.get("model") or "")
    fw = str(fixture.get("firmware_version") or "")
    vendor = str(fixture.get("vendor") or (device_id_str.split()[0] if device_id_str else ""))
    unauth_read = bool(fixture.get("unauth_read") is True or fixture.get("read_success") is True)
    default_creds = bool(fixture.get("default_creds") or fixture.get("default_credentials"))

    raw_registers = fixture.get("registers")
    if raw_registers is None and registers is not None:
        raw_registers = registers
    reg_map: Dict[int, Any] = {}
    if isinstance(raw_registers, dict):
        for k, v in raw_registers.items():
            try:
                reg_map[int(k)] = v
            except Exception:
                continue
    elif isinstance(raw_registers, (list, tuple)):
        if raw_registers and all(isinstance(x, (list, tuple)) and len(x) >= 2 for x in raw_registers):
            for pair in raw_registers:
                try:
                    reg_map[int(pair[0])] = pair[1]
                except Exception:
                    continue
        else:
            for idx, val in enumerate(raw_registers):
                reg_map[idx] = val

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        tx = int(fixture.get("transaction_id", 1) or 1)
        reg_values = [reg_map[k] for k in sorted(reg_map)]
        req_bytes = _build_modbus_request(3, 0, max(1, len(reg_values)), unit_id=unit_id,
                                          transaction_id=tx)
        resp_bytes = _build_modbus_read_response(unit_id, reg_values or [0],
                                                 function_code=3, transaction_id=tx)

        parsed = {
            "protocol": "MODBUS",
            "device_id": device_id_str,
            "firmware_version": fw,
            "vendor": vendor,
            "registers": {str(k): reg_map[k] for k in sorted(reg_map)},
            "unauth_read": unauth_read,
            "read_success": unauth_read,
            "default_creds": default_creds,
            "unit_id": int(unit_id),
        }
        exchange = store_exchange(
            project=proj,
            dst=host,
            dst_port=int(port),
            src=str(fixture.get("src") or "ot-engineer-station"),
            src_port=0,
            protocol="MODBUS",
            transport="tcp",
            request=req_bytes,
            response=resp_bytes,
            parsed=parsed,
            status="ok",
            duration_ms=0,
            tool="domain_ot",
            tool_version="1.0",
            campaign_id=campaign_id,
            platform="OT",
            target_ref=f"{host}:{port}",
            db=db,
        )
        ex_ev_id = exchange.get("evidence_id", "")

        summary = {
            "verified": True,
            "protocol": "MODBUS",
            "device_id": device_id_str,
            "firmware_version": fw,
            "registers": {str(k): reg_map[k] for k in sorted(reg_map)},
            "unauth_read": unauth_read,
            "read_success": unauth_read,
            "default_creds": default_creds,
            "ports": [int(port)],
            "host": host,
            "port": int(port),
            "unit_id": int(unit_id),
            "vendor": vendor,
        }
        inventory_payload = {
            "host": host, "port": int(port), "unit_id": int(unit_id),
            "device_id": device_id_str, "firmware_version": fw, "vendor": vendor,
            "registers": {str(k): reg_map[k] for k in sorted(reg_map)},
            "unauth_read": unauth_read, "default_creds": default_creds,
            "protocol": "MODBUS",
        }
        ev_id = _store_json_evidence(
            proj, inventory_payload, f"modbus_discover_{host}_{port}.json",
            campaign_id, summary, db,
        )
        verify_evidence(ev_id, db=db)

        dev = _upsert_device(db, proj, host, fixture=fixture, port=port,
                             evidence_id=ev_id, extra_protocols=["MODBUS"])
        db.flush()
        _upsert_endpoint(db, proj, dev.id, host, int(port), "MODBUS")

        scope = scope_policy.load_scope(proj)
        for addr in sorted(reg_map):
            allowed = _register_allowed(scope, addr, "holding_register")
            pm = db.query(OTPointMap).filter(
                OTPointMap.project == proj,
                OTPointMap.device_id == dev.id,
                OTPointMap.function == "holding_register",
                OTPointMap.address_start == int(addr),
                OTPointMap.address_end == int(addr),
            ).first()
            if not pm:
                pm = OTPointMap(
                    project=proj, device_id=dev.id, function="holding_register",
                    address_start=int(addr), address_end=int(addr), access="r",
                )
                db.add(pm)
            pm.observed_value = str(reg_map[addr])
            pm.scope_allowed = bool(allowed)
        db.commit()

        findings: List[Dict[str, Any]] = []
        ev_text = json.dumps(inventory_payload, default=str)
        if device_id_str:
            findings.append(_record_and_verify(
                proj, "IDENTIFICATION_EXPOSURE",
                f"OT device identification exposed: {device_id_str}",
                "LOW", ev_id, ev_text, db,
            ))
        if unauth_read:
            findings.append(_record_and_verify(
                proj, "UNAUTH_READ",
                f"Unauthenticated Modbus register read succeeded on {host}:{port}",
                "HIGH", ev_id, ev_text, db,
            ))
        findings.append(_record_and_verify(
            proj, "PLAINTEXT_PROTOCOL",
            "Modbus/TCP is unauthenticated plaintext",
            "MEDIUM", ev_id, ev_text, db,
        ))
        if default_creds:
            findings.append(_record_and_verify(
                proj, "DEFAULT_CREDS",
                f"Default credentials accepted on OT device {host}",
                "CRITICAL", ev_id, ev_text, db,
            ))
        if is_live:
            try:
                live_cves = _match_cves(db, proj, fixture)
            except Exception:
                live_cves = []
            if live_cves:
                cve_f = _store_cve_finding(
                    proj, host, "MODBUS", fixture, live_cves, campaign_id, db,
                )
                if cve_f:
                    findings.append(cve_f)

        vulnerable = {f["category"] for f in findings if f.get("status") == "created"}
        _update_cells(proj, campaign_id, host, "device", vulnerable, ev_id,
                      notes=f"modbus discovery {host}:{port}", db=db)

        return {
            "status": "DONE",
            "host": host,
            "port": int(port),
            "device_id": dev.id,
            "device_identification": device_id_str,
            "firmware_version": fw,
            "registers": {str(k): reg_map[k] for k in sorted(reg_map)},
            "evidence_id": ev_id,
            "exchange_evidence_id": ex_ev_id,
            "findings": findings,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# Guarded write
# ---------------------------------------------------------------------------

def write_register(
    project: str,
    host: str,
    port: int = 502,
    unit_id: int = 1,
    address: int = 0,
    value: int = 1,
    function: str = "holding_register",
    fixture: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    host = str(host or "").strip()
    endpoint = f"{host}:{int(port)}"

    # HARD GATE: scope check before any state change / evidence.
    chk = scope_policy.check_ot_write(proj, endpoint, register=address, function=function)
    if not chk.get("allowed"):
        return {
            "status": "DENIED",
            "allowed": False,
            "reason": chk.get("reason", "OUT_OF_SCOPE"),
            "host": host,
            "port": int(port),
            "address": int(address),
            "function": function,
            "evidence_id": "",
            "finding_id": None,
        }

    # HITL gate: live OT writes require operator approval (fixture flows auto-approved).
    try:
        from backend.hitl import gate as _hitl_gate
        _hg = _hitl_gate(
            proj, "ot_write", endpoint,
            {"address": int(address), "value": int(value), "function": function},
            campaign_id=campaign_id, risk_level="CRITICAL", fixture=(fixture is not None),
        )
        if not _hg.get("approved"):
            return {
                "status": "PENDING_APPROVAL" if _hg.get("status") == "PENDING_APPROVAL" else "DENIED",
                "allowed": False,
                "reason": _hg.get("reason", "HITL_APPROVAL_REQUIRED"),
                "request_id": _hg.get("request_id", ""),
                "host": host, "port": int(port), "address": int(address), "function": function,
                "evidence_id": "", "finding_id": None,
            }
    except Exception:
        return {
            "status": "DENIED",
            "allowed": False,
            "reason": "HITL_UNAVAILABLE",
            "host": host,
            "port": int(port),
            "address": int(address),
            "function": function,
            "evidence_id": "",
            "finding_id": None,
        }

    if fixture is None:
        if not _live_enabled():
            return {
                "status": "SKIPPED_OFFLINE",
                "allowed": True,
                "reason": "NO_FIXTURE_AND_LIVE_DISABLED",
                "host": host,
                "evidence_id": "",
            }
        live = modbus_raw_fallback(host, port=port, unit_id=unit_id, function_code=6,
                                   address=address, count=value, timeout=0.5)
        if not live.get("ok"):
            return {"status": "SKIPPED_OFFLINE", "allowed": True,
                    "reason": live.get("error", "LIVE_WRITE_FAILED"), "evidence_id": ""}
        fixture = {"before": 0, "after": int(value)}

    fixture = dict(fixture or {})
    before = fixture.get("before")
    if before is None:
        before = fixture.get("value_before", 0)
    after = fixture.get("after")
    if after is None:
        after = value
    write_confirmed = before != after
    device_id_str = str(fixture.get("device_id") or fixture.get("model") or "")

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        tx = int(fixture.get("transaction_id", 1) or 1)
        req_bytes = _build_modbus_request(6, address, int(value) & 0xFFFF,
                                          unit_id=unit_id, transaction_id=tx)
        resp_bytes = req_bytes  # fc 6 echo response

        parsed = {
            "protocol": "MODBUS",
            "function": "write",
            "register": int(address),
            "address": int(address),
            "before": before,
            "after": after,
            "value": int(value),
            "write_confirmed": bool(write_confirmed),
            "register_type": function,
            "register_function": function,
            "device_id": device_id_str,
        }
        exchange = store_exchange(
            project=proj,
            dst=host,
            dst_port=int(port),
            src=str(fixture.get("src") or "ot-engineer-station"),
            src_port=0,
            protocol="MODBUS",
            transport="tcp",
            request=req_bytes,
            response=resp_bytes,
            parsed=parsed,
            status="ok",
            duration_ms=0,
            tool="domain_ot",
            tool_version="1.0",
            campaign_id=campaign_id,
            platform="OT",
            target_ref=endpoint,
            db=db,
        )
        summary = {
            "verified": True,
            "protocol": "MODBUS",
            "write_confirmed": bool(write_confirmed),
            "before": before,
            "after": after,
            "register": int(address),
            "address": int(address),
            "value": int(value),
            "function": function,
            "register_type": function,
            "register_function": function,
            "device_id": device_id_str,
            "host": host,
            "port": int(port),
        }
        ev_id = _store_json_evidence(
            proj, parsed, f"modbus_write_{host}_{port}_{address}.json",
            campaign_id, summary, db,
        )
        verify_evidence(ev_id, db=db)

        dev = _upsert_device(db, proj, host, fixture=fixture, port=port,
                             evidence_id=ev_id, extra_protocols=["MODBUS"])
        db.flush()
        _upsert_endpoint(db, proj, dev.id, host, int(port), "MODBUS")

        maps = db.query(OTPointMap).filter(
            OTPointMap.project == proj,
            OTPointMap.device_id == dev.id,
        ).all()
        pm = None
        for cand in maps:
            try:
                lo = int(cand.address_start or 0)
                hi = int(cand.address_end if cand.address_end is not None else lo)
                if hi < lo:
                    lo, hi = hi, lo
            except Exception:
                continue
            if lo <= int(address) <= hi and (cand.function or "holding_register") == function:
                pm = cand
                break
        if pm is None:
            pm = OTPointMap(
                project=proj, device_id=dev.id, function=function,
                address_start=int(address), address_end=int(address), access="rw",
            )
            db.add(pm)
        pm.observed_value = str(after)
        pm.scope_allowed = True
        pm.access = "rw"
        db.commit()

        finding = _record_and_verify(
            proj, "UNAUTH_WRITE",
            f"Unauthenticated {function} write at register {address} ({before}->{after})",
            "CRITICAL", ev_id,
            json.dumps(parsed, default=str), db,
        )
        ensure_cells(proj, campaign_id, "OT", host, target_kind="device", db=db)
        update_domain_cell(
            project=proj, domain="OT", target_id=host, category="UNAUTH_WRITE",
            status="VULNERABLE", evidence_id=ev_id,
            notes=f"write confirmed {before}->{after}", db=db,
        )

        return {
            "status": "DONE",
            "allowed": True,
            "host": host,
            "port": int(port),
            "address": int(address),
            "value": int(value),
            "function": function,
            "before": before,
            "after": after,
            "write_confirmed": bool(write_confirmed),
            "evidence_id": ev_id,
            "exchange_evidence_id": exchange.get("evidence_id", ""),
            "finding_id": finding.get("id"),
            "finding": finding,
            "verdict": finding.get("verdict"),
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# Pure-Python OT protocol helpers (offline-testable, no third-party deps)
# ---------------------------------------------------------------------------

def build_s7_iso_cotp_cr() -> bytes:
    """ISO-on-TCP TPKT + COTP Connection Request for Siemens S7 (port 102)."""
    cotp = bytes.fromhex("11E00000000100C1020100C2020102C0010A")
    return bytes.fromhex("03000016") + cotp


def _s7_cotp_probe(host: str, port: int = 102, timeout: float = 3) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": False, "protocol": "S7", "raw_hex": "",
                           "cotp_type": "", "request_hex": ""}
    sock = None
    try:
        req = build_s7_iso_cotp_cr()
        out["request_hex"] = req.hex()
        t = max(0.1, float(timeout))
        sock = socket.create_connection((str(host), int(port)), timeout=t)
        sock.settimeout(t)
        sock.sendall(req)
        data = sock.recv(128)
        out["raw_hex"] = (data or b"")[:128].hex()
        if len(data) >= 6 and data[0] == 0x03:
            out["ok"] = True
            pdu_type = data[5]
            if pdu_type == 0xD0:
                out["cotp_type"] = "CC"
            elif pdu_type == 0xE0:
                out["cotp_type"] = "CR"
            else:
                out["cotp_type"] = f"0x{pdu_type:02x}"
            out["s7_indication"] = bool(pdu_type == 0xD0 or b"\x03\x00" in data)
        else:
            out["error"] = "NO_COTP_RESPONSE"
        return out
    except Exception as ex:
        out["error"] = str(ex)[:200]
        return out
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def probe_s7(
    project: str,
    host: str,
    port: int = 102,
    timeout: int = 3,
    fixture: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    host = str(host or "").strip()
    port = int(port or 102)
    chk = scope_policy.check(proj, host, "ot", port=port)
    if not chk.get("allowed"):
        return _out_of_scope_result(chk, host=host, port=port, protocol="S7")

    raw_hex = ""
    cotp_connected = False
    if fixture is None:
        if not _live_enabled():
            return _skipped_offline("NO_FIXTURE_AND_LIVE_DISABLED",
                                    host=host, port=port, protocol="S7")
        live = _s7_cotp_probe(host, port=port, timeout=timeout)
        if not live.get("ok"):
            return _probe_error(live.get("error") or "S7_PROBE_FAILED",
                                host=host, port=port, protocol="S7")
        raw_hex = live.get("raw_hex", "")
        cotp_connected = bool(live.get("s7_indication") or live.get("cotp_type") == "CC")
        fixture = {
            "ok": True,
            "device_id": "S7 (COTP connected)",
            "cotp_connected": cotp_connected,
            "cotp_type": live.get("cotp_type", ""),
        }
    fixture = dict(fixture or {})
    if fixture.get("ok") is False:
        return _probe_error(fixture.get("error") or "FIXTURE_NOT_OK",
                            host=host, port=port, protocol="S7")

    device_id = str(fixture.get("device_id") or fixture.get("model") or "")
    module_type = str(fixture.get("module_type") or "")
    order_number = str(fixture.get("order_number") or "")
    serial = str(fixture.get("serial") or "")
    fw = str(fixture.get("firmware_version") or "")
    vendor = str(fixture.get("vendor") or "")
    if not vendor and "siemens" in (device_id + " " + module_type).lower():
        vendor = "Siemens"
    if not device_id:
        device_id = module_type or serial or "S7 device"

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        cves = _match_cves(db, proj, fixture)
        summary: Dict[str, Any] = {
            "verified": True,
            "protocol": "S7",
            "plaintext": True,
            "device_id": device_id,
            "firmware_version": fw,
            "vendor": vendor,
            "module_type": module_type,
            "order_number": order_number,
            "serial": serial,
            "cotp_connected": bool(cotp_connected or fixture.get("cotp_connected")),
            "host": host,
            "port": port,
        }
        if raw_hex:
            summary["raw_hex"] = raw_hex
        if cves:
            summary["cve_id"] = cves[0].get("cve_id", "")
            summary["cves"] = cves
            summary["cve_ids"] = [c.get("cve_id") for c in cves if c.get("cve_id")]
        specs: List[Dict[str, str]] = []
        if device_id or module_type or order_number or serial:
            specs.append({
                "category": "IDENTIFICATION_EXPOSURE",
                "title": f"S7 device identification exposed: {device_id}",
                "severity": "LOW",
            })
        specs.append({
            "category": "PLAINTEXT_PROTOCOL",
            "title": "Siemens S7 protocol is unauthenticated plaintext",
            "severity": "MEDIUM",
        })
        if cves:
            sev = "CRITICAL" if any(str(c.get("severity", "")).upper() == "CRITICAL" for c in cves) else "HIGH"
            specs.append({
                "category": "FIRMWARE_VERSION_CVE",
                "title": f"S7 firmware {fw or 'unknown'} affected by {', '.join(summary['cve_ids'])}",
                "severity": sev,
            })
        payload = {"protocol": "S7", "host": host, "port": port,
                   "device_id": device_id, "module_type": module_type,
                   "order_number": order_number, "serial": serial,
                   "firmware_version": fw, "vendor": vendor,
                   "cotp_connected": summary["cotp_connected"]}
        if raw_hex:
            payload["raw_hex"] = raw_hex
        dev_fixture = {**fixture, "device_id": device_id, "vendor": vendor,
                       "firmware_version": fw}
        ev_id, dev_pk, findings = _probe_persist(
            proj, host, port, "S7", dev_fixture, payload, summary, specs,
            campaign_id, db,
        )
        return {
            "status": "DONE",
            "protocol": "S7",
            "host": host,
            "port": port,
            "device_id": dev_pk,
            "device_identification": device_id,
            "firmware_version": fw,
            "cotp_connected": summary["cotp_connected"],
            "evidence_id": ev_id,
            "findings": findings,
        }
    except Exception as ex:
        db.rollback()
        return _probe_error(str(ex), host=host, port=port, protocol="S7")
    finally:
        if close_db:
            db.close()


def _dnp3_crc(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA6BC
            else:
                crc >>= 1
    return (~crc) & 0xFFFF


def build_dnp3_link_status_request() -> bytes:
    """DNP3 data-link frame: Request Link Status (FC 9), dst 0, src 1."""
    header = bytes([0x05, 0x64, 0x05, 0xC9, 0x00, 0x00, 0x01, 0x00])
    crc = _dnp3_crc(header)
    return header + struct.pack("<H", crc)


def parse_dnp3_link_status(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": False, "protocol": "DNP3"}
    if not data or len(data) < 10:
        return out
    raw = bytes(data)
    if raw[0] != 0x05 or raw[1] != 0x64:
        return out
    length = raw[2]
    control = raw[3]
    out.update({
        "ok": True,
        "length": length,
        "control": control,
        "function_code": control & 0x0F,
        "dest": raw[4] | (raw[5] << 8),
        "src": raw[6] | (raw[7] << 8),
        "crc_ok": struct.unpack("<H", raw[8:10])[0] == _dnp3_crc(raw[:8]),
    })
    return out


def _dnp3_live_probe(host: str, port: int = 20000, timeout: float = 3) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": False, "protocol": "DNP3", "raw_hex": ""}
    sock = None
    try:
        t = max(0.1, float(timeout))
        req = build_dnp3_link_status_request()
        out["request_hex"] = req.hex()
        sock = socket.create_connection((str(host), int(port)), timeout=t)
        sock.settimeout(t)
        sock.sendall(req)
        data = sock.recv(64)
        out["raw_hex"] = (data or b"")[:64].hex()
        parsed = parse_dnp3_link_status(data)
        if parsed.get("ok"):
            out["ok"] = True
            out["parsed"] = parsed
        else:
            out["error"] = "NO_DNP3_RESPONSE"
        return out
    except Exception as ex:
        out["error"] = str(ex)[:200]
        return out
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def probe_dnp3(
    project: str,
    host: str,
    port: int = 20000,
    timeout: int = 3,
    fixture: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    host = str(host or "").strip()
    port = int(port or 20000)
    chk = scope_policy.check(proj, host, "ot", port=port)
    if not chk.get("allowed"):
        return _out_of_scope_result(chk, host=host, port=port, protocol="DNP3")

    raw_hex = ""
    if fixture is None:
        if not _live_enabled():
            return _skipped_offline("NO_FIXTURE_AND_LIVE_DISABLED",
                                    host=host, port=port, protocol="DNP3")
        live = _dnp3_live_probe(host, port=port, timeout=timeout)
        if not live.get("ok"):
            return _probe_error(live.get("error") or "DNP3_PROBE_FAILED",
                                host=host, port=port, protocol="DNP3")
        parsed = live.get("parsed") or {}
        raw_hex = live.get("raw_hex", "")
        fixture = {
            "ok": True,
            "link_status": "online",
            "outstation": f"0x{int(parsed.get('src') or 0):04x}",
            "master": "local-probe",
        }
    fixture = dict(fixture or {})
    if fixture.get("ok") is False:
        return _probe_error(fixture.get("error") or "FIXTURE_NOT_OK",
                            host=host, port=port, protocol="DNP3")

    link_status = str(fixture.get("link_status") or "online")
    master = str(fixture.get("master") or "")
    outstation = str(fixture.get("outstation") or "")
    device_id = str(fixture.get("device_id") or outstation or master or "DNP3 outstation")
    default_creds = bool(fixture.get("default_creds") or fixture.get("default_credentials"))

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        summary: Dict[str, Any] = {
            "verified": True,
            "protocol": "DNP3",
            "plaintext": True,
            "device_id": device_id,
            "link_status": link_status,
            "master": master,
            "outstation": outstation,
            "default_creds": default_creds,
            "host": host,
            "port": port,
        }
        if raw_hex:
            summary["raw_hex"] = raw_hex
        specs: List[Dict[str, str]] = [
            {
                "category": "IDENTIFICATION_EXPOSURE",
                "title": f"DNP3 link identification exposed: {device_id} ({link_status})",
                "severity": "LOW",
            },
            {
                "category": "PLAINTEXT_PROTOCOL",
                "title": "DNP3 link is unauthenticated plaintext",
                "severity": "MEDIUM",
            },
        ]
        if default_creds:
            specs.append({
                "category": "DEFAULT_CREDS",
                "title": f"Default credentials accepted on OT device {host}",
                "severity": "CRITICAL",
            })
        payload = {"protocol": "DNP3", "host": host, "port": port,
                   "device_id": device_id, "link_status": link_status,
                   "master": master, "outstation": outstation,
                   "default_creds": default_creds}
        if raw_hex:
            payload["raw_hex"] = raw_hex
        dev_fixture = {**fixture, "device_id": device_id}
        ev_id, dev_pk, findings = _probe_persist(
            proj, host, port, "DNP3", dev_fixture, payload, summary, specs,
            campaign_id, db,
        )
        return {
            "status": "DONE",
            "protocol": "DNP3",
            "host": host,
            "port": port,
            "device_id": dev_pk,
            "device_identification": device_id,
            "link_status": link_status,
            "evidence_id": ev_id,
            "findings": findings,
        }
    except Exception as ex:
        db.rollback()
        return _probe_error(str(ex), host=host, port=port, protocol="DNP3")
    finally:
        if close_db:
            db.close()


def build_bacnet_whois() -> bytes:
    """BVLC + NPDU + BACnet Unconfirmed-Request Who-Is (UDP 47808)."""
    return bytes.fromhex("810A000801001008")


def parse_bacnet_iam(data: bytes) -> Dict[str, Any]:
    """Minimal BACnet I-Am APDU parser: object identifier, max APDU, vendor id."""
    out: Dict[str, Any] = {
        "ok": False, "protocol": "BACNET", "device_id": "",
        "object_type": None, "object_instance": None,
        "max_apdu": None, "vendor_id": None,
        "pdu_type": None, "service_choice": None,
    }
    if not data:
        return out
    raw = bytes(data)
    offset = 0
    if len(raw) >= 4 and raw[0] == 0x81:
        out["bvlc_length"] = int.from_bytes(raw[2:4], "big")
        offset = 4
    if offset + 2 > len(raw):
        return out
    if raw[offset] == 0x01:
        ctrl = raw[offset + 1]
        offset += 2
        if ctrl & 0x20:
            offset += 3
        if ctrl & 0x08:
            offset += 3
        if ctrl & 0x20:
            offset += 1
    if offset + 2 > len(raw):
        return out
    apdu = raw[offset:]
    pdu_type = (apdu[0] >> 4) & 0x0F
    service_choice = apdu[0] & 0x0F
    out["pdu_type"] = pdu_type
    out["service_choice"] = service_choice
    if pdu_type != 1 or service_choice != 0:
        return out
    pos = 2
    if pos + 5 <= len(apdu) and apdu[pos] == 0xC4:
        oid = int.from_bytes(apdu[pos + 1:pos + 5], "big")
        out["object_type"] = oid >> 22
        out["object_instance"] = oid & 0x3FFFFF
        pos += 5
    vals: List[Tuple[int, Optional[int]]] = []
    while pos < len(apdu):
        b = apdu[pos]
        if (b & 0x08) == 0:
            tag = b >> 4
            ln = b & 0x07
            pos += 1
            if ln == 5:
                if pos >= len(apdu):
                    break
                ln = apdu[pos]
                pos += 1
            val = int.from_bytes(apdu[pos:pos + ln], "big") if pos + ln <= len(apdu) else None
            pos += ln
            vals.append((tag, val))
        else:
            pos += 1
    unsigned = [v for t, v in vals if t == 2 and v is not None]
    if unsigned:
        out["max_apdu"] = unsigned[0]
    if len(unsigned) > 1:
        out["vendor_id"] = unsigned[1]
    out["ok"] = True
    inst = out.get("object_instance")
    out["device_id"] = f"BACnet Device {inst}" if inst is not None else "BACnet Device"
    return out


def _bacnet_live_probe(host: str, port: int = 47808, timeout: float = 3) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": False, "protocol": "BACNET", "raw_hex": ""}
    sock = None
    try:
        t = max(0.1, float(timeout))
        req = build_bacnet_whois()
        out["request_hex"] = req.hex()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(t)
        sock.sendto(req, (str(host), int(port)))
        data, addr = sock.recvfrom(1500)
        out["raw_hex"] = data[:1500].hex()
        out["peer"] = f"{addr[0]}:{addr[1]}" if addr else ""
        parsed = parse_bacnet_iam(data)
        if parsed.get("ok"):
            out["ok"] = True
            out["parsed"] = parsed
        else:
            out["error"] = "NO_BACNET_IAM_RESPONSE"
        return out
    except Exception as ex:
        out["error"] = str(ex)[:200]
        return out
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def probe_bacnet(
    project: str,
    host: str,
    port: int = 47808,
    timeout: int = 3,
    fixture: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    host = str(host or "").strip()
    port = int(port or 47808)
    chk = scope_policy.check(proj, host, "ot", port=port)
    if not chk.get("allowed"):
        return _out_of_scope_result(chk, host=host, port=port, protocol="BACNET")

    raw_hex = ""
    parsed_iam: Dict[str, Any] = {}
    if fixture is None:
        if not _live_enabled():
            return _skipped_offline("NO_FIXTURE_AND_LIVE_DISABLED",
                                    host=host, port=port, protocol="BACNET")
        live = _bacnet_live_probe(host, port=port, timeout=timeout)
        if not live.get("ok"):
            return _probe_error(live.get("error") or "BACNET_PROBE_FAILED",
                                host=host, port=port, protocol="BACNET")
        raw_hex = live.get("raw_hex", "")
        parsed_iam = live.get("parsed") or {}
        fixture = {
            "ok": True,
            "device_id": parsed_iam.get("device_id") or "BACnet Device",
            "max_apdu": parsed_iam.get("max_apdu"),
            "vendor_id": parsed_iam.get("vendor_id"),
            "unauth_read": True,
        }
    fixture = dict(fixture or {})
    if fixture.get("ok") is False:
        return _probe_error(fixture.get("error") or "FIXTURE_NOT_OK",
                            host=host, port=port, protocol="BACNET")
    if fixture.get("raw_hex"):
        try:
            raw_hex = str(fixture.get("raw_hex"))
            parsed_iam = parse_bacnet_iam(bytes.fromhex(raw_hex))
        except Exception:
            parsed_iam = {}

    device_id = str(fixture.get("device_id") or parsed_iam.get("device_id") or "BACnet Device")
    vendor = str(fixture.get("vendor") or "")
    if not vendor and fixture.get("vendor_id") is not None:
        vendor = f"vendor_{fixture.get('vendor_id')}"
    model = str(fixture.get("model") or "")
    unauth_read = bool(fixture.get("unauth_read") is True or fixture.get("read_success") is True)
    default_creds = bool(fixture.get("default_creds") or fixture.get("default_credentials"))
    max_apdu = fixture.get("max_apdu", parsed_iam.get("max_apdu"))

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        summary: Dict[str, Any] = {
            "verified": True,
            "protocol": "BACNET",
            "plaintext": True,
            "device_id": device_id,
            "vendor": vendor,
            "model": model,
            "max_apdu": max_apdu,
            "unauth_read": unauth_read,
            "read_success": unauth_read,
            "default_creds": default_creds,
            "host": host,
            "port": port,
        }
        if raw_hex:
            summary["raw_hex"] = raw_hex
        specs: List[Dict[str, str]] = [{
            "category": "IDENTIFICATION_EXPOSURE",
            "title": f"BACnet device identification exposed: {device_id}",
            "severity": "LOW",
        }]
        if unauth_read:
            specs.append({
                "category": "UNAUTH_READ",
                "title": f"Unauthenticated BACnet read succeeded on {host}:{port}",
                "severity": "HIGH",
            })
        specs.append({
            "category": "PLAINTEXT_PROTOCOL",
            "title": "BACnet/IP is unauthenticated plaintext",
            "severity": "MEDIUM",
        })
        if default_creds:
            specs.append({
                "category": "DEFAULT_CREDS",
                "title": f"Default credentials accepted on OT device {host}",
                "severity": "CRITICAL",
            })
        payload = {"protocol": "BACNET", "host": host, "port": port,
                   "device_id": device_id, "vendor": vendor, "model": model,
                   "max_apdu": max_apdu, "unauth_read": unauth_read,
                   "default_creds": default_creds}
        if raw_hex:
            payload["raw_hex"] = raw_hex
        dev_fixture = {**fixture, "device_id": device_id, "vendor": vendor,
                       "model": model or device_id}
        ev_id, dev_pk, findings = _probe_persist(
            proj, host, port, "BACNET", dev_fixture, payload, summary, specs,
            campaign_id, db,
        )
        return {
            "status": "DONE",
            "protocol": "BACNET",
            "host": host,
            "port": port,
            "device_id": dev_pk,
            "device_identification": device_id,
            "vendor": vendor,
            "max_apdu": max_apdu,
            "unauth_read": unauth_read,
            "evidence_id": ev_id,
            "findings": findings,
        }
    except Exception as ex:
        db.rollback()
        return _probe_error(str(ex), host=host, port=port, protocol="BACNET")
    finally:
        if close_db:
            db.close()


def build_enip_list_identity() -> bytes:
    """EtherNet/IP 24-byte encapsulation ListIdentity request (port 44818)."""
    return struct.pack("<HHII8sI", 0x0063, 0, 0, 0, b"\x00" * 8, 0)


def parse_enip_list_identity(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": False, "protocol": "ENIP",
        "command": None, "vendor_id": None, "device_type": None,
        "product_code": None, "revision": "", "serial": None,
        "product_name": "", "device_id": "",
    }
    if not data or len(data) < 24:
        return out
    raw = bytes(data)
    try:
        command, length, session, status, ctx, options = struct.unpack("<HHII8sI", raw[:24])
        out.update({"command": command, "length": length, "session": session, "status": status})
        pos = 24
        if pos + 2 > len(raw):
            return out
        item_count = struct.unpack("<H", raw[pos:pos + 2])[0]
        pos += 2
        out["item_count"] = item_count
        for _ in range(max(0, item_count)):
            if pos + 4 > len(raw):
                break
            item_type, item_len = struct.unpack("<HH", raw[pos:pos + 4])
            pos += 4
            item_data = raw[pos:pos + item_len]
            pos += item_len
            if item_type != 0x000C or len(item_data) < 33:
                continue
            d = item_data
            vendor_id, device_type, product_code = struct.unpack("<HHH", d[18:24])
            rev_major, rev_minor = d[24], d[25]
            serial = struct.unpack("<I", d[28:32])[0]
            name_len = min(d[32], max(0, len(d) - 33))
            name = d[33:33 + name_len].decode("ascii", "replace").strip("\x00 ")
            out.update({
                "ok": True,
                "vendor_id": vendor_id,
                "device_type": device_type,
                "product_code": product_code,
                "revision": f"{rev_major}.{rev_minor}",
                "revision_major": rev_major,
                "revision_minor": rev_minor,
                "serial": serial,
                "product_name": name,
                "device_id": name or f"EtherNet/IP device {vendor_id}",
            })
            # merge identity item if present
            extra_len = len(item_data) - (33 + name_len)
            if extra_len >= 2:
                try:
                    state = item_data[33 + name_len]
                    out["state"] = state
                except Exception:
                    pass
            return out
        out["ok"] = False
        return out
    except Exception:
        return out


def _enip_live_probe(host: str, port: int = 44818, timeout: float = 3) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": False, "protocol": "ENIP", "raw_hex": ""}
    sock = None
    try:
        t = max(0.1, float(timeout))
        req = build_enip_list_identity()
        out["request_hex"] = req.hex()
        sock = socket.create_connection((str(host), int(port)), timeout=t)
        sock.settimeout(t)
        sock.sendall(req)
        data = sock.recv(2048)
        out["raw_hex"] = (data or b"")[:2048].hex()
        parsed = parse_enip_list_identity(data)
        if parsed.get("ok"):
            out["ok"] = True
            out["parsed"] = parsed
        else:
            out["error"] = "NO_ENIP_IDENTITY_RESPONSE"
        return out
    except Exception as ex:
        out["error"] = str(ex)[:200]
        return out
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def probe_enip(
    project: str,
    host: str,
    port: int = 44818,
    timeout: int = 3,
    fixture: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    host = str(host or "").strip()
    port = int(port or 44818)
    chk = scope_policy.check(proj, host, "ot", port=port)
    if not chk.get("allowed"):
        return _out_of_scope_result(chk, host=host, port=port, protocol="ENIP")

    raw_hex = ""
    parsed_enip: Dict[str, Any] = {}
    if fixture is None:
        if not _live_enabled():
            return _skipped_offline("NO_FIXTURE_AND_LIVE_DISABLED",
                                    host=host, port=port, protocol="ENIP")
        live = _enip_live_probe(host, port=port, timeout=timeout)
        if not live.get("ok"):
            return _probe_error(live.get("error") or "ENIP_PROBE_FAILED",
                                host=host, port=port, protocol="ENIP")
        raw_hex = live.get("raw_hex", "")
        parsed_enip = live.get("parsed") or {}
        fixture = {
            "ok": True,
            "vendor_id": parsed_enip.get("vendor_id"),
            "product_name": parsed_enip.get("product_name") or parsed_enip.get("device_id") or "",
            "revision": parsed_enip.get("revision", ""),
            "device_type": parsed_enip.get("device_type"),
            "product_code": parsed_enip.get("product_code"),
            "serial": parsed_enip.get("serial"),
            "unauth_read": True,
        }
    fixture = dict(fixture or {})
    if fixture.get("ok") is False:
        return _probe_error(fixture.get("error") or "FIXTURE_NOT_OK",
                            host=host, port=port, protocol="ENIP")
    if fixture.get("raw_hex"):
        try:
            raw_hex = str(fixture.get("raw_hex"))
            parsed_enip = parse_enip_list_identity(bytes.fromhex(raw_hex))
        except Exception:
            parsed_enip = {}

    product_name = str(fixture.get("product_name") or parsed_enip.get("product_name") or "")
    revision = str(fixture.get("revision") or parsed_enip.get("revision") or "")
    device_type = fixture.get("device_type", parsed_enip.get("device_type"))
    vendor_id = fixture.get("vendor_id", parsed_enip.get("vendor_id"))
    product_code = fixture.get("product_code", parsed_enip.get("product_code"))
    serial = fixture.get("serial", parsed_enip.get("serial"))
    device_id = str(fixture.get("device_id") or product_name or "EtherNet/IP device")
    unauth_read = bool(fixture.get("unauth_read") is True or fixture.get("read_success") is True)

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        summary: Dict[str, Any] = {
            "verified": True,
            "protocol": "ENIP",
            "plaintext": True,
            "device_id": device_id,
            "product_name": product_name,
            "vendor_id": vendor_id,
            "device_type": device_type,
            "product_code": product_code,
            "revision": revision,
            "firmware_version": revision,
            "serial": serial,
            "unauth_read": unauth_read,
            "read_success": unauth_read,
            "host": host,
            "port": port,
        }
        if raw_hex:
            summary["raw_hex"] = raw_hex
        specs: List[Dict[str, str]] = [{
            "category": "IDENTIFICATION_EXPOSURE",
            "title": f"EtherNet/IP device identification exposed: {device_id}",
            "severity": "LOW",
        }]
        if unauth_read:
            specs.append({
                "category": "UNAUTH_READ",
                "title": f"Unauthenticated EtherNet/IP read succeeded on {host}:{port}",
                "severity": "HIGH",
            })
        specs.append({
            "category": "PLAINTEXT_PROTOCOL",
            "title": "EtherNet/IP (CIP) is unauthenticated plaintext",
            "severity": "MEDIUM",
        })
        payload = {"protocol": "ENIP", "host": host, "port": port,
                   "device_id": device_id, "product_name": product_name,
                   "vendor_id": vendor_id, "device_type": device_type,
                   "product_code": product_code, "revision": revision,
                   "serial": serial, "unauth_read": unauth_read}
        if raw_hex:
            payload["raw_hex"] = raw_hex
        dev_fixture = {**fixture, "device_id": device_id, "model": device_id,
                       "firmware_version": revision}
        ev_id, dev_pk, findings = _probe_persist(
            proj, host, port, "ENIP", dev_fixture, payload, summary, specs,
            campaign_id, db,
        )
        return {
            "status": "DONE",
            "protocol": "ENIP",
            "host": host,
            "port": port,
            "device_id": dev_pk,
            "device_identification": device_id,
            "vendor_id": vendor_id,
            "product_name": product_name,
            "revision": revision,
            "unauth_read": unauth_read,
            "evidence_id": ev_id,
            "findings": findings,
        }
    except Exception as ex:
        db.rollback()
        return _probe_error(str(ex), host=host, port=port, protocol="ENIP")
    finally:
        if close_db:
            db.close()


def build_opcua_hello(endpoint_url: str = "opc.tcp://localhost:4840") -> bytes:
    """OPC UA TCP Hello message (HEL) with protocol version and buffer sizes."""
    url_bytes = str(endpoint_url or "").encode("utf-8")
    body = struct.pack("<IIIII", 0, 65536, 65536, 0, 0)
    body += struct.pack("<i", len(url_bytes)) + url_bytes
    size = 8 + len(body)
    return b"HELF" + struct.pack("<I", size) + body


def parse_opcua_ack(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": False, "protocol": "OPCUA"}
    if not data or len(data) < 8:
        return out
    raw = bytes(data)
    if raw[:3] != b"ACK":
        return out
    size = struct.unpack("<I", raw[4:8])[0]
    out.update({"ok": True, "message_type": raw[:3].decode("ascii", "replace"),
                "chunk_type": raw[3:4].decode("ascii", "replace"), "size": size})
    if len(raw) >= 28:
        try:
            proto, recv, send = struct.unpack("<III", raw[8:20])
            out.update({"protocol_version": proto, "receive_buffer": recv, "send_buffer": send})
        except Exception:
            pass
    return out


def _opcua_hel_probe(host: str, port: int = 4840, timeout: float = 3) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": False, "protocol": "OPCUA", "raw_hex": ""}
    sock = None
    try:
        t = max(0.1, float(timeout))
        url = f"opc.tcp://{host}:{port}"
        req = build_opcua_hello(url)
        out["request_hex"] = req.hex()[:512]
        sock = socket.create_connection((str(host), int(port)), timeout=t)
        sock.settimeout(t)
        sock.sendall(req)
        data = sock.recv(512)
        out["raw_hex"] = (data or b"")[:512].hex()
        parsed = parse_opcua_ack(data)
        if parsed.get("ok"):
            out["ok"] = True
            out["parsed"] = parsed
        else:
            out["error"] = "NO_OPCUA_ACK_RESPONSE"
        return out
    except Exception as ex:
        out["error"] = str(ex)[:200]
        return out
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


_OPCUA_WORKER_SCRIPT = r'''
import asyncio, json, sys

def main():
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        p = json.load(fh)
    try:
        from asyncua import Client
    except Exception:
        print(json.dumps({"ok": False, "error": "ASYNCUA_MISSING"}))
        return
    async def run():
        url = p.get("url")
        async with Client(url=url, timeout=float(p.get("timeout", 3))) as client:
            root = client.get_root_node()
            children = await root.get_children()
            endpoints = []
            try:
                eps = await client.get_endpoints()
                endpoints = [str(getattr(e, "EndpointUrl", e)) for e in eps][:8]
            except Exception:
                endpoints = [url]
            return {
                "ok": True,
                "endpoints": endpoints,
                "browse_count": len(children),
                "security": "None" if any("None" in e or "none" in e for e in endpoints) or not endpoints else "Configured",
                "unauth_read": True,
                "device_id": "OPC UA Server",
            }
    try:
        res = asyncio.run(run())
    except Exception as ex:
        res = {"ok": False, "error": str(ex)[:200]}
    print(json.dumps(res))

try:
    main()
except Exception as ex:
    print(json.dumps({"ok": False, "error": str(ex)[:200]}))
'''


def probe_opcua(
    project: str,
    host: str,
    port: int = 4840,
    timeout: int = 3,
    fixture: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    host = str(host or "").strip()
    port = int(port or 4840)
    chk = scope_policy.check(proj, host, "ot", port=port)
    if not chk.get("allowed"):
        return _out_of_scope_result(chk, host=host, port=port, protocol="OPCUA")

    raw_hex = ""
    live_source = ""
    if fixture is None:
        if not _live_enabled():
            return _skipped_offline("NO_FIXTURE_AND_LIVE_DISABLED",
                                    host=host, port=port, protocol="OPCUA")
        url = f"opc.tcp://{host}:{port}"
        worker_res = None
        try:
            from backend import worker_exec as _we
            prov = _we.resolve_provider()
        except Exception:
            prov = "local"
        if prov == "docker":
            try:
                from backend.tool_provisioner import ensure as _ensure_opcua
                _cap = _ensure_opcua("ot.opcua", project=proj)
            except Exception:
                _cap = {}
            if (_cap or {}).get("status") in ("ready", "installed"):
                wr = _run_python_in_worker(
                    _OPCUA_WORKER_SCRIPT,
                    {"url": url, "timeout": float(timeout)},
                    timeout=max(8, int(timeout) + 12),
                    module="asyncua",
                )
                if wr.get("ok") and isinstance(wr.get("result"), dict):
                    worker_res = wr["result"]
        if worker_res:
            live_source = "worker_asyncua"
            fixture = {
                "ok": True,
                "endpoints": worker_res.get("endpoints") or [url],
                "browse_count": worker_res.get("browse_count", 0),
                "security": worker_res.get("security", "None"),
                "unauth_read": bool(worker_res.get("unauth_read")),
                "device_id": worker_res.get("device_id") or "OPC UA Server",
            }
        else:
            live = _opcua_hel_probe(host, port=port, timeout=timeout)
            if not live.get("ok"):
                return _probe_error(live.get("error") or "OPCUA_PROBE_FAILED",
                                    host=host, port=port, protocol="OPCUA")
            raw_hex = live.get("raw_hex", "")
            live_source = "hel_ack"
            fixture = {
                "ok": True,
                "endpoints": [url],
                "browse_count": 0,
                "security": "None",
                "unauth_read": False,
                "device_id": "OPC UA Server",
            }
    fixture = dict(fixture or {})
    if fixture.get("ok") is False:
        return _probe_error(fixture.get("error") or "FIXTURE_NOT_OK",
                            host=host, port=port, protocol="OPCUA")

    endpoints = fixture.get("endpoints") or []
    if isinstance(endpoints, str):
        endpoints = [endpoints]
    endpoints = [str(e) for e in endpoints][:16]
    browse_count = fixture.get("browse_count", 0)
    try:
        browse_count = int(browse_count or 0)
    except Exception:
        browse_count = 0
    security = str(fixture.get("security") or "None")
    unauth_read = bool(fixture.get("unauth_read") is True or fixture.get("read_success") is True
                       or browse_count > 0 or len(endpoints) > 0)
    # Explicit false in fixture should suppress UNAUTH_READ only if clearly set false and no browse.
    if "unauth_read" in fixture and fixture.get("unauth_read") is False and browse_count == 0:
        unauth_read = False
    device_id = str(fixture.get("device_id") or "OPC UA Server")

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        summary: Dict[str, Any] = {
            "verified": True,
            "protocol": "OPCUA",
            "plaintext": True,
            "device_id": device_id,
            "endpoints": endpoints,
            "browse_count": browse_count,
            "security": security,
            "unauth_read": unauth_read,
            "read_success": unauth_read,
            "host": host,
            "port": port,
        }
        if raw_hex:
            summary["raw_hex"] = raw_hex
        specs: List[Dict[str, str]] = [
            {
                "category": "IDENTIFICATION_EXPOSURE",
                "title": f"OPC UA server identification exposed: {device_id}",
                "severity": "LOW",
            },
            {
                "category": "PLAINTEXT_PROTOCOL",
                "title": f"OPC UA endpoint plaintext/None security: {security}",
                "severity": "MEDIUM",
            },
        ]
        if unauth_read:
            specs.append({
                "category": "UNAUTH_READ",
                "title": f"Unauthenticated OPC UA browse/read succeeded on {host}:{port}",
                "severity": "HIGH",
            })
        payload = {"protocol": "OPCUA", "host": host, "port": port,
                   "device_id": device_id, "endpoints": endpoints,
                   "browse_count": browse_count, "security": security,
                   "unauth_read": unauth_read}
        if raw_hex:
            payload["raw_hex"] = raw_hex
        dev_fixture = {**fixture, "device_id": device_id}
        ev_id, dev_pk, findings = _probe_persist(
            proj, host, port, "OPCUA", dev_fixture, payload, summary, specs,
            campaign_id, db,
        )
        return {
            "status": "DONE",
            "protocol": "OPCUA",
            "host": host,
            "port": port,
            "device_id": dev_pk,
            "device_identification": device_id,
            "endpoints": endpoints,
            "browse_count": browse_count,
            "security": security,
            "unauth_read": unauth_read,
            "live_source": live_source,
            "evidence_id": ev_id,
            "findings": findings,
        }
    except Exception as ex:
        db.rollback()
        return _probe_error(str(ex), host=host, port=port, protocol="OPCUA")
    finally:
        if close_db:
            db.close()


def check_default_creds(
    project: str,
    host: str,
    port: int = 80,
    scheme: str = "http",
    fixture: Optional[Dict[str, Any]] = None,
    vendor: str = "generic",
    campaign_id: str = "",
    db=None,
) -> Dict[str, Any]:
    """OT HTTP default-credential probe. Never persists the raw password."""
    proj = _norm_project(project)
    host = str(host or "").strip()
    scheme = str(scheme or "http").strip().lower()
    if scheme not in ("http", "https"):
        scheme = "http"
    port = int(port or (443 if scheme == "https" else 80))
    chk = scope_policy.check(proj, host, "ot", port=port)
    if not chk.get("allowed"):
        return _out_of_scope_result(chk, host=host, port=port, protocol="HTTP")

    found = False
    username = ""
    password = ""
    login_path = "/"
    live_probe = False

    if fixture is None:
        if not _live_enabled():
            return _skipped_offline("NO_FIXTURE_AND_LIVE_DISABLED",
                                    host=host, port=port, protocol="HTTP")
        live_probe = True
        try:
            import httpx
        except Exception:
            return {"status": "SKIPPED_NO_TOOL", "reason": "HTTPX_UNAVAILABLE",
                    "findings": [], "evidence_id": "", "host": host, "port": port,
                    "protocol": "HTTP"}
        base = f"{scheme}://{host}:{port}"
        try:
            with httpx.Client(timeout=4.0, follow_redirects=False, verify=False) as client:
                baseline_status = 0
                try:
                    page = client.get(base + "/")
                    baseline_status = page.status_code
                    page_text = (page.text or "").lower()
                    if "password" in page_text or "login" in page_text:
                        login_path = "/"
                    for cp in ("/login", "/login.aspx", "/index.html", "/signin"):
                        try:
                            r = client.get(base + cp)
                            if r.status_code < 400 and (
                                    "password" in (r.text or "").lower()
                                    or "login" in (r.text or "").lower()):
                                login_path = cp
                                baseline_status = r.status_code
                                break
                        except Exception:
                            continue
                except Exception as ex:
                    return _probe_error(f"CONNECT_FAILED: {ex}",
                                        host=host, port=port, protocol="HTTP")
                bad_markers = ("invalid", "incorrect", "failed", "denied", "unauthorized")
                ok_markers = ("logout", "sign out", "dashboard", "welcome", "console", "logged in")
                for u, p in DEFAULT_CREDS_TABLE:
                    try:
                        r = client.post(base + login_path,
                                        data={"username": u, "password": p})
                        text = (r.text or "").lower()
                        success = (
                            r.status_code in (200, 302)
                            and not any(m in text for m in bad_markers)
                            and (r.status_code != baseline_status
                                 or any(m in text for m in ok_markers))
                        )
                        if success:
                            found = True
                            username = u
                            password = p
                            break
                    except Exception:
                        continue
        except Exception as ex:
            return _probe_error(str(ex), host=host, port=port, protocol="HTTP")
    else:
        fixture = dict(fixture or {})
        if fixture.get("ok") is False:
            return _probe_error(fixture.get("error") or "FIXTURE_NOT_OK",
                                host=host, port=port, protocol="HTTP")
        found = bool(
            fixture.get("default_creds")
            or fixture.get("default_credentials")
            or fixture.get("credential_valid")
        )
        username = str(fixture.get("username") or ("admin" if found else ""))
        if found:
            password = str(fixture.get("password") or "fixture-redacted")
        if fixture.get("login_path"):
            login_path = str(fixture.get("login_path"))

    pw_hash = hashlib.sha256(password.encode("utf-8", errors="replace")).hexdigest() if password else ""
    pw_prefix = pw_hash[:12]
    vendor = str(vendor or "generic")

    summary: Dict[str, Any] = {
        "verified": True,
        "protocol": "HTTP",
        "plaintext": scheme == "http",
        "default_creds": found,
        "default_credentials": found,
        "username": username,
        "password_sha256_prefix": pw_prefix,
        "vendor": vendor,
        "scheme": scheme,
        "login_path": login_path,
        "host": host,
        "port": port,
        "live_probe": live_probe,
    }
    payload: Dict[str, Any] = {
        "protocol": "HTTP", "host": host, "port": port, "scheme": scheme,
        "vendor": vendor, "default_creds": found, "username": username,
        "password_sha256_prefix": pw_prefix, "login_path": login_path,
        "live_probe": live_probe,
    }

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        ev_id = _store_json_evidence(
            proj, payload, f"ot_default_creds_{host}_{port}.json",
            campaign_id, summary, db,
        )
        verify_evidence(ev_id, db=db)
        findings: List[Dict[str, Any]] = []
        if found:
            f = _record_and_verify(
                proj, "DEFAULT_CREDS",
                f"Default credentials accepted on OT device {host} (user={username})",
                "CRITICAL", ev_id, json.dumps(payload, default=str), db,
            )
            findings.append(f)
            if f.get("status") == "created":
                _mark_vulnerable_cells(
                    proj, campaign_id, host, {"DEFAULT_CREDS"}, ev_id,
                    notes=f"default credentials accepted user={username}", db=db,
                )
        else:
            try:
                ensure_cells(proj, campaign_id, "OT", host, target_kind="device", db=db)
            except Exception:
                pass
        return {
            "status": "DONE",
            "protocol": "HTTP",
            "host": host,
            "port": port,
            "scheme": scheme,
            "vendor": vendor,
            "default_creds": found,
            "username": username,
            "password_sha256_prefix": pw_prefix,
            "evidence_id": ev_id,
            "findings": findings,
        }
    except Exception as ex:
        db.rollback()
        return _probe_error(str(ex), host=host, port=port, protocol="HTTP")
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# CVE matching + Audit
# ---------------------------------------------------------------------------

def _normalize_cve_entries(raw: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if raw is None:
        return out
    if isinstance(raw, str):
        raw = [raw]
    if isinstance(raw, dict):
        raw = [raw]
    if isinstance(raw, (list, tuple, set)):
        for item in raw:
            if isinstance(item, str) and item.strip():
                out.append({"cve_id": item.strip()})
            elif isinstance(item, dict):
                cid = item.get("cve_id") or item.get("id") or item.get("name")
                if cid:
                    out.append({**item, "cve_id": str(cid).strip()})
    return out


def _match_cves(db, proj: str, fixture: Dict[str, Any]) -> List[Dict[str, Any]]:
    explicit_key = None
    for key in ("cves", "cve_list", "cve_ids", "firmware_cves"):
        if key in fixture and fixture.get(key) is not None:
            explicit_key = key
            break
    if explicit_key is not None:
        entries = _normalize_cve_entries(fixture.get(explicit_key))
        if entries:
            seen = set()
            dedup = []
            for e in entries:
                cid = e["cve_id"]
                if cid not in seen:
                    seen.add(cid)
                    dedup.append(e)
            return dedup
        # explicit empty list -> no CVEs
        if isinstance(fixture.get(explicit_key), (list, tuple, set, str)) and not entries:
            return []

    fw = str(fixture.get("firmware_version") or "")
    device_text = " ".join(str(fixture.get(k) or "")
                           for k in ("device_id", "model", "vendor", "product")).lower().strip()
    if not fw and not device_text:
        return []
    matches: List[Dict[str, Any]] = []
    try:
        recs = db.query(CveRecord).all()
    except Exception:
        recs = []
    tokens = [t for t in re.split(r"[^a-z0-9]+", device_text) if len(t) > 2]
    for rec in recs:
        vend = (rec.vendor or "").lower().strip()
        prod = (rec.product or "").lower().strip()
        matched = False
        if vend and (vend in device_text or any(tok in vend for tok in tokens)):
            matched = True
        if prod and (prod in device_text or any(tok in prod for tok in tokens)):
            matched = True
        if matched and rec.cve_id:
            matches.append({
                "cve_id": rec.cve_id,
                "severity": rec.severity or "MEDIUM",
                "cvss": rec.cvss or "",
                "summary": rec.summary or "",
                "vendor": rec.vendor or "",
                "product": rec.product or "",
            })
    if not matches and fw:
        try:
            fvs = db.query(FirmwareVulnerability).filter(FirmwareVulnerability.project == proj).all()
            for fv in fvs:
                comp = (fv.component_name or "").lower().strip()
                if comp and (comp in device_text or any(tok in comp for tok in tokens)):
                    matches.append({
                        "cve_id": fv.cve_id,
                        "severity": fv.severity or "MEDIUM",
                        "source": fv.source or "firmware",
                    })
        except Exception:
            pass
    seen = set()
    out = []
    for m in matches:
        cid = str(m.get("cve_id") or "").strip()
        if cid and cid not in seen:
            seen.add(cid)
            out.append({**m, "cve_id": cid})
    return out


def audit_device(
    project: str,
    host: str,
    port: int = 502,
    fixture: Optional[Dict[str, Any]] = None,
    campaign_id: str = "",
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    res = discover_modbus(project=proj, host=host, port=port, fixture=fixture,
                          campaign_id=campaign_id, db=db)
    if res.get("status") != "DONE":
        return res
    fixture = dict(fixture or {})
    device_id_str = str(fixture.get("device_id") or fixture.get("model") or "")

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        findings: List[Dict[str, Any]] = list(res.get("findings") or [])
        extra: List[Dict[str, Any]] = []

        # UNSAFE_FUNCTION_CODE
        unsafe_fc = fixture.get("unsafe_function_code")
        if unsafe_fc is None and fixture.get("unsafe_function") is True:
            unsafe_fc = 6
        if unsafe_fc is None and fixture.get("function_codes"):
            for cand in fixture.get("function_codes") or []:
                try:
                    if int(cand) in {5, 6, 15, 16}:
                        unsafe_fc = int(cand)
                        break
                except Exception:
                    continue
        if unsafe_fc is not None:
            try:
                fc_int = int(unsafe_fc)
            except Exception:
                fc_int = 6
            summary = {
                "verified": True,
                "protocol": "MODBUS",
                "function_code": fc_int,
                "function_codes": [fc_int],
                "device_id": device_id_str,
                "host": host,
            }
            ev_id = _store_json_evidence(
                proj, summary, f"modbus_unsafe_fc_{host}_{fc_int}.json",
                campaign_id, summary, db,
            )
            f = _record_and_verify(
                proj, "UNSAFE_FUNCTION_CODE",
                f"Unsafe Modbus function code {fc_int} ({ot_pcap.function_code_name(fc_int)}) available on {host}",
                "HIGH", ev_id, json.dumps(summary, default=str), db,
            )
            extra.append(f)
            findings.append(f)

        # FIRMWARE_VERSION_CVE
        cves = _match_cves(db, proj, fixture)
        fw = str(fixture.get("firmware_version") or "")
        if cves:
            cve_ids = [c["cve_id"] for c in cves]
            summary = {
                "verified": True,
                "protocol": "MODBUS",
                "cve_id": cve_ids[0],
                "cves": cves,
                "cve_ids": cve_ids,
                "firmware_version": fw,
                "device_id": device_id_str,
                "host": host,
            }
            ev_id = _store_json_evidence(
                proj, summary, f"ot_cve_{host}.json", campaign_id, summary, db,
            )
            sev = "HIGH"
            for c in cves:
                if str(c.get("severity", "")).upper() in ("CRITICAL",):
                    sev = "CRITICAL"
                    break
            f = _record_and_verify(
                proj, "FIRMWARE_VERSION_CVE",
                f"OT firmware {fw or 'unknown'} affected by {', '.join(cve_ids)}",
                sev, ev_id, json.dumps(summary, default=str), db,
            )
            extra.append(f)
            findings.append(f)

        # ENGINEERING_STATION_EXPOSURE
        services_ports = _normalize_ports(fixture.get("services")) | _normalize_ports(fixture.get("open_ports"))
        exposed = sorted(p for p in services_ports if p in SENSITIVE_SERVICE_PORTS)
        if exposed:
            summary = {
                "verified": True,
                "protocol": "MODBUS",
                "exposed_ports": exposed,
                "ports": exposed,
                "services": exposed,
                "device_id": device_id_str,
                "host": host,
            }
            ev_id = _store_json_evidence(
                proj, summary, f"ot_eng_exposure_{host}.json", campaign_id, summary, db,
            )
            f = _record_and_verify(
                proj, "ENGINEERING_STATION_EXPOSURE",
                f"Engineering station service ports exposed on {host}: {exposed}",
                "HIGH", ev_id, json.dumps(summary, default=str), db,
            )
            extra.append(f)
            findings.append(f)

        # SAFETY_FUNCTION_DESIGN
        if "safety_function" in fixture and fixture.get("safety_function") is False:
            summary = {
                "verified": True,
                "protocol": "MODBUS",
                "safety_function": False,
                "device_id": device_id_str,
                "host": host,
            }
            ev_id = _store_json_evidence(
                proj, summary, f"ot_safety_{host}.json", campaign_id, summary, db,
            )
            f = _record_and_verify(
                proj, "SAFETY_FUNCTION_DESIGN",
                f"Safety function not configured/enforced on {host}",
                "HIGH", ev_id, json.dumps(summary, default=str), db,
            )
            extra.append(f)
            findings.append(f)

        # Extended protocol fixtures: s7 / dnp3 / bacnet / enip / opcua
        for proto_key, probe_fn, default_port in (
            ("s7", probe_s7, 102),
            ("dnp3", probe_dnp3, 20000),
            ("bacnet", probe_bacnet, 47808),
            ("enip", probe_enip, 44818),
            ("opcua", probe_opcua, 4840),
        ):
            spec = fixture.get(proto_key)
            if spec is None:
                continue
            if isinstance(spec, bool):
                if not spec:
                    continue
                spec = {}
            if not isinstance(spec, dict):
                continue
            spec = dict(spec)
            if isinstance(spec.get("fixture"), dict):
                nested = dict(spec["fixture"])
                nested.update({k: v for k, v in spec.items() if k != "fixture"})
                spec = nested
            p_port = int(spec.get("port", default_port) or default_port)
            pres = probe_fn(
                proj, host, port=p_port, timeout=int(spec.get("timeout", 3) or 3),
                fixture=spec, campaign_id=campaign_id, db=db,
            )
            if pres.get("status") == "DONE":
                for f in pres.get("findings") or []:
                    extra.append(f)
                    findings.append(f)

        # HTTP default credentials fixture (explicit or nested under fixture)
        creds_spec = fixture.get("default_creds_http")
        if creds_spec is None and isinstance(fixture.get("default_creds"), dict):
            creds_spec = fixture.get("default_creds")
        if isinstance(creds_spec, bool):
            creds_spec = {"ok": True, "default_creds": creds_spec,
                          "username": "admin" if creds_spec else ""}
        if isinstance(creds_spec, dict):
            cf = dict(creds_spec)
            if isinstance(cf.get("fixture"), dict):
                nested = dict(cf["fixture"])
                nested.update({k: v for k, v in cf.items() if k != "fixture"})
                cf = nested
            c_port = int(cf.get("port", fixture.get("http_port", 80)) or 80)
            c_scheme = str(cf.get("scheme", fixture.get("scheme", "http")) or "http")
            c_vendor = str(cf.get("vendor", fixture.get("vendor", "generic")) or "generic")
            cres = check_default_creds(
                proj, host, port=c_port, scheme=c_scheme, fixture=cf,
                vendor=c_vendor, campaign_id=campaign_id, db=db,
            )
            if cres.get("status") == "DONE":
                for f in cres.get("findings") or []:
                    extra.append(f)
                    findings.append(f)

        # Update cells for additional categories.
        if extra:
            ensure_cells(proj, campaign_id, "OT", host, target_kind="device", db=db)
            for f in extra:
                if f.get("status") == "created":
                    update_domain_cell(
                        project=proj, domain="OT", target_id=host,
                        category=f["category"], status="VULNERABLE",
                        evidence_id=f.get("evidence_id", ""),
                        notes="audit finding", db=db,
                    )

        return {
            **res,
            "status": "DONE",
            "findings": findings,
            "extra_findings": extra,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# Purdue mapping
# ---------------------------------------------------------------------------

def map_purdue(project: str, campaign_id: str = "", db=None) -> Dict[str, Any]:
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        devices = db.query(OTDevice).filter(OTDevice.project == proj).all()
        endpoints = db.query(OTEndpoint).filter(OTEndpoint.project == proj).all()
        ep_ports: Dict[str, set] = {}
        for ep in endpoints:
            try:
                ep_ports.setdefault(ep.ip, set()).add(int(ep.port or 0))
            except Exception:
                continue

        levels: Dict[str, str] = {}
        for dev in devices:
            ports = set(_normalize_ports(dev.services_json)) | set(ep_ports.get(dev.ip, set()))
            if not ports:
                ports |= _infer_ports_from_protocols(dev.protocols)
            if ports & OT_PORTS:
                level = "L1"
            elif ports & HMI_PORTS:
                level = "L2"
            elif ports & ENGINEERING_PORTS:
                level = "L3"
            else:
                level = dev.purdue_level or "L2"
            dev.purdue_level = level
            levels[dev.ip] = level
        db.commit()

        flows = db.query(OTFlow).filter(OTFlow.project == proj).all()
        violations: List[Dict[str, Any]] = []
        for fl in flows:
            sl = levels.get(fl.src)
            dl = levels.get(fl.dst)
            if not sl or not dl:
                continue
            crosses = ((sl == "L1" and dl in ("L3", "L4", "L5"))
                       or (dl == "L1" and sl in ("L3", "L4", "L5")))
            if crosses:
                violations.append({
                    "flow_id": fl.id,
                    "src": fl.src,
                    "dst": fl.dst,
                    "src_level": sl,
                    "dst_level": dl,
                    "protocol": fl.protocol or "",
                    "function_codes": _loads(fl.function_codes, []),
                    "pcap_ref": fl.pcap_ref or "",
                })

        findings: List[Dict[str, Any]] = []
        if violations:
            payload = {"violations": violations, "levels": levels}
            content = json.dumps(payload, sort_keys=True, default=str)
            summary = {
                "verified": True,
                "violation": True,
                "violations": violations,
                "levels": levels,
                "violation_count": len(violations),
            }
            ev_id = _store_json_evidence(
                proj, payload, "purdue_violations.json", campaign_id, summary, db,
            )
            f = _record_and_verify(
                proj, "PURDUE_SEGMENTATION",
                f"Purdue segmentation violation: {len(violations)} direct L1<->L3+ flow(s)",
                "HIGH", ev_id, content, db,
            )
            findings.append(f)
            touched = sorted({v["src"] for v in violations} | {v["dst"] for v in violations})
            for ip in touched:
                ensure_cells(proj, campaign_id, "OT", ip, target_kind="device", db=db)
                update_domain_cell(
                    project=proj, domain="OT", target_id=ip,
                    category="PURDUE_SEGMENTATION", status="VULNERABLE",
                    evidence_id=ev_id, notes="purdue L1<->L3+ flow", db=db,
                )

        return {
            "status": "DONE",
            "devices": len(devices),
            "levels": levels,
            "violations": violations,
            "findings": findings,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# Role execution
# ---------------------------------------------------------------------------

_OT_PROTOCOL_PORTS = {
    "modbus": 502, "s7": 102, "dnp3": 20000,
    "bacnet": 47808, "enip": 44818, "opcua": 4840,
}


def _canonical_protocol(value: Any) -> str:
    s = str(value or "").strip().lower().replace("_", " ").replace("-", " ")
    if s in ("modbus", "modbus tcp", "modbus/tcp", "mbap", "modbus/tcp/502"):
        return "modbus"
    if s in ("s7", "s7comm", "s7 comm", "iso cotp", "iso/cotp", "isotcp", "s7/tcp"):
        return "s7"
    if s in ("dnp3", "dnp 3", "dnp/tcp"):
        return "dnp3"
    if s in ("bacnet", "bacnet ip", "bacnet/ip", "bacnetip"):
        return "bacnet"
    if s in ("enip", "eip", "ethernet ip", "ethernet/ip", "cip", "enip/cip"):
        return "enip"
    if s in ("opcua", "opc ua", "opc/ua", "opcua/tcp", "opc ua/tcp"):
        return "opcua"
    return ""


def _call_protocol_probe(proto_key: str, proj: str, host: str, port: Optional[int],
                         fixture: Optional[Dict[str, Any]], inputs: Dict[str, Any],
                         campaign_id: str) -> Dict[str, Any]:
    p_port = int(port or _OT_PROTOCOL_PORTS.get(proto_key, 502))
    timeout = int(inputs.get("timeout", 3) or 3)
    f = fixture
    if isinstance(fixture, dict) and isinstance(fixture.get(proto_key), dict):
        nested = dict(fixture[proto_key])
        for k in ("host", "port", "vendor", "device_id", "model"):
            if k not in nested and k in fixture and k not in ("port",):
                nested[k] = fixture[k]
        f = nested
    if proto_key == "modbus":
        return discover_modbus(proj, host, port=p_port or 502, fixture=f,
                               campaign_id=campaign_id)
    if proto_key == "s7":
        return probe_s7(proj, host, port=p_port or 102, timeout=timeout,
                        fixture=f, campaign_id=campaign_id)
    if proto_key == "dnp3":
        return probe_dnp3(proj, host, port=p_port or 20000, timeout=timeout,
                          fixture=f, campaign_id=campaign_id)
    if proto_key == "bacnet":
        return probe_bacnet(proj, host, port=p_port or 47808, timeout=timeout,
                            fixture=f, campaign_id=campaign_id)
    if proto_key == "enip":
        return probe_enip(proj, host, port=p_port or 44818, timeout=timeout,
                          fixture=f, campaign_id=campaign_id)
    if proto_key == "opcua":
        return probe_opcua(proj, host, port=p_port or 4840, timeout=timeout,
                           fixture=f, campaign_id=campaign_id)
    return _skipped_offline(f"UNSUPPORTED_PROTOCOL: {proto_key}")


def _combine_ot_probe_results(results: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    probes: Dict[str, Any] = {}
    evidence_ids: List[str] = []
    statuses: List[str] = []
    for key, res in results.items():
        res = res or {}
        st = str(res.get("status") or "")
        statuses.append(st)
        if res.get("evidence_id"):
            evidence_ids.append(res["evidence_id"])
        for f in res.get("findings") or []:
            findings.append(f)
        probes[key] = {
            "status": st,
            "reason": res.get("reason", ""),
            "evidence_id": res.get("evidence_id", ""),
            "protocol": res.get("protocol", key.upper()),
            "device_id": res.get("device_id"),
            "port": res.get("port"),
            "finding_categories": sorted({f.get("category") for f in (res.get("findings") or [])}),
        }
    if any(s == "DONE" for s in statuses):
        status = "DONE"
    elif statuses and all(s == "OUT_OF_SCOPE" for s in statuses):
        status = "OUT_OF_SCOPE"
    elif any(s == "OUT_OF_SCOPE" for s in statuses):
        status = "OUT_OF_SCOPE"
    elif any(s == "ERROR" for s in statuses):
        status = "ERROR"
    else:
        status = "SKIPPED_OFFLINE"
    return {
        "status": status,
        "findings": findings,
        "evidence_id": evidence_ids[0] if evidence_ids else "",
        "evidence_ids": evidence_ids,
        "probes": probes,
    }


def _run_protocol_ident(proj: str, host: str, inputs: Dict[str, Any],
                        fixture: Optional[Dict[str, Any]],
                        campaign_id: str) -> Dict[str, Any]:
    proto_input = inputs.get("protocol")
    protos: List[str] = []
    if proto_input is not None and str(proto_input).strip() != "":
        raw_items: List[Any] = []
        if isinstance(proto_input, (list, tuple, set)):
            raw_items = list(proto_input)
        else:
            raw_items = [p for p in re.split(r"[,;]", str(proto_input)) if p.strip()]
        for item in raw_items:
            key = _canonical_protocol(item)
            if key and key not in protos:
                protos.append(key)
        if not protos:
            return _skipped_offline(f"UNSUPPORTED_PROTOCOL: {proto_input}")
    elif isinstance(fixture, dict):
        nested_keys = [
            k for k in ("modbus", "s7", "dnp3", "bacnet", "enip", "opcua")
            if isinstance(fixture.get(k), dict)
        ]
        if nested_keys:
            protos = nested_keys
        else:
            fproto = _canonical_protocol(fixture.get("protocol"))
            protos = [fproto] if fproto else ["modbus"]
    elif fixture is None:
        if not _live_enabled():
            return _skipped_offline("NO_FIXTURE_AND_LIVE_DISABLED")
        protos = ["modbus", "s7", "dnp3", "bacnet", "enip", "opcua"]
    else:
        protos = ["modbus"]

    explicit_port = inputs.get("port")
    results: Dict[str, Dict[str, Any]] = {}
    for proto in protos:
        if explicit_port is not None:
            p_port = int(explicit_port)
        elif isinstance(fixture, dict) and isinstance(fixture.get(proto), dict) \
                and fixture[proto].get("port") is not None:
            p_port = int(fixture[proto]["port"])
        elif proto == "modbus" and isinstance(fixture, dict) and fixture.get("port") is not None:
            p_port = int(fixture["port"])
        else:
            p_port = _OT_PROTOCOL_PORTS.get(proto, 502)
        results[proto] = _call_protocol_probe(
            proto, proj, host, p_port, fixture, inputs, campaign_id,
        )
    combined = _combine_ot_probe_results(results)
    combined["host"] = host
    return combined


def _audit_cves_only(proj: str, host: str, port: int, fixture: Dict[str, Any],
                     campaign_id: str, db=None) -> Dict[str, Any]:
    host = str(host or "").strip()
    chk = scope_policy.check(proj, host, "ot", port=port)
    if not chk.get("allowed"):
        return _out_of_scope_result(chk, host=host, port=port, protocol="MODBUS")
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        cves = _match_cves(db, proj, fixture)
        findings: List[Dict[str, Any]] = []
        ev_id = ""
        if cves:
            f = _store_cve_finding(proj, host, "MODBUS", fixture, cves, campaign_id, db)
            if f:
                findings.append(f)
                ev_id = f.get("evidence_id", "")
        return {
            "status": "DONE",
            "host": host,
            "port": int(port),
            "firmware_version": str(fixture.get("firmware_version") or ""),
            "cves": cves,
            "findings": findings,
            "evidence_id": ev_id,
        }
    except Exception as ex:
        db.rollback()
        return _probe_error(str(ex), host=host, port=int(port))
    finally:
        if close_db:
            db.close()


async def execute_role(
    role: str,
    inputs: Optional[Dict[str, Any]],
    project: str,
    campaign_id: str = "",
) -> Dict[str, Any]:
    role = (role or "").strip().lower()
    inputs = dict(inputs or {})
    proj = _norm_project(project)
    fixture = inputs.get("fixture")

    def _with_role(result: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(result or {})
        out["role"] = role
        out.setdefault("status", "DONE")
        return out

    if role == "ot:pcap_analysis":
        path = inputs.get("pcap_path") or inputs.get("path") or ""
        fp = inputs.get("fixture_packets")
        if not path and not fp:
            return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_PCAP_INPUT",
                               "devices": 0, "flows": 0, "anomalies": [],
                               "findings": [], "evidence_id": ""})
        return _with_role(ot_pcap.analyze_pcap(
            path, proj, campaign_id, fixture_packets=fp,
        ))

    if role == "ot:inventory":
        if fixture is not None:
            host = inputs.get("host") or fixture.get("host") or fixture.get("ip") or "ot-device"
            return _with_role(_run_protocol_ident(proj, host, inputs, fixture, campaign_id))
        path = inputs.get("pcap_path") or inputs.get("path") or ""
        fp = inputs.get("fixture_packets")
        if path or fp:
            return _with_role(ot_pcap.analyze_pcap(
                path, proj, campaign_id, fixture_packets=fp,
            ))
        if inputs.get("host") and (inputs.get("protocol") or _live_enabled()):
            host = str(inputs.get("host"))
            return _with_role(_run_protocol_ident(proj, host, inputs, None, campaign_id))
        return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_FIXTURE_OR_PCAP",
                           "findings": [], "evidence_id": ""})

    if role == "ot:protocol_ident":
        if fixture is None and not inputs.get("host"):
            return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_FIXTURE",
                               "findings": [], "evidence_id": ""})
        host = inputs.get("host") or (fixture or {}).get("host") or (fixture or {}).get("ip") or "ot-device"
        return _with_role(_run_protocol_ident(proj, host, inputs, fixture, campaign_id))

    if role == "ot:read_audit":
        if fixture is None and not _live_enabled():
            return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_FIXTURE",
                               "findings": [], "evidence_id": ""})
        host = inputs.get("host") or (fixture or {}).get("host") or (fixture or {}).get("ip") or "ot-device"
        port = int(inputs.get("port", (fixture or {}).get("port", 502)) or 502)
        audit_res = audit_device(
            proj, host, port=port, fixture=fixture, campaign_id=campaign_id,
        )
        if "http_port" in inputs or "scheme" in inputs:
            http_fixture = inputs.get("http_fixture")
            if http_fixture is None:
                http_fixture = inputs.get("creds_fixture")
            if http_fixture is None:
                for cand in ("fixture_http", "default_creds_fixture"):
                    if inputs.get(cand) is not None:
                        http_fixture = inputs.get(cand)
                        break
            if isinstance(http_fixture, bool):
                http_fixture = {"ok": True, "default_creds": http_fixture,
                                "username": "admin" if http_fixture else ""}
            c_port = int(inputs.get("http_port", 80) or 80)
            c_scheme = str(inputs.get("scheme") or "http")
            c_vendor = str(inputs.get("vendor") or (fixture or {}).get("vendor") or "generic")
            creds_res = check_default_creds(
                proj, host, port=c_port, scheme=c_scheme,
                fixture=http_fixture, vendor=c_vendor, campaign_id=campaign_id,
            )
            if audit_res.get("status") == "DONE":
                merged = dict(audit_res)
                merged["findings"] = list(audit_res.get("findings") or []) + list(creds_res.get("findings") or [])
                extra_prev = list(audit_res.get("extra_findings") or [])
                for f in creds_res.get("findings") or []:
                    extra_prev.append(f)
                merged["extra_findings"] = extra_prev
                merged["default_creds_result"] = creds_res
                if creds_res.get("evidence_id"):
                    merged["creds_evidence_id"] = creds_res["evidence_id"]
                return _with_role(merged)
            if creds_res.get("status") == "DONE":
                return _with_role(creds_res)
            return _with_role(audit_res)
        return _with_role(audit_res)

    if role == "ot:write_audit":
        if fixture is None and not _live_enabled():
            return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_FIXTURE",
                               "findings": [], "evidence_id": ""})
        host = inputs.get("host") or (fixture or {}).get("host") or (fixture or {}).get("ip") or "ot-device"
        port = int(inputs.get("port", (fixture or {}).get("port", 502)) or 502)
        address = inputs.get("address", (fixture or {}).get("address", 0))
        value = inputs.get("value", (fixture or {}).get("value", 1))
        function = inputs.get("function", (fixture or {}).get("function", "holding_register"))
        return _with_role(write_register(
            proj, host, port=port,
            address=int(address), value=int(value), function=function,
            fixture=fixture, campaign_id=campaign_id,
        ))

    if role == "ot:topology":
        return _with_role(map_purdue(proj, campaign_id))

    if role == "ot:cve_audit":
        if fixture is None:
            if not _live_enabled():
                return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_FIXTURE",
                                   "findings": [], "evidence_id": ""})
            host = inputs.get("host") or "ot-device"
            port = int(inputs.get("port", 502) or 502)
            cve_fixture: Dict[str, Any] = {
                "firmware_version": inputs.get("firmware_version", ""),
                "device_id": inputs.get("device_id") or inputs.get("model") or "",
                "vendor": inputs.get("vendor", ""),
                "model": inputs.get("model", ""),
            }
            for k in ("cves", "cve_list", "cve_ids"):
                if inputs.get(k) is not None:
                    cve_fixture[k] = inputs.get(k)
                    break
            if not any(cve_fixture.get(k) for k in (
                "firmware_version", "device_id", "vendor", "model",
                "cves", "cve_list", "cve_ids",
            )):
                return _with_role({"status": "SKIPPED_OFFLINE",
                                   "reason": "NO_FIRMWARE_INPUT",
                                   "findings": [], "evidence_id": ""})
            return _with_role(_audit_cves_only(
                proj, host, port, cve_fixture, campaign_id,
            ))
        host = inputs.get("host") or fixture.get("host") or fixture.get("ip") or "ot-device"
        port = int(inputs.get("port", fixture.get("port", 502)) or 502)
        return _with_role(audit_device(
            proj, host, port=port, fixture=fixture, campaign_id=campaign_id,
        ))

    return _with_role({"status": "SKIPPED_OFFLINE", "reason": f"UNKNOWN_ROLE: {role}",
                       "findings": [], "evidence_id": ""})


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------

def build_plan(project: str, campaign_id: str, target: str) -> List[Dict[str, Any]]:
    proj = _norm_project(project)
    target = str(target or "").strip()
    is_ot_uri = target.lower().startswith("ot://")
    lower = target.lower()
    is_pcap = (not is_ot_uri) and (lower.endswith(".pcap") or lower.endswith(".pcapng"))

    port = 502
    if is_pcap:
        base = os.path.basename(target) or target or "capture.pcap"
        host = f"pcap:{base}"
        kind = "pcap"
        cell_target = base
        cell_kind = "pcap"
        db = SessionLocal()
        try:
            dev = db.query(OTDevice).filter(OTDevice.project == proj, OTDevice.ip == host).first()
            if not dev:
                db.add(OTDevice(project=proj, ip=host, protocols="[]", services_json="[]"))
            db.commit()
            ensure_cells(proj, campaign_id, "OT", cell_target, target_kind=cell_kind, db=db)
        finally:
            db.close()
        base_inputs: Dict[str, Any] = {"host": host, "pcap_path": target}
    else:
        if is_ot_uri:
            parsed = urlparse(target)
            host = parsed.hostname or target.split("://", 1)[1].split("/")[0].split(":")[0]
            try:
                port = int(parsed.port or 502)
            except Exception:
                port = 502
        else:
            raw_host = target.split("/")[0]
            if ":" in raw_host and raw_host.count(":") == 1:
                host, _, port_s = raw_host.partition(":")
                port = int(port_s) if port_s.isdigit() else 502
            else:
                host = raw_host
                port = 502
        host = host.strip()
        kind = "device"
        cell_target = host
        cell_kind = "device"
        db = SessionLocal()
        try:
            dev = db.query(OTDevice).filter(OTDevice.project == proj, OTDevice.ip == host).first()
            if not dev:
                db.add(OTDevice(project=proj, ip=host, protocols="[]", services_json="[]"))
            db.commit()
            ensure_cells(proj, campaign_id, "OT", cell_target, target_kind=cell_kind, db=db)
        finally:
            db.close()
        base_inputs = {"host": host, "port": port}

    def _inputs(role: str) -> Dict[str, Any]:
        if role == "ot:topology":
            return {}
        if role == "ot:pcap_analysis":
            return {"pcap_path": target} if kind == "pcap" else {}
        if role == "ot:inventory" and kind == "pcap":
            return {"host": host, "pcap_path": target}
        if kind == "pcap":
            return {"host": host}
        return dict(base_inputs)

    capability_map = {
        "ot:inventory": "ot.pcap" if kind == "pcap" else "ot.modbus",
        "ot:protocol_ident": "ot.modbus",
        "ot:read_audit": "ot.modbus",
        "ot:write_audit": "ot.modbus",
        "ot:topology": "ot.pcap",
        "ot:cve_audit": "ot.modbus",
        "ot:pcap_analysis": "ot.pcap",
    }
    roles = [
        "ot:inventory",
        "ot:protocol_ident",
        "ot:read_audit",
        "ot:write_audit",
        "ot:topology",
        "ot:cve_audit",
        "ot:pcap_analysis",
    ]
    specs: List[Dict[str, Any]] = []
    for role in roles:
        specs.append({
            "role": role,
            "target": target,
            "target_kind": kind,
            "target_id": cell_target,
            "capability": capability_map.get(role, ""),
            "inputs": _inputs(role),
        })
    return specs
