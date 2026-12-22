"""
Proxsynth OT Domain — Modbus/TCP fallback, discovery, guarded writes, audit,
Purdue mapping, role execution, and campaign planning.

Offline-first: fixtures drive deterministic evidence/findings; live probing is
opt-in via ``PROXSYNTH_OT_LIVE=1``.
"""

from __future__ import annotations

import json
import os
import re
import socket
import struct
from typing import Any, Dict, List, Optional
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
from backend.evidence_store import store_blob, store_exchange, verify_evidence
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
    return os.getenv("PROXSYNTH_OT_LIVE", "0").strip().lower() in ("1", "true", "yes", "on")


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

    if fixture is None:
        if not _live_enabled():
            return {
                "status": "SKIPPED_OFFLINE",
                "reason": "NO_FIXTURE_AND_LIVE_DISABLED",
                "findings": [],
                "evidence_id": "",
            }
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
            port = int(inputs.get("port", fixture.get("port", 502)) or 502)
            return _with_role(discover_modbus(
                proj, host, port=port, fixture=fixture, campaign_id=campaign_id,
            ))
        path = inputs.get("pcap_path") or inputs.get("path") or ""
        fp = inputs.get("fixture_packets")
        if path or fp:
            return _with_role(ot_pcap.analyze_pcap(
                path, proj, campaign_id, fixture_packets=fp,
            ))
        return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_FIXTURE_OR_PCAP",
                           "findings": [], "evidence_id": ""})

    if role == "ot:protocol_ident":
        if fixture is None and not inputs.get("host"):
            return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_FIXTURE",
                               "findings": [], "evidence_id": ""})
        host = inputs.get("host") or (fixture or {}).get("host") or (fixture or {}).get("ip") or "ot-device"
        port = int(inputs.get("port", (fixture or {}).get("port", 502)) or 502)
        return _with_role(discover_modbus(
            proj, host, port=port, fixture=fixture, campaign_id=campaign_id,
        ))

    if role == "ot:read_audit":
        if fixture is None and not _live_enabled():
            return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_FIXTURE",
                               "findings": [], "evidence_id": ""})
        host = inputs.get("host") or (fixture or {}).get("host") or (fixture or {}).get("ip") or "ot-device"
        port = int(inputs.get("port", (fixture or {}).get("port", 502)) or 502)
        return _with_role(audit_device(
            proj, host, port=port, fixture=fixture, campaign_id=campaign_id,
        ))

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
            return _with_role({"status": "SKIPPED_OFFLINE", "reason": "NO_FIXTURE",
                               "findings": [], "evidence_id": ""})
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
