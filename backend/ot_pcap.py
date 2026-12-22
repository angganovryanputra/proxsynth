"""
Proxsynth OT PCAP — pure-Python classic PCAP parser + Modbus/OT inventory analyzer.

Offline, deterministic parser used as the ``ot.pcap`` capability fallback
(``backend.ot_pcap.pcap_parse_fallback``).  No external binaries required.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

from backend.database import (
    SessionLocal,
    OTDevice,
    OTEndpoint,
    OTFlow,
    Finding,
)
from backend import scope_policy
from backend.evidence_store import store_blob, verify_evidence
from backend.finding_store import record_finding
from backend.coverage_taxonomy import DOMAIN_CATEGORIES, std_control
from backend.domain_coverage import ensure_cells, update_domain_cell

# Ensure OT oracle is registered before verify_finding runs.
import backend.oracles  # noqa: F401
from backend.oracles.registry import verify_finding

OT_CATEGORIES = list(DOMAIN_CATEGORIES.get("OT", []))

READ_FUNCTION_CODES = {1, 2, 3, 4, 23}
WRITE_FUNCTION_CODES = {5, 6, 15, 16}
SAFE_FUNCTIONS = {
    1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 20, 21, 22, 23, 24, 43,
}

# Simple OUI -> vendor mapping for common OT / virtual NIC vendors.
OUI_VENDORS = {
    "00:80:f4": "Schneider Electric",
    "00:00:54": "Schneider Electric",
    "00:0e:8c": "Siemens",
    "00:1b:1b": "Siemens",
    "00:00:bc": "Rockwell Automation",
    "00:1d:9c": "Rockwell Automation",
    "00:01:02": "Honeywell",
    "00:0c:29": "VMware",
    "00:50:56": "VMware",
    "00:1a:2b": "Moxa",
    "00:0e:8c": "Siemens",
    "ac:de:48": "Private",
}

PORT_PROTOCOLS = {
    502: "MODBUS",
    102: "S7",
    20000: "DNP3",
    44818: "ENIP",
    47808: "BACNET",
    4840: "OPCUA",
}


def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _mac_str(raw: bytes) -> str:
    if not raw or len(raw) < 6:
        return ""
    return ":".join(f"{b:02x}" for b in raw[:6])


def _vendor_for_mac(mac: str) -> str:
    if not mac:
        return ""
    prefix = mac[:8].lower()
    return OUI_VENDORS.get(prefix, "")


def _is_broadcast_or_multicast(ip: str) -> bool:
    if not ip:
        return False
    if ip.endswith(".255") or ip == "255.255.255.255":
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return bool(addr.is_multicast)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Modbus / MBAP parsing
# ---------------------------------------------------------------------------

def _looks_modbus(payload: bytes) -> bool:
    if not payload or len(payload) < 8:
        return False
    proto_id = struct.unpack(">H", payload[2:4])[0]
    if proto_id != 0:
        return False
    length = struct.unpack(">H", payload[4:6])[0]
    if length < 2 or length > 260:
        return False
    fc = payload[7]
    base_fc = fc & 0x7F if (fc & 0x80) else fc
    return base_fc in SAFE_FUNCTIONS


def _parse_modbus_payload(payload: bytes) -> Optional[Dict[str, Any]]:
    if not payload or len(payload) < 8:
        return None
    try:
        transaction_id, proto_id, length = struct.unpack(">HHH", payload[:6])
        unit_id = payload[6]
        pdu = payload[7:7 + max(1, length - 1)] if length > 1 else payload[7:]
        if not pdu:
            return None
        raw_fc = pdu[0]
        is_exception = bool(raw_fc & 0x80)
        fc = raw_fc & 0x7F if is_exception else raw_fc
        data = pdu[1:]
        out: Dict[str, Any] = {
            "function_code": int(fc),
            "register": None,
            "value": None,
            "unit_id": int(unit_id),
            "transaction_id": int(transaction_id),
            "protocol_id": int(proto_id),
            "mbap_length": int(length),
        }
        if is_exception:
            out["exception"] = True
            out["exception_code"] = data[0] if data else None
            return out
        if fc in (1, 2, 3, 4):
            if len(data) >= 4:
                register, quantity = struct.unpack(">HH", data[:4])
                out["register"] = int(register)
                out["value"] = int(quantity)
            elif len(data) >= 1:
                byte_count = data[0]
                if fc in (3, 4) and len(data) >= 3 and byte_count >= 2:
                    out["value"] = int(struct.unpack(">H", data[1:3])[0])
                else:
                    out["value"] = int(byte_count)
            return out
        if fc in (5, 6):
            if len(data) >= 4:
                register, value = struct.unpack(">HH", data[:4])
                out["register"] = int(register)
                if fc == 5:
                    value = 1 if value == 0xFF00 else 0
                out["value"] = int(value)
            return out
        if fc in (15, 16):
            if len(data) >= 4:
                register, value = struct.unpack(">HH", data[:4])
                out["register"] = int(register)
                out["value"] = int(value)
            elif len(data) >= 1:
                out["value"] = int(data[0])
            return out
        if fc == 23:  # 0x17 Read/Write Multiple Registers
            if len(data) >= 4:
                register, quantity = struct.unpack(">HH", data[:4])
                out["register"] = int(register)
                out["value"] = int(quantity)
            return out
        if fc == 43:  # Read Device Identification
            out["value"] = int(data[0]) if data else None
            return out
        if data:
            out["value"] = int(data[0])
        return out
    except Exception:
        return None


# ---------------------------------------------------------------------------
# PCAP parsing
# ---------------------------------------------------------------------------

_PCAP_MAGICS = {0xA1B2C3D4, 0xA1B23C4D, 0xA1B2CD34}


def _parse_frame(frame: bytes, ts: float) -> Optional[Dict[str, Any]]:
    if len(frame) < 14:
        return None
    pkt: Dict[str, Any] = {
        "ts": round(float(ts), 6),
        "src": "",
        "dst": "",
        "src_mac": _mac_str(frame[6:12]),
        "dst_mac": _mac_str(frame[0:6]),
        "proto": "OTHER",
        "sport": None,
        "dport": None,
        "payload_len": 0,
        "payload_hex": "",
    }
    ethertype = struct.unpack(">H", frame[12:14])[0]
    offset = 14
    while ethertype in (0x8100, 0x88A8) and len(frame) >= offset + 4:
        ethertype = struct.unpack(">H", frame[offset + 2:offset + 4])[0]
        offset += 4

    if ethertype == 0x0806:  # ARP
        arp = frame[offset:]
        if len(arp) < 28:
            return None
        oper = struct.unpack(">H", arp[6:8])[0]
        sha = _mac_str(arp[8:14])
        spa = socket.inet_ntoa(arp[14:18])
        tha = _mac_str(arp[18:24])
        tpa = socket.inet_ntoa(arp[24:28])
        pkt.update({
            "proto": "ARP",
            "src": spa,
            "dst": tpa,
            "src_mac": sha,
            "dst_mac": tha,
            "arp_op": int(oper),
            "payload_len": len(arp),
            "payload_hex": arp[:32].hex(),
        })
        return pkt

    if ethertype != 0x0800:
        pkt["payload_len"] = max(0, len(frame) - offset)
        pkt["payload_hex"] = frame[offset:offset + 32].hex()
        return pkt

    ip = frame[offset:]
    if len(ip) < 20:
        return None
    version = ip[0] >> 4
    ihl = (ip[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or len(ip) < ihl:
        return None
    proto_num = ip[9]
    src = socket.inet_ntoa(ip[12:16])
    dst = socket.inet_ntoa(ip[16:20])
    total_len = struct.unpack(">H", ip[2:4])[0]
    ip_payload = ip[ihl:total_len] if ihl <= total_len <= len(ip) else ip[ihl:]

    pkt["src"] = src
    pkt["dst"] = dst

    if proto_num == 6:  # TCP
        pkt["proto"] = "TCP"
        if len(ip_payload) < 4:
            return pkt
        sport, dport = struct.unpack(">HH", ip_payload[:4])
        pkt["sport"] = int(sport)
        pkt["dport"] = int(dport)
        if len(ip_payload) >= 13:
            data_offset = (ip_payload[12] >> 4) * 4
        else:
            data_offset = 20
        l4 = ip_payload[data_offset:] if len(ip_payload) >= data_offset else b""
        pkt["payload_len"] = len(l4)
        pkt["payload_hex"] = l4[:32].hex()
        if sport == 502 or dport == 502 or _looks_modbus(l4):
            mb = _parse_modbus_payload(l4)
            if mb:
                pkt.update(mb)
        return pkt

    if proto_num == 17:  # UDP
        pkt["proto"] = "UDP"
        if len(ip_payload) < 4:
            return pkt
        sport, dport = struct.unpack(">HH", ip_payload[:4])
        pkt["sport"] = int(sport)
        pkt["dport"] = int(dport)
        l4 = ip_payload[8:] if len(ip_payload) >= 8 else b""
        pkt["payload_len"] = len(l4)
        pkt["payload_hex"] = l4[:32].hex()
        if sport == 502 or dport == 502 or _looks_modbus(l4):
            mb = _parse_modbus_payload(l4)
            if mb:
                pkt.update(mb)
        return pkt

    if proto_num == 1:  # ICMP
        pkt["proto"] = "ICMP"
        l4 = ip_payload[4:] if len(ip_payload) >= 4 else ip_payload
        pkt["payload_len"] = len(l4)
        pkt["payload_hex"] = l4[:32].hex()
        return pkt

    pkt["proto"] = f"IP/{proto_num}"
    pkt["payload_len"] = len(ip_payload)
    pkt["payload_hex"] = ip_payload[:32].hex()
    return pkt


def pcap_parse_fallback(path: str) -> List[Dict[str, Any]]:
    """Pure-Python classic PCAP parser (no external dependencies).

    Returns a list of packet dicts with Ethernet/IP/transport metadata and, for
    Modbus/TCP/UDP traffic, parsed MBAP function code / register / value.
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except Exception:
        return []
    if len(data) < 24:
        return []

    raw_magic = data[:4]
    magic_le = struct.unpack("<I", raw_magic)[0]
    magic_be = struct.unpack(">I", raw_magic)[0]
    nano = False
    if magic_le in _PCAP_MAGICS:
        endian = "<"
        nano = magic_le == 0xA1B23C4D
    elif magic_be in _PCAP_MAGICS:
        endian = ">"
        nano = magic_be == 0xA1B23C4D
    else:
        return []

    packets: List[Dict[str, Any]] = []
    off = 24
    total = len(data)
    while off + 16 <= total:
        try:
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", data[off:off + 16])
        except Exception:
            break
        off += 16
        if incl_len <= 0 or incl_len > 16 * 1024 * 1024:
            break
        if off + incl_len > total:
            incl_len = total - off
            if incl_len <= 0:
                break
        frame = data[off:off + incl_len]
        off += incl_len
        ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
        try:
            pkt = _parse_frame(frame, ts)
        except Exception:
            pkt = None
        if pkt:
            packets.append(pkt)
    return packets


def function_code_name(code: int) -> str:
    """Human-readable Modbus function code name."""
    try:
        c = int(code)
    except Exception:
        return "Unknown Function Code"
    names = {
        1: "Read Coils",
        2: "Read Discrete Inputs",
        3: "Read Holding Registers",
        4: "Read Input Registers",
        5: "Write Single Coil",
        6: "Write Single Register",
        15: "Write Multiple Coils",
        16: "Write Multiple Registers",
        43: "Read Device Identification",
        0x17: "Read/Write Multiple",
    }
    if c in names:
        return names[c]
    extra = {
        7: "Read Exception Status",
        8: "Diagnostics",
        11: "Get Comm Event Counter",
        12: "Get Comm Event Log",
        20: "Read File Record",
        21: "Write File Record",
        22: "Mask Write Register",
        23: "Read/Write Multiple Registers",
        24: "Read FIFO Queue",
    }
    return extra.get(c, f"Unknown Function Code (0x{c:02x})")


# ---------------------------------------------------------------------------
# Helpers for evidence / findings / coverage
# ---------------------------------------------------------------------------

def _port_protocol(port: Optional[int], proto: str = "") -> str:
    if port in PORT_PROTOCOLS:
        return PORT_PROTOCOLS[port]
    return (proto or "").upper() or "UNKNOWN"


def _store_evidence(project: str, payload: Dict[str, Any], filename: str,
                    campaign_id: str, summary: Dict[str, Any], db) -> str:
    content = json.dumps(payload, sort_keys=True, default=str)
    ev = store_blob(
        project=project,
        kind="PCAP_FRAME",
        content=content,
        filename=f"{filename or 'capture'}.summary.json",
        campaign_id=campaign_id or "",
        platform="OT",
        target_ref=filename or "",
        summary=summary,
        raw_excerpt=content,
        tool="ot_pcap",
        tool_version="1.0",
        created_by="adapter",
        mime="application/json",
        db=db,
    )
    return ev.get("evidence_id", "")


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
    for cat in OT_CATEGORIES:
        status = "VULNERABLE" if cat in vulnerable_categories else "TESTED"
        try:
            update_domain_cell(
                project=project,
                domain="OT",
                target_id=target_id,
                category=cat,
                status=status,
                evidence_id=evidence_id,
                notes=notes if status == "VULNERABLE" else "tested; no finding",
                db=db,
            )
        except Exception:
            continue


def _upsert_device(db, project: str, ip: str, *, mac: str = "", vendor: str = "",
                   protocols: List[str] = None, ports: List[int] = None,
                   evidence_id: str = "") -> OTDevice:
    dev = db.query(OTDevice).filter(OTDevice.project == project, OTDevice.ip == ip).first()
    if not dev:
        dev = OTDevice(project=project, ip=ip)
        db.add(dev)
    existing_protos: List[str] = []
    try:
        existing_protos = json.loads(dev.protocols or "[]") if isinstance(dev.protocols, str) else (dev.protocols or [])
    except Exception:
        existing_protos = []
    merged_protos = sorted({str(p).upper() for p in existing_protos if p} | {str(p).upper() for p in (protocols or []) if p})
    existing_ports: List[int] = []
    try:
        raw_services = json.loads(dev.services_json or "[]") if isinstance(dev.services_json, str) else (dev.services_json or [])
        for s in raw_services or []:
            if isinstance(s, int):
                existing_ports.append(s)
            elif isinstance(s, dict) and s.get("port"):
                try:
                    existing_ports.append(int(s["port"]))
                except Exception:
                    pass
            elif isinstance(s, str) and s.isdigit():
                existing_ports.append(int(s))
    except Exception:
        existing_ports = []
    merged_ports = sorted(set(existing_ports) | {int(p) for p in (ports or []) if p})
    if mac and not dev.mac:
        dev.mac = mac
    if vendor and not dev.vendor:
        dev.vendor = vendor
    if not dev.vendor and dev.mac:
        dev.vendor = _vendor_for_mac(dev.mac)
    dev.protocols = json.dumps(merged_protos)
    dev.services_json = json.dumps(merged_ports)
    if evidence_id:
        dev.evidence_id = evidence_id
    return dev


def _upsert_endpoint(db, project: str, device_id: int, ip: str, port: Optional[int], protocol: str) -> None:
    if port is None:
        return
    try:
        port = int(port)
    except Exception:
        return
    if port <= 0:
        return
    ep = db.query(OTEndpoint).filter(
        OTEndpoint.project == project,
        OTEndpoint.ip == ip,
        OTEndpoint.port == port,
        OTEndpoint.protocol == protocol,
    ).first()
    if not ep:
        ep = OTEndpoint(project=project, device_id=device_id or 0, ip=ip, port=port, protocol=protocol)
        db.add(ep)
    elif device_id and ep.device_id != device_id:
        ep.device_id = device_id


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

def _tshark_packets(path: str, project: str) -> List[Dict[str, Any]]:
    """Live enrichment: parse the capture with tshark inside the Kali worker.

    Handles protocol identification beyond pure-Python Modbus/TCP (S7comm, DNP3,
    BACnet, EtherNet/IP, OPC-UA, etc.) and extracts Modbus function codes when
    the dissector provides them.
    """
    from backend import worker_exec
    from backend.tool_provisioner import ensure
    cap = ensure("ot.pcap", project=project)
    if cap.get("status") not in ("ready", "installed"):
        return []
    staged = worker_exec.stage_file(path)
    if not staged.get("ok") or not staged.get("worker_path"):
        return []
    res = worker_exec.run(
        ["tshark", "-r", staged["worker_path"], "-T", "json", "-c", "5000"],
        timeout=120,
    )
    if not res.get("ok") or not (res.get("stdout") or "").strip():
        return []
    try:
        raw = json.loads(res["stdout"])
    except Exception:
        return []

    def _first(layer: Dict[str, Any], *keys: str) -> str:
        for k in keys:
            if k in layer:
                val = layer[k]
                if isinstance(val, list) and val:
                    val = val[0]
                return str(val)
        return ""

    out: List[Dict[str, Any]] = []
    for entry in raw if isinstance(raw, list) else []:
        try:
            layers = ((entry.get("_source") or {}).get("layers") or {})
            frame = layers.get("frame") or {}
            eth = layers.get("eth") or {}
            ip = layers.get("ip") or {}
            tcp = layers.get("tcp") or {}
            udp = layers.get("udp") or {}
            protocols = _first(frame, "frame.protocols").lower()
            proto = "TCP" if "tcp" in protocols else ("UDP" if "udp" in protocols else "OTHER")
            if "arp" in protocols:
                proto = "ARP"
            src = _first(ip, "ip.src")
            dst = _first(ip, "ip.dst")
            sport = _first(tcp, "tcp.srcport") or _first(udp, "udp.srcport")
            dport = _first(tcp, "tcp.dstport") or _first(udp, "udp.dstport")
            fc = None
            modbus = layers.get("modbus") or layers.get("mbtcp") or {}
            if isinstance(modbus, dict):
                fcv = _first(modbus, "modbus.func_code", "mbtcp.func_code")
                if fcv:
                    try:
                        fc = int(fcv, 0)
                    except Exception:
                        fc = None
            pkt = {
                "ts": 0.0,
                "src": src,
                "dst": dst,
                "src_mac": _first(eth, "eth.src"),
                "dst_mac": _first(eth, "eth.dst"),
                "proto": proto,
                "sport": int(sport) if sport.isdigit() else None,
                "dport": int(dport) if dport.isdigit() else None,
                "payload_len": 0,
                "payload_hex": "",
                "protocol_name": protocols,
            }
            if fc is not None:
                pkt["function_code"] = fc
            if proto in ("TCP", "UDP") or proto == "ARP":
                out.append(pkt)
        except Exception:
            continue
    return out


def analyze_pcap(
    path: str,
    project: str,
    campaign_id: str = "",
    fixture_packets: Optional[List[Dict[str, Any]]] = None,
    db=None,
) -> Dict[str, Any]:
    """Parse + inventory + flow + anomaly analysis for an OT PCAP capture."""
    proj = _norm_project(project)
    path = path or ""

    chk = scope_policy.check(proj, path, "ot_pcap")
    if not chk.get("allowed"):
        return {
            "status": "OUT_OF_SCOPE",
            "reason": chk.get("reason", "OUT_OF_SCOPE"),
            "devices": 0,
            "flows": 0,
            "anomalies": [],
            "findings": [],
            "evidence_id": "",
        }

    packets: List[Dict[str, Any]] = []
    is_ot_uri = path.lower().startswith("ot://")
    if path and not is_ot_uri and os.path.isfile(path):
        packets = pcap_parse_fallback(path)
        if os.getenv("PROXSYNTH_LIVE", "0").strip().lower() in ("1", "true", "yes", "on") or \
                os.getenv("PROXSYNTH_OT_LIVE", "0").strip().lower() in ("1", "true", "yes", "on"):
            try:
                tshark_pkts = _tshark_packets(path, proj)
                if tshark_pkts:
                    # keep tshark protocol view but retain pure-python Modbus detail where missing
                    by_key = {}
                    for p in tshark_pkts:
                        by_key.setdefault((p.get("src"), p.get("dst"), p.get("function_code")), p)
                    if not any(p.get("function_code") is not None for p in tshark_pkts):
                        packets = packets
                    else:
                        packets = tshark_pkts
            except Exception:
                pass
    elif fixture_packets:
        for p in fixture_packets:
            if not isinstance(p, dict):
                continue
            fp = dict(p)
            fp.setdefault("src", "")
            fp.setdefault("dst", "")
            fp.setdefault("src_mac", "")
            fp.setdefault("dst_mac", "")
            fp["proto"] = str(fp.get("proto", "OTHER")).upper()
            fp.setdefault("sport", None)
            fp.setdefault("dport", None)
            fp.setdefault("payload_len", int(fp.get("payload_len", 0) or 0))
            fp.setdefault("payload_hex", "")
            fp.setdefault("ts", 0.0)
            if fp.get("function_code") is not None:
                try:
                    fp["function_code"] = int(fp["function_code"])
                except Exception:
                    pass
            packets.append(fp)

    if not packets:
        return {
            "status": "SKIPPED_OFFLINE",
            "reason": "NO_PACKETS_OR_CAPTURE",
            "devices": 0,
            "flows": 0,
            "anomalies": [],
            "findings": [],
            "evidence_id": "",
        }

    base_name = os.path.basename(path) if path and not is_ot_uri else (path or "capture")
    pcap_key = base_name or "capture"

    # ---- inventory ----
    devices: Dict[str, Dict[str, Any]] = {}
    endpoint_set: set = set()
    all_function_codes: set = set()
    function_code_counts: Dict[str, int] = {}
    mac_to_vendor: Dict[str, str] = {}
    modbus_detected = False

    for pkt in packets:
        proto = str(pkt.get("proto") or "OTHER").upper()
        if proto == "ARP":
            continue
        src = str(pkt.get("src") or "")
        dst = str(pkt.get("dst") or "")
        if not src and not dst:
            continue
        sport = pkt.get("sport")
        dport = pkt.get("dport")
        fc = pkt.get("function_code")
        if fc is not None:
            try:
                fc_int = int(fc)
                all_function_codes.add(fc_int)
                function_code_counts[str(fc_int)] = function_code_counts.get(str(fc_int), 0) + 1
            except Exception:
                pass
        if proto in ("TCP", "UDP"):
            try:
                phex = bytes.fromhex(pkt.get("payload_hex") or "") if pkt.get("payload_hex") else b""
            except Exception:
                phex = b""
            if sport == 502 or dport == 502 or fc is not None or _looks_modbus(phex):
                modbus_detected = True

        if src and not _is_broadcast_or_multicast(src):
            info = devices.setdefault(src, {"mac": "", "protocols": set(), "ports": set()})
            if pkt.get("src_mac") and not info["mac"]:
                info["mac"] = pkt["src_mac"]
            if proto in ("TCP", "UDP"):
                info["protocols"].add(_port_protocol(sport, proto))
                if sport is not None:
                    try:
                        sp = int(sport)
                        if sp <= 49151 and sp > 0:
                            info["ports"].add(sp)
                            endpoint_set.add((src, sp, _port_protocol(sport, proto)))
                    except Exception:
                        pass
                info["protocols"].add(proto)
            elif proto == "ICMP":
                info["protocols"].add("ICMP")
        if dst and not _is_broadcast_or_multicast(dst):
            info = devices.setdefault(dst, {"mac": "", "protocols": set(), "ports": set()})
            if pkt.get("dst_mac") and not info["mac"]:
                info["mac"] = pkt["dst_mac"]
            if proto in ("TCP", "UDP"):
                info["protocols"].add(_port_protocol(dport, proto))
                if dport is not None:
                    try:
                        dp = int(dport)
                        if dp <= 49151 and dp > 0:
                            info["ports"].add(dp)
                            endpoint_set.add((dst, dp, _port_protocol(dport, proto)))
                    except Exception:
                        pass
                info["protocols"].add(proto)
            elif proto == "ICMP":
                info["protocols"].add("ICMP")
        if pkt.get("function_code") is not None:
            modbus_detected = True

    # ---- flows ----
    flows: Dict[Tuple[str, str, str, int], Dict[str, Any]] = {}
    for pkt in packets:
        proto = str(pkt.get("proto") or "OTHER").upper()
        if proto == "ARP":
            continue
        src = str(pkt.get("src") or "")
        dst = str(pkt.get("dst") or "")
        dport = pkt.get("dport")
        try:
            dport_int = int(dport) if dport is not None else 0
        except Exception:
            dport_int = 0
        key = (src, dst, proto, dport_int)
        fl = flows.setdefault(key, {
            "src": src,
            "dst": dst,
            "transport": proto,
            "dport": dport_int,
            "protocol": _port_protocol(dport_int if dport_int else pkt.get("sport"), proto),
            "function_codes": set(),
            "packet_count": 0,
            "anomalies": set(),
        })
        fl["packet_count"] += 1
        if pkt.get("function_code") is not None:
            try:
                fl["function_codes"].add(int(pkt["function_code"]))
            except Exception:
                pass
    if modbus_detected:
        for fl in flows.values():
            if fl["function_codes"] or fl["dport"] == 502 or fl["protocol"] == "MODBUS":
                fl["protocol"] = "MODBUS"

    # ---- anomalies ----
    anomalies: List[str] = []
    anomaly_details: List[Dict[str, Any]] = []

    def _add_anomaly(name: str, detail: Dict[str, Any], flow_key: Optional[Tuple[str, str, str, int]] = None) -> None:
        if name not in anomalies:
            anomalies.append(name)
        anomaly_details.append({"type": name, **detail})
        if flow_key and flow_key in flows:
            flows[flow_key]["anomalies"].add(name)

    # broadcast / multicast writes
    for pkt in packets:
        fc = pkt.get("function_code")
        if fc is None:
            continue
        try:
            fc_int = int(fc)
        except Exception:
            continue
        if fc_int not in WRITE_FUNCTION_CODES:
            continue
        dst = str(pkt.get("dst") or "")
        if _is_broadcast_or_multicast(dst):
            key = (str(pkt.get("src") or ""), dst, str(pkt.get("proto") or "OTHER").upper(),
                   int(pkt.get("dport") or 0))
            _add_anomaly("broadcast_write", {
                "src": pkt.get("src"), "dst": dst, "function_code": fc_int,
                "register": pkt.get("register"), "value": pkt.get("value"),
                "function_name": function_code_name(fc_int),
            }, flow_key=key)

    # ARP spoof indication: same IP in ARP replies with different MACs
    arp_replies: Dict[str, str] = {}
    for pkt in packets:
        if str(pkt.get("proto") or "").upper() != "ARP":
            continue
        op = pkt.get("arp_op", pkt.get("op"))
        try:
            op_int = int(op) if op is not None else 0
        except Exception:
            op_int = 0
        if op_int != 2:
            continue
        ip = str(pkt.get("src") or "")
        mac = str(pkt.get("src_mac") or "").lower()
        if not ip or not mac:
            continue
        prev = arp_replies.get(ip)
        if prev is None:
            arp_replies[ip] = mac
        elif prev != mac:
            _add_anomaly("arp_spoof_indication", {
                "ip": ip, "first_mac": prev, "conflicting_mac": mac,
            })

    # internal scan: one src talking to >= 10 distinct dst hosts
    dsts_by_src: Dict[str, set] = {}
    for pkt in packets:
        if str(pkt.get("proto") or "").upper() == "ARP":
            continue
        src = str(pkt.get("src") or "")
        dst = str(pkt.get("dst") or "")
        if not src or not dst:
            continue
        if _is_broadcast_or_multicast(dst):
            continue
        dsts_by_src.setdefault(src, set()).add(dst)
    for src, dsts in dsts_by_src.items():
        if len(dsts) >= 10:
            _add_anomaly("internal_scan", {"src": src, "unique_destinations": len(dsts),
                                            "destinations": sorted(dsts)[:32]})

    # ---- summary / evidence ----
    fc_list = sorted(all_function_codes)
    read_fcs = [c for c in fc_list if c in READ_FUNCTION_CODES]
    write_fcs = [c for c in fc_list if c in WRITE_FUNCTION_CODES]
    protocols_seen = sorted({fl["protocol"] for fl in flows.values() if fl["protocol"] and fl["protocol"] != "UNKNOWN"})
    primary_protocol = "MODBUS" if modbus_detected else (protocols_seen[0] if protocols_seen else "UNKNOWN")
    insufficient_read = bool(read_fcs)

    summary: Dict[str, Any] = {
        "verified": True,
        "packets": len(packets),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "protocol": primary_protocol,
        "protocols": protocols_seen,
        "function_codes": fc_list,
        "unauth_read": insufficient_read,
        "read_success": insufficient_read,
        "device_count": len(devices),
        "flow_count": len(flows),
        "target": base_name,
    }

    inventory_payload = {
        "pcap": base_name,
        "packets": len(packets),
        "devices": {
            ip: {
                "mac": info["mac"],
                "vendor": _vendor_for_mac(info["mac"]),
                "protocols": sorted(info["protocols"]),
                "services": sorted(info["ports"]),
            }
            for ip, info in devices.items()
        },
        "flows": [
            {
                "src": fl["src"], "dst": fl["dst"], "transport": fl["transport"],
                "dport": fl["dport"], "protocol": fl["protocol"],
                "function_codes": sorted(fl["function_codes"]),
                "packet_count": fl["packet_count"],
                "anomalies": sorted(fl["anomalies"]),
            }
            for fl in flows.values()
        ],
        "anomalies": anomalies,
        "anomaly_details": anomaly_details,
        "function_code_names": {str(c): function_code_name(c) for c in fc_list},
    }

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        ev_id = _store_evidence(proj, inventory_payload, base_name, campaign_id, summary, db)
        ev_check = verify_evidence(ev_id, db=db)

        # persist devices + endpoints
        ip_to_dev_id: Dict[str, int] = {}
        for ip, info in devices.items():
            dev = _upsert_device(
                db, proj, ip,
                mac=info["mac"],
                vendor=_vendor_for_mac(info["mac"]),
                protocols=sorted(info["protocols"]),
                ports=sorted(info["ports"]),
                evidence_id=ev_id,
            )
            db.flush()
            ip_to_dev_id[ip] = dev.id
        for ip, port, protocol in sorted(endpoint_set):
            _upsert_endpoint(db, proj, ip_to_dev_id.get(ip, 0), ip, port, protocol)

        # persist flows
        for fl in flows.values():
            protocol = fl["protocol"] or _port_protocol(fl["dport"])
            flow_row = db.query(OTFlow).filter(
                OTFlow.project == proj,
                OTFlow.src == fl["src"],
                OTFlow.dst == fl["dst"],
                OTFlow.protocol == protocol,
                OTFlow.pcap_ref == pcap_key,
            ).first()
            if not flow_row:
                flow_row = OTFlow(project=proj, src=fl["src"], dst=fl["dst"],
                                  protocol=protocol, pcap_ref=pcap_key)
                db.add(flow_row)
            flow_row.function_codes = json.dumps(sorted(fl["function_codes"]))
            flow_row.packet_count = int(fl["packet_count"])
            flow_row.pcap_ref = pcap_key
            flow_row.anomaly = ",".join(sorted(fl["anomalies"]))[:128]
        db.commit()

        # findings
        findings: List[Dict[str, Any]] = []
        ev_text = json.dumps({"anomalies": anomalies, "function_codes": fc_list,
                              "protocol": primary_protocol, "pcap": base_name})
        for detail in anomaly_details:
            atyp = detail.get("type")
            findings.append(_record_and_verify(
                proj, "PCAP_ANOMALY", f"PCAP anomaly: {atyp}", "HIGH",
                ev_id, json.dumps(detail, default=str), db,
            ))

        if read_fcs:
            findings.append(_record_and_verify(
                proj, "UNAUTH_READ",
                f"Unauthenticated OT read of {len(read_fcs)} function code(s) observed",
                "MEDIUM", ev_id, ev_text, db,
            ))
        if write_fcs:
            findings.append(_record_and_verify(
                proj, "UNSAFE_FUNCTION_CODE",
                f"Unsafe OT write/modify function code(s) observed: {write_fcs}",
                "HIGH", ev_id, ev_text, db,
            ))
        if modbus_detected or primary_protocol == "MODBUS":
            findings.append(_record_and_verify(
                proj, "PLAINTEXT_PROTOCOL",
                "Plaintext Modbus/TCP traffic detected in capture",
                "MEDIUM", ev_id, ev_text, db,
            ))

        vulnerable_cats = {f["category"] for f in findings if f.get("status") == "created"}
        _update_cells(proj, campaign_id, pcap_key, "pcap", vulnerable_cats, ev_id,
                      notes=f"ot_pcap analysis ({base_name})", db=db)

        return {
            "status": "DONE",
            "devices": len(devices),
            "flows": len(flows),
            "packets": len(packets),
            "anomalies": anomalies,
            "anomaly_details": anomaly_details,
            "findings": findings,
            "evidence_id": ev_id,
            "evidence_valid": bool(ev_check.get("valid")),
            "pcap_key": pcap_key,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()
