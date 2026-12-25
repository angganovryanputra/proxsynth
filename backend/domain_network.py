"""
Proxsynth NETWORK domain pack — service discovery, protocol audits, fallbacks.

All functions are offline-safe: network probes use short timeouts and catch
exceptions. Fixture-driven audits run 100% offline and persist hash-verified
evidence, oracle-verified findings, and DomainCoverageCell updates.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend import scope_policy
from backend.coverage_taxonomy import DOMAIN_CATEGORIES, is_valid_category, std_control
from backend.database import (
    SessionLocal,
    DomainCoverageCell,
    Finding,
    TargetAsset,
    TargetService,
)
from backend.domain_coverage import (
    claim_domain_cell,
    ensure_cells,
    update_domain_cell,
)
from backend.evidence_store import EVIDENCE_ROOT, store_blob, store_exchange, verify_evidence
from backend.finding_store import record_finding
from backend.target_manager import add_or_update_service, upsert_target_asset

_NMAP_SAFE_FLAGS = {
    "-Pn", "-sn", "-sV", "-sT", "-sU", "-sS", "-n", "-A", "-O",
    "--open", "--traceroute", "-vv", "--version-light", "--reason",
}
_NMAP_SAFE_VALUE_OPTS = {
    "-p", "--top-ports", "--max-retries", "--host-timeout",
    "--min-rate", "--max-rate", "--script-timeout",
}
_NMAP_PORT_SPEC_RE = re.compile(r"^[0-9,\-]+$")
_NMAP_INT_RE = re.compile(r"^[0-9]+[smhd]?$")


def _nmap_option_value_ok(opt: str, value: str) -> bool:
    val = str(value or "").strip()
    if not val or val.startswith("-"):
        return False
    if opt == "-p":
        return bool(_NMAP_PORT_SPEC_RE.match(val))
    if opt in ("--top-ports", "--max-retries", "--min-rate", "--max-rate"):
        return val.isdigit()
    if opt in ("--host-timeout", "--script-timeout"):
        return bool(_NMAP_INT_RE.match(val))
    return False


def _sanitize_nmap_args(raw_args: Any) -> List[str]:
    """Strict allowlist for optional nmap flags; drops targets/scripts/output/file flags."""
    if not raw_args:
        return ["-Pn", "-sV", "--top-ports", "100", "--traceroute"]
    tokens = [str(a) for a in raw_args] if isinstance(raw_args, (list, tuple)) else str(raw_args).split()
    out: List[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i].strip()
        if not tok:
            i += 1
            continue
        if tok in _NMAP_SAFE_FLAGS:
            out.append(tok)
            i += 1
            continue
        if tok in _NMAP_SAFE_VALUE_OPTS and i + 1 < len(tokens) and _nmap_option_value_ok(tok, tokens[i + 1]):
            out.extend([tok, tokens[i + 1].strip()])
            i += 2
            continue
        matched_attached = False
        for opt in ("-p", "--top-ports", "--host-timeout", "-T"):
            if tok.startswith(opt) and len(tok) > len(opt):
                val = tok[len(opt):]
                if opt == "-T":
                    if val in {"0", "1", "2", "3", "4", "5"}:
                        out.append("-T" + val)
                        matched_attached = True
                        break
                elif _nmap_option_value_ok(opt, val):
                    out.extend([opt, val])
                    matched_attached = True
                    break
        if matched_attached:
            i += 1
            continue
        # Drop everything else (positional targets, --script, -iL, -o*, shell metachars).
        i += 1
    return out


def _strip_nmap_port_args(args: List[str]) -> List[str]:
    """Removes caller-supplied port-selection flags before applying scope allowed_ports."""
    out: List[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-p", "--top-ports", "--exclude-ports"):
            i += 2
            continue
        if tok.startswith("-p") and len(tok) > 2:
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


# Ensure NETWORK oracles are registered before verify_finding is called.
try:
    from backend.oracles import network_oracle as _network_oracle  # noqa: F401
    from backend.oracles.network_oracle import evaluate_network_summary
except Exception:  # pragma: no cover - oracle pack optional at import time
    evaluate_network_summary = None  # type: ignore

from backend.oracles.registry import verify_finding

CATEGORIES: List[str] = list(DOMAIN_CATEGORIES["NETWORK"])

UDP_CATEGORIES = {"SNMP_COMMUNITY", "UDP_EXPOSURE", "IPV6_RA"}

DEFAULT_PORTS: Dict[str, int] = {
    "SERVICE_EXPOSURE": 80,
    "MANAGEMENT_PORT": 22,
    "RDP_EXPOSURE": 3389,
    "SMB_SIGNING": 445,
    "NULL_SESSION": 445,
    "SNMP_COMMUNITY": 161,
    "NFS_EXPORT": 2049,
    "TLS_WEAK": 443,
    "DNS_ZONE_TRANSFER": 53,
    "UDP_EXPOSURE": 161,
    "IPV6_RA": 547,
    "DEFAULT_CREDS": 22,
    "UNAUTH_SERVICE": 80,
}

SEVERITY_BY_CATEGORY: Dict[str, str] = {
    "SERVICE_EXPOSURE": "MEDIUM",
    "DEFAULT_CREDS": "HIGH",
    "UNAUTH_SERVICE": "HIGH",
    "SMB_SIGNING": "MEDIUM",
    "NULL_SESSION": "HIGH",
    "SNMP_COMMUNITY": "MEDIUM",
    "NFS_EXPORT": "HIGH",
    "RDP_EXPOSURE": "MEDIUM",
    "TLS_WEAK": "MEDIUM",
    "DNS_ZONE_TRANSFER": "HIGH",
    "UDP_EXPOSURE": "MEDIUM",
    "IPV6_RA": "MEDIUM",
    "MANAGEMENT_PORT": "MEDIUM",
}

TITLE_BY_CATEGORY: Dict[str, str] = {
    "SERVICE_EXPOSURE": "Exposed network service",
    "DEFAULT_CREDS": "Default credentials accepted",
    "UNAUTH_SERVICE": "Unauthenticated network service",
    "SMB_SIGNING": "SMB signing not required",
    "NULL_SESSION": "SMB null session allowed",
    "SNMP_COMMUNITY": "SNMP community string readable",
    "NFS_EXPORT": "NFS export exposed",
    "RDP_EXPOSURE": "RDP service exposed",
    "TLS_WEAK": "Weak TLS protocol or cipher",
    "DNS_ZONE_TRANSFER": "DNS zone transfer allowed",
    "UDP_EXPOSURE": "Exposed UDP service",
    "IPV6_RA": "IPv6 router advertisement accepted",
    "MANAGEMENT_PORT": "Management port exposed",
}

REMEDIATION_BY_CATEGORY: Dict[str, str] = {
    "SERVICE_EXPOSURE": "Restrict the service to trusted networks or disable it when unused.",
    "DEFAULT_CREDS": "Rotate default credentials and enforce strong authentication.",
    "UNAUTH_SERVICE": "Require authentication and restrict access to the service.",
    "SMB_SIGNING": "Require SMB signing on all domain and standalone hosts.",
    "NULL_SESSION": "Disable anonymous SMB sessions and restrict null session access.",
    "SNMP_COMMUNITY": "Use SNMPv3 with authentication/privacy and remove default communities.",
    "NFS_EXPORT": "Restrict NFS exports to trusted hosts and require authentication.",
    "RDP_EXPOSURE": "Limit RDP exposure through firewalls/VPN and enable NLA.",
    "TLS_WEAK": "Disable SSLv2/SSLv3/TLS 1.0/1.1 and weak ciphers; enforce TLS 1.2+.",
    "DNS_ZONE_TRANSFER": "Restrict AXFR to authorized secondary nameservers.",
    "UDP_EXPOSURE": "Filter UDP services and disable unused UDP listeners.",
    "IPV6_RA": "Filter rogue IPv6 router advertisements at network boundaries.",
    "MANAGEMENT_PORT": "Restrict management interfaces to an isolated admin network.",
}


# ---------------------------------------------------------------------------
# Parsers (pure, offline)
# ---------------------------------------------------------------------------


def parse_nmap_xml(xml_text: str) -> List[Dict[str, Any]]:
    """Parses nmap -oX XML output into open-port service dictionaries."""
    out: List[Dict[str, Any]] = []
    if not xml_text or not str(xml_text).strip():
        return out
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return out

    for host_el in root.findall(".//host"):
        status_el = host_el.find("status")
        if status_el is not None and (status_el.get("state") or "").lower() == "down":
            continue
        ip = ""
        for addr in host_el.findall("address"):
            atype = (addr.get("addrtype") or "").lower()
            if atype in ("ipv4", "ipv6") and not ip:
                ip = addr.get("addr") or ""
        hostname = ""
        hostnames: List[str] = []
        for hn in host_el.findall("hostnames/hostname"):
            name = hn.get("name") or ""
            if name:
                if not hostname:
                    hostname = name
                if name.lower() not in [h.lower() for h in hostnames]:
                    hostnames.append(name)
        host = hostname or ip
        trace_hops: List[Dict[str, Any]] = []
        for hop in host_el.findall("trace/hop"):
            hip = (hop.get("ipaddr") or "").strip()
            if hip:
                trace_hops.append({
                    "ipaddr": hip,
                    "ttl": hop.get("ttl") or "",
                    "rtt": hop.get("rtt") or "",
                    "host": hop.get("host") or "",
                })

        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            state = (state_el.get("state") if state_el is not None else "open") or ""
            if state.lower() != "open":
                continue
            try:
                port = int(port_el.get("portid") or 0)
            except Exception:
                continue
            if port <= 0:
                continue
            proto = (port_el.get("protocol") or "tcp").lower()
            service = product = version = banner = ""
            svc_el = port_el.find("service")
            if svc_el is not None:
                service = svc_el.get("name") or ""
                product = svc_el.get("product") or ""
                version = svc_el.get("version") or ""
                banner = svc_el.get("extrainfo") or ""
            scripts: List[str] = []
            for sc in port_el.findall("script"):
                output = (sc.get("output") or "").strip()
                if output:
                    scripts.append(f"{sc.get('id', 'script')}: {output}")
            if scripts:
                banner = "; ".join(scripts)[:1000]
            out.append({
                "host": host,
                "ip": ip,
                "hostname": hostname,
                "hostnames": hostnames,
                "trace": trace_hops,
                "port": port,
                "protocol": proto,
                "transport": proto,
                "service": service,
                "product": product,
                "version": version,
                "banner": banner,
            })
    return out


def parse_snmp_sysdescr(text: str) -> str:
    """Extracts a sysDescr value from snmpget/snmpwalk-style output."""
    if not text:
        return ""
    raw = str(text).strip()
    if not raw:
        return ""
    m = re.search(r"sysDescr(?:\.0)?\s*=\s*(.*)", raw, re.IGNORECASE | re.DOTALL)
    if m:
        val = m.group(1).strip()
    elif "=" in raw:
        # Numeric-OID output (snmpwalk -On): iso.3.6.1.2.1.1.1.0 = STRING: "..."
        val = raw.split("=", 1)[1].strip()
    else:
        val = raw
    val = re.sub(r"^STRING:\s*", "", val, flags=re.IGNORECASE).strip()
    val = val.splitlines()[0].strip() if val else ""
    val = val.strip('"').strip("'").strip()
    return val


def parse_showmount(text: str) -> List[str]:
    """Parses `showmount -e` output into normalized export lines."""
    exports: List[str] = []
    for line in (text or "").splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if low.startswith("export list") or low.startswith("clnt") or s.startswith("-"):
            continue
        exports.append(" ".join(s.split()))
    return exports


def parse_dig_axfr(text: str) -> List[str]:
    """Parses `dig AXFR` output into record lines."""
    records: List[str] = []
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        if s.startswith("$") or s.lower().startswith("transfer failed"):
            continue
        records.append(" ".join(s.split()))
    return records


# ---------------------------------------------------------------------------
# Low-level offline-safe fallback probes
# ---------------------------------------------------------------------------


def _env_timeout(default: float = 1.5) -> float:
    try:
        return max(0.1, float(os.getenv("PROXSYNTH_NET_TIMEOUT", str(default)) or default))
    except Exception:
        return default


def _normalize_ports(ports: Any, default: List[int]) -> List[int]:
    if ports is None:
        return list(default)
    if isinstance(ports, int):
        return [ports]
    if isinstance(ports, str):
        parsed: List[int] = []
        for part in ports.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                try:
                    a, b = part.split("-", 1)
                    for p in range(int(a), int(b) + 1):
                        if 1 <= p <= 65535:
                            parsed.append(p)
                except Exception:
                    continue
            elif part.isdigit():
                p = int(part)
                if 1 <= p <= 65535:
                    parsed.append(p)
        return sorted(set(parsed)) or list(default)
    if isinstance(ports, (list, tuple, set)):
        out = []
        for p in ports:
            try:
                pi = int(p)
                if 1 <= pi <= 65535:
                    out.append(pi)
            except Exception:
                continue
        return sorted(set(out)) or list(default)
    return list(default)


def udp_probe_fallback(host: str, ports: Any = None) -> Dict[str, Any]:
    """Sends minimal UDP probes and records any replies. Offline-safe."""
    default_ports = [161, 123, 137, 1900, 11211, 5353]
    probe_ports = _normalize_ports(ports, default_ports)
    timeout = min(_env_timeout(0.8), 2.0)
    payloads: Dict[int, bytes] = {
        123: b"\x1b" + b"\x00" * 47,
        161: _snmp_get_packet("public"),
        1900: (
            b"M-SEARCH * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b"MAN: \"ssdp:discover\"\r\n"
            b"ST: ssdp:all\r\n\r\n"
        ),
        11211: b"version\r\n",
    }
    open_ports: List[int] = []
    results: Dict[str, Any] = {}
    last_error = ""
    try:
        for port in probe_ports:
            sock = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(timeout)
                sock.sendto(payloads.get(port, b"\x00"), (host, int(port)))
                data, _addr = sock.recvfrom(2048)
                open_ports.append(port)
                results[str(port)] = {
                    "open": True,
                    "size": len(data),
                    "response_hex": data[:128].hex(),
                }
            except (socket.timeout, TimeoutError):
                results[str(port)] = {"open": False, "error": "timeout"}
            except ConnectionRefusedError:
                results[str(port)] = {"open": False, "error": "closed"}
            except OSError as ex:
                # Network unreachable / permission error — stop probing.
                last_error = str(ex)
                results[str(port)] = {"open": False, "error": last_error}
                break
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
    except Exception as ex:
        return {
            "ok": False,
            "host": host,
            "open_ports": [],
            "results": results,
            "error": str(ex),
        }
    return {
        "ok": bool(open_ports),
        "host": host,
        "open_ports": open_ports,
        "results": results,
        "error": last_error if (last_error and not open_ports) else "",
    }


def _smb2_negotiate_packet(dialect: int = 0x0210) -> bytes:
    header = (
        b"\xfeSMB"
        + struct.pack("<HH", 64, 0)       # StructureSize, CreditCharge
        + struct.pack("<I", 0)            # Status
        + struct.pack("<H", 0)            # Command NEGOTIATE
        + struct.pack("<H", 1)            # CreditRequest
        + struct.pack("<I", 0)            # Flags
        + struct.pack("<I", 0)            # NextCommand
        + struct.pack("<Q", 0)            # MessageId
        + struct.pack("<I", 0)            # Reserved
        + struct.pack("<I", 0)            # TreeId
        + struct.pack("<Q", 0)            # SessionId
        + b"\x00" * 16                    # Signature
    )
    body = (
        struct.pack("<HHHHI", 36, 1, 1, 0, 0)  # StructureSize, DialectCount, SecurityMode, Reserved, Capabilities
        + b"\x00" * 16                          # ClientGuid
        + struct.pack("<Q", 0)                  # ClientStartTime
        + struct.pack("<H", dialect)            # Dialect
    )
    message = header + body
    return b"\x00" + len(message).to_bytes(3, "big") + message


def smb_negotiate_fallback(host: str, port: int = 445, timeout: float = 2.0) -> Dict[str, Any]:
    """Sends a minimal SMB2 NEGOTIATE and parses the signing security mode."""
    result: Dict[str, Any] = {
        "ok": False,
        "host": host,
        "port": int(port or 445),
        "smb_signing": "unknown",
        "signing_required": None,
        "signing_enabled": None,
        "signing_mode": None,
        "error": "",
    }
    sock = None
    try:
        tmo = max(0.1, min(float(timeout or 2.0), _env_timeout(2.0)))
        sock = socket.create_connection((host, int(port or 445)), timeout=tmo)
        sock.settimeout(tmo)
        sock.sendall(_smb2_negotiate_packet())
        data = sock.recv(2048)
        if not data:
            result["error"] = "EMPTY_RESPONSE"
            return result
        smb = data[4:] if (len(data) >= 4 and data[0] == 0) else data
        if len(smb) < 68 or smb[:4] != b"\xfeSMB":
            result["error"] = "NOT_SMB2_RESPONSE"
            return result
        status = struct.unpack_from("<I", smb, 8)[0]
        if status != 0:
            result["error"] = f"SMB_STATUS_0x{status:08x}"
            return result
        struct_size, security_mode = struct.unpack_from("<HH", smb, 64)
        if struct_size == 0:
            result["error"] = "INVALID_NEGOTIATE_RESPONSE"
            return result
        enabled = bool(security_mode & 0x0001)
        required = bool(security_mode & 0x0002)
        result.update({
            "ok": True,
            "signing_mode": security_mode,
            "signing_enabled": enabled,
            "signing_required": required,
            "smb_signing": "required" if required else ("enabled" if enabled else "disabled"),
            "error": "",
        })
        return result
    except Exception as ex:
        result["error"] = str(ex)
        return result
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _ber_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _ber_int(n: int) -> bytes:
    if n == 0:
        return _ber_tlv(0x02, b"\x00")
    b = int(n).to_bytes((int(n).bit_length() + 7) // 8, "big")
    if b and (b[0] & 0x80):
        b = b"\x00" + b
    return _ber_tlv(0x02, b)


def _ber_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".") if p != ""]
    if len(parts) < 2:
        raise ValueError("invalid oid")
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
            continue
        chunks: List[int] = []
        v = p
        while v:
            chunks.append(v & 0x7F)
            v >>= 7
        chunks.reverse()
        for i, c in enumerate(chunks):
            out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return _ber_tlv(0x06, bytes(out))


def _ber_parse_tlv(data: bytes, pos: int = 0) -> Tuple[int, bytes, int]:
    if pos >= len(data):
        raise ValueError("truncated tlv")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("truncated tlv length")
    length = data[pos]
    pos += 1
    if length & 0x80:
        nbytes = length & 0x7F
        if nbytes == 0 or pos + nbytes > len(data):
            raise ValueError("invalid tlv length")
        length = int.from_bytes(data[pos:pos + nbytes], "big")
        pos += nbytes
    if pos + length > len(data):
        raise ValueError("truncated tlv value")
    return tag, data[pos:pos + length], pos + length


def _snmp_get_packet(community: str = "public", version: int = 1, request_id: int = 1) -> bytes:
    oid = _ber_oid("1.3.6.1.2.1.1.1.0")
    varbind = _ber_tlv(0x30, oid + _ber_tlv(0x05, b""))
    varbinds = _ber_tlv(0x30, varbind)
    pdu_body = _ber_int(request_id) + _ber_int(0) + _ber_int(0) + varbinds
    pdu = _ber_tlv(0xA0, pdu_body)
    msg = _ber_int(version) + _ber_tlv(0x04, community.encode("utf-8", errors="replace")) + pdu
    return _ber_tlv(0x30, msg)


def _parse_snmp_response(data: bytes) -> Dict[str, Any]:
    tag, seq, _ = _ber_parse_tlv(data, 0)
    if tag != 0x30:
        raise ValueError("not an SNMP sequence")
    pos = 0
    _, ver_b, pos = _ber_parse_tlv(seq, pos)
    _, comm_b, pos = _ber_parse_tlv(seq, pos)
    ptag, pdu, pos = _ber_parse_tlv(seq, pos)
    if ptag not in (0xA0, 0xA1, 0xA2):
        raise ValueError("unexpected SNMP PDU tag")
    p = 0
    _, _rid_b, p = _ber_parse_tlv(pdu, p)
    _, err_b, p = _ber_parse_tlv(pdu, p)
    _, _idx_b, p = _ber_parse_tlv(pdu, p)
    _, vbl, p = _ber_parse_tlv(pdu, p)
    error_status = int.from_bytes(err_b, "big") if err_b else 0
    q = 0
    _, vb, _ = _ber_parse_tlv(vbl, q)
    r = 0
    _, _oid_b, r = _ber_parse_tlv(vb, r)
    vtag, val_b, r = _ber_parse_tlv(vb, r)
    value: Any = None
    if vtag == 0x04:
        value = val_b.decode("utf-8", errors="replace")
    elif vtag == 0x02:
        value = int.from_bytes(val_b, "big") if val_b else 0
    elif vtag == 0x05:
        value = None
    elif vtag == 0x06:
        value = val_b.hex()
    return {
        "version": int.from_bytes(ver_b, "big") if ver_b else 0,
        "community": comm_b.decode("utf-8", errors="replace"),
        "error_status": error_status,
        "value_tag": vtag,
        "value": value,
    }


def snmp_fallback(host: str, community: str = "public") -> Dict[str, Any]:
    """SNMPv1/v2c Get sysDescr.0 over UDP. Returns ok=False safely offline."""
    timeout = min(_env_timeout(1.2), 3.0)
    result: Dict[str, Any] = {
        "ok": False,
        "host": host,
        "port": 161,
        "community": community,
        "snmp_community_readable": False,
        "sysdescr": "",
        "error": "",
    }
    sock = None
    try:
        packet = _snmp_get_packet(community=community, version=1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(packet, (host, 161))
        data, _addr = sock.recvfrom(4096)
        parsed = _parse_snmp_response(data)
        if parsed.get("error_status"):
            result["error"] = f"SNMP_ERROR_STATUS_{parsed.get('error_status')}"
            return result
        val = parsed.get("value")
        sysdescr = val if isinstance(val, str) else str(val or "")
        result["sysdescr"] = sysdescr
        result["snmp_community_readable"] = bool(sysdescr.strip())
        result["ok"] = bool(sysdescr.strip())
        result["raw_hex"] = data[:256].hex()
        return result
    except Exception as ex:
        result["error"] = str(ex)
        return result
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def tls_handshake_fallback(host: str, port: int = 443) -> Dict[str, Any]:
    """Performs a TLS handshake and reports negotiated version/cipher weakness."""
    timeout = min(_env_timeout(1.5), 4.0)
    result: Dict[str, Any] = {
        "ok": False,
        "host": host,
        "port": int(port or 443),
        "tls_version": "",
        "cipher": "",
        "cipher_bits": 0,
        "tls_weak": False,
        "error": "",
    }
    sock = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw_sock = socket.create_connection((host, int(port or 443)), timeout=timeout)
        sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        version = sock.version() or ""
        cipher_info = sock.cipher() or ("", "", 0)
        cipher_name = cipher_info[0] or ""
        bits = int(cipher_info[2] or 0) if len(cipher_info) > 2 and cipher_info[2] else 0
        vlow = version.lower().replace(" ", "")
        weak_version = any(w in vlow for w in ("sslv2", "sslv3", "tlsv1.0", "tlsv1.1")) or vlow in (
            "tlsv1", "tlsv1.0", "tlsv1.1", "sslv2", "sslv3"
        )
        weak_cipher = any(w in cipher_name.upper() for w in ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ANON"))
        result.update({
            "ok": True,
            "tls_version": version,
            "cipher": cipher_name,
            "cipher_bits": bits,
            "tls_weak": bool(weak_version or weak_cipher),
            "error": "",
        })
        return result
    except Exception as ex:
        result["error"] = str(ex)
        return result
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _showmount_fallback(host: str, timeout: float = 2.0) -> Dict[str, Any]:
    exe = shutil.which("showmount")
    if not exe:
        return {"ok": False, "exports": [], "error": "SHOWMOUNT_UNAVAILABLE", "raw": ""}
    try:
        res = subprocess.run(
            [exe, "-e", host],
            capture_output=True, text=True, timeout=max(1.0, min(float(timeout), 5.0)),
        )
        exports = parse_showmount(res.stdout or "")
        ok = res.returncode == 0 and bool(exports)
        return {
            "ok": ok,
            "exports": exports,
            "error": "" if ok else (res.stderr or "").strip()[:300] or f"rc={res.returncode}",
            "raw": (res.stdout or "")[:4000],
        }
    except Exception as ex:
        return {"ok": False, "exports": [], "error": str(ex), "raw": ""}


def dns_axfr_fallback(domain: str, ns: Optional[str] = None) -> Dict[str, Any]:
    """Attempts a DNS zone transfer via dnspython, then dig, else ok=False."""
    result: Dict[str, Any] = {
        "ok": False,
        "domain": domain,
        "ns": ns or "",
        "axfr_records": [],
        "zone_transfer": False,
        "method": "",
        "error": "",
    }
    if not domain:
        result["error"] = "MISSING_DOMAIN"
        return result

    # 1. dnspython (if installed)
    try:
        import dns.query  # type: ignore
        import dns.rdatatype  # type: ignore
        import dns.resolver  # type: ignore
        import dns.zone  # type: ignore

        servers: List[str] = [ns] if ns else []
        if not servers:
            try:
                ans = dns.resolver.resolve(domain, "NS", lifetime=1.0)
                servers = [str(r.target).rstrip(".") for r in ans]
            except Exception:
                servers = [domain]
        records: List[str] = []
        for server in servers[:3]:
            try:
                z = dns.zone.from_xfr(dns.query.xfr(server, domain, timeout=1.5, lifetime=2.0))
                for name, node in z.nodes.items():
                    for rdataset in node.rdatasets:
                        for rdata in rdataset:
                            records.append(
                                f"{name} {rdataset.ttl} IN {dns.rdatatype.to_text(rdataset.rdtype)} {rdata}"
                            )
                if records:
                    result.update({
                        "ok": True,
                        "axfr_records": records,
                        "zone_transfer": True,
                        "method": "dnspython",
                        "ns": server,
                        "error": "",
                    })
                    return result
            except Exception:
                continue
    except ImportError:
        pass
    except Exception as ex:
        result["error"] = f"dnspython: {ex}"

    # 2. dig subprocess (if available)
    dig = shutil.which("dig")
    if dig:
        try:
            cmd = [dig, "+time=2", "+tries=1", "AXFR", domain]
            if ns:
                cmd.append(f"@{ns}")
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0)
            records = parse_dig_axfr(res.stdout or "")
            combined = (res.stdout or "") + "\n" + (res.stderr or "")
            failed = ("transfer failed" in combined.lower()) or ("failed" in combined.lower() and not records)
            if res.returncode == 0 and records and not failed:
                result.update({
                    "ok": True,
                    "axfr_records": records,
                    "zone_transfer": True,
                    "method": "dig",
                    "ns": ns or "",
                    "error": "",
                })
                return result
            result["error"] = "AXFR_FAILED"
            return result
        except Exception as ex:
            result["error"] = f"dig: {ex}"
            return result

    if not result.get("error"):
        result["error"] = "DNS_TOOLS_UNAVAILABLE"
    return result


def _tcp_banner_fallback(host: str, port: int, timeout: float = 1.0) -> Dict[str, Any]:
    timeout = max(0.1, min(float(timeout), _env_timeout(1.2)))
    sock = None
    try:
        sock = socket.create_connection((host, int(port)), timeout=timeout)
        sock.settimeout(min(timeout, 0.5))
        banner = ""
        try:
            data = sock.recv(512)
            banner = data.decode("utf-8", errors="replace").strip()
        except (socket.timeout, TimeoutError):
            banner = ""
        return {"ok": True, "host": host, "port": int(port), "banner": banner, "error": ""}
    except Exception as ex:
        return {"ok": False, "host": host, "port": int(port), "banner": "", "error": str(ex)}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Audit helpers
# ---------------------------------------------------------------------------


def _project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _normalize_category(category: Optional[str], service: Optional[str] = None) -> str:
    cat = (category or "").strip().upper()
    if not cat:
        svc = (service or "").strip().lower()
        if svc in ("smb", "smb2", "microsoft-ds", "cifs"):
            cat = "SMB_SIGNING"
        elif "snmp" in svc:
            cat = "SNMP_COMMUNITY"
        elif "nfs" in svc or "mountd" in svc:
            cat = "NFS_EXPORT"
        elif "rdp" in svc or "ms-wbt" in svc:
            cat = "RDP_EXPOSURE"
        else:
            cat = "SERVICE_EXPOSURE"
    return cat


def _default_port(category: str, service: Optional[str] = None, port: Optional[int] = None) -> int:
    if port is not None:
        try:
            return int(port)
        except Exception:
            pass
    return DEFAULT_PORTS.get(category, 80)


def _transport_for(category: str) -> str:
    return "udp" if category in UDP_CATEGORIES else "tcp"


def _split_host_port(host: str, port: Optional[int]) -> Tuple[str, Optional[int]]:
    raw = (host or "").strip()
    out_port = port
    if "://" in raw:
        try:
            parsed = urllib.parse.urlparse(raw)
            raw = parsed.hostname or raw
            if out_port is None and parsed.port:
                out_port = int(parsed.port)
        except Exception:
            pass
    elif raw.count(":") == 1:
        h, p = raw.split(":", 1)
        if p.isdigit() and out_port is None:
            raw, out_port = h, int(p)
    return raw.strip().lower(), out_port


def _claim_and_update_cell(
    project: str,
    campaign_id: str,
    host: str,
    category: str,
    status: str,
    evidence_id: str = "",
    notes: str = "",
    claimed_by: str = "network_worker",
    db=None,
) -> int:
    try:
        claim_domain_cell(
            project, campaign_id, "NETWORK", host, category,
            target_kind="host", claimed_by=claimed_by, db=db,
        )
    except Exception:
        pass
    try:
        upd = update_domain_cell(
            project=project,
            domain="NETWORK",
            target_id=host,
            category=category,
            status=status,
            evidence_id=evidence_id,
            notes=notes,
            db=db,
        )
        return 1 if upd.get("updated") else 0
    except Exception:
        return 0


def _fixture_summary(fixture: Dict[str, Any], category: str, host: str, port: int, service: str) -> Dict[str, Any]:
    summary_in: Dict[str, Any] = {}
    for k, v in fixture.items():
        if k in ("category", "finding", "summary", "raw", "nmap_xml", "request", "response"):
            continue
        summary_in[k] = v
    if isinstance(fixture.get("summary"), dict):
        summary_in.update(fixture["summary"])
    if "finding" in fixture and fixture.get("finding") is not None:
        positive = bool(fixture.get("finding"))
    else:
        if evaluate_network_summary is not None:
            verdict, _reason = evaluate_network_summary(category, summary_in)
            positive = (verdict == "VERIFIED")
        else:
            positive = bool(summary_in.get("verified"))
    summary_out = dict(summary_in)
    summary_out.update({
        "category": category,
        "host": host,
        "port": int(port),
        "service": service or "",
        "verified": bool(positive),
    })
    return summary_out


def _env_flag(name: str) -> bool:
    return os.getenv(name, "0").strip().lower() in ("1", "true", "yes", "on")


def _network_live_enabled() -> bool:
    from backend.worker_exec import is_live_mode
    return is_live_mode(domain="network")


def _ensure_tool_capability(capability_id: str, project: str) -> Optional[Dict[str, Any]]:
    """Ensures a catalog capability; returns the ensure() result only if ready/installed."""
    try:
        from backend.tool_provisioner import ensure as ensure_cap
        cap = ensure_cap(capability_id, project=project)
    except Exception:
        return None
    if isinstance(cap, dict) and cap.get("status") in ("ready", "installed"):
        return cap
    return None


def _worker_run(argv: List[str], timeout: int = 30) -> Optional[Dict[str, Any]]:
    """Short-timeout worker execution; never raises, returns None on transport failure."""
    try:
        from backend import worker_exec
        res = worker_exec.run([str(a) for a in argv], timeout=timeout)
        return res if isinstance(res, dict) else None
    except Exception:
        return None


def _parse_nxc_signing(text: str) -> Optional[bool]:
    """Returns True when SMB signing is required/enabled, False when disabled, None unknown."""
    m = re.search(r"signing\s*:\s*(true|false)", text or "", re.IGNORECASE)
    if not m:
        return None
    return m.group(1).lower() == "true"


def _parse_smbclient_list(text: str) -> Tuple[bool, List[str]]:
    """Parses `smbclient -N -L` output into (anonymous_login_successful, shares)."""
    anonymous = False
    shares: List[str] = []
    for line in (text or "").splitlines():
        low = line.strip().lower()
        if "anonymous login successful" in low:
            anonymous = True
        m = re.match(
            r"^\s*([A-Za-z0-9$._-]+)\s+(Disk|IPC|Printer|CD-ROM|Special)\b",
            line,
            re.IGNORECASE,
        )
        if m:
            name = m.group(1)
            if name.lower() not in ("sharename", "server", "workgroup") and name not in shares:
                shares.append(name)
    return anonymous, shares


_TESTSSL_WEAK_IDS = {"ssl2", "sslv2", "ssl3", "sslv3", "tls1", "tls1_0", "tls1_1"}
_TESTSSL_PROTOCOL_ORDER = [
    ("ssl2", "SSLv2"), ("sslv2", "SSLv2"),
    ("ssl3", "SSLv3"), ("sslv3", "SSLv3"),
    ("tls1", "TLSv1.0"), ("tls1_0", "TLSv1.0"),
    ("tls1_1", "TLSv1.1"),
    ("tls1_2", "TLSv1.2"),
    ("tls1_3", "TLSv1.3"),
]


def _parse_testssl_json(payload: Any) -> Dict[str, Any]:
    """Pure parser for testssl.sh --jsonfile output (list of {id, severity, finding})."""
    out: Dict[str, Any] = {
        "ok": False,
        "tls_weak": False,
        "tls_version": "",
        "cipher": "",
        "findings": [],
    }
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except Exception:
            return out
    if isinstance(payload, dict):
        for key in ("scanResult", "results", "findings"):
            if isinstance(payload.get(key), list):
                payload = payload[key]
                break
        else:
            return out
    if not isinstance(payload, list):
        return out
    entries = [e for e in payload if isinstance(e, dict)]
    out["ok"] = True

    proto_rank = {}
    for idx, (pid, _label) in enumerate(_TESTSSL_PROTOCOL_ORDER):
        proto_rank.setdefault(pid, idx)
    offered: Dict[str, int] = {}
    weak = False
    cipher = ""
    findings: List[Dict[str, str]] = []

    for e in entries:
        eid = str(e.get("id") or "").strip().lower()
        sev = str(e.get("severity") or "").strip().upper()
        finding = str(e.get("finding") or "").strip()
        flow = finding.lower()
        findings.append({"id": eid, "severity": sev, "finding": finding})

        if sev in ("HIGH", "CRITICAL") and (
            eid in _TESTSSL_WEAK_IDS
            or any(w in flow for w in ("weak", "vulnerable", "offered"))
        ):
            weak = True

        if eid in proto_rank and "not offered" not in flow and "not supported" not in flow:
            if "offered" in flow or sev in ("HIGH", "CRITICAL"):
                offered[eid] = proto_rank[eid]

        if "cipher" in eid or "cipher" in flow:
            if finding and "not offered" not in flow:
                if sev in ("HIGH", "CRITICAL", "WARN", "LOW") or eid.startswith("cipher"):
                    if not cipher:
                        cipher = finding[:160]

    if offered:
        best = min(offered.items(), key=lambda kv: kv[1])[0]
        for pid, label in _TESTSSL_PROTOCOL_ORDER:
            if pid == best:
                out["tls_version"] = label
                break

    out["tls_weak"] = bool(weak)
    out["cipher"] = cipher
    out["findings"] = findings
    return out


def _tool_first_probe(
    host: str,
    port: int,
    service: str,
    category: str,
    project: str,
) -> Optional[Tuple[Dict[str, Any], bool, Any]]:
    """Tool-first live probe via catalog capabilities + worker_exec. None => Python fallback."""
    p = int(port or 0)

    if category == "SMB_SIGNING":
        if not _ensure_tool_capability("net.smb", project):
            return None
        target = f"{host}:{p}" if p and p != 445 else host
        res = _worker_run(["nxc", "smb", target], timeout=30)
        if not res or int(res.get("returncode", 1)) == 127:
            return None
        text = f"{res.get('stdout', '')}\n{res.get('stderr', '')}"
        signing_required = _parse_nxc_signing(text)
        if signing_required is None:
            return None
        signing = "enabled" if signing_required else "disabled"
        positive = not signing_required
        summary = {
            "smb_signing": signing,
            "signing_required": bool(signing_required),
            "ok": True,
            "verified": positive,
            "source": "nxc",
        }
        return summary, positive, text

    if category == "NULL_SESSION":
        if not _ensure_tool_capability("net.smb", project):
            return None
        argv = ["smbclient", "-N", "-L", f"//{host}"]
        if p and p != 445:
            argv += ["-p", str(p)]
        res = _worker_run(argv, timeout=20)
        if not res or int(res.get("returncode", 1)) == 127:
            return None
        text = f"{res.get('stdout', '')}\n{res.get('stderr', '')}"
        low = text.lower()
        if "command not found" in low or "no such file" in low:
            return None
        anon, shares = _parse_smbclient_list(text)
        login_fail = any(x in low for x in ("logon_failure", "access_denied", "session setup failed"))
        null_ok = bool((anon or (shares and int(res.get("returncode", 1)) == 0)) and not login_fail)
        summary = {
            "null_session": null_ok,
            "shares": shares,
            "ok": bool(res.get("ok")) or bool(anon) or bool(shares),
            "verified": null_ok,
            "source": "smbclient",
        }
        return summary, null_ok, text

    if category == "SNMP_COMMUNITY":
        if not _ensure_tool_capability("net.snmp", project):
            return None
        community = "public"
        res = _worker_run(
            ["snmpwalk", "-v2c", "-c", community, "-t", "3", "-Oe", "-On",
             host, "1.3.6.1.2.1.1.1.0"],
            timeout=20,
        )
        if not res or int(res.get("returncode", 1)) == 127:
            return None
        text = res.get("stdout", "") or ""
        if not text.strip() and not res.get("ok"):
            return None
        sysdescr = parse_snmp_sysdescr(text)
        readable = bool(sysdescr.strip())
        summary = {
            "snmp_community_readable": readable,
            "sysdescr": sysdescr,
            "ok": readable,
            "verified": readable,
            "source": "snmpwalk",
        }
        return summary, readable, (text + "\n" + (res.get("stderr", "") or "")).strip()

    if category == "NFS_EXPORT":
        if not _ensure_tool_capability("net.nfs", project):
            return None
        res = _worker_run(["showmount", "-e", host], timeout=20)
        if not res or int(res.get("returncode", 1)) == 127:
            return None
        if int(res.get("returncode", 1)) == 124:
            return None
        text = res.get("stdout", "") or ""
        exports = parse_showmount(text)
        positive = bool(exports)
        summary = {
            "nfs_exports": exports,
            "ok": positive,
            "verified": positive,
            "source": "showmount",
        }
        return summary, positive, (text + "\n" + (res.get("stderr", "") or "")).strip()

    if category == "TLS_WEAK":
        if not _ensure_tool_capability("net.tls", project):
            return None
        out_dir = EVIDENCE_ROOT / "_worker_out"
        fname = f"tls_{uuid.uuid4().hex[:10]}.json"
        host_path = out_dir / fname
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
        except Exception:
            return None
        worker_path = ""
        try:
            from backend import worker_exec
            worker_path = worker_exec.to_worker_path(str(host_path)) or (
                f"{worker_exec.worker_evidence_root()}/_worker_out/{fname}"
            )
        except Exception:
            worker_path = f"/work/evidence/_worker_out/{fname}"
        try:
            res = _worker_run(
                ["testssl.sh", "--quiet", "--jsonfile", worker_path, f"{host}:{int(p or 443)}"],
                timeout=60,
            )
            payload: Any = None
            try:
                if host_path.exists():
                    payload = host_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                payload = None
            if not res or int(res.get("returncode", 1)) == 127:
                return None
            parsed = _parse_testssl_json(payload or "")
            if not parsed.get("ok"):
                return None
            positive = bool(parsed.get("tls_weak"))
            summary = {
                "tls_weak": positive,
                "tls_version": parsed.get("tls_version", ""),
                "cipher": parsed.get("cipher", ""),
                "ok": True,
                "verified": positive,
                "source": "testssl",
            }
            return summary, positive, payload
        finally:
            try:
                host_path.unlink()
            except Exception:
                pass

    if category == "DNS_ZONE_TRANSFER":
        if not _ensure_tool_capability("net.dns_axfr", project):
            return None
        res = _worker_run(
            ["dig", "+time=2", "+tries=1", "AXFR", host, f"@{host}"],
            timeout=20,
        )
        if not res or int(res.get("returncode", 1)) == 127:
            return None
        if int(res.get("returncode", 1)) == 124:
            return None
        text = res.get("stdout", "") or ""
        combined = f"{text}\n{res.get('stderr', '') or ''}".strip()
        records = parse_dig_axfr(text)
        failed = ("transfer failed" in combined.lower()) or (
            "failed" in combined.lower() and not records
        )
        if failed or not records:
            records = []
            positive = False
        else:
            positive = True
        summary = {
            "axfr_records": records,
            "zone_transfer": positive,
            "ok": positive,
            "verified": positive,
            "source": "dig",
        }
        return summary, positive, combined

    if category == "UDP_EXPOSURE":
        if not _ensure_tool_capability("net.udp_probe", project):
            return None
        p_udp = p or 161
        res = _worker_run(
            ["nmap", "-sU", "-oX", "-", "-Pn", "-p", str(p_udp), host],
            timeout=40,
        )
        if not res or "<nmaprun" not in (res.get("stdout", "") or ""):
            return None
        entries = parse_nmap_xml(res.get("stdout", "") or "")
        udp_ports = sorted({
            int(e["port"]) for e in entries if (e.get("protocol") or "tcp") == "udp"
        })
        positive = bool(udp_ports)
        summary = {
            "udp_ports": udp_ports,
            "ok": positive,
            "verified": positive,
            "source": "nmap",
        }
        return summary, positive, res.get("stdout", "")

    if category in (
        "SERVICE_EXPOSURE", "MANAGEMENT_PORT", "RDP_EXPOSURE",
        "UNAUTH_SERVICE", "DEFAULT_CREDS",
    ):
        if not _ensure_tool_capability("net.banner", project):
            return None
        p_tcp = p or DEFAULT_PORTS.get(category, 80)
        res = _worker_run(
            ["nmap", "-oX", "-", "-Pn", "-sV", "-p", str(p_tcp), host],
            timeout=40,
        )
        if not res or "<nmaprun" not in (res.get("stdout", "") or ""):
            return None
        xml_out = res.get("stdout", "") or ""
        entries = parse_nmap_xml(xml_out)
        matches = [
            e for e in entries
            if int(e.get("port") or 0) == int(p_tcp) and (e.get("protocol") or "tcp") == "tcp"
        ]
        open_now = bool(matches)
        ent = matches[0] if matches else {}
        svc_name = (ent.get("service") or "").lower()
        product = ent.get("product") or ""
        version = ent.get("version") or ""
        banner = ent.get("banner") or " ".join(x for x in (product, version) if x).strip()
        svc_item = {
            "port": int(p_tcp), "service": svc_name,
            "product": product, "version": version,
        }
        if category == "SERVICE_EXPOSURE":
            summary = {
                "open_ports": [int(p_tcp)] if open_now else [],
                "banner": banner,
                "services": [svc_item] if open_now else [],
                "ok": open_now,
                "verified": open_now,
                "source": "nmap",
            }
            return summary, open_now, xml_out
        if category == "RDP_EXPOSURE":
            summary = {
                "rdp_exposed": open_now,
                "open_ports": [int(p_tcp)] if open_now else [],
                "banner": banner,
                "ok": open_now,
                "verified": open_now,
                "source": "nmap",
            }
            return summary, open_now, xml_out
        if category == "MANAGEMENT_PORT":
            summary = {
                "management_port": open_now,
                "open_ports": [int(p_tcp)] if open_now else [],
                "banner": banner,
                "ok": open_now,
                "verified": open_now,
                "source": "nmap",
            }
            return summary, open_now, xml_out
        # DEFAULT_CREDS / UNAUTH_SERVICE — optional nxc anonymous probe for common protocols.
        anon = False
        proto = {
            "microsoft-ds": "smb", "smb": "smb", "netbios-ssn": "smb",
            "ssh": "ssh", "ftp": "ftp", "ms-wbt-server": "rdp", "rdp": "rdp",
        }.get(svc_name, "")
        if open_now and proto and _ensure_tool_capability("net.smb", project):
            nres = _worker_run(["nxc", proto, host, "-u", "", "-p", ""], timeout=25)
            if nres:
                ntext = f"{nres.get('stdout', '')}\n{nres.get('stderr', '')}"
                if "STATUS_SUCCESS" in ntext or re.search(r"\[\+\]", ntext):
                    anon = True
        if category == "DEFAULT_CREDS":
            positive = bool(open_now and anon)
            summary = {
                "default_creds": positive,
                "banner": banner,
                "services": [svc_item] if open_now else [],
                "open_ports": [int(p_tcp)] if open_now else [],
                "ok": open_now,
                "verified": positive,
                "source": "nmap",
            }
            return summary, positive, xml_out
        positive = bool(open_now)
        summary = {
            "unauth_service": positive,
            "anonymous_login": anon,
            "banner": banner,
            "services": [svc_item] if open_now else [],
            "open_ports": [int(p_tcp)] if open_now else [],
            "ok": open_now,
            "verified": positive,
            "source": "nmap",
        }
        return summary, positive, xml_out

    return None


def _live_probe(
    host: str,
    port: int,
    service: str,
    category: str,
    project: str = "default",
) -> Tuple[Dict[str, Any], bool, Any]:
    """Performs a real (short-timeout) probe for the category. Returns (summary, positive, raw)."""
    proj = _project(project)
    scope_res = scope_policy.check(
        proj, host, f"network_{str(category or '').lower()}", port=int(port or 0) or None
    )
    if not scope_res.get("allowed"):
        reason = scope_res.get("reason", "OUT_OF_SCOPE")
        summary = {
            "ok": False,
            "verified": False,
            "skipped_out_of_scope": True,
            "reason": reason,
        }
        return summary, False, json.dumps({"scope": scope_res}, default=str)

    if _network_live_enabled():
        try:
            tool_res = _tool_first_probe(host, int(port or 0), service or "", category, proj)
        except Exception:
            tool_res = None
        if tool_res is not None:
            return tool_res

    if category in ("SMB_SIGNING", "NULL_SESSION"):
        r = smb_negotiate_fallback(host, port=port or 445)
        if category == "SMB_SIGNING":
            signing = r.get("smb_signing", "unknown")
            positive = bool(r.get("ok")) and (
                signing == "disabled" or r.get("signing_required") is False
            )
            summary = {
                "smb_signing": signing,
                "signing_required": r.get("signing_required"),
                "signing_enabled": r.get("signing_enabled"),
                "signing_mode": r.get("signing_mode"),
                "ok": bool(r.get("ok")),
                "verified": positive,
            }
        else:
            positive = False
            summary = {
                "null_session": False,
                "ok": bool(r.get("ok")),
                "smb_signing": r.get("smb_signing", "unknown"),
                "verified": False,
            }
        return summary, positive, json.dumps(r, default=str)
    if category == "SNMP_COMMUNITY":
        r = snmp_fallback(host)
        positive = bool(r.get("ok") and r.get("snmp_community_readable"))
        summary = {
            "snmp_community_readable": positive,
            "sysdescr": r.get("sysdescr", ""),
            "ok": bool(r.get("ok")),
            "verified": positive,
        }
        return summary, positive, json.dumps(r, default=str)
    if category == "NFS_EXPORT":
        r = _showmount_fallback(host)
        exports = r.get("exports") or []
        positive = bool(exports)
        summary = {"nfs_exports": exports, "ok": positive, "verified": positive}
        return summary, positive, json.dumps(r, default=str)
    if category == "TLS_WEAK":
        r = tls_handshake_fallback(host, port=port or 443)
        positive = bool(r.get("ok") and r.get("tls_weak"))
        summary = {
            "tls_weak": positive,
            "tls_version": r.get("tls_version", ""),
            "cipher": r.get("cipher", ""),
            "ok": bool(r.get("ok")),
            "verified": positive,
        }
        return summary, positive, json.dumps(r, default=str)
    if category == "DNS_ZONE_TRANSFER":
        r = dns_axfr_fallback(host)
        records = r.get("axfr_records") or []
        positive = bool(records)
        summary = {"axfr_records": records, "zone_transfer": positive, "ok": positive, "verified": positive}
        return summary, positive, json.dumps(r, default=str)
    if category == "UDP_EXPOSURE":
        r = udp_probe_fallback(host, ports=[port] if port else None)
        open_ports = r.get("open_ports") or []
        positive = bool(open_ports)
        summary = {"udp_ports": open_ports, "ok": positive, "verified": positive}
        return summary, positive, json.dumps(r, default=str)
    if category == "IPV6_RA":
        positive = False
        summary = {"ipv6_ra": False, "verified": False}
        return summary, positive, json.dumps(summary)
    # Generic TCP reachability/banner for exposure/management/RDP/creds/unauth
    r = _tcp_banner_fallback(host, port or DEFAULT_PORTS.get(category, 80))
    open_now = bool(r.get("ok"))
    positive = open_now
    if category == "SERVICE_EXPOSURE":
        summary = {"open_ports": [port] if open_now else [], "banner": r.get("banner", ""), "ok": open_now, "verified": positive}
    elif category == "RDP_EXPOSURE":
        summary = {"rdp_exposed": open_now, "open_ports": [port] if open_now else [], "verified": positive}
    elif category == "MANAGEMENT_PORT":
        summary = {"management_port": open_now, "open_ports": [port] if open_now else [], "verified": positive}
    elif category == "DEFAULT_CREDS":
        summary = {"default_creds": False, "banner": r.get("banner", ""), "ok": open_now, "verified": False}
        positive = False
    elif category == "UNAUTH_SERVICE":
        summary = {"unauth_service": open_now, "banner": r.get("banner", ""), "open_ports": [port] if open_now else [], "ok": open_now, "verified": positive}
    else:
        summary = {"open_ports": [port] if open_now else [], "verified": positive}
    return summary, positive, json.dumps(r, default=str)


def _persist_audit_result(
    project: str,
    campaign_id: str,
    host: str,
    port: int,
    service: str,
    category: str,
    summary: Dict[str, Any],
    positive: bool,
    raw: Any,
    *,
    tool: str = "proxsynth_network",
    tool_version: str = "1.0",
    db=None,
) -> Dict[str, Any]:
    transport = _transport_for(category)
    raw_text = raw if isinstance(raw, str) else json.dumps(raw, default=str)
    if not raw_text:
        raw_text = json.dumps(summary, default=str)
    try:
        ex = store_exchange(
            project=project,
            dst=host,
            dst_port=int(port),
            src="",
            src_port=None,
            protocol=service or category.lower(),
            transport=transport,
            request=f"{category} audit probe {host}:{port}",
            response=raw_text,
            parsed=summary,
            status="VULNERABLE" if positive else "NO_INDICATOR",
            duration_ms=0,
            tool=tool,
            tool_version=tool_version,
            campaign_id=campaign_id or "",
            platform="NETWORK",
            target_ref=f"{host}:{port}",
            db=db,
        )
        evidence_id = ex.get("evidence_id") or (ex.get("evidence") or {}).get("evidence_id", "")
    except Exception as ex:
        evidence_id = ""
        store_error = str(ex)
    else:
        store_error = ""
    if not evidence_id:
        return {
            "status": "FAILED",
            "reason": store_error or "EVIDENCE_STORE_FAILED",
            "findings": [],
            "cells_updated": 0,
            "evidence_id": "",
            "category": category,
            "host": host,
            "port": int(port),
        }

    try:
        verify_evidence(evidence_id, db=db)
    except Exception:
        pass

    if positive:
        title = f"{TITLE_BY_CATEGORY.get(category, 'Network finding')} on {host}:{port}"
        desc = (
            f"Network audit category {category} produced a positive observation for "
            f"{host}:{port} (service={service or 'unknown'}). Evidence {evidence_id}."
        )
        rec = record_finding(
            project=project,
            title=title,
            severity=SEVERITY_BY_CATEGORY.get(category, "MEDIUM"),
            category=category,
            platform="NETWORK",
            evidence_id=evidence_id,
            evidence_text=raw_text[:4000],
            description=desc,
            remediation=REMEDIATION_BY_CATEGORY.get(category, "Review and restrict the exposed service."),
            control_ref=std_control("NETWORK", category),
            db=db,
        )
        if rec.get("status") != "created":
            _claim_and_update_cell(
                project, campaign_id, host, category, "TESTED", evidence_id=evidence_id,
                notes=f"finding_rejected:{rec.get('error_code', rec.get('status'))}", db=db,
            )
            return {
                "status": "DONE",
                "findings": [],
                "cells_updated": 1,
                "evidence_id": evidence_id,
                "verdict": "INCONCLUSIVE",
                "category": category,
                "host": host,
                "port": int(port),
                "error": rec.get("error_code", "FINDING_REJECTED"),
            }
        finding_id = rec["finding"]["id"]
        verification = verify_finding(finding_id=finding_id, db=db)
        verdict = (verification or {}).get("verdict", "INCONCLUSIVE")
        updated = rec["finding"]
        try:
            if db is not None:
                row = db.query(Finding).filter(Finding.id == int(finding_id)).first()
                if row is not None:
                    updated = row.to_dict()
        except Exception:
            pass
        updated = dict(updated)
        updated["verdict"] = verdict
        updated["verification"] = verification
        cell_updates = _claim_and_update_cell(
            project, campaign_id, host, category,
            "VULNERABLE" if verdict == "VERIFIED" else ("TESTED" if verdict == "REFUTED" else "TESTED"),
            evidence_id=evidence_id,
            notes=f"oracle={verification.get('oracle_name', '')} verdict={verdict}",
            db=db,
        )
        return {
            "status": "DONE",
            "findings": [updated],
            "finding_id": finding_id,
            "cells_updated": cell_updates,
            "evidence_id": evidence_id,
            "verdict": verdict,
            "oracle_name": verification.get("oracle_name", ""),
            "category": category,
            "host": host,
            "port": int(port),
        }

    # Negative / refuted observation — no Finding persisted.
    cell_updates = _claim_and_update_cell(
        project, campaign_id, host, category, "TESTED",
        evidence_id=evidence_id, notes="negative_observation", db=db,
    )
    return {
        "status": "DONE",
        "findings": [],
        "cells_updated": cell_updates,
        "evidence_id": evidence_id,
        "verdict": "REFUTED",
        "category": category,
        "host": host,
        "port": int(port),
    }


def audit_service(
    project: str = "default",
    host: str = "",
    port: Optional[int] = None,
    service: Optional[str] = None,
    category: Optional[str] = None,
    campaign_id: str = "",
    fixture: Optional[Dict[str, Any]] = None,
    db=None,
) -> Dict[str, Any]:
    """Audits a network service category using fixture data (offline) or live probes."""
    proj = _project(project)
    clean_host, port = _split_host_port(host, port)
    cat = _normalize_category(category, service)
    if not is_valid_category("NETWORK", cat):
        return {
            "status": "ERROR",
            "reason": f"INVALID_CATEGORY:{cat}",
            "findings": [],
            "cells_updated": 0,
            "category": cat,
            "host": clean_host,
            "port": port,
            "evidence_id": "",
            "verdict": "INCONCLUSIVE",
        }
    if not clean_host:
        return {
            "status": "ERROR",
            "reason": "MISSING_HOST",
            "findings": [],
            "cells_updated": 0,
            "category": cat,
            "host": "",
            "port": port,
            "evidence_id": "",
            "verdict": "INCONCLUSIVE",
        }
    port = _default_port(cat, service, port)

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        ensure_cells(proj, campaign_id or "", "NETWORK", clean_host, target_kind="host",
                     categories=[cat], db=db)

        # Scope guard runs before any probe or evidence collection.
        scope_res = scope_policy.check(proj, clean_host, f"network_{cat.lower()}", port=int(port))
        if not scope_res.get("allowed"):
            reason = scope_res.get("reason", "OUT_OF_SCOPE")
            cells = _claim_and_update_cell(
                proj, campaign_id or "", clean_host, cat, "SKIPPED_OUT_OF_SCOPE",
                evidence_id="", notes=reason, db=db,
            )
            return {
                "status": "SKIPPED_OUT_OF_SCOPE",
                "reason": reason,
                "scope": scope_res,
                "findings": [],
                "cells_updated": cells,
                "evidence_id": "",
                "verdict": "INCONCLUSIVE",
                "category": cat,
                "host": clean_host,
                "port": int(port),
            }

        if fixture is not None:
            if not isinstance(fixture, dict):
                fixture = {"raw": str(fixture)}
            if fixture.get("nmap_xml"):
                entries = parse_nmap_xml(str(fixture.get("nmap_xml") or ""))
                if clean_host:
                    entries = [
                        e for e in entries
                        if (str(e.get("host", "")).lower() == clean_host
                            or str(e.get("ip", "")).lower() == clean_host)
                    ]
                if port is not None:
                    entries = [e for e in entries if int(e.get("port") or 0) == int(port)]
                open_tcp = sorted({int(e["port"]) for e in entries if (e.get("protocol") or "tcp") == "tcp"})
                open_udp = sorted({int(e["port"]) for e in entries if (e.get("protocol") or "tcp") == "udp"})
                summary = {
                    "category": cat,
                    "host": clean_host,
                    "port": int(port),
                    "open_ports": open_tcp or open_udp,
                    "udp_ports": open_udp,
                    "services": [
                        {"port": int(e["port"]), "protocol": e.get("protocol", "tcp"),
                         "service": e.get("service", ""), "product": e.get("product", ""),
                         "version": e.get("version", "")}
                        for e in entries
                    ],
                    "source": "nmap_xml",
                }
                if "finding" in fixture and fixture.get("finding") is not None:
                    positive = bool(fixture.get("finding"))
                elif evaluate_network_summary is not None:
                    positive = evaluate_network_summary(cat, summary, target_port=int(port))[0] == "VERIFIED"
                else:
                    positive = bool(summary["open_ports"])
                summary["verified"] = bool(positive)
                return _persist_audit_result(
                    proj, campaign_id or "", clean_host, int(port), service or "", cat,
                    summary, positive,
                    fixture.get("raw") if fixture.get("raw") is not None else fixture.get("nmap_xml"),
                    tool=str(fixture.get("tool") or "nmap"),
                    tool_version=str(fixture.get("tool_version") or "fixture"),
                    db=db,
                )
            summary = _fixture_summary(fixture, cat, clean_host, int(port), service or "")
            positive = bool(summary.get("verified"))
            raw = fixture.get("raw")
            if raw is None:
                raw = json.dumps(summary, default=str)
            return _persist_audit_result(
                proj, campaign_id or "", clean_host, int(port), service or "", cat,
                summary, positive, raw,
                tool=str(fixture.get("tool") or "fixture"),
                tool_version=str(fixture.get("tool_version") or "fixture"),
                db=db,
            )

        # No fixture: only touch the network when explicitly enabled.
        if not _network_live_enabled():
            return {
                "status": "SKIPPED_OFFLINE",
                "findings": [],
                "cells_updated": 0,
                "evidence_id": "",
                "verdict": "INCONCLUSIVE",
                "category": cat,
                "host": clean_host,
                "port": int(port),
                "note": "No fixture supplied and PROXSYNTH_LIVE!=1; cell left UNTESTED.",
            }

        summary, positive, raw = _live_probe(
            clean_host, int(port), service or "", cat, project=proj
        )
        summary = dict(summary)
        summary.update({
            "category": cat,
            "host": clean_host,
            "port": int(port),
            "service": service or "",
            "verified": bool(positive),
        })
        return _persist_audit_result(
            proj, campaign_id or "", clean_host, int(port), service or "", cat,
            summary, bool(positive), raw,
            tool="proxsynth_live_probe", tool_version="1.0", db=db,
        )
    except Exception as ex:
        try:
            db.rollback()
        except Exception:
            pass
        return {
            "status": "FAILED",
            "error": str(ex),
            "findings": [],
            "cells_updated": 0,
            "evidence_id": "",
            "verdict": "INCONCLUSIVE",
            "category": cat,
            "host": clean_host,
            "port": int(port),
        }
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# SMB relation + neighbor collectors (read-only, scope-guarded)
# ---------------------------------------------------------------------------

def parse_smb_sessions(text: str) -> List[Dict[str, str]]:
    """Parses SMB session output (nxc --sessions / smbclient) into user/host dicts."""
    out: List[Dict[str, str]] = []
    seen = set()
    for line in (text or "").splitlines():
        # Matches \\HOST\user or HOST\domain\user style tokens
        for m in re.finditer(r"\\\\?([A-Za-z0-9._-]+)\\([A-Za-z0-9._$-]+)(?:\\([A-Za-z0-9._$-]+))?", line):
            host = (m.group(1) or "").strip().lower()
            user_a = (m.group(2) or "").strip()
            user_b = (m.group(3) or "").strip()
            if host.lower() in ("smb", "smbv1", "http", "ldap", "winrm", "mssql", "rdp", "ssh", "ftp", "vnc"):
                continue
            if user_b:
                user = f"{user_a}\\{user_b}"
            else:
                user = user_a
            if not host or not user:
                continue
            key = (host, user.lower())
            if key in seen:
                continue
            seen.add(key)
            out.append({"host": host, "user": user})
    return out


def parse_smb_shares(text: str) -> List[str]:
    """Extracts share names from smbclient/nxc output."""
    _anon, shares = _parse_smbclient_list(text)
    found = list(shares)
    for line in (text or "").splitlines():
        m = re.match(r"^\s*([A-Za-z0-9$._-]+)\s+(Disk|IPC|Printer|Special|SHARE)\b", line, re.IGNORECASE)
        if m:
            name = m.group(1)
            if name.lower() not in ("sharename", "server", "workgroup", "share") and name not in found:
                found.append(name)
    return found


def parse_snmp_neighbors(text: str) -> List[Dict[str, str]]:
    """Extracts neighbor IPs/hostnames from SNMP ARP table or LLDP walk output."""
    out: List[Dict[str, str]] = []
    seen = set()
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text or ""):
        if ip in ("0.0.0.0", "255.255.255.255") or ip.startswith("127."):
            continue
        if ip not in seen:
            seen.add(ip)
            out.append({"host": ip, "kind": "ip"})
    for m in re.finditer(r'(?:STRING|Hex-STRING):\s*"?([A-Za-z][A-Za-z0-9._-]{2,62})"?', text or ""):
        name = m.group(1).strip().lower()
        if name in ("snmpv2-mib", "linux", "windows", "unknown", "public"):
            continue
        if "." not in name and len(name) < 4:
            continue
        if name not in seen:
            seen.add(name)
            out.append({"host": name, "kind": "hostname"})
    return out


def audit_smb_relations(
    project: str = "default",
    host: str = "",
    port: int = 445,
    campaign_id: str = "",
    fixture: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Read-only SMB share/session enumeration mapped into unified GraphEdge rows."""
    proj = _project(project)
    clean_host, parsed_port = _split_host_port(host, port)
    p = int(parsed_port or port or 445)
    role = "net:smb_relations"
    if not clean_host:
        return {"status": "ERROR", "role": role, "reason": "MISSING_HOST", "edges_added": 0}
    scope_res = scope_policy.check(proj, clean_host, "network_smb_relations", port=p)
    if not scope_res.get("allowed"):
        return {
            "status": "SKIPPED_OUT_OF_SCOPE", "role": role, "host": clean_host,
            "reason": scope_res.get("reason", "OUT_OF_SCOPE"), "edges_added": 0,
            "shares": [], "sessions": [], "evidence_id": "",
        }

    shares: List[Dict[str, Any]] = []
    sessions: List[Dict[str, str]] = []
    raw_text = ""
    source_tool = "fixture"

    if fixture is not None:
        fx = fixture if isinstance(fixture, dict) else {"raw": str(fixture)}
        raw_shares = fx.get("shares") or []
        if isinstance(raw_shares, str):
            raw_shares = [s.strip() for s in raw_shares.split(",") if s.strip()]
        for item in raw_shares:
            if isinstance(item, dict):
                name = str(item.get("name") or item.get("share") or "").strip()
                access = str(item.get("access") or item.get("perms") or item.get("permission") or "").strip()
            else:
                name = str(item or "").strip()
                access = ""
            if name:
                shares.append({"name": name, "access": access})
        raw_sessions = fx.get("sessions") or []
        if isinstance(raw_sessions, str):
            parsed_sess = parse_smb_sessions(raw_sessions)
            sessions.extend(parsed_sess)
            if not parsed_sess and raw_sessions.strip():
                sessions.append({"host": clean_host, "user": raw_sessions.strip()})
        elif isinstance(raw_sessions, list):
            for item in raw_sessions:
                if isinstance(item, dict):
                    user = str(item.get("user") or item.get("username") or item.get("account") or "").strip()
                    shost = str(item.get("host") or item.get("machine") or clean_host).strip().lower() or clean_host
                    if user:
                        sessions.append({"host": shost, "user": user})
                elif isinstance(item, str):
                    parsed = parse_smb_sessions(item)
                    if parsed:
                        sessions.extend(parsed)
                    else:
                        sessions.append({"host": clean_host, "user": item.strip()})
        raw_text = json.dumps({"shares": shares, "sessions": sessions}, default=str)
    elif _network_live_enabled():
        cap = _ensure_tool_capability("net.smb", project=proj)
        if cap is None:
            return {
                "status": "SKIPPED_OFFLINE", "role": role, "host": clean_host,
                "reason": "TOOL_UNAVAILABLE:net.smb", "edges_added": 0,
                "shares": [], "sessions": [], "evidence_id": "",
            }
        source_tool = "smbclient/nxc"
        argv = ["smbclient", "-N", "-L", f"//{clean_host}"]
        if p and p != 445:
            argv += ["-p", str(p)]
        res = _worker_run(argv, timeout=20)
        if res is not None:
            raw_text = (res.get("stdout", "") or "") + "\n" + (res.get("stderr", "") or "")
            for name in parse_smb_shares(raw_text):
                shares.append({"name": name, "access": ""})
        nxc = _worker_run(["nxc", "smb", f"{clean_host}:{p}" if p != 445 else clean_host, "--sessions"], timeout=25)
        if nxc is not None:
            nxc_text = (nxc.get("stdout", "") or "") + "\n" + (nxc.get("stderr", "") or "")
            raw_text += "\n" + nxc_text
            sessions.extend(parse_smb_sessions(nxc_text))
        if not raw_text.strip():
            return {
                "status": "SKIPPED_OFFLINE", "role": role, "host": clean_host,
                "reason": "NO_TOOL_OUTPUT", "edges_added": 0,
                "shares": [], "sessions": [], "evidence_id": "",
            }
    else:
        return {
            "status": "SKIPPED_OFFLINE", "role": role, "host": clean_host,
            "reason": "NO_FIXTURE_OFFLINE", "edges_added": 0,
            "shares": [], "sessions": [], "evidence_id": "",
        }

    # Persist hash-verified evidence for the relation enumeration.
    ev_id = ""
    try:
        summary = {
            "host": clean_host, "port": p,
            "shares": [s["name"] for s in shares],
            "sessions": len(sessions),
            "verified": bool(shares or sessions),
            "category": "SMB_RELATIONS",
        }
        ev = store_blob(
            proj, kind="TOOL_OUTPUT", content=raw_text or json.dumps(summary, default=str),
            filename=f"smb_relations_{re.sub(r'[^A-Za-z0-9._-]+', '_', clean_host)}.json",
            campaign_id=campaign_id or "", platform="NETWORK", target_ref=clean_host,
            summary=summary, raw_excerpt=(raw_text or "")[:4000],
            tool="smb_relations", tool_version="1.0", created_by="domain_network",
        )
        ev_id = (ev or {}).get("evidence_id", "")
    except Exception:
        ev_id = ""

    from backend import graph_store
    added = 0
    host_key = graph_store.host_key(clean_host)
    for sh in shares:
        name = sh["name"]
        skey = graph_store.share_key(clean_host, name)
        if not skey:
            continue
        row = graph_store.upsert_edge(
            proj, host_key, skey, graph_store.REL_HAS_SHARE,
            src_type="host", dst_type="share", confidence=0.9,
            source_tool="smb_relations", evidence_id=ev_id, campaign_id=campaign_id or "",
            metadata={"share": name, "access": sh.get("access") or "", "source": source_tool},
        )
        if row:
            added += 1
    for sess in sessions:
        user = str(sess.get("user") or "").strip()
        shost = str(sess.get("host") or clean_host).strip().lower() or clean_host
        if not user:
            continue
        ukey = graph_store.identity_key(user)
        dkey = graph_store.host_key(shost)
        if not ukey or not dkey:
            continue
        row = graph_store.upsert_edge(
            proj, ukey, dkey, graph_store.REL_HAS_SESSION,
            src_type="identity", dst_type="host", confidence=0.75,
            source_tool="smb_relations", evidence_id=ev_id, campaign_id=campaign_id or "",
            metadata={"user": user, "source": source_tool, "host": shost},
        )
        if row:
            added += 1

    return {
        "status": "DONE",
        "role": role,
        "host": clean_host,
        "port": p,
        "shares": [s["name"] for s in shares],
        "sessions": sessions,
        "edges_added": added,
        "evidence_id": ev_id,
    }


def discover_neighbors(
    project: str = "default",
    host: str = "",
    campaign_id: str = "",
    community: str = "public",
    fixture: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Discovers adjacent hosts (SNMP ARP/LLDP) and records ADJACENT_TO edges.

    Out-of-scope neighbors are recorded as shadow edges (metadata in_scope=False)
    but never probed further.
    """
    proj = _project(project)
    clean_host, _p = _split_host_port(host, None)
    role = "net:neighbors"
    if not clean_host:
        return {"status": "ERROR", "role": role, "reason": "MISSING_HOST", "edges_added": 0, "neighbors": []}
    scope_res = scope_policy.check(proj, clean_host, "network_neighbors")
    if not scope_res.get("allowed"):
        return {
            "status": "SKIPPED_OUT_OF_SCOPE", "role": role, "host": clean_host,
            "reason": scope_res.get("reason", "OUT_OF_SCOPE"), "edges_added": 0,
            "neighbors": [], "evidence_id": "",
        }

    candidates: List[Dict[str, Any]] = []
    source_tool = "fixture"
    raw_text = ""
    if fixture is not None:
        fx = fixture if isinstance(fixture, dict) else {"neighbors": [fixture]}
        raw_neighbors = fx.get("neighbors") or []
        if isinstance(raw_neighbors, str):
            raw_neighbors = [x.strip() for x in raw_neighbors.split(",") if x.strip()]
        for item in raw_neighbors:
            if isinstance(item, dict):
                nb = str(item.get("host") or item.get("ip") or item.get("name") or "").strip()
                if nb:
                    candidates.append({
                        "host": nb,
                        "relation": str(item.get("relation") or "ADJACENT_TO").upper(),
                        "protocol": str(item.get("protocol") or "fixture"),
                        "confidence": float(item.get("confidence") or 0.6),
                        "metadata": item.get("metadata") if isinstance(item.get("metadata"), dict) else {},
                    })
            elif isinstance(item, str) and item.strip():
                candidates.append({
                    "host": item.strip(), "relation": "ADJACENT_TO",
                    "protocol": "fixture", "confidence": 0.6, "metadata": {},
                })
        raw_text = json.dumps(candidates, default=str)
    elif _network_live_enabled():
        cap = _ensure_tool_capability("net.snmp", project=proj)
        if cap is None:
            return {
                "status": "SKIPPED_OFFLINE", "role": role, "host": clean_host,
                "reason": "TOOL_UNAVAILABLE:net.snmp", "edges_added": 0,
                "neighbors": [], "evidence_id": "",
            }
        source_tool = "snmpwalk"
        got_output = False
        oid_cmds = [
            ("snmp_arp", ["snmpwalk", "-v2c", "-c", community, "-t", "3", "-On", clean_host, "1.3.6.1.2.1.4.22.1.3"]),
            ("snmp_lldp", ["snmpwalk", "-v2c", "-c", community, "-t", "3", "-On", clean_host, "1.0.8802.1.1.2.1.4.1.1.9"]),
        ]
        for proto_src, argv in oid_cmds:
            r = _worker_run(argv, timeout=20)
            if r is None:
                continue
            text = (r.get("stdout", "") or "") + "\n" + (r.get("stderr", "") or "")
            raw_text += "\n" + text
            got_output = True
            for item in parse_snmp_neighbors(text):
                candidates.append({
                    "host": item["host"], "relation": "ADJACENT_TO",
                    "protocol": proto_src, "confidence": 0.55 if proto_src == "snmp_arp" else 0.6,
                    "metadata": {},
                })
        if not got_output:
            return {
                "status": "SKIPPED_OFFLINE", "role": role, "host": clean_host,
                "reason": "NO_TOOL_OUTPUT", "edges_added": 0,
                "neighbors": [], "evidence_id": "",
            }
    else:
        return {
            "status": "SKIPPED_OFFLINE", "role": role, "host": clean_host,
            "reason": "NO_FIXTURE_OFFLINE", "edges_added": 0,
            "neighbors": [], "evidence_id": "",
        }

    # Resolve/scope-check neighbors and emit edges.
    neighbors_out: List[Dict[str, Any]] = []
    accepted: List[Dict[str, Any]] = []
    seen = set()
    for cand in candidates[:100]:
        nb = str(cand.get("host") or "").strip().lower()
        if not nb or nb == clean_host or nb in seen:
            continue
        if len(nb) > 253 or any(ch in nb for ch in (" ", "\t", "\n", '"', "'")):
            continue
        seen.add(nb)
        sc = scope_policy.check(proj, nb, "network_neighbor")
        in_scope = bool(sc.get("allowed"))
        md = dict(cand.get("metadata") or {})
        md.update({
            "source": cand.get("protocol") or source_tool,
            "in_scope": in_scope,
            "scope_reason": sc.get("reason", ""),
            "relation": cand.get("relation") or "ADJACENT_TO",
        })
        accepted.append({
            "host": nb, "relation": (cand.get("relation") or "ADJACENT_TO").upper(),
            "confidence": max(0.3, min(0.95, float(cand.get("confidence") or 0.55))),
            "metadata": md, "in_scope": in_scope,
        })
        neighbors_out.append({"host": nb, "in_scope": in_scope})

    ev_id = ""
    try:
        summary = {
            "host": clean_host, "neighbors": neighbors_out,
            "in_scope_count": sum(1 for n in neighbors_out if n["in_scope"]),
            "verified": bool(neighbors_out), "category": "NEIGHBORS",
        }
        ev = store_blob(
            proj, kind="TOOL_OUTPUT", content=raw_text or json.dumps(summary, default=str),
            filename=f"neighbors_{re.sub(r'[^A-Za-z0-9._-]+', '_', clean_host)}.json",
            campaign_id=campaign_id or "", platform="NETWORK", target_ref=clean_host,
            summary=summary, raw_excerpt=(raw_text or "")[:4000],
            tool="net_neighbors", tool_version="1.0", created_by="domain_network",
        )
        ev_id = (ev or {}).get("evidence_id", "")
    except Exception:
        ev_id = ""

    from backend import graph_store
    host_key = graph_store.host_key(clean_host)
    added = 0
    for acc in accepted:
        nb_key = graph_store.host_key(acc["host"])
        row = graph_store.upsert_edge(
            proj, host_key, nb_key, acc["relation"],
            src_type="host", dst_type="host", confidence=acc["confidence"],
            source_tool="net_neighbors", evidence_id=ev_id, campaign_id=campaign_id or "",
            metadata=acc["metadata"],
        )
        if row:
            added += 1

    return {
        "status": "DONE",
        "role": role,
        "host": clean_host,
        "neighbors": neighbors_out,
        "edges_added": added,
        "evidence_id": ev_id,
    }


# ---------------------------------------------------------------------------
# Async role execution (orchestrator integration)
# ---------------------------------------------------------------------------


async def execute_role(
    role: str,
    inputs: Optional[Dict[str, Any]],
    project: str = "default",
    campaign_id: str = "",
) -> Dict[str, Any]:
    """Executes an orchestrator domain role. Offline-safe when given fixtures/XML."""
    proj = _project(project)
    inputs = dict(inputs or {})
    role = (role or "").strip()

    if role == "net:discover":
        fixture = inputs.get("fixture") if isinstance(inputs.get("fixture"), dict) else {}
        xml_text = inputs.get("nmap_xml")
        if not xml_text:
            xml_text = fixture.get("nmap_xml") or fixture.get("raw")
        if not xml_text and isinstance(inputs.get("fixture"), str):
            xml_text = inputs.get("fixture")
        entries = parse_nmap_xml(xml_text or "")
        if not xml_text and not entries and _network_live_enabled():
            # Live tool-first discovery: run nmap inside the Kali worker (or locally if provider=local).
            raw_target_in = str(inputs.get("target") or inputs.get("host") or (inputs.get("fixture") or {}).get("host") or "").strip()
            if "/" in raw_target_in and "://" not in raw_target_in:
                target = raw_target_in.strip()
            else:
                target = str(inputs.get("host") or inputs.get("target") or (inputs.get("fixture") or {}).get("host") or "").strip()
            if target:
                try:
                    allowed_ports_cfg = [
                        int(p) for p in (scope_policy.load_scope(proj).get("allowed_ports") or [])
                        if str(p).isdigit()
                    ]
                    if allowed_ports_cfg:
                        port_checks = [
                            scope_policy.check(proj, target, "network_discover", port=p)
                            for p in allowed_ports_cfg
                        ]
                        scope_res = next((r for r in port_checks if r.get("allowed")), port_checks[0])
                    else:
                        scope_res = scope_policy.check(proj, target, "network_discover")
                    if scope_res.get("allowed"):
                        from backend.tool_provisioner import ensure as ensure_cap
                        from backend import worker_exec
                        cap = ensure_cap("net.port_scan", project=proj)
                        if cap.get("status") in ("ready", "installed"):
                            nmap_args = _sanitize_nmap_args(inputs.get("nmap_args"))
                            if allowed_ports_cfg:
                                # Port allowlist is authoritative: override any caller-supplied port flags.
                                nmap_args = _strip_nmap_port_args(nmap_args)
                                nmap_args += ["-p", ",".join(str(p) for p in allowed_ports_cfg[:100])]
                            nmap_args = ["-oX", "-"] + nmap_args
                            if allowed_ports_cfg and not nmap_args:
                                nmap_args += ["-Pn", "-sV"]
                            nmap_args.append(target)
                            nres = worker_exec.run(["nmap"] + [str(a) for a in nmap_args], timeout=int(inputs.get("timeout", 120)))
                            if nres.get("ok") and (nres.get("stdout") or "").strip():
                                xml_text = nres.get("stdout")
                                entries = parse_nmap_xml(xml_text or "")
                                inputs["_tool_provider"] = nres.get("provider")
                    else:
                        inputs["_live_error"] = scope_res.get("reason", "OUT_OF_SCOPE")
                except Exception as ex:
                    inputs["_live_error"] = str(ex)
        if not entries:
            return {
                "status": "DONE",
                "role": role,
                "hosts": 0,
                "services": 0,
                "count": 0,
                "cells_updated": 0,
                "evidence_id": "",
                "evidence_ids": [],
            }

        by_host: Dict[str, List[Dict[str, Any]]] = {}
        for e in entries:
            h = (e.get("host") or e.get("ip") or "").strip().lower()
            if not h:
                continue
            by_host.setdefault(h, []).append(e)
        # Ensure IP fallback keys retain the asset host deterministically.

        total_services = 0
        cells_updated = 0
        evidence_ids: List[str] = []
        skipped_hosts: List[str] = []
        edges_added = 0

        for host, host_entries in by_host.items():
            ip = ""
            for e in host_entries:
                if e.get("ip"):
                    ip = e["ip"]
                    break
            scope_res = scope_policy.check(proj, host, "network_discover")
            if not scope_res.get("allowed"):
                ensure_cells(proj, campaign_id or "", "NETWORK", host, target_kind="host",
                             categories=["SERVICE_EXPOSURE", "UDP_EXPOSURE"])
                reason = scope_res.get("reason", "OUT_OF_SCOPE")
                cells_updated += _claim_and_update_cell(
                    proj, campaign_id or "", host, "SERVICE_EXPOSURE",
                    "SKIPPED_OUT_OF_SCOPE", notes=reason,
                )
                cells_updated += _claim_and_update_cell(
                    proj, campaign_id or "", host, "UDP_EXPOSURE",
                    "SKIPPED_OUT_OF_SCOPE", notes=reason,
                )
                skipped_hosts.append(host)
                continue

            try:
                asset = upsert_target_asset(
                    project=proj, host=host, ip=ip if ip and ip.lower() != host else "",
                    tags=["NETWORK"], notes="net:discover",
                )
            except Exception:
                asset = {}
            asset_id = asset.get("id")
            if asset_id:
                db = SessionLocal()
                try:
                    row = db.query(TargetAsset).filter(TargetAsset.id == int(asset_id)).first()
                    if row is not None:
                        row.asset_type = "NETWORK"
                        row.platform = "NETWORK"
                        db.commit()
                except Exception:
                    db.rollback()
                finally:
                    db.close()

            tcp_ports: List[int] = []
            udp_ports: List[int] = []
            svc_summaries: List[Dict[str, Any]] = []
            for e in host_entries:
                proto = (e.get("protocol") or "tcp").lower()
                port_i = int(e.get("port") or 0)
                service_name = e.get("service") or "unknown"
                banner = e.get("banner") or ""
                try:
                    svc = add_or_update_service(
                        project=proj,
                        host=host,
                        port=port_i,
                        protocol=proto,
                        service_name=service_name,
                        banner=banner,
                        state="open",
                    )
                except Exception:
                    svc = {}
                total_services += 1
                if proto == "udp":
                    udp_ports.append(port_i)
                else:
                    tcp_ports.append(port_i)
                svc_summaries.append({
                    "port": port_i, "protocol": proto, "service": service_name,
                    "product": e.get("product") or "", "version": e.get("version") or "",
                })
                # Enrich TargetService with product/version/transport.
                if svc.get("id"):
                    db = SessionLocal()
                    try:
                        srow = db.query(TargetService).filter(TargetService.id == int(svc["id"])).first()
                        if srow is not None:
                            srow.product = (e.get("product") or "")[:128]
                            srow.version = (e.get("version") or "")[:64]
                            srow.transport = proto
                            srow.protocol = proto
                            if port_i in (443, 8443, 9443) or service_name in ("https", "ssl", "tls"):
                                srow.tls = True
                            db.commit()
                    except Exception:
                        db.rollback()
                    finally:
                        db.close()

            summary = {
                "category": "SERVICE_EXPOSURE",
                "host": host,
                "open_ports": sorted(set(tcp_ports)),
                "udp_ports": sorted(set(udp_ports)),
                "services": svc_summaries,
                "source": "nmap_xml",
                "verified": bool(tcp_ports or udp_ports),
            }
            ev_id = ""
            try:
                blob_content = xml_text if isinstance(xml_text, str) else json.dumps(summary, default=str)
                ev = store_blob(
                    project=proj,
                    kind="TOOL_OUTPUT",
                    content=blob_content,
                    filename=f"nmap_{re.sub(r'[^a-zA-Z0-9._-]+', '_', host)}.xml",
                    campaign_id=campaign_id or "",
                    platform="NETWORK",
                    target_ref=host,
                    summary=summary,
                    raw_excerpt=(blob_content or "")[:4000],
                    tool="nmap",
                    tool_version="fixture" if xml_text else "",
                    created_by="domain_network",
                )
                ev_id = (ev or {}).get("evidence_id", "")
                if ev_id:
                    evidence_ids.append(ev_id)
            except Exception:
                ev_id = ""

            # Record traceroute hop relationships (ROUTES_VIA) for multi-host topology.
            trace_hops: List[Dict[str, Any]] = []
            for e in host_entries:
                if e.get("trace"):
                    trace_hops = list(e.get("trace") or [])
                    break
            if trace_hops:
                try:
                    from backend import graph_store as _gs
                    canonical = str((asset or {}).get("host") or host).strip().lower()
                    canonical_key = _gs.host_key(canonical)
                    for idx, hop in enumerate(trace_hops[:16]):
                        hop_ip = _gs.normalize_host(hop.get("ipaddr") or "")
                        if not hop_ip or hop_ip == canonical or hop_ip == str(host).lower():
                            continue
                        row = _gs.upsert_edge(
                            proj, canonical_key, _gs.host_key(hop_ip),
                            _gs.REL_ROUTES_VIA, src_type="host", dst_type="host",
                            confidence=0.4, source_tool="nmap_trace",
                            evidence_id=ev_id, campaign_id=campaign_id or "",
                            metadata={
                                "source": "nmap_trace", "hop_index": idx,
                                "ttl": hop.get("ttl") or "", "rtt": hop.get("rtt") or "",
                            },
                        )
                        if row:
                            edges_added += 1
                except Exception:
                    pass

            ensure_cells(proj, campaign_id or "", "NETWORK", host, target_kind="host",
                         categories=["SERVICE_EXPOSURE", "UDP_EXPOSURE"])
            cells_updated += _claim_and_update_cell(
                proj, campaign_id or "", host, "SERVICE_EXPOSURE",
                "VULNERABLE" if tcp_ports else "TESTED",
                evidence_id=ev_id,
                notes=f"open_tcp_ports={sorted(set(tcp_ports))}",
            )
            cells_updated += _claim_and_update_cell(
                proj, campaign_id or "", host, "UDP_EXPOSURE",
                "VULNERABLE" if udp_ports else "TESTED",
                evidence_id=ev_id,
                notes=f"open_udp_ports={sorted(set(udp_ports))}",
            )

        return {
            "status": "DONE",
            "role": role,
            "hosts": len(by_host) - len(skipped_hosts),
            "hosts_seen": len(by_host),
            "skipped_hosts": skipped_hosts,
            "services": total_services,
            "count": total_services,
            "cells_updated": cells_updated,
            "edges_added": edges_added,
            "evidence_id": evidence_ids[-1] if evidence_ids else "",
            "evidence_ids": evidence_ids,
        }

    if role == "net:smb_relations":
        res = audit_smb_relations(
            project=proj,
            host=str(inputs.get("host") or inputs.get("target") or ""),
            port=int(inputs.get("port") or 445),
            campaign_id=campaign_id or "",
            fixture=inputs.get("fixture"),
        )
        res = dict(res)
        res["role"] = role
        return res

    if role == "net:neighbors":
        res = discover_neighbors(
            project=proj,
            host=str(inputs.get("host") or inputs.get("target") or ""),
            campaign_id=campaign_id or "",
            community=str(inputs.get("community") or "public"),
            fixture=inputs.get("fixture"),
        )
        res = dict(res)
        res["role"] = role
        return res

    if role == "net:service_audit":
        host = inputs.get("host") or inputs.get("target") or ""
        fixture = inputs.get("fixture")
        res = audit_service(
            project=proj,
            host=host,
            port=inputs.get("port"),
            service=inputs.get("service"),
            category=inputs.get("category"),
            campaign_id=campaign_id or "",
            fixture=fixture,
        )
        res = dict(res)
        res["role"] = role
        return res

    if role == "net:tls_audit":
        host = inputs.get("host") or inputs.get("target") or ""
        res = audit_service(
            project=proj,
            host=host,
            port=inputs.get("port") or 443,
            service=inputs.get("service") or "tls",
            category="TLS_WEAK",
            campaign_id=campaign_id or "",
            fixture=inputs.get("fixture"),
        )
        res = dict(res)
        res["role"] = role
        return res

    if role == "net:zone_audit":
        host = inputs.get("host") or inputs.get("domain") or inputs.get("target") or ""
        res = audit_service(
            project=proj,
            host=host,
            port=inputs.get("port") or 53,
            service=inputs.get("service") or "dns",
            category="DNS_ZONE_TRANSFER",
            campaign_id=campaign_id or "",
            fixture=inputs.get("fixture"),
        )
        res = dict(res)
        res["role"] = role
        return res

    return {
        "status": "UNKNOWN_ROLE",
        "role": role,
        "findings": [],
        "cells_updated": 0,
    }


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------


def _parse_target(target: str) -> Tuple[str, Optional[int], str]:
    raw = (target or "").strip()
    port: Optional[int] = None
    if not raw:
        return "", None, ""
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = (parsed.hostname or raw).strip().lower()
        if parsed.port:
            port = int(parsed.port)
        return host, port, raw
    if "/" in raw:
        host_part, _prefix = raw.split("/", 1)
        try:
            import ipaddress
            net = ipaddress.ip_network(raw, strict=False)
            return str(net.network_address), port, raw
        except Exception:
            return host_part.strip().lower(), port, raw
    if raw.count(":") == 1:
        h, p = raw.split(":", 1)
        if p.isdigit():
            return h.strip().lower(), int(p), raw
    return raw.strip().lower(), port, raw


def build_plan(project: str, campaign_id: str, target: str) -> List[Dict[str, Any]]:
    """Builds deterministic NETWORK domain tasks and seeds coverage cells."""
    proj = _project(project)
    raw_input = str(target or "").strip()
    # CIDR targets: only discover task; per-host fan-out happens in plan_discovered_targets().
    if "/" in raw_input and "://" not in raw_input:
        try:
            import ipaddress as _ipaddress
            _ipaddress.ip_network(raw_input, strict=False)
            return [{
                "role": "net:discover",
                "objective": f"Discover live hosts and exposed services in {raw_input}.",
                "dedupe_key": f"net:discover:{proj}:{raw_input}",
                "priority": 1,
                "inputs": {"host": raw_input, "target": raw_input, "cidr": True},
            }]
        except Exception:
            pass
    host, target_port, raw_target = _parse_target(target)
    if not host:
        host = raw_target.strip().lower() or "unknown"
    camp = campaign_id or ""

    ip_value = ""
    try:
        import ipaddress
        ipaddress.ip_address(host)
        ip_value = host
    except Exception:
        ip_value = ""

    try:
        asset = upsert_target_asset(
            project=proj,
            host=host,
            ip=ip_value,
            tags=["NETWORK"],
            notes=f"NETWORK plan target={raw_target}",
        )
        asset_id = asset.get("id")
        if asset_id:
            db = SessionLocal()
            try:
                row = db.query(TargetAsset).filter(TargetAsset.id == int(asset_id)).first()
                if row is not None:
                    row.asset_type = "NETWORK"
                    row.platform = "NETWORK"
                    db.commit()
            except Exception:
                db.rollback()
            finally:
                db.close()
    except Exception:
        pass

    try:
        ensure_cells(proj, camp, "NETWORK", host, target_kind="host", categories=CATEGORIES)
    except Exception:
        pass

    specs: List[Dict[str, Any]] = [{
        "role": "net:discover",
        "objective": f"Discover exposed TCP/UDP services on {host}.",
        "dedupe_key": f"net:discover:{proj}:{host}",
        "priority": 1,
        "inputs": {"host": host, "target": raw_target, "port": target_port},
    }]

    for category in CATEGORIES:
        if category == "TLS_WEAK":
            specs.append({
                "role": "net:tls_audit",
                "objective": f"Audit TLS protocol and cipher strength on {host}.",
                "dedupe_key": f"net:tls_audit:{proj}:{host}",
                "priority": 2,
                "inputs": {
                    "host": host,
                    "port": target_port or 443,
                    "service": "tls",
                    "category": "TLS_WEAK",
                    "categories": ["TLS_WEAK"],
                    "target": raw_target,
                },
            })
            continue
        if category == "DNS_ZONE_TRANSFER":
            specs.append({
                "role": "net:zone_audit",
                "objective": f"Attempt DNS zone transfer (AXFR) for {host}.",
                "dedupe_key": f"net:zone_audit:{proj}:{host}",
                "priority": 3,
                "inputs": {
                    "host": host,
                    "domain": host,
                    "port": target_port or 53,
                    "service": "dns",
                    "category": "DNS_ZONE_TRANSFER",
                    "categories": ["DNS_ZONE_TRANSFER"],
                    "target": raw_target,
                },
            })
            continue
        port = target_port or DEFAULT_PORTS.get(category, 80)
        specs.append({
            "role": "net:service_audit",
            "objective": f"Audit {category} exposure on {host}:{port}.",
            "dedupe_key": f"net:service_audit:{proj}:{host}:{category}",
            "priority": 3 if category in ("DEFAULT_CREDS", "UNAUTH_SERVICE") else 2,
            "inputs": {
                "host": host,
                "port": port,
                "service": category.lower(),
                "category": category,
                "categories": [category],
                "target": raw_target,
            },
        })

    specs.append({
        "role": "net:smb_relations",
        "objective": f"Enumerate SMB shares and sessions on {host} (read-only).",
        "dedupe_key": f"net:smb_relations:{proj}:{host}",
        "priority": 2,
        "inputs": {"host": host, "port": target_port or 445, "target": raw_target},
    })
    specs.append({
        "role": "net:neighbors",
        "objective": f"Discover adjacent hosts of {host} via SNMP ARP/LLDP (scope-guarded).",
        "dedupe_key": f"net:neighbors:{proj}:{host}",
        "priority": 4,
        "inputs": {"host": host, "target": raw_target},
    })

    return specs


__all__ = [
    "CATEGORIES",
    "parse_nmap_xml",
    "parse_snmp_sysdescr",
    "parse_showmount",
    "parse_dig_axfr",
    "udp_probe_fallback",
    "smb_negotiate_fallback",
    "snmp_fallback",
    "tls_handshake_fallback",
    "dns_axfr_fallback",
    "audit_service",
    "parse_smb_sessions",
    "parse_smb_shares",
    "parse_snmp_neighbors",
    "audit_smb_relations",
    "discover_neighbors",
    "execute_role",
    "build_plan",
]
