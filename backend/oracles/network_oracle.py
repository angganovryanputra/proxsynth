"""
Proxsynth NETWORK domain oracles — deterministic, evidence-backed verifiers.

Every oracle consumes a Finding + EvidenceRecord (hash already validated by the
registry) and inspects the persisted ``summary_json``. No network calls are
performed here; all observations must already be captured in evidence.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from backend.coverage_taxonomy import DOMAIN_CATEGORIES
from backend.oracles.base import OracleResult
from backend.oracles.registry import register_oracle

NETWORK_CATEGORIES: List[str] = list(DOMAIN_CATEGORIES.get("NETWORK", []))
ALLOWED_KINDS = ("PROTOCOL_EXCHANGE", "TOOL_OUTPUT", "FILE_ARTIFACT", "BINARY_SNIPPET")

_VIEW_KEYS = ("parsed", "summary", "result", "response", "details", "evidence")


def _views(summary: Any) -> List[Dict[str, Any]]:
    """Returns the summary plus any nested dict views (e.g. parsed exchange data)."""
    if isinstance(summary, str):
        try:
            summary = json.loads(summary)
        except Exception:
            return []
    if not isinstance(summary, dict):
        return []
    out: List[Dict[str, Any]] = [summary]
    for key in _VIEW_KEYS:
        val = summary.get(key)
        if isinstance(val, str):
            try:
                val = json.loads(val)
            except Exception:
                continue
        if isinstance(val, dict) and val not in out:
            out.append(val)
            for nested_key in _VIEW_KEYS:
                nested = val.get(nested_key)
                if isinstance(nested, dict) and nested not in out:
                    out.append(nested)
    return out


def _as_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ("true", "1", "yes", "y", "on", "enabled", "open", "accepted", "ok",
                 "vulnerable", "positive", "present", "allowed", "reachable"):
            return True
        if s in ("false", "0", "no", "n", "off", "disabled", "closed", "rejected",
                 "none", "absent", "negative", "denied", "unreachable"):
            return False
    return None


def _nonempty(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) > 0
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, bool):
        return value
    return bool(value)


def _as_port_list(value: Any) -> List[int]:
    if value is None:
        return []
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [int(value)]
    if isinstance(value, str):
        parts = [p.strip() for p in value.split(",") if p.strip()]
        out: List[int] = []
        for p in parts:
            try:
                out.append(int(p))
            except Exception:
                continue
        return out
    if isinstance(value, (list, tuple, set)):
        out = []
        for item in value:
            try:
                if isinstance(item, dict):
                    item = item.get("port")
                if item is not None and str(item).strip().isdigit():
                    out.append(int(item))
            except Exception:
                continue
        return out
    return []


def _extract_target_port(evidence: Any, views: List[Dict[str, Any]]) -> Optional[int]:
    ref = str(getattr(evidence, "target_ref", "") or "")
    m = re.search(r":(\d+)\s*$", ref)
    if m:
        try:
            return int(m.group(1))
        except Exception:
            pass
    for view in views:
        if "port" in view:
            try:
                return int(view["port"])
            except Exception:
                continue
    return None


def evaluate_network_summary(
    category: str,
    summary: Any,
    *,
    target_port: Optional[int] = None,
) -> Tuple[str, str]:
    """Pure deterministic verdict evaluator for NETWORK summaries.

    Returns (verdict, reason) where verdict is VERIFIED | REFUTED | INCONCLUSIVE.
    """
    cat = (category or "*").upper().strip() or "*"
    views = _views(summary)
    if not views:
        return "INCONCLUSIVE", "NO_SUMMARY"

    def find(key: str) -> Any:
        for view in views:
            if key in view and view[key] is not None:
                return view[key]
        return None

    def has(key: str) -> bool:
        return any(key in view for view in views)

    # 1. Explicit boolean verdict flags win (set by domain_network evidence).
    for view in views:
        for flag in ("verified", "positive", "is_vulnerable", "vulnerable", "finding"):
            if flag in view and view[flag] is not None:
                b = _as_bool(view[flag])
                if b is not None:
                    return ("VERIFIED" if b else "REFUTED"), f"explicit_{flag}"

    if target_port is None:
        tp = find("port")
        if tp is not None and str(tp).strip().isdigit():
            target_port = int(tp)

    def bool_verdict(value: Any, reason: str) -> Tuple[str, str]:
        b = _as_bool(value)
        if b is None:
            return "INCONCLUSIVE", "INVALID_BOOLEAN"
        return ("VERIFIED" if b else "REFUTED"), reason

    def list_verdict(value: Any, reason: str) -> Tuple[str, str]:
        return ("VERIFIED" if _nonempty(value) else "REFUTED"), reason

    if cat == "SMB_SIGNING":
        val = find("smb_signing")
        if val is None:
            val = find("signing_status")
        if val is None:
            val = find("signing")
        if val is not None:
            if isinstance(val, str):
                s = val.strip().lower()
                if s in ("disabled", "off", "none", "false", "not_required", "not-required",
                         "optional", "no"):
                    return "VERIFIED", "smb_signing_disabled"
                if s in ("enabled", "required", "on", "true", "mandatory", "yes"):
                    return "REFUTED", "smb_signing_enabled"
            b = _as_bool(val)
            if b is not None:
                # "smb_signing": False means signing disabled -> vulnerable.
                return ("VERIFIED" if not b else "REFUTED"), "smb_signing_flag"
        sr = find("signing_required")
        if sr is not None:
            b = _as_bool(sr)
            if b is not None:
                return ("REFUTED" if b else "VERIFIED"), "signing_required_flag"
        se = find("signing_enabled")
        if se is not None:
            b = _as_bool(se)
            if b is not None:
                return ("VERIFIED" if not b else "REFUTED"), "signing_enabled_flag"
        return "INCONCLUSIVE", "NO_SMB_SIGNING_INDICATOR"

    if cat == "NULL_SESSION":
        for key in ("null_session", "anonymous_session", "null_session_allowed",
                    "anonymous_login", "anonymous_smb"):
            if has(key) and find(key) is not None:
                return bool_verdict(find(key), key)
        return "INCONCLUSIVE", "NO_NULL_SESSION_INDICATOR"

    if cat == "SNMP_COMMUNITY":
        for key in ("snmp_community_readable", "community_readable", "community_valid",
                    "snmp_readable", "snmp_accessible", "snmp_ok"):
            if has(key) and find(key) is not None:
                return bool_verdict(find(key), key)
        if has("sysdescr"):
            sd = find("sysdescr")
            return ("VERIFIED" if _nonempty(sd) else "REFUTED"), "sysdescr_value"
        return "INCONCLUSIVE", "NO_SNMP_INDICATOR"

    if cat == "NFS_EXPORT":
        for key in ("nfs_exports", "exports", "showmount_exports", "nfs_shares"):
            if has(key):
                return list_verdict(find(key), key)
        for key in ("nfs_exposed", "nfs_export", "nfs_accessible"):
            if has(key) and find(key) is not None:
                return bool_verdict(find(key), key)
        return "INCONCLUSIVE", "NO_NFS_INDICATOR"

    if cat == "DNS_ZONE_TRANSFER":
        for key in ("axfr_records", "zone_records", "records", "dns_records"):
            if has(key):
                return list_verdict(find(key), key)
        for key in ("zone_transfer", "axfr_ok", "axfr_success", "axfr_possible"):
            if has(key) and find(key) is not None:
                return bool_verdict(find(key), key)
        return "INCONCLUSIVE", "NO_AXFR_INDICATOR"

    if cat == "TLS_WEAK":
        if has("tls_weak") and find("tls_weak") is not None:
            return bool_verdict(find("tls_weak"), "tls_weak")
        for key in ("weak_protocols", "weak_ciphers", "weak_tls_protocols"):
            if has(key):
                return list_verdict(find(key), key)
        version = find("tls_version") or find("protocol_version") or find("ssl_version")
        if isinstance(version, str) and version.strip():
            v = version.strip().lower().replace(" ", "")
            weak_versions = ("sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "1.0", "1.1")
            if any(w in v for w in weak_versions):
                return "VERIFIED", "tls_weak_version"
            if any(s in v for s in ("tlsv1.2", "tlsv1.3", "1.2", "1.3")):
                return "REFUTED", "tls_strong_version"
        cipher = find("cipher") or find("cipher_suite")
        if isinstance(cipher, str) and cipher.strip():
            c = cipher.strip().lower()
            if any(w in c for w in ("rc4", "des", "3des", "null", "export", "md5", "anon")):
                return "VERIFIED", "tls_weak_cipher"
            return "REFUTED", "tls_strong_cipher"
        return "INCONCLUSIVE", "NO_TLS_INDICATOR"

    if cat in ("SERVICE_EXPOSURE", "MANAGEMENT_PORT", "RDP_EXPOSURE"):
        if cat == "MANAGEMENT_PORT":
            for key in ("management_port", "management_exposed", "management_open"):
                if has(key) and find(key) is not None:
                    return bool_verdict(find(key), key)
        if cat == "RDP_EXPOSURE":
            for key in ("rdp_exposed", "rdp_open", "rdp_enabled"):
                if has(key) and find(key) is not None:
                    return bool_verdict(find(key), key)
        if cat == "SERVICE_EXPOSURE":
            for key in ("service_exposed", "port_open", "service_open"):
                if has(key) and find(key) is not None:
                    return bool_verdict(find(key), key)
        ports_val = find("open_ports")
        if ports_val is None:
            ports_val = find("ports")
        if ports_val is None:
            ports_val = find("tcp_ports")
        if has("open_ports") or has("ports") or has("tcp_ports"):
            ports = _as_port_list(ports_val)
            if not ports:
                return "REFUTED", "no_open_ports"
            if target_port is not None:
                if int(target_port) in ports:
                    return "VERIFIED", "target_port_open"
                return "REFUTED", "target_port_not_in_open_ports"
            if cat == "RDP_EXPOSURE" and 3389 not in ports:
                return "REFUTED", "rdp_port_not_open"
            if cat == "MANAGEMENT_PORT":
                mgmt = {21, 22, 23, 135, 139, 445, 161, 3389, 5900, 5985, 5986, 8443}
                if not any(p in mgmt for p in ports):
                    return "REFUTED", "no_management_port"
            return "VERIFIED", "open_ports_nonempty"
        return "INCONCLUSIVE", "NO_EXPOSURE_INDICATOR"

    if cat == "UDP_EXPOSURE":
        for key in ("udp_open", "udp_exposed", "udp_service", "udp_reachable"):
            if has(key) and find(key) is not None:
                return bool_verdict(find(key), key)
        for key in ("udp_ports", "udp_open_ports", "open_ports", "ports"):
            if has(key):
                ports = _as_port_list(find(key))
                if not ports:
                    return "REFUTED", f"{key}_empty"
                if target_port is not None:
                    if int(target_port) in ports:
                        return "VERIFIED", "target_udp_port_open"
                    if key == "udp_ports":
                        return "REFUTED", "target_udp_port_not_open"
                if key in ("open_ports", "ports") and target_port is None:
                    return "VERIFIED", "udp_ports_nonempty"
                if key != "udp_ports":
                    return "VERIFIED", "udp_ports_nonempty"
                return "VERIFIED", "udp_ports_nonempty"
        return "INCONCLUSIVE", "NO_UDP_INDICATOR"

    if cat == "IPV6_RA":
        for key in ("ipv6_ra", "ra_received", "router_advertisement", "ra_accepted",
                    "ipv6_ra_enabled", "ipv6_ra_accepted"):
            if has(key) and find(key) is not None:
                return bool_verdict(find(key), key)
        return "INCONCLUSIVE", "NO_IPV6_RA_INDICATOR"

    if cat == "DEFAULT_CREDS":
        for key in ("default_creds", "credentials_accepted", "default_credentials",
                    "login_success", "auth_success", "weak_credentials"):
            if has(key) and find(key) is not None:
                return bool_verdict(find(key), key)
        for key in ("valid_credentials", "accepted_credentials", "credential_pairs"):
            if has(key):
                return list_verdict(find(key), key)
        return "INCONCLUSIVE", "NO_DEFAULT_CREDS_INDICATOR"

    if cat == "UNAUTH_SERVICE":
        for key in ("unauth_service", "unauthenticated", "unauthenticated_access",
                    "auth_bypass", "anonymous_access", "no_auth_required"):
            if has(key) and find(key) is not None:
                return bool_verdict(find(key), key)
        if has("auth_required") and find("auth_required") is not None:
            b = _as_bool(find("auth_required"))
            if b is not None:
                return ("REFUTED" if b else "VERIFIED"), "auth_required_flag"
        return "INCONCLUSIVE", "NO_UNAUTH_INDICATOR"

    if cat == "*":
        for key in ("exposed", "found", "accessible", "service_exposed", "tls_weak",
                    "unauth_service", "default_creds", "null_session", "smb_signing",
                    "snmp_community_readable", "axfr_records", "nfs_exports",
                    "open_ports", "udp_ports"):
            if has(key) and find(key) is not None:
                for sub in NETWORK_CATEGORIES:
                    verdict, reason = evaluate_network_summary(sub, summary, target_port=target_port)
                    if verdict != "INCONCLUSIVE":
                        return verdict, f"default:{sub}:{reason}"
                return bool_verdict(find(key), key) if isinstance(find(key), bool) else list_verdict(find(key), key)
        return "INCONCLUSIVE", "NO_GENERIC_INDICATOR"

    return "INCONCLUSIVE", f"UNHANDLED_CATEGORY:{cat}"


def _build_oracle(category: str):
    cat = (category or "*").upper()
    oracle_name = f"NETWORK_{cat}_ORACLE" if cat != "*" else "NETWORK_ORACLE"

    def _oracle(finding, evidence, db=None):
        if evidence is None:
            return OracleResult(
                verdict="INCONCLUSIVE",
                oracle_name=oracle_name,
                reproducible=True,
                evidence_id="",
                meta={"category": cat, "reason": "EVIDENCE_NOT_FOUND"},
            )
        evidence_id = getattr(evidence, "evidence_id", "") or ""
        platform = str(getattr(evidence, "platform", "") or "").upper()
        if platform != "NETWORK":
            return OracleResult(
                verdict="INCONCLUSIVE",
                oracle_name=oracle_name,
                reproducible=True,
                evidence_id=evidence_id,
                meta={"category": cat, "reason": "PLATFORM_MISMATCH", "platform": platform},
            )
        kind = str(getattr(evidence, "kind", "") or "").upper()
        if kind not in ALLOWED_KINDS:
            return OracleResult(
                verdict="INCONCLUSIVE",
                oracle_name=oracle_name,
                reproducible=True,
                evidence_id=evidence_id,
                meta={"category": cat, "reason": "KIND_NOT_ALLOWED", "kind": kind},
            )
        raw_summary = getattr(evidence, "summary_json", "") or "{}"
        try:
            summary = json.loads(raw_summary)
        except Exception:
            summary = {}
        views = _views(summary)
        target_port = _extract_target_port(evidence, views)
        verdict, reason = evaluate_network_summary(cat, summary, target_port=target_port)
        return OracleResult(
            verdict=verdict,
            oracle_name=oracle_name,
            reproducible=True,
            evidence_id=evidence_id,
            proof_artifact=getattr(evidence, "path", "") or "",
            meta={
                "category": cat,
                "reason": reason,
                "kind": kind,
                "platform": platform,
                "target_port": target_port,
            },
        )

    _oracle.__name__ = oracle_name
    _oracle.__qualname__ = oracle_name
    return _oracle


for _cat in NETWORK_CATEGORIES:
    register_oracle("NETWORK", _cat, _build_oracle(_cat))
register_oracle("NETWORK", "*", _build_oracle("*"))


def network_oracle_names() -> List[str]:
    return [f"NETWORK_{c}_ORACLE" for c in NETWORK_CATEGORIES] + ["NETWORK_ORACLE"]
