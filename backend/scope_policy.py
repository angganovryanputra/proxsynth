"""
Proxsynth Scope Policy — per-domain targeting guard.

Every adapter/worker calls ``check(project, target, action, ...)`` before issuing a
request or launching a tool. Rules are stored in ``EngagementScope`` per project.
Default (no scope row / empty lists) is permissive for lab work, matching the
existing Project guardrail philosophy; when lists are populated they are enforced.
"""

from __future__ import annotations

import ipaddress
import json
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional

from backend.database import SessionLocal, EngagementScope

_FIELDS = (
    "allowed_cidrs", "denied_cidrs", "allowed_ports", "allowed_domains",
    "allowed_sid_prefixes", "allowed_packages", "allowed_package_cert_hashes",
    "allowed_firmware_hashes", "allowed_ot_endpoints", "ot_register_ranges",
    "device_serials",
)
_BOOL_FIELDS = ("strict_mode",)


def _norm(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def load_scope(project: str) -> Dict[str, Any]:
    proj = _norm(project)
    db = SessionLocal()
    try:
        row = db.query(EngagementScope).filter(EngagementScope.project == proj).first()
        if not row:
            out = {
                "project": proj,
                "allowed_cidrs": [], "denied_cidrs": [], "allowed_ports": [],
                "allowed_domains": [], "allowed_sid_prefixes": [], "allowed_packages": [],
                "allowed_package_cert_hashes": [], "allowed_firmware_hashes": [],
                "allowed_ot_endpoints": [], "ot_write_policy": "read_only",
                "ot_register_ranges": [], "device_serials": [],
                "default_policy": "allow", "strict_mode": False,
            }
            # Fail-closed project-level default (new projects created via API/onboarding)
            try:
                from backend.database import Project
                prow = db.query(Project).filter(Project.name == proj).first()
                if prow is not None and bool(getattr(prow, "strict_mode", False)):
                    out["default_policy"] = "deny"
                    out["strict_mode"] = True
            except Exception:
                pass
            return out
        out = row.to_dict()
        try:
            from backend.database import Project
            prow = db.query(Project).filter(Project.name == proj).first()
            if prow is not None and bool(getattr(prow, "strict_mode", False)):
                out["strict_mode"] = True
                if (out.get("default_policy") or "allow") == "allow":
                    out["default_policy"] = "deny"
        except Exception:
            pass
        return out
    finally:
        db.close()


def _to_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, list) else [value]
        except Exception:
            return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def upsert_scope(project: str, **fields) -> Dict[str, Any]:
    proj = _norm(project)
    db = SessionLocal()
    try:
        row = db.query(EngagementScope).filter(EngagementScope.project == proj).first()
        if not row:
            row = EngagementScope(project=proj)
            db.add(row)
        for key, val in fields.items():
            if key in _FIELDS:
                setattr(row, key, json.dumps(_to_list(val)))
            elif key in _BOOL_FIELDS:
                setattr(row, key, bool(val))
                if key == "strict_mode":
                    row.default_policy = "deny" if bool(val) else "allow"
            elif key == "default_policy":
                policy = str(val or "allow").strip().lower()
                row.default_policy = "deny" if policy in ("deny", "strict", "fail_closed") else "allow"
                row.strict_mode = row.default_policy == "deny"
            elif key == "ot_write_policy":
                policy = str(val or "read_only").strip().lower()
                row.ot_write_policy = policy if policy in ("read_only", "allowlist") else "read_only"
        db.commit()
        db.refresh(row)
        return row.to_dict()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _host_of(target: str) -> str:
    t = (target or "").strip()
    if "://" in t:
        try:
            return (urllib.parse.urlparse(t).hostname or "").lower()
        except Exception:
            return ""
    return t.split("/")[0].split(":")[0].lower()


def _ip_in(ip_str: str, cidrs: Iterable[str]) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except Exception:
        return False
    for c in cidrs:
        try:
            if ip in ipaddress.ip_network(str(c), strict=False):
                return True
        except Exception:
            continue
    return False


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except Exception:
        return False


def check(
    project: Optional[str],
    target: str = "",
    action: str = "",
    *,
    port: Optional[int] = None,
    domain: Optional[str] = None,
    package: Optional[str] = None,
    firmware_hash: Optional[str] = None,
    device_serial: Optional[str] = None,
    sid: Optional[str] = None,
) -> Dict[str, Any]:
    """Returns {"allowed": bool, "reason": str, "project": str}."""
    proj = _norm(project)
    scope = load_scope(proj)
    raw_target = str(target or "").strip()
    # Detect CIDR targets before _host_of strips the prefix length.
    cidr_net = None
    if "/" in raw_target and "://" not in raw_target:
        try:
            cidr_net = ipaddress.ip_network(raw_target.split()[0], strict=False)
        except Exception:
            cidr_net = None
    host = (domain or _host_of(raw_target) or "").lower()
    act = (action or "").lower()

    # 1. Denied CIDRs always win
    if host and _looks_like_ip(host) and _ip_in(host, scope.get("denied_cidrs") or []):
        return {"allowed": False, "reason": "OUT_OF_SCOPE: denied_cidr", "project": proj}

    # 1b. Strict / fail-closed mode: empty allowlists deny non-loopback targets.
    strict = bool(scope.get("strict_mode")) or str(scope.get("default_policy") or "allow").lower() == "deny"
    loopback_hosts = ("127.0.0.1", "localhost", "::1", "testclient")
    if strict:
        has_any_allow = any(bool(scope.get(k)) for k in (
            "allowed_cidrs", "allowed_domains", "allowed_ports", "allowed_sid_prefixes",
            "allowed_packages", "allowed_firmware_hashes", "allowed_ot_endpoints",
            "device_serials",
        ))
        if host in loopback_hosts:
            pass
        elif act in ("package", "apk", "ipa", "mobile_static", "mobile_dynamic", "install"):
            if not (scope.get("allowed_packages") or []):
                return {"allowed": False, "reason": "OUT_OF_SCOPE: strict_mode_no_package_allowlist", "project": proj}
        elif act in ("firmware", "firmware_extract", "firmware_static"):
            if not (scope.get("allowed_firmware_hashes") or []):
                return {"allowed": False, "reason": "OUT_OF_SCOPE: strict_mode_no_firmware_allowlist", "project": proj}
        elif act.startswith("ot") or act in ("ot_write", "modbus_write"):
            if not (scope.get("allowed_ot_endpoints") or []):
                return {"allowed": False, "reason": "OUT_OF_SCOPE: strict_mode_no_ot_allowlist", "project": proj}
        elif not has_any_allow and host:
            return {"allowed": False, "reason": "OUT_OF_SCOPE: strict_mode_empty_allowlists", "project": proj}

    a = act

    # 2. File/package actions
    if a in ("package", "apk", "ipa", "mobile_static", "mobile_dynamic", "install"):
        allowed_pkgs = scope.get("allowed_packages") or []
        if allowed_pkgs and package and not any(str(p).lower() in str(package).lower() for p in allowed_pkgs):
            return {"allowed": False, "reason": "OUT_OF_SCOPE: package_not_allowlisted", "project": proj}
        allowed_serials = scope.get("device_serials") or []
        if a in ("mobile_dynamic", "install") and allowed_serials and device_serial \
                and str(device_serial) not in [str(s) for s in allowed_serials]:
            return {"allowed": False, "reason": "OUT_OF_SCOPE: device_serial_not_allowlisted", "project": proj}
        return {"allowed": True, "reason": "OK", "project": proj}

    if a in ("firmware", "firmware_extract", "firmware_static"):
        allowed_hashes = [str(h).lower() for h in (scope.get("allowed_firmware_hashes") or [])]
        if allowed_hashes and firmware_hash and str(firmware_hash).lower() not in allowed_hashes:
            return {"allowed": False, "reason": "OUT_OF_SCOPE: firmware_hash_not_allowlisted", "project": proj}
        return {"allowed": True, "reason": "OK", "project": proj}

    # 3. OT write policy
    if a in ("ot_write", "modbus_write"):
        policy = (scope.get("ot_write_policy") or "read_only").lower()
        if policy != "allowlist":
            return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_write_policy_read_only", "project": proj}
        allowed_eps = scope.get("allowed_ot_endpoints") or []
        if allowed_eps and host and port is not None:
            if not any(str(e).lower() in (f"{host}:{port}".lower(), f"{host}".lower()) for e in allowed_eps):
                return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_endpoint_not_allowlisted", "project": proj}
        return {"allowed": True, "reason": "OK", "project": proj}

    # 4. OT endpoints
    if a.startswith("ot") or (target or "").lower().startswith("ot://"):
        allowed_eps = scope.get("allowed_ot_endpoints") or []
        if allowed_eps and host:
            ok = any(
                str(e).lower() in (f"{host}:{port}".lower() if port is not None else "", host.lower())
                for e in allowed_eps
            )
            if not ok:
                return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_endpoint_not_allowlisted", "project": proj}
        return {"allowed": True, "reason": "OK", "project": proj}

    # 5. SID prefix
    if sid:
        prefixes = [str(p).upper() for p in (scope.get("allowed_sid_prefixes") or [])]
        if prefixes and not any(str(sid).upper().startswith(p) for p in prefixes):
            return {"allowed": False, "reason": "OUT_OF_SCOPE: sid_prefix_not_allowlisted", "project": proj}

    # 5b. CIDR range checks (e.g. network sweep targets like 10.10.0.0/24)
    if cidr_net is not None:
        for d in (scope.get("denied_cidrs") or []):
            try:
                dnet = ipaddress.ip_network(str(d), strict=False)
                if cidr_net.subnet_of(dnet) or dnet.subnet_of(cidr_net) or cidr_net.overlaps(dnet):
                    return {"allowed": False, "reason": "OUT_OF_SCOPE: denied_cidr", "project": proj}
            except Exception:
                continue
        allowed_nets = []
        for c in (scope.get("allowed_cidrs") or []):
            try:
                allowed_nets.append(ipaddress.ip_network(str(c), strict=False))
            except Exception:
                continue
        if allowed_nets and not any(cidr_net.subnet_of(n) for n in allowed_nets):
            return {"allowed": False, "reason": "OUT_OF_SCOPE: cidr_not_allowlisted", "project": proj}
        cidr_allowed_ports = [int(p) for p in (scope.get("allowed_ports") or []) if str(p).isdigit()]
        if cidr_allowed_ports and port is not None and int(port) not in cidr_allowed_ports:
            return {"allowed": False, "reason": "OUT_OF_SCOPE: port_not_allowlisted", "project": proj}
        return {"allowed": True, "reason": "OK", "project": proj}

    # 6. Host-based checks (network/AD/web)
    allowed_cidrs = scope.get("allowed_cidrs") or []
    allowed_domains = [str(d).lower() for d in (scope.get("allowed_domains") or [])]
    allowed_ports = [int(p) for p in (scope.get("allowed_ports") or []) if str(p).isdigit()]

    if allowed_cidrs or allowed_domains:
        if host:
            if _looks_like_ip(host):
                if allowed_cidrs and not _ip_in(host, allowed_cidrs):
                    return {"allowed": False, "reason": "OUT_OF_SCOPE: cidr_not_allowlisted", "project": proj}
                if not allowed_cidrs and allowed_domains:
                    return {"allowed": False, "reason": "OUT_OF_SCOPE: ip_not_allowed_when_only_domains_allowlisted", "project": proj}
            else:
                if allowed_domains:
                    if not any(host == d or host.endswith("." + d) for d in allowed_domains):
                        return {"allowed": False, "reason": "OUT_OF_SCOPE: domain_not_allowlisted", "project": proj}
                elif allowed_cidrs:
                    return {"allowed": False, "reason": "OUT_OF_SCOPE: hostname_not_allowed_when_only_cidrs_allowlisted", "project": proj}

    if allowed_ports and port is not None and int(port) not in allowed_ports:
        return {"allowed": False, "reason": "OUT_OF_SCOPE: port_not_allowlisted", "project": proj}

    return {"allowed": True, "reason": "OK", "project": proj}


def check_ot_write(
    project: Optional[str],
    endpoint: str,
    register: Optional[int] = None,
    function: str = "holding_register",
) -> Dict[str, Any]:
    """OT write guard: allowlist-only writes on allowlisted endpoints/registers."""
    scope = load_scope(_norm(project))
    if (scope.get("ot_write_policy") or "read_only").lower() != "allowlist":
        return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_write_policy_read_only", "project": _norm(project)}
    allowed_eps = [str(e).lower() for e in (scope.get("allowed_ot_endpoints") or [])]
    if allowed_eps and str(endpoint).lower() not in allowed_eps:
        return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_endpoint_not_allowlisted", "project": _norm(project)}
    ranges = scope.get("ot_register_ranges") or []
    if ranges and register is not None:
        ok = False
        for r in ranges:
            try:
                if isinstance(r, dict):
                    fn = r.get("function")
                    if fn and fn != function:
                        continue
                    lo, hi = int(r.get("start", 0)), int(r.get("end", 0))
                else:
                    parts = str(r).split("-")
                    lo = int(parts[0])
                    hi = int(parts[1]) if len(parts) > 1 else lo
                if lo <= int(register) <= hi:
                    ok = True
                    break
            except Exception:
                continue
        if not ok:
            return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_register_not_allowlisted", "project": _norm(project)}
    return {"allowed": True, "reason": "OK", "project": _norm(project)}


def assert_allowed(project, target="", action="", **kwargs) -> Dict[str, Any]:
    res = check(project, target, action, **kwargs)
    if not res.get("allowed"):
        raise PermissionError(res.get("reason") or "OUT_OF_SCOPE")
    return res
