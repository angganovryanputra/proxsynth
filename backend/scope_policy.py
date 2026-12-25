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
from typing import Any, Dict, Iterable, List, Optional, Tuple

from backend.database import SessionLocal, EngagementScope

_FIELDS = (
    "allowed_cidrs", "denied_cidrs", "allowed_ports", "allowed_domains", "denied_domains",
    "allowed_sid_prefixes", "allowed_packages", "allowed_package_cert_hashes",
    "allowed_firmware_hashes", "allowed_ot_endpoints", "ot_register_ranges",
    "device_serials",
)
_BOOL_FIELDS = ("strict_mode",)
_DOMAIN_FIELDS = ("allowed_domains", "denied_domains")


def _norm(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _norm_domain_token(value: Any) -> str:
    """Normalize a domain token: lowercase, no scheme/port/path, no leading wildcard/dot.

    ``*.example.com`` / ``.example.com`` / ``https://example.com:8443/x`` all normalize to
    ``example.com`` and match the apex plus every subdomain via suffix logic. A bare ``*``
    is preserved as the wildcard token.
    """
    t = str(value or "").strip().lower()
    if not t:
        return ""
    if t == "*":
        return "*"
    if "://" in t:
        try:
            t = urllib.parse.urlparse(t).hostname or ""
        except Exception:
            return ""
    else:
        t = t.split("/")[0].split("?")[0].split("#")[0].strip()
        if t.startswith("["):
            end = t.find("]")
            t = t[1:end] if end != -1 else t
        elif t.count(":") == 1:
            t = t.split(":", 1)[0]
    t = t.strip().lstrip(".").rstrip(".")
    if t.startswith("*."):
        t = t[2:].lstrip(".")
    return t.strip()


def _norm_domain_list(values: Any) -> List[str]:
    out: List[str] = []
    for item in _to_list(values):
        tok = _norm_domain_token(item)
        if tok and tok not in out:
            out.append(tok)
    return out


def load_scope(project: str) -> Dict[str, Any]:
    proj = _norm(project)
    db = SessionLocal()
    try:
        row = db.query(EngagementScope).filter(EngagementScope.project == proj).first()
        if not row:
            out = {
                "project": proj,
                "allowed_cidrs": [], "denied_cidrs": [], "allowed_ports": [],
                "allowed_domains": [], "denied_domains": [], "allowed_sid_prefixes": [], "allowed_packages": [],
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
        out["allowed_domains"] = _norm_domain_list(out.get("allowed_domains"))
        out["denied_domains"] = _norm_domain_list(out.get("denied_domains"))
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
                if key in _DOMAIN_FIELDS:
                    setattr(row, key, json.dumps(_norm_domain_list(val)))
                else:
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
            return (urllib.parse.urlparse(t).hostname or "").lower().rstrip(".")
        except Exception:
            return ""
    return t.split("/")[0].split(":")[0].lower().rstrip(".")


def _valid_port(value: Any) -> Optional[int]:
    try:
        p = int(value)
    except Exception:
        return None
    return p if 1 <= p <= 65535 else None


def _parse_port(target: str) -> Tuple[Optional[int], bool]:
    """Returns (port, invalid_explicit_port).

    Derives ports from http/https URLs or host:port targets; bare hostnames return
    (None, False). A malformed or out-of-range explicit port returns (None, True) so
    callers fail closed instead of silently skipping port allowlists.
    """
    t = (target or "").strip()
    if not t:
        return None, False
    if "://" in t:
        try:
            parsed = urllib.parse.urlparse(t)
        except Exception:
            return None, t.lower().startswith(("http://", "https://"))
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None, False
        netloc = parsed.netloc or ""
        if netloc.endswith(":"):
            # Explicit empty port (e.g. https://host:/) is malformed.
            return None, True
        try:
            raw_port = parsed.port
        except Exception:
            return None, True
        if raw_port is None:
            return (443 if scheme == "https" else 80), False
        p = _valid_port(raw_port)
        return (p, False) if p is not None else (None, True)
    if "/" in t or "\\" in t:
        # Filesystem paths (Windows drive letters / directories) are not host:port targets.
        return None, False
    if t.startswith("["):
        end = t.find("]")
        if end != -1 and len(t) > end + 1 and t[end + 1] == ":":
            part = t[end + 2:].strip()
            if not part.isdigit():
                return None, True
            p = _valid_port(part)
            return (p, False) if p is not None else (None, True)
        return None, False
    if t.count(":") == 1:
        hostpart, portpart = t.rsplit(":", 1)
        if hostpart:
            if not portpart.isdigit():
                return None, True
            p = _valid_port(portpart)
            return (p, False) if p is not None else (None, True)
    return None, False


def _port_of(target: str) -> Optional[int]:
    """Backward-compatible port helper; invalid explicit ports return None."""
    return _parse_port(target)[0]


def _unwrap_ip(ip_obj: Any) -> Any:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        return ip_obj.ipv4_mapped
    return ip_obj


def _ip_in(ip_str: str, cidrs: Iterable[str]) -> bool:
    try:
        ip = _unwrap_ip(ipaddress.ip_address(ip_str.strip().strip("[]")))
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
    host = (domain or _host_of(raw_target) or "").strip().lower().rstrip(".")
    act = (action or "").lower()
    invalid_port = False
    if port is not None:
        eff_port = _valid_port(port)
        if eff_port is None:
            eff_port = port
            invalid_port = True
    else:
        eff_port, invalid_port = _parse_port(raw_target)

    # 0. Denied domains always win (before strict mode / allowlists)
    denied_domains = _norm_domain_list(scope.get("denied_domains"))
    if host and denied_domains:
        if "*" in denied_domains or any(host == d or host.endswith("." + d) for d in denied_domains):
            return {"allowed": False, "reason": "OUT_OF_SCOPE: denied_domain", "project": proj}

    # 1. Denied CIDRs always win
    if host and _looks_like_ip(host) and _ip_in(host, scope.get("denied_cidrs") or []):
        return {"allowed": False, "reason": "OUT_OF_SCOPE: denied_cidr", "project": proj}

    # 1a. Malformed / out-of-range explicit ports fail closed.
    if invalid_port:
        return {"allowed": False, "reason": "OUT_OF_SCOPE: invalid_port", "project": proj}

    # 1b. Strict / fail-closed mode: empty allowlists deny non-loopback targets.
    strict = bool(scope.get("strict_mode")) or str(scope.get("default_policy") or "allow").lower() == "deny"
    loopback_hosts = ("127.0.0.1", "localhost", "::1", "testclient")
    if strict:
        has_any_allow = any(bool(scope.get(k)) for k in (
            "allowed_cidrs", "allowed_domains", "allowed_sid_prefixes",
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
        elif not host:
            return {"allowed": False, "reason": "OUT_OF_SCOPE: missing_target_host", "project": proj}
        elif not has_any_allow:
            return {"allowed": False, "reason": "OUT_OF_SCOPE: strict_mode_empty_allowlists", "project": proj}

    a = act

    # 2. File/package actions
    if a in ("package", "apk", "ipa", "mobile_static", "mobile_dynamic", "install"):
        allowed_pkgs = [str(p).strip().lower() for p in (scope.get("allowed_packages") or []) if str(p).strip()]
        if allowed_pkgs:
            pkg = str(package or "").strip().lower()
            if not pkg:
                return {"allowed": False, "reason": "OUT_OF_SCOPE: package_not_allowlisted", "project": proj}
            pkg_ok = False
            for allowed in allowed_pkgs:
                if allowed.endswith(".*"):
                    # Domain-prefix allowlist must respect identifier boundaries.
                    if pkg == allowed[:-2] or pkg.startswith(allowed[:-1]):
                        pkg_ok = True
                        break
                elif pkg == allowed:
                    pkg_ok = True
                    break
            if not pkg_ok:
                return {"allowed": False, "reason": "OUT_OF_SCOPE: package_not_allowlisted", "project": proj}
        allowed_serials = [str(s).strip() for s in (scope.get("device_serials") or []) if str(s).strip()]
        if a in ("mobile_dynamic", "install") and allowed_serials:
            serial = str(device_serial or "").strip()
            if not serial or serial not in allowed_serials:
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
        if not allowed_eps:
            return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_endpoint_not_allowlisted", "project": proj}
        if host and eff_port is not None:
            if not _ot_endpoint_matches(allowed_eps, host, eff_port):
                return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_endpoint_not_allowlisted", "project": proj}
        return {"allowed": True, "reason": "OK", "project": proj}

    # 4. OT endpoints
    if a.startswith("ot") or (target or "").lower().startswith("ot://"):
        allowed_eps = scope.get("allowed_ot_endpoints") or []
        if allowed_eps and host:
            if not _ot_endpoint_matches(allowed_eps, host, eff_port):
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
        if cidr_allowed_ports and (eff_port is None or int(eff_port) not in cidr_allowed_ports):
            return {"allowed": False, "reason": "OUT_OF_SCOPE: port_not_allowlisted", "project": proj}
        return {"allowed": True, "reason": "OK", "project": proj}

    # 6. Host-based checks (network/AD/web)
    allowed_cidrs = scope.get("allowed_cidrs") or []
    allowed_domains = _norm_domain_list(scope.get("allowed_domains"))
    allow_all_domains = "*" in allowed_domains
    allowed_ports = [int(p) for p in (scope.get("allowed_ports") or []) if str(p).isdigit()]

    if allowed_cidrs or allowed_domains:
        if host:
            if _looks_like_ip(host):
                if allowed_cidrs and not _ip_in(host, allowed_cidrs):
                    return {"allowed": False, "reason": "OUT_OF_SCOPE: cidr_not_allowlisted", "project": proj}
                if not allowed_cidrs and allowed_domains and not allow_all_domains:
                    return {"allowed": False, "reason": "OUT_OF_SCOPE: ip_not_allowed_when_only_domains_allowlisted", "project": proj}
            else:
                if allowed_domains:
                    if not allow_all_domains and not any(
                        host == d or host.endswith("." + d) for d in allowed_domains if d != "*"
                    ):
                        return {"allowed": False, "reason": "OUT_OF_SCOPE: domain_not_allowlisted", "project": proj}
                elif allowed_cidrs:
                    return {"allowed": False, "reason": "OUT_OF_SCOPE: hostname_not_allowed_when_only_cidrs_allowlisted", "project": proj}

    if allowed_ports:
        if eff_port is not None:
            if int(eff_port) not in allowed_ports:
                return {"allowed": False, "reason": "OUT_OF_SCOPE: port_not_allowlisted", "project": proj}
        elif a in ("network_discover", "network_scan", "port_scan", "discover"):
            # Network discovery/sweeps without an explicit port fail closed when a port allowlist exists.
            return {"allowed": False, "reason": "OUT_OF_SCOPE: port_not_allowlisted", "project": proj}

    return {"allowed": True, "reason": "OK", "project": proj}


def _ot_endpoint_matches(allowed_entries: Any, host: str, port: Optional[int]) -> bool:
    """Host:port allowlist matching (bare host entries match any port on that host)."""
    clean_host = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not clean_host:
        return False
    target = f"{clean_host}:{int(port)}" if port is not None else clean_host
    for entry in allowed_entries or []:
        val = str(entry or "").strip().lower()
        if not val:
            continue
        if "://" in val:
            val = val.split("://", 1)[1]
        val = val.split("/", 1)[0]
        if val == target:
            return True
        if ":" not in val and val == clean_host:
            return True
    return False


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
    if not allowed_eps:
        return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_endpoint_not_allowlisted", "project": _norm(project)}
    ep_val = str(endpoint or "").strip().lower()
    ep_host, ep_port = ep_val, None
    if ":" in ep_val:
        _h, _p = ep_val.rsplit(":", 1)
        if _p.isdigit():
            ep_host, ep_port = _h.strip("[]"), int(_p)
    if not _ot_endpoint_matches(allowed_eps, ep_host, ep_port):
        return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_endpoint_not_allowlisted", "project": _norm(project)}
    ranges = scope.get("ot_register_ranges") or []
    if not ranges or register is None:
        return {"allowed": False, "reason": "OUT_OF_SCOPE: ot_register_not_allowlisted", "project": _norm(project)}
    if register is not None:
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


def _normalize_out_of_scope_reason(reason: Any) -> str:
    text = str(reason or "Blocked by EngagementScope policy.").strip()
    if not text.upper().startswith("OUT_OF_SCOPE"):
        text = f"OUT_OF_SCOPE: {text}"
    return text


async def check_outbound_scope(project: Optional[str], url: str, *, db=None):
    """Fail-closed unified scope gate for engines/endpoints that issue outbound HTTP.

    Delegates to ``intercept_manager.async_check_scope`` so the unified EngagementScope
    policy AND legacy project guardrails (plus anti-self-loop protection) are enforced.
    A broken evaluator fails closed. Returns ``(allowed, reason)`` with ``reason``
    normalized to start with ``OUT_OF_SCOPE`` on denial.
    """
    from backend.database import SessionLocal
    from backend.intercept_manager import async_check_scope

    own_db = db is None
    if own_db:
        db = SessionLocal()
    try:
        allowed, reason = await async_check_scope(project or "default", url, db)
        if not allowed:
            return False, _normalize_out_of_scope_reason(reason)
        return True, None
    except Exception as ex:
        return False, f"OUT_OF_SCOPE: scope evaluation error: {ex}"
    finally:
        if own_db:
            try:
                db.close()
            except Exception:
                pass
