"""
Bug bounty program scope importer, duplicate-finding detector, and program reports.

Parses HackerOne CSV/JSON, Bugcrowd JSON, YesWeHack JSON, and generic
JSON/CSV/text scope definitions, applies them to the unified strict
EngagementScope, and records the imported program on the project.
"""

from __future__ import annotations

import csv
import difflib
import ipaddress
import json
import os
import re
import urllib.parse
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from backend.database import (
    BountyProgram,
    EvidenceRecord,
    Finding,
    HttpLog,
    Project,
    SessionLocal,
)
from backend.feature_graph_builder import normalize_route

_PLATFORMS = ("hackerone", "bugcrowd", "yeswehack", "generic")

_HASH_RE = re.compile(r"^(?:(?:sha1|sha256|sha512)[:=-])?([0-9a-fA-F]{32,128})$")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)"
    r"(?:\.[a-z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)*$"
)
_STORE_HOSTS = ("play.google.com", "apps.apple.com", "itunes.apple.com", "appstore.com")

_PACKAGE_TYPES = {
    "android", "ios", "ipa", "apk", "package", "app", "mobile", "mobile_app",
    "mobile_application", "android_app", "ios_app", "google_play", "googleplay",
    "google_play_app_id", "google_play_app", "apple_store", "apple_store_app_id",
    "apple_store_app", "app_store", "appstore", "itunes", "bundle", "bundle_id",
    "play_store", "application", "app_id",
}
_FIRMWARE_TYPES = {
    "firmware", "firmware_hash", "firmware_image", "firmware_build", "firmware_binary",
    "rom", "ota", "firmware_file", "firmware_version",
}
_UNSUPPORTED_TYPES = {
    "source_code", "sourcecode", "hardware", "downloadable_executables",
    "downloadable_executable", "executable", "executables", "other",
}
MAX_PROGRAM_IMPORT_BYTES = 2 * 1024 * 1024

_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "has",
    "have", "had", "been", "into", "not", "but", "its", "you", "your", "can", "may",
    "via", "using", "use", "all", "any", "our", "their", "they", "them", "then", "than",
    "when", "where", "which", "while", "will", "would", "should", "could", "about",
    "after", "before", "between", "during", "over", "under", "also", "more", "most",
    "some", "such", "only", "other", "out", "off", "its", "his", "her", "she", "him",
    "who", "how", "why", "what", "there", "here", "these", "those", "being", "does",
    "did", "doing", "same", "each", "both", "very", "just", "too", "own", "per",
    "http", "https", "www", "com", "org", "net", "html", "json", "true", "false",
    "null", "request", "response", "status", "error", "found", "observed", "detected",
    "evidence", "finding", "vulnerability", "vulnerable", "endpoint", "parameter",
}


# ==============================================================================
# Small helpers
# ==============================================================================

def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    if not p or p in ("all", "*", "any", "global"):
        return "default"
    return p


def _dedupe(values: Iterable[Any]) -> List[Any]:
    out: List[Any] = []
    seen = set()
    for value in values:
        if value is None:
            continue
        key = json.dumps(value, sort_keys=True, default=str) if isinstance(value, (dict, list)) else str(value)
        if key in seen:
            continue
        seen.add(key)
        out.append(value)
    return out


def _first_str(*values: Any) -> str:
    for value in values:
        if value is None:
            continue
        if isinstance(value, (str, int, float)):
            text = str(value).strip()
            if text:
                return text
    return ""


def _bool_flag(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ("true", "1", "yes", "y", "in", "in_scope", "in-scope", "eligible", "allowed"):
            return True
        if s in ("false", "0", "no", "n", "out", "out_of_scope", "out-of-scope",
                 "ineligible", "excluded", "denied", "not_eligible"):
            return False
    return None


def _norm_type(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")


def _program_name_from_filename(filename: str) -> str:
    if not filename:
        return ""
    base = os.path.basename(str(filename).replace("\\", "/"))
    stem = os.path.splitext(base)[0].strip().lower()
    for token in _PLATFORMS:
        stem = stem.replace(token, " ")
    stem = re.sub(
        r"\b(program|scope|targets?|assets?|in[_-]?scope|out[_-]?of[_-]?scope|export|csv|json|data)\b",
        " ",
        stem,
    )
    stem = re.sub(r"[-_.]+", " ", stem)
    stem = re.sub(r"\s+", " ", stem).strip()
    return stem[:255]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value or "").strip().strip("[]"))
        return True
    except Exception:
        return False


def _parse_port_number(text: str) -> Optional[int]:
    try:
        p = int(str(text).strip())
    except Exception:
        return None
    return p if 1 <= p <= 65535 else None


def _split_host_port(raw: str) -> Tuple[str, Optional[int], bool]:
    """Splits host[:port]; returns (host, port, invalid_port)."""
    t = str(raw or "").strip()
    if not t:
        return "", None, False
    if t.startswith("["):
        end = t.find("]")
        if end == -1:
            return t, None, True
        host = t[1:end]
        if ":" not in host and not _is_ip(host):
            return t, None, True
        rest = t[end + 1:]
        if rest.startswith(":"):
            p = _parse_port_number(rest[1:])
            if p is None:
                return host, None, True
            return host, p, False
        if rest:
            return t, None, True
        return host, None, False
    if t.count(":") > 1:
        # Bare IPv6 literal without brackets.
        return t, None, False
    if t.count(":") == 1:
        host, port_text = t.split(":", 1)
        p = _parse_port_number(port_text)
        if p is None:
            return host.strip(), None, True
        return host.strip(), p, False
    return t, None, False


def _looks_like_hash(value: str) -> bool:
    return bool(_HASH_RE.match(str(value or "").strip()))


def _extract_hash(value: str) -> str:
    m = _HASH_RE.match(str(value or "").strip())
    return m.group(1).lower() if m else str(value or "").strip().lower()


def _is_package_type(asset_type: str) -> bool:
    t = _norm_type(asset_type)
    if not t:
        return False
    if t in _PACKAGE_TYPES:
        return True
    tokens = set(t.split("_"))
    if tokens & {"android", "ios", "ipa", "apk", "mobile", "app"}:
        if not tokens & {"web", "website", "webapp", "domain", "url", "host", "api", "http"}:
            return True
    if "package" in tokens or "bundle" in tokens:
        return True
    return False


def _is_firmware_type(asset_type: str) -> bool:
    t = _norm_type(asset_type)
    if not t:
        return False
    if t in _FIRMWARE_TYPES or "firmware" in t:
        return True
    tokens = set(t.split("_"))
    return bool(tokens & {"firmware", "rom", "ota"})


def _parse_url_like(value: str):
    try:
        return urllib.parse.urlparse(value if "://" in value else "https://" + value)
    except Exception:
        return None


def _looks_store_url(value: str) -> bool:
    low = str(value or "").strip().lower()
    if not low or " " in low:
        return False
    if not (low.startswith("http://") or low.startswith("https://") or "/" in low):
        return False
    parsed = _parse_url_like(low)
    host = (parsed.hostname or "").lower() if parsed else ""
    return any(host == h or host.endswith("." + h) for h in _STORE_HOSTS)


def _package_from_store_url(value: str) -> str:
    parsed = _parse_url_like(str(value or "").strip())
    if not parsed:
        return ""
    host = (parsed.hostname or "").lower()
    if host.endswith("play.google.com"):
        qs = urllib.parse.parse_qs(parsed.query or "")
        ids = qs.get("id") or []
        if ids and str(ids[0]).strip():
            return str(ids[0]).strip()
    if host.endswith("apps.apple.com") or host.endswith("itunes.apple.com"):
        m = re.search(r"/id(\d+)", parsed.path or "")
        if m:
            return "id" + m.group(1)
    if host.endswith("appstore.com"):
        path = (parsed.path or "").strip("/")
        if path:
            return path.split("/")[0]
    return ""


def _package_from_value(value: str) -> str:
    v = str(value or "").strip()
    store = _package_from_store_url(v)
    if store:
        return store
    if re.match(r"^https?://", v, re.I):
        parsed = _parse_url_like(v)
        host = (parsed.hostname or "") if parsed else ""
        path = (parsed.path or "") if parsed else ""
        segments = [s for s in path.split("/") if s]
        for seg in segments:
            if re.match(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$", seg):
                return seg
        if segments:
            return segments[-1]
        return host or v
    v = re.sub(r"^(package|app|bundle|application)\s*[:=]\s*", "", v, flags=re.I)
    return v.strip()


def _unsupported(value: Any, asset_type: str, reason: str) -> Dict[str, Any]:
    return {
        "kind": "unsupported",
        "value": value if isinstance(value, str) else str(value or ""),
        "asset_type": str(asset_type or ""),
        "reason": reason,
    }


def _split_port_ok(host: str, atype: str, port: Optional[int], wildcard: bool, raw_host: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "kind": "domain",
        "value": host,
        "domain": host,
        "host": raw_host,
        "wildcard": bool(wildcard),
        "asset_type": atype,
    }
    if port is not None:
        out["port"] = int(port)
    return out


def _classify_host(raw_value: str, host: str, port: Optional[int], atype: str) -> Dict[str, Any]:
    h = str(host or "").strip().lower().rstrip(".")
    wildcard = False
    base = h
    if h == "*":
        wildcard = True
        base = "*"
    elif h.startswith("*."):
        wildcard = True
        base = h[2:].lstrip(".")
    elif h.startswith("."):
        wildcard = True
        base = h.lstrip(".")
    if not base:
        return _unsupported(raw_value, atype, "empty_host")
    if "*" in base:
        return _unsupported(raw_value, atype, "invalid_wildcard")
    if base != "*" and not _HOST_RE.match(base):
        return _unsupported(raw_value, atype, "invalid_host")
    return _split_port_ok(base, atype, port, wildcard, h)


def _url_port_recorded(scheme: str, raw_port: Optional[int]) -> Optional[int]:
    if raw_port is None:
        return None
    if scheme == "http" and raw_port == 80:
        return None
    if scheme == "https" and raw_port == 443:
        return None
    return int(raw_port)


def _classify_url(raw: str, atype: str) -> Dict[str, Any]:
    try:
        parsed = urllib.parse.urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").strip().lower().rstrip(".")
        raw_port = parsed.port
    except Exception:
        return _unsupported(raw, atype, "invalid_url")
    if scheme not in ("http", "https") or not hostname:
        return _unsupported(raw, atype, "invalid_url")
    port = _url_port_recorded(scheme, raw_port)
    netloc = hostname + (f":{raw_port}" if raw_port is not None else "")
    path = parsed.path or "/"
    non_root = path not in ("", "/")
    if _is_ip(hostname):
        try:
            net = ipaddress.ip_network(hostname, strict=False)
        except Exception:
            return _unsupported(raw, atype, "invalid_ip")
        return {
            "kind": "url",
            "value": raw,
            "host": hostname,
            "domain": hostname,
            "wildcard": False,
            "is_ip": True,
            "cidr": str(net),
            "path": path,
            "port": port,
            "raw_port": raw_port,
            "netloc": netloc,
            "non_root_path": non_root,
            "asset_type": atype,
        }
    host_info = _classify_host(raw, hostname, None, atype)
    if host_info.get("kind") != "domain":
        return host_info
    return {
        "kind": "url",
        "value": raw,
        "host": hostname,
        "domain": host_info["domain"],
        "wildcard": bool(host_info.get("wildcard")),
        "is_ip": False,
        "path": path,
        "port": port,
        "raw_port": raw_port,
        "netloc": netloc,
        "non_root_path": non_root,
        "asset_type": atype,
    }


def _classify_urlish(raw: str, host: str, port: Optional[int], path: str, atype: str) -> Dict[str, Any]:
    h = str(host or "").strip().lower().rstrip(".")
    if _is_ip(h):
        try:
            net = ipaddress.ip_network(h, strict=False)
        except Exception:
            return _unsupported(raw, atype, "invalid_ip")
        netloc = h + (f":{port}" if port is not None else "")
        return {
            "kind": "url",
            "value": raw,
            "host": h,
            "domain": h,
            "wildcard": False,
            "is_ip": True,
            "cidr": str(net),
            "path": path,
            "port": port,
            "netloc": netloc,
            "non_root_path": path not in ("", "/"),
            "asset_type": atype,
        }
    info = _classify_host(raw, h, None, atype)
    if info.get("kind") != "domain":
        return info
    netloc = info["host"] + (f":{port}" if port is not None else "")
    return {
        "kind": "url",
        "value": raw,
        "host": info["host"],
        "domain": info["domain"],
        "wildcard": bool(info.get("wildcard")),
        "is_ip": False,
        "path": path,
        "port": port,
        "netloc": netloc,
        "non_root_path": path not in ("", "/"),
        "asset_type": atype,
    }


# ==============================================================================
# Platform detection + entry extraction
# ==============================================================================

def normalize_platform(value: Any, filename: str = "", raw: Any = "") -> str:
    explicit = str(value or "").strip().lower()
    if explicit in _PLATFORMS:
        return explicit
    fn = str(filename or "").lower()
    for plat in ("hackerone", "bugcrowd", "yeswehack"):
        if plat in fn:
            return plat
    if isinstance(raw, dict):
        keys = set(raw.keys())
        if "asset_identifier" in keys or "eligible_for_submission" in keys:
            return "hackerone"
        if "inScope" in keys or "outOfScope" in keys:
            return "bugcrowd"
        if "scopes" in keys or "assets" in keys:
            return "yeswehack"
        if isinstance(raw.get("attributes"), dict) and "targets" in keys:
            return "hackerone"
        if "targets" in keys and "program" in keys:
            return "bugcrowd"
        scope_val = raw.get("scope")
        if isinstance(scope_val, list) and scope_val and isinstance(scope_val[0], dict):
            sample_keys = set(scope_val[0].keys())
            if "asset_identifier" in sample_keys:
                return "hackerone"
            if "inScope" in sample_keys or "outOfScope" in sample_keys:
                return "bugcrowd"
            if "asset" in sample_keys and ("type" in sample_keys or "in_scope" in sample_keys or "out_of_scope" in sample_keys):
                return "yeswehack"
        if isinstance(scope_val, dict):
            scope_keys = set(scope_val.keys())
            if "asset" in scope_keys or "asset_identifier" in scope_keys:
                return "yeswehack"
            if "inScope" in scope_keys or "outOfScope" in scope_keys:
                return "bugcrowd"
            if "in_scope" in scope_keys or "out_of_scope" in scope_keys:
                return "yeswehack"
            try:
                nested_low = json.dumps(scope_val).lower()
            except Exception:
                nested_low = ""
            if (
                "in_scope" in nested_low or "out_of_scope" in nested_low or
                '"asset"' in nested_low
            ):
                return "yeswehack"
    text = ""
    if isinstance(raw, (dict, list)):
        try:
            text = json.dumps(raw)
        except Exception:
            text = ""
    elif raw is not None:
        text = str(raw)
    low = text.lower()
    if "asset_identifier" in low or "eligible_for_submission" in low:
        return "hackerone"
    if '"attributes"' in low and '"targets"' in low:
        return "hackerone"
    if "inscope" in low or "outofscope" in low:
        return "bugcrowd"
    if '"scopes"' in low or '"assets"' in low:
        return "yeswehack"
    if '"targets"' in low and '"program"' in low:
        return "bugcrowd"
    return "generic"


def _entry_parts(entry: Any) -> Tuple[str, str]:
    if isinstance(entry, dict):
        e = entry
        attrs = e.get("attributes")
        if isinstance(attrs, dict):
            merged = dict(attrs)
            for k, v in e.items():
                if k != "attributes" and k not in merged:
                    merged[k] = v
            e = merged
        value = ""
        for key in (
            "asset", "target", "asset_identifier", "url", "domain", "host", "endpoint",
            "scope", "name", "value", "identifier", "package", "bundle_id",
        ):
            v = e.get(key)
            if v is not None and not isinstance(v, (dict, list)) and str(v).strip():
                value = str(v).strip()
                break
        atype = ""
        for key in (
            "asset_type", "scope_type", "type", "category", "target_type", "kind",
        ):
            v = e.get(key)
            if v is not None and not isinstance(v, (dict, list)) and str(v).strip():
                atype = str(v).strip()
                break
        return value, atype
    return str(entry or "").strip(), ""


def classify_scope_entry(entry: Any, asset_type: str = "") -> Dict[str, Any]:
    """Normalizes one raw scope entry into a structured internal classification."""
    value, atype = _entry_parts(entry)
    if asset_type:
        atype = str(asset_type).strip() or atype
    if not value:
        return _unsupported(value, atype, "empty_value")
    type_key = _norm_type(atype)
    if type_key in _UNSUPPORTED_TYPES:
        return _unsupported(value, atype, f"unsupported_asset_type:{type_key}")

    # Mobile / package assets (including store URLs)
    if _is_package_type(atype) or _looks_store_url(value):
        pkg = _package_from_value(value)
        if pkg:
            return {"kind": "package", "value": pkg, "package": pkg, "asset_type": atype}
        return _unsupported(value, atype, "invalid_package")

    # Firmware hashes
    if _looks_like_hash(value):
        return {"kind": "firmware_hash", "value": _extract_hash(value), "asset_type": atype}
    if _is_firmware_type(atype):
        return _unsupported(value, atype, "firmware_asset_not_hash")

    # Full http(s) URLs
    if re.match(r"^https?://", value, re.I):
        return _classify_url(value, atype)

    candidate = value.strip()

    # CIDR / IP network
    if "/" in candidate:
        try:
            net = ipaddress.ip_network(candidate, strict=False)
            return {"kind": "cidr", "value": str(net), "asset_type": atype}
        except Exception:
            left_part = candidate.split("/", 1)[0].strip()
            if _is_ip(left_part) or type_key in (
                "cidr", "ip_address", "ip", "ipaddress", "ip_range", "network",
            ):
                return _unsupported(value, atype, "invalid_cidr")
            # Not a CIDR: continue with scheme-less host/path handling below.

    host_part, port, invalid = _split_host_port(candidate)
    if invalid:
        return _unsupported(value, atype, "invalid_port")
    if _is_ip(host_part):
        try:
            net = ipaddress.ip_network(host_part, strict=False)
        except Exception:
            return _unsupported(value, atype, "invalid_ip")
        out: Dict[str, Any] = {"kind": "cidr", "value": str(net), "asset_type": atype}
        if port is not None:
            out["port"] = int(port)
        return out

    # Scheme-less host:port/path
    if "/" in candidate:
        raw_host, raw_path = candidate.split("/", 1)
        path = "/" + raw_path
        hp, hport, hinvalid = _split_host_port(raw_host)
        if hinvalid:
            return _unsupported(value, atype, "invalid_port")
        if hp:
            return _classify_urlish(candidate, hp, hport, path, atype)
        return _unsupported(value, atype, "invalid_host")

    return _classify_host(candidate, host_part, port, atype)


def _flag_false(value: Any) -> bool:
    return _bool_flag(value) is False


def _flag_true(value: Any) -> bool:
    return _bool_flag(value) is True


def _entry_is_excluded(entry: Any) -> bool:
    if isinstance(entry, dict):
        item = entry
        attrs = item.get("attributes")
        if isinstance(attrs, dict):
            merged = dict(attrs)
            for k, v in item.items():
                if k != "attributes" and k not in merged:
                    merged[k] = v
            item = merged
        if _flag_false(item.get("eligible_for_submission")):
            return True
        if _flag_false(item.get("eligible")):
            return True
        if _flag_true(item.get("out_of_scope")) or _flag_true(item.get("outOfScope")):
            return True
        if _flag_false(item.get("in_scope")) or _flag_false(item.get("inScope")):
            return True
    elif isinstance(entry, str):
        s = entry.strip()
        if s.startswith("!") or s.startswith("- "):
            return True
    return False


def _flatten_entry(item: Any) -> Any:
    if isinstance(item, dict) and isinstance(item.get("attributes"), dict):
        merged = dict(item["attributes"])
        for k, v in item.items():
            if k not in ("attributes", "relationships") and k not in merged:
                merged[k] = v
        return merged
    return item


def _split_entries(entries: Any, in_list: List[Any], out_list: List[Any], default_out: bool = False) -> None:
    if entries is None:
        return
    if not isinstance(entries, (list, tuple, set)):
        entries = [entries]
    for raw in entries:
        item = _flatten_entry(raw)
        if item is None:
            continue
        if isinstance(item, str):
            s = item.strip()
            if not s:
                continue
            excluded = default_out
            if s.startswith("!"):
                excluded = True
                s = s[1:].strip()
            elif s.startswith("- ") or s.startswith("-\t"):
                excluded = True
                s = s[2:].strip()
            if not s:
                continue
            (out_list if excluded else in_list).append(s)
        elif isinstance(item, dict):
            excluded = default_out or _entry_is_excluded(item)
            (out_list if excluded else in_list).append(item)
        elif isinstance(item, (int, float)):
            (out_list if default_out else in_list).append(str(item))


_ASSET_ENTRY_KEYS = {
    "asset", "target", "asset_identifier", "url", "domain", "host", "endpoint",
    "scope", "name", "value", "identifier", "package", "bundle_id",
}
_IN_SCOPE_KEYS = {"in_scope", "inscope", "in-scope", "scope_in"}
_OUT_SCOPE_KEYS = {"out_of_scope", "outofscope", "out-of-scope", "scope_out"}
_METADATA_KEYS = {
    "scope_type", "type", "asset_type", "category", "kind", "target_type",
    "description", "instructions", "instruction", "program", "program_name",
    "program_url", "program_link", "eligible", "eligible_for_submission",
    "max_severity", "severity", "in_scope", "inscope", "in-scope", "scope_in",
    "out_of_scope", "outofscope", "out-of-scope", "scope_out",
}


def _has_asset_field(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    for key in _IN_SCOPE_KEYS | _OUT_SCOPE_KEYS | {"scope", "scopes", "assets", "targets"}:
        if isinstance(obj.get(key), (dict, list, tuple, set)):
            return False
    for key in _ASSET_ENTRY_KEYS:
        if key not in obj:
            continue
        value = obj.get(key)
        if value is not None and not isinstance(value, (dict, list, tuple, set)) and str(value).strip():
            return True
    return False


def _dispatch_nested_scope(
    val: Any,
    in_list: List[Any],
    out_list: List[Any],
    default_out: bool = False,
) -> None:
    """Recursively processes nested scope containers (lists/dicts/groups) and entries."""
    if val is None or isinstance(val, bool):
        return
    if isinstance(val, str):
        text = val.strip()
        if not text:
            return
        if "\n" in text:
            sub = {
                "platform": "generic", "program_name": "", "program_url": "",
                "in_scope": [], "out_of_scope": [], "unsupported": [],
            }
            _extract_text(text, "generic", "", sub)
            if default_out:
                _split_entries(sub["in_scope"], in_list, out_list, default_out=True)
                _split_entries(sub["out_of_scope"], in_list, out_list, default_out=True)
            else:
                _split_entries(sub["in_scope"], in_list, out_list)
                _split_entries(sub["out_of_scope"], in_list, out_list, default_out=True)
        else:
            _split_entries([text], in_list, out_list, default_out=default_out)
        return
    if isinstance(val, dict):
        if _has_asset_field(val):
            _split_entries([val], in_list, out_list, default_out=default_out)
            return
        # Honor entry/container flags before traversing children.
        child_default_out = True if _entry_is_excluded(val) else default_out
        for key, sub in val.items():
            k = str(key).strip().lower()
            if k in _IN_SCOPE_KEYS:
                _dispatch_nested_scope(sub, in_list, out_list, default_out=False)
            elif k in _OUT_SCOPE_KEYS:
                _dispatch_nested_scope(sub, in_list, out_list, default_out=True)
            elif k in _METADATA_KEYS:
                continue
            elif isinstance(sub, (dict, list, tuple, set)):
                _dispatch_nested_scope(
                    sub, in_list, out_list, default_out=child_default_out
                )
            # Scalar values under non-scope keys are metadata, never assets.
        return
    if isinstance(val, (list, tuple, set)):
        for item in val:
            if isinstance(item, (dict, list, tuple, set, str)):
                _dispatch_nested_scope(item, in_list, out_list, default_out=default_out)


def _program_info(obj: Any) -> Tuple[str, str]:
    name = ""
    url = ""
    if not isinstance(obj, dict):
        return name, url
    prog = obj.get("program")
    if isinstance(prog, dict):
        name = _first_str(prog.get("name"), prog.get("title"), prog.get("program_name"))
        url = _first_str(prog.get("url"), prog.get("program_url"), prog.get("link"))
    elif isinstance(prog, str) and prog.strip():
        name = prog.strip()
    attrs = obj.get("attributes")
    if isinstance(attrs, dict):
        name = name or _first_str(attrs.get("name"), attrs.get("title"), attrs.get("handle"))
        url = url or _first_str(attrs.get("url"), attrs.get("program_url"))
        handle = _first_str(attrs.get("handle"))
        if not url and handle:
            url = f"https://hackerone.com/{handle}"
    name = name or _first_str(obj.get("program_name"), obj.get("program_title"))
    url = url or _first_str(obj.get("program_url"), obj.get("program_link"))
    return name, url


def _yeswehack_program_info(obj: Any) -> Tuple[str, str]:
    name, url = _program_info(obj)
    if isinstance(obj, dict):
        if not name and not any(k in obj for k in ("asset", "asset_identifier")):
            name = _first_str(obj.get("title"), obj.get("name"))
        if not url:
            url = _first_str(obj.get("url"))
    return name, url


def _collect_targets(obj: Dict[str, Any], keys: Tuple[str, ...]) -> List[Any]:
    out: List[Any] = []
    for key in keys:
        val = obj.get(key)
        if isinstance(val, list):
            out.extend(val)
        elif isinstance(val, dict):
            if isinstance(val.get("data"), list):
                out.extend(val["data"])
            else:
                for sub_key in ("in_scope", "inScope", "out_of_scope", "outOfScope", "scope", "scopes", "assets", "targets"):
                    sub = val.get(sub_key)
                    if isinstance(sub, list):
                        out.extend(sub)
        elif isinstance(val, str) and key in ("scope", "targets"):
            # Inline newline-separated scope text inside JSON field.
            for ln in val.splitlines():
                if ln.strip():
                    out.append(ln.strip())
    return out


def _looks_header(cells: List[str]) -> bool:
    known = {
        "asset_identifier", "asset_type", "eligible_for_submission", "scope", "asset",
        "target", "domain", "url", "host", "identifier", "type", "category", "eligible",
        "title", "program_name", "program", "name", "value", "status", "eligibility",
    }
    return bool(set(cells) & known)


def _extract_text(raw_text: str, platform: str, filename: str, result: Dict[str, Any]) -> None:
    in_list = result["in_scope"]
    out_list = result["out_of_scope"]
    lines = [ln.rstrip("\r") for ln in raw_text.splitlines()]
    first_line = ""
    for ln in lines:
        s = ln.strip().lstrip("\ufeff")
        if not s or s.startswith("#"):
            continue
        first_line = s
        break
    if not first_line:
        return

    if "," in first_line:
        try:
            header_cells = [c.strip().strip('"').lower() for c in next(csv.reader([first_line]))]
        except Exception:
            header_cells = []
        if len(header_cells) >= 2 and _looks_header(header_cells):
            cleaned = []
            for ln in lines:
                clean_ln = ln.lstrip("\ufeff")
                stripped_ln = clean_ln.strip()
                if not stripped_ln or stripped_ln.startswith("#"):
                    continue
                cleaned.append(clean_ln)
            try:
                reader = csv.DictReader(cleaned)
                fieldnames = [
                    (f or "").strip().lstrip("\ufeff").lower()
                    for f in (reader.fieldnames or [])
                ]
                reader.fieldnames = fieldnames
                rows = []
                for row in reader:
                    rows.append({
                        (k or "").strip().lstrip("\ufeff").lower(): (v or "").strip()
                        for k, v in row.items() if k is not None
                    })
            except Exception:
                rows = []
                fieldnames = []
            h1_csv = "asset_identifier" in fieldnames or "eligible_for_submission" in fieldnames
            title_fallback = ""
            for row in rows:
                for col in ("program_name", "program", "program_title"):
                    if not result["program_name"] and row.get(col):
                        result["program_name"] = row[col]
                title = row.get("title") or ""
                if not title_fallback and title:
                    title_fallback = title
                if h1_csv:
                    asset = (
                        row.get("asset_identifier") or row.get("identifier") or
                        row.get("asset") or row.get("target") or row.get("title") or ""
                    )
                    if not asset:
                        continue
                    eligible_raw = row.get("eligible_for_submission")
                    if eligible_raw in (None, ""):
                        eligible_raw = row.get("eligible")
                    if eligible_raw in (None, ""):
                        eligible_raw = "true"
                    entry = {
                        "asset_identifier": asset,
                        "asset_type": row.get("asset_type") or row.get("type") or "",
                        "eligible_for_submission": eligible_raw,
                        "title": title,
                        "identifier": row.get("identifier") or "",
                    }
                    _split_entries([entry], in_list, out_list)
                else:
                    asset = (
                        row.get("asset") or row.get("asset_identifier") or row.get("target") or
                        row.get("domain") or row.get("url") or row.get("host") or
                        row.get("identifier") or row.get("name") or row.get("value") or ""
                    )
                    if not asset:
                        continue
                    atype = row.get("type") or row.get("asset_type") or row.get("category") or ""
                    scope_raw = row.get("scope") or row.get("status") or row.get("eligibility") or ""
                    eligible_raw = row.get("eligible") or row.get("eligible_for_submission") or ""
                    excluded = False
                    scope_l = str(scope_raw).strip().lower()
                    if scope_l and any(tok in scope_l for tok in (
                        "out", "exclude", "deny", "ineligible", "not_eligible", "false", "no",
                    )):
                        excluded = True
                    if eligible_raw != "" and _bool_flag(eligible_raw) is False:
                        excluded = True
                    entry = {"asset": asset, "asset_type": atype}
                    (out_list if excluded else in_list).append(entry)
            if not result["program_name"]:
                result["program_name"] = _program_name_from_filename(filename) or title_fallback
            return

    mode_in = True
    for ln in lines:
        s = ln.strip().lstrip("\ufeff")
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^\[\s*(in[_-]?scope|out[_-]?of[_-]?scope)\s*\]$", s, re.I)
        if m:
            mode_in = not m.group(1).lower().startswith("out")
            continue
        excluded = not mode_in
        if s.startswith("!"):
            excluded = True
            s = s[1:].strip()
        elif s.startswith("- ") or s.startswith("-\t"):
            excluded = True
            s = s[2:].strip()
        if not s:
            continue
        if excluded:
            out_list.append(s)
        else:
            in_list.append(s)


def _program_data_size(data: Any) -> int:
    if isinstance(data, (bytes, bytearray)):
        return len(data)
    if isinstance(data, str):
        return len(data.encode("utf-8", errors="ignore"))
    try:
        return len(json.dumps(data, default=str).encode("utf-8"))
    except Exception:
        return 0


def extract_scope_entries(data: Any, platform: str = "auto", filename: str = "") -> Dict[str, Any]:
    raw_text: Optional[str] = None
    obj: Any = None
    size = _program_data_size(data)
    if size > MAX_PROGRAM_IMPORT_BYTES:
        raise ValueError(
            f"Program scope data exceeds maximum size of {MAX_PROGRAM_IMPORT_BYTES} bytes"
        )
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8", errors="replace")
    if isinstance(data, str):
        raw_text = data
        stripped = data.strip().lstrip("\ufeff")
        if not stripped:
            raise ValueError("Program scope data is empty")
        if stripped[0] in "[{":
            try:
                parsed_json = json.loads(stripped)
            except Exception:
                parsed_json = None
            if isinstance(parsed_json, (dict, list)):
                obj = parsed_json
            # Otherwise fall back to the text/CSV parser (e.g. "[IN SCOPE]" or "[weird]").
    elif isinstance(data, (dict, list)):
        obj = data
        try:
            raw_text = json.dumps(data)
        except Exception:
            raw_text = ""
    else:
        raise ValueError("Program scope data must be a string, object, or list")

    plat = normalize_platform(platform, filename, obj if obj is not None else (raw_text or ""))
    result: Dict[str, Any] = {
        "platform": plat,
        "program_name": "",
        "program_url": "",
        "in_scope": [],
        "out_of_scope": [],
        "unsupported": [],
    }
    in_list = result["in_scope"]
    out_list = result["out_of_scope"]

    if obj is None:
        _extract_text(raw_text or "", plat, filename, result)
    elif isinstance(obj, list):
        _split_entries(obj, in_list, out_list)
    elif isinstance(obj, dict):
        if plat == "hackerone":
            name, url = _program_info(obj)
            targets = _collect_targets(obj, ("targets", "data", "structured_scopes", "structured_scope"))
            if not targets and any(k in obj for k in ("asset_identifier", "asset_type", "eligible_for_submission")):
                targets = [obj]
            _split_entries(targets, in_list, out_list)
            for key in ("in_scope", "inScope"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list)
            for key in ("out_of_scope", "outOfScope"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list, default_out=True)
            result["program_name"], result["program_url"] = name, url
        elif plat == "bugcrowd":
            name, url = _program_info(obj)
            result["program_name"], result["program_url"] = name, url
            for key in ("in_scope", "inScope"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list)
            for key in ("out_of_scope", "outOfScope"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list, default_out=True)
            if "targets" in obj:
                _dispatch_nested_scope(obj.get("targets"), in_list, out_list)
            if "scope" in obj:
                _dispatch_nested_scope(obj.get("scope"), in_list, out_list)
        elif plat == "yeswehack":
            name, url = _yeswehack_program_info(obj)
            result["program_name"], result["program_url"] = name, url
            for key in ("in_scope", "inScope"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list)
            for key in ("out_of_scope", "outOfScope"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list, default_out=True)
            for key in ("scope", "scopes", "assets"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list)
        else:
            name, url = _program_info(obj)
            result["program_name"], result["program_url"] = name, url
            for key in ("in_scope", "inScope"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list)
            for key in ("out_of_scope", "outOfScope"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list, default_out=True)
            for key in ("targets", "assets", "scopes"):
                if key in obj:
                    _dispatch_nested_scope(obj.get(key), in_list, out_list)
            if "scope" in obj:
                _dispatch_nested_scope(obj.get("scope"), in_list, out_list)

    if not result["program_name"]:
        result["program_name"] = _program_name_from_filename(filename)
    return result


# ==============================================================================
# Normalization + import
# ==============================================================================

def _add_unique(lst: List[Any], value: Any) -> None:
    if value in (None, ""):
        return
    if value not in lst:
        lst.append(value)


def _normalize_entries(entries: List[Any], is_out: bool = False) -> Tuple[Dict[str, List[Any]], List[Dict[str, Any]]]:
    normalized: Dict[str, List[Any]] = {
        "domains": [], "wildcards": [], "cidrs": [], "ips": [], "ports": [],
        "packages": [], "firmware_hashes": [], "urls": [],
    }
    unsupported: List[Dict[str, Any]] = []
    for raw in entries:
        classified = classify_scope_entry(raw)
        kind = classified.get("kind")
        if kind == "domain":
            base = classified.get("domain") or classified.get("value")
            port = classified.get("port")
            if base == "*":
                _add_unique(normalized["wildcards"], "*")
            elif classified.get("wildcard"):
                _add_unique(normalized["wildcards"], "*." + str(base))
            else:
                _add_unique(normalized["domains"], base)
            if port is not None:
                _add_unique(normalized["ports"], int(port))
        elif kind == "url":
            base = classified.get("domain") or classified.get("host")
            path = classified.get("path") or "/"
            non_root = bool(classified.get("non_root_path"))
            port = classified.get("port")
            if is_out and non_root:
                # Path-level out-of-scope exclusion: do not deny the entire host.
                _add_unique(normalized["urls"], classified.get("value"))
                continue
            if classified.get("is_ip"):
                try:
                    net = ipaddress.ip_network(classified.get("cidr") or base, strict=False)
                    if net.prefixlen == net.max_prefixlen:
                        _add_unique(normalized["ips"], str(net.network_address))
                    else:
                        _add_unique(normalized["cidrs"], str(net))
                except Exception:
                    pass
            elif base == "*":
                _add_unique(normalized["wildcards"], "*")
            elif classified.get("wildcard"):
                _add_unique(normalized["wildcards"], "*." + str(base))
            else:
                _add_unique(normalized["domains"], base)
            if port is not None:
                _add_unique(normalized["ports"], int(port))
            _add_unique(normalized["urls"], classified.get("value"))
        elif kind == "cidr":
            value = str(classified.get("value") or "")
            try:
                net = ipaddress.ip_network(value, strict=False)
                if net.prefixlen == net.max_prefixlen:
                    _add_unique(normalized["ips"], str(net.network_address))
                else:
                    _add_unique(normalized["cidrs"], str(net))
            except Exception:
                unsupported.append({
                    "value": value,
                    "asset_type": classified.get("asset_type", ""),
                    "reason": "invalid_cidr",
                    "source": "out_of_scope" if is_out else "in_scope",
                })
                continue
            if classified.get("port") is not None:
                _add_unique(normalized["ports"], int(classified["port"]))
        elif kind == "package":
            _add_unique(normalized["packages"], classified.get("value"))
        elif kind == "firmware_hash":
            _add_unique(normalized["firmware_hashes"], classified.get("value"))
        else:
            unsupported.append({
                "value": classified.get("value", ""),
                "asset_type": classified.get("asset_type", ""),
                "reason": classified.get("reason", "unsupported"),
                "source": "out_of_scope" if is_out else "in_scope",
            })
    return normalized, unsupported


def parse_program_scope(data: Any, platform: str = "auto", filename: str = "") -> Dict[str, Any]:
    extracted = extract_scope_entries(data, platform=platform, filename=filename)
    normalized, unsupported_in = _normalize_entries(extracted["in_scope"], is_out=False)
    out_normalized, unsupported_out = _normalize_entries(extracted["out_of_scope"], is_out=True)
    return {
        "platform": extracted["platform"],
        "program_name": extracted.get("program_name", ""),
        "program_url": extracted.get("program_url", ""),
        "in_scope": extracted["in_scope"],
        "out_of_scope": extracted["out_of_scope"],
        "normalized": normalized,
        "out_normalized": out_normalized,
        "unsupported": unsupported_in + unsupported_out,
    }


def _domain_bases(normalized: Dict[str, List[Any]]) -> List[str]:
    out: List[str] = []
    for value in normalized.get("domains", []):
        _add_unique(out, str(value))
    for value in normalized.get("wildcards", []):
        w = str(value or "").strip()
        if w == "*":
            _add_unique(out, "*")
        elif w.startswith("*."):
            _add_unique(out, w[2:].lstrip("."))
        elif w.startswith("."):
            _add_unique(out, w.lstrip("."))
        elif w:
            _add_unique(out, w)
    return out


def _cidrs_with_ips(normalized: Dict[str, List[Any]]) -> List[str]:
    out: List[str] = []
    for value in normalized.get("cidrs", []):
        try:
            _add_unique(out, str(ipaddress.ip_network(str(value), strict=False)))
        except Exception:
            continue
    for value in normalized.get("ips", []):
        try:
            _add_unique(out, str(ipaddress.ip_network(str(value), strict=False)))
        except Exception:
            continue
    return out


def _ports_list(normalized: Dict[str, List[Any]]) -> List[int]:
    out: List[int] = []
    for value in normalized.get("ports", []):
        try:
            p = int(value)
        except Exception:
            continue
        if 1 <= p <= 65535 and p not in out:
            out.append(p)
    return sorted(out)


def _out_url_block_patterns(parsed: Dict[str, Any]) -> List[str]:
    patterns: List[str] = []
    for raw in parsed.get("out_of_scope", []):
        classified = classify_scope_entry(raw)
        if classified.get("kind") != "url" or not classified.get("non_root_path"):
            continue
        path = str(classified.get("path") or "")
        path = path.rstrip("/")
        if not path:
            continue
        netloc = str(classified.get("netloc") or "")
        host_base = str(classified.get("domain") or classified.get("host") or "")
        host_candidates: List[str] = []
        if netloc and "*" not in netloc:
            host_candidates.append(netloc)
        if host_base and "*" not in host_base and host_base not in host_candidates:
            host_candidates.append(host_base)
        for host_candidate in host_candidates:
            candidate = host_candidate + path
            pat = r"(?i)" + re.escape(candidate) + r"(?=$|[/?#])"
            if pat not in patterns:
                patterns.append(pat)
    return patterns


def _union_str(existing: Iterable[Any], new: Iterable[Any]) -> List[str]:
    out: List[str] = []
    for value in list(existing or []) + list(new or []):
        s = str(value or "").strip()
        if s and s not in out:
            out.append(s)
    return out


def _union_ports(existing: Iterable[Any], new: Iterable[Any]) -> List[int]:
    out: List[int] = []
    for value in list(existing or []) + list(new or []):
        try:
            p = int(value)
        except Exception:
            continue
        if 1 <= p <= 65535 and p not in out:
            out.append(p)
    return sorted(out)


def _has_private_network(cidrs: Iterable[str]) -> bool:
    for value in cidrs:
        try:
            net = ipaddress.ip_network(str(value), strict=False)
        except Exception:
            continue
        if getattr(net, "is_private", False) or getattr(net, "is_loopback", False):
            return True
    return False


def import_program_scope(
    project: str,
    data: Any,
    *,
    platform: str = "auto",
    program_name: str = "",
    program_url: str = "",
    filename: str = "",
    merge: bool = False,
    strict_mode: bool = True,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    parsed = parse_program_scope(data, platform=platform, filename=filename)
    inner = parsed["normalized"]
    outer = parsed["out_normalized"]
    pname = (str(program_name or "").strip() or parsed.get("program_name") or proj)[:255]
    purl = str(program_url or "").strip() or parsed.get("program_url") or ""

    new_allowed_domains = _domain_bases(inner)
    new_allowed_cidrs = _cidrs_with_ips(inner)
    new_allowed_ports = _ports_list(inner)
    new_allowed_packages = [str(v) for v in inner.get("packages", [])]
    new_allowed_firmware = [str(v) for v in inner.get("firmware_hashes", [])]
    new_denied_domains = _domain_bases(outer)
    new_denied_cidrs = _cidrs_with_ips(outer)

    if not (
        new_allowed_domains or new_allowed_cidrs or new_allowed_ports or
        new_allowed_packages or new_allowed_firmware or new_denied_domains or
        new_denied_cidrs or inner.get("urls") or outer.get("urls") or
        parsed.get("in_scope") or parsed.get("out_of_scope")
    ):
        raise ValueError("No scope entries found in program data")
    if not (
        new_allowed_domains or new_allowed_cidrs or new_allowed_ports or
        new_allowed_packages or new_allowed_firmware or new_denied_domains or
        new_denied_cidrs or inner.get("urls") or outer.get("urls")
    ):
        raise ValueError("No recognizable scope entries found in program data")

    path_patterns = _out_url_block_patterns(parsed)

    from backend import scope_policy
    existing_scope: Dict[str, Any] = {}
    if merge:
        existing_scope = scope_policy.load_scope(proj)
        allowed_domains = _union_str(existing_scope.get("allowed_domains"), new_allowed_domains)
        allowed_cidrs = _union_str(existing_scope.get("allowed_cidrs"), new_allowed_cidrs)
        allowed_ports = _union_ports(existing_scope.get("allowed_ports"), new_allowed_ports)
        allowed_packages = _union_str(existing_scope.get("allowed_packages"), new_allowed_packages)
        allowed_firmware = _union_str(existing_scope.get("allowed_firmware_hashes"), new_allowed_firmware)
        denied_domains = _union_str(existing_scope.get("denied_domains"), new_denied_domains)
        denied_cidrs = _union_str(existing_scope.get("denied_cidrs"), new_denied_cidrs)
    else:
        allowed_domains = new_allowed_domains
        allowed_cidrs = new_allowed_cidrs
        allowed_ports = new_allowed_ports
        allowed_packages = new_allowed_packages
        allowed_firmware = new_allowed_firmware
        denied_domains = new_denied_domains
        denied_cidrs = new_denied_cidrs

    private_net = _has_private_network(
        list(new_allowed_cidrs) + list(new_denied_cidrs) + list(allowed_cidrs) + list(denied_cidrs)
    )

    counts = {
        "in_scope": len(parsed["in_scope"]),
        "out_of_scope": len(parsed["out_of_scope"]),
        "domains": len(inner["domains"]),
        "wildcards": len(inner["wildcards"]),
        "cidrs": len(inner["cidrs"]),
        "ips": len(inner["ips"]),
        "ports": len(inner["ports"]),
        "packages": len(inner["packages"]),
        "firmware_hashes": len(inner["firmware_hashes"]),
        "urls": len(inner["urls"]),
        "out_of_scope_domains": len(outer["domains"]) + len(outer["wildcards"]),
        "out_of_scope_cidrs": len(outer["cidrs"]) + len(outer["ips"]),
        "out_of_scope_urls": len(outer["urls"]),
        "unsupported": len(parsed["unsupported"]),
        "blocked_patterns_added": 0,
    }

    added_patterns: List[str] = []
    removed_patterns: List[str] = []
    program_patterns: List[str] = []
    program_dict: Dict[str, Any] = {}
    db = SessionLocal()
    try:
        prow = db.query(Project).filter(Project.name == proj).first()
        if prow is None:
            prow = Project(
                name=proj,
                description="Imported bug bounty program scope",
                strict_mode=bool(strict_mode),
                lab_permissive=not bool(strict_mode),
            )
            db.add(prow)
        row = db.query(BountyProgram).filter(BountyProgram.project == proj).first()
        prev_meta: Dict[str, Any] = {}
        if row is not None:
            try:
                loaded_meta = json.loads(row.metadata_json or "{}")
                if isinstance(loaded_meta, dict):
                    prev_meta = loaded_meta
            except Exception:
                prev_meta = {}
        prev_prog = prev_meta.get("program_blocked_patterns")
        if not isinstance(prev_prog, list):
            prev_prog = prev_meta.get("blocked_patterns_added")
        prev_prog_patterns = [str(p) for p in (prev_prog or []) if isinstance(p, str) and p]

        try:
            existing_blocked = json.loads(prow.blocked_patterns) if prow.blocked_patterns else []
        except Exception:
            existing_blocked = []
        if not isinstance(existing_blocked, list):
            existing_blocked = []
        existing_blocked = [str(p) for p in existing_blocked if isinstance(p, str) and p]
        user_patterns = [p for p in existing_blocked if p not in prev_prog_patterns]
        if merge:
            for pat in prev_prog_patterns + path_patterns:
                if pat not in program_patterns:
                    program_patterns.append(pat)
        else:
            for pat in path_patterns:
                if pat not in program_patterns:
                    program_patterns.append(pat)
            removed_patterns = [p for p in prev_prog_patterns if p not in program_patterns]
        combined_blocked = list(user_patterns)
        for pat in program_patterns:
            if pat not in combined_blocked:
                combined_blocked.append(pat)
            if pat not in existing_blocked and pat not in added_patterns:
                added_patterns.append(pat)
        counts["blocked_patterns_added"] = len(added_patterns)

        prow.scope_enabled = True
        prow.strict_mode = bool(strict_mode)
        prow.lab_permissive = not bool(strict_mode)
        prow.allowed_hosts = json.dumps(["*"])
        if private_net:
            prow.allow_internal_networks = True
        prow.blocked_patterns = json.dumps(combined_blocked)

        notes: List[str] = []
        if inner.get("urls"):
            notes.append("In-scope URL paths are enforced at domain level only (EngagementScope has no path allowlist).")
        if outer.get("packages"):
            notes.append(
                "Out-of-scope packages recorded only (package denylist is not enforced): " +
                ", ".join(str(p) for p in outer.get("packages", []))
            )
        if parsed["unsupported"]:
            notes.append(f"{len(parsed['unsupported'])} unsupported entries recorded in metadata.unsupported.")
        metadata = {
            "normalized": inner,
            "out_normalized": outer,
            "unsupported": parsed["unsupported"],
            "counts": counts,
            "notes": notes,
            "source_filename": filename or "",
            "strict_mode": bool(strict_mode),
            "merge": bool(merge),
            "blocked_patterns_added": added_patterns,
            "blocked_patterns_removed": removed_patterns,
            "program_blocked_patterns": program_patterns,
            "in_scope_url_paths_not_enforced": list(inner.get("urls", [])),
            "imported_at": datetime.now().isoformat(timespec="seconds"),
        }
        if row is None:
            row = BountyProgram(project=proj)
            db.add(row)
        row.platform = parsed["platform"]
        row.program_name = pname
        row.program_url = purl
        row.in_scope_json = json.dumps(parsed["in_scope"], default=str)
        row.out_of_scope_json = json.dumps(parsed["out_of_scope"], default=str)
        row.metadata_json = json.dumps(metadata, default=str)
        db.commit()
        db.refresh(row)
        program_dict = row.to_dict()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

    scope_kwargs: Dict[str, Any] = {
        "allowed_domains": allowed_domains,
        "allowed_cidrs": allowed_cidrs,
        "allowed_ports": allowed_ports,
        "allowed_packages": allowed_packages,
        "allowed_firmware_hashes": allowed_firmware,
        "denied_domains": denied_domains,
        "denied_cidrs": denied_cidrs,
        "strict_mode": bool(strict_mode),
        "default_policy": "deny" if strict_mode else "allow",
    }
    if not merge:
        # Replacing a program must not retain stale domain/serial/OT/SID allowlists
        # from a previously imported program; reset them to safe defaults.
        scope_kwargs.update({
            "allowed_sid_prefixes": [],
            "allowed_package_cert_hashes": [],
            "allowed_ot_endpoints": [],
            "ot_register_ranges": [],
            "device_serials": [],
            "ot_write_policy": "read_only",
        })
    scope = scope_policy.upsert_scope(proj, **scope_kwargs)

    try:
        from backend.intercept_manager import invalidate_scope_cache
        invalidate_scope_cache(proj)
    except Exception:
        pass

    try:
        from backend.audit_log import append_entry
        append_entry(
            proj, "OPERATOR", "api", "PROGRAM_SCOPE_IMPORTED", "bounty_program", proj,
            {
                "program_name": pname,
                "platform": parsed["platform"],
                "counts": counts,
            },
        )
    except Exception:
        pass

    applied = {
        "allowed_domains": scope.get("allowed_domains", []),
        "allowed_cidrs": scope.get("allowed_cidrs", []),
        "allowed_ports": scope.get("allowed_ports", []),
        "allowed_packages": scope.get("allowed_packages", []),
        "allowed_firmware_hashes": scope.get("allowed_firmware_hashes", []),
        "denied_domains": scope.get("denied_domains", []),
        "denied_cidrs": scope.get("denied_cidrs", []),
        "blocked_patterns_added": added_patterns,
    }
    return {
        "status": "success",
        "project": proj,
        "platform": parsed["platform"],
        "program_name": pname,
        "program_url": purl,
        "applied": applied,
        "counts": counts,
        "unsupported": parsed["unsupported"],
        "program": program_dict,
    }


def get_program(project: str) -> Optional[Dict[str, Any]]:
    proj = _norm_project(project)
    db = SessionLocal()
    try:
        row = db.query(BountyProgram).filter(BountyProgram.project == proj).first()
        return row.to_dict() if row is not None else None
    finally:
        db.close()


def list_program_summary(project: str) -> Dict[str, Any]:
    proj = _norm_project(project)
    program = get_program(proj)
    if not program:
        return {"project": proj, "has_program": False, "program": None}
    return {
        "project": proj,
        "has_program": True,
        "platform": program.get("platform", "generic"),
        "program_name": program.get("program_name", ""),
        "program_url": program.get("program_url", ""),
        "counts": program.get("counts", {}),
    }


# ==============================================================================
# Duplicate detection
# ==============================================================================

def _tokens(text: str) -> List[str]:
    words = re.findall(r"[a-z0-9_]{3,}", str(text or "").lower())
    out: List[str] = []
    seen = set()
    for w in words:
        if w in _STOPWORDS or w.isdigit():
            continue
        if w not in seen:
            seen.add(w)
            out.append(w)
    return out


def _get_attr(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _endpoint_from_ref(ref: str, fallback_path: str = "") -> Tuple[str, str]:
    raw = str(ref or "").strip()
    first = raw.splitlines()[0].strip() if raw else ""
    if not first and fallback_path:
        first = fallback_path
    url_match = re.search(r"https?://[^\s'\"<>]+", first, re.I)
    if url_match:
        first = url_match.group(0)
    host = ""
    path = ""
    if first:
        if "://" in first:
            try:
                parsed = urllib.parse.urlparse(first)
                host = (parsed.hostname or "").lower().rstrip(".")
                path = parsed.path or "/"
            except Exception:
                path = first
        else:
            token = first.split()[0]
            if "/" in token:
                maybe_host, rest = token.split("/", 1)
                if "." in maybe_host or maybe_host.lower() == "localhost" or maybe_host.count(":") == 1:
                    host = maybe_host.split(":")[0].lower().rstrip(".")
                    path = "/" + rest
                else:
                    path = token
            elif "." in token and " " not in token:
                host = token.lower().rstrip(".")
                path = "/"
    return normalize_route(path or "/"), host


def finding_signature(finding: Any, db=None) -> Dict[str, Any]:
    close_db = db is None
    session = db
    if session is None:
        session = SessionLocal()
    try:
        category = str(_get_attr(finding, "category", "") or "").strip().upper()
        title = str(_get_attr(finding, "title", "") or "").strip()
        log_id = _get_attr(finding, "log_id", None)
        evidence_id = str(_get_attr(finding, "evidence_id", "") or "").strip()
        evidence_text = str(_get_attr(finding, "evidence", "") or "")
        description = str(_get_attr(finding, "description", "") or "")

        log = None
        if log_id:
            try:
                log = session.query(HttpLog).filter(HttpLog.id == int(log_id)).first()
            except Exception:
                log = None
        host = ""
        path = ""
        if log is not None:
            host = str(getattr(log, "host", "") or "").strip().lower().rstrip(".")
            raw_path = str(getattr(log, "path", "") or "")
            if not raw_path and getattr(log, "url", ""):
                try:
                    raw_path = urllib.parse.urlparse(log.url).path or "/"
                except Exception:
                    raw_path = "/"
            if not host and getattr(log, "url", ""):
                try:
                    host = (urllib.parse.urlparse(log.url).hostname or "").lower().rstrip(".")
                except Exception:
                    host = ""
            path = normalize_route(raw_path or "/")
        else:
            target_ref = ""
            if evidence_id:
                try:
                    ev = session.query(EvidenceRecord).filter(
                        EvidenceRecord.evidence_id == evidence_id
                    ).first()
                    if ev is not None:
                        target_ref = str(getattr(ev, "target_ref", "") or "")
                except Exception:
                    target_ref = ""
            if not target_ref:
                target_ref = evidence_text
            path, host = _endpoint_from_ref(target_ref, fallback_path="")

        title_tokens = _tokens(title)
        evidence_tokens = _tokens((evidence_text + " " + description)[:4000])
        return {
            "finding_id": _get_attr(finding, "id", None),
            "category": category,
            "title": title.lower(),
            "title_raw": title,
            "title_tokens": title_tokens,
            "evidence_tokens": evidence_tokens,
            "endpoint_path": path,
            "endpoint_host": host,
            "evidence_id": evidence_id,
            "severity": str(_get_attr(finding, "severity", "") or "").upper(),
        }
    finally:
        if close_db:
            session.close()


def _jaccard(a: Iterable[str], b: Iterable[str]) -> float:
    sa = set(a or [])
    sb = set(b or [])
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / float(len(sa | sb))


def similarity(sig_a: Dict[str, Any], sig_b: Dict[str, Any]) -> Tuple[float, List[str]]:
    ev_a = str(sig_a.get("evidence_id") or "").strip()
    ev_b = str(sig_b.get("evidence_id") or "").strip()
    if ev_a and ev_b and ev_a == ev_b:
        return 1.0, ["same_evidence_id"]

    score = 0.0
    reasons: List[str] = []

    cat_a = str(sig_a.get("category") or "").strip().upper()
    cat_b = str(sig_b.get("category") or "").strip().upper()
    if cat_a and cat_b and cat_a == cat_b:
        score += 0.35
        reasons.append("same_category")

    path_a = str(sig_a.get("endpoint_path") or "").strip()
    path_b = str(sig_b.get("endpoint_path") or "").strip()
    host_a = str(sig_a.get("endpoint_host") or "").strip().lower().rstrip(".")
    host_b = str(sig_b.get("endpoint_host") or "").strip().lower().rstrip(".")
    if path_a and path_b and path_a == path_b and host_a and host_b and host_a == host_b:
        score += 0.30
        reasons.append("same_endpoint")

    title_a = str(sig_a.get("title") or "").strip()
    title_b = str(sig_b.get("title") or "").strip()
    title_sim = 0.0
    if title_a and title_b:
        jac = _jaccard(sig_a.get("title_tokens") or [], sig_b.get("title_tokens") or [])
        seq = difflib.SequenceMatcher(None, title_a, title_b).ratio()
        title_sim = max(jac, seq)
    if title_sim > 0:
        score += title_sim * 0.25
        if title_sim >= 0.5:
            reasons.append("similar_title")
        else:
            reasons.append("title_overlap")

    ev_tokens_a = sig_a.get("evidence_tokens") or []
    ev_tokens_b = sig_b.get("evidence_tokens") or []
    ev_sim = _jaccard(ev_tokens_a, ev_tokens_b)
    if ev_sim > 0:
        score += ev_sim * 0.10
        reasons.append("shared_evidence_tokens")

    score = max(0.0, min(1.0, score))
    return round(score, 4), reasons


def _load_project_findings(project: str, db=None) -> List[Any]:
    from backend.graph_builder import project_findings
    close_db = db is None
    session = db
    if session is None:
        session = SessionLocal()
    try:
        return list(project_findings(session, project))
    finally:
        if close_db:
            session.close()


def _finding_belongs_to_project(db, finding: Any, project: str) -> bool:
    proj = _norm_project(project)
    if str(getattr(finding, "project", "") or "").strip().lower() == proj:
        return True
    log_id = getattr(finding, "log_id", None)
    if log_id:
        try:
            log = db.query(HttpLog).filter(HttpLog.id == int(log_id)).first()
            if log is not None and str(log.project or "").strip().lower() == proj:
                return True
        except Exception:
            pass
    ev_id = str(getattr(finding, "evidence_id", "") or "").strip()
    if ev_id:
        try:
            ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == ev_id).first()
            if ev is not None and str(ev.project or "").strip().lower() == proj:
                return True
        except Exception:
            pass
    return False


def find_duplicate_findings(
    project: str,
    finding_id: int,
    threshold: float = 0.62,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    proj = _norm_project(project)
    try:
        fid = int(finding_id)
    except Exception:
        return []
    db = SessionLocal()
    try:
        findings = _load_project_findings(proj, db=db)
        target = next((f for f in findings if int(getattr(f, "id", 0) or 0) == fid), None)
        if target is None:
            try:
                candidate_target = db.query(Finding).filter(Finding.id == fid).first()
            except Exception:
                candidate_target = None
            if candidate_target is not None and _finding_belongs_to_project(db, candidate_target, proj):
                target = candidate_target
            else:
                return []
        target_sig = finding_signature(target, db=db)
        candidates: List[Dict[str, Any]] = []
        for other in findings:
            oid = int(getattr(other, "id", 0) or 0)
            if oid == fid:
                continue
            other_sig = finding_signature(other, db=db)
            score, reasons = similarity(target_sig, other_sig)
            same_ev = bool(
                target_sig.get("evidence_id") and
                target_sig.get("evidence_id") == other_sig.get("evidence_id")
            )
            if score >= float(threshold) or same_ev:
                candidates.append({
                    "finding_id": oid,
                    "title": getattr(other, "title", "") or "",
                    "severity": (getattr(other, "severity", "") or "").upper(),
                    "category": getattr(other, "category", "") or "",
                    "score": score,
                    "reasons": reasons,
                    "duplicate": True,
                })
        candidates.sort(key=lambda c: (-c["score"], c["finding_id"]))
        try:
            limit_i = int(limit)
        except Exception:
            limit_i = 20
        if limit_i <= 0:
            return []
        return candidates[:limit_i]
    finally:
        db.close()


def _analyze_finding_objects(findings: List[Any], db, threshold: float = 0.62) -> Dict[str, Any]:
    ordered = sorted(findings, key=lambda f: int(getattr(f, "id", 0) or 0))
    sigs = {int(getattr(f, "id", 0) or 0): finding_signature(f, db=db) for f in ordered}
    groups: List[Dict[str, Any]] = []
    for finding in ordered:
        fid = int(getattr(finding, "id", 0) or 0)
        sig = sigs[fid]
        placed = False
        for group in groups:
            canon_sig = group["_sig"]
            score, reasons = similarity(sig, canon_sig)
            same_ev = bool(sig.get("evidence_id") and sig.get("evidence_id") == canon_sig.get("evidence_id"))
            if score >= float(threshold) or same_ev:
                group["duplicate_ids"].append(fid)
                group["duplicate_titles"].append(getattr(finding, "title", "") or "")
                group["scores"].append(score)
                group["reasons"].append(reasons)
                placed = True
                break
        if not placed:
            groups.append({
                "_sig": sig,
                "canonical_id": fid,
                "canonical_title": getattr(finding, "title", "") or "",
                "canonical_severity": (getattr(finding, "severity", "") or "").upper(),
                "duplicate_ids": [],
                "duplicate_titles": [],
                "scores": [],
                "reasons": [],
            })
    public_groups = []
    for group in groups:
        public_groups.append({k: v for k, v in group.items() if not k.startswith("_")})
    duplicates_found = sum(len(g["duplicate_ids"]) for g in public_groups)
    return {
        "total_findings": len(ordered),
        "group_count": len(public_groups),
        "groups": public_groups,
        "duplicates_found": duplicates_found,
    }


def analyze_project_duplicates(project: str, threshold: float = 0.62) -> Dict[str, Any]:
    proj = _norm_project(project)
    db = SessionLocal()
    try:
        findings = _load_project_findings(proj, db=db)
        analysis = _analyze_finding_objects(findings, db, threshold=threshold)
    finally:
        db.close()
    return {
        "status": "success",
        "project": proj,
        "total_findings": analysis["total_findings"],
        "group_count": analysis["group_count"],
        "groups": analysis["groups"],
        "duplicates_found": analysis["duplicates_found"],
    }


# ==============================================================================
# Program reports
# ==============================================================================

_PLATFORM_LABELS = {
    "hackerone": "HackerOne",
    "bugcrowd": "Bugcrowd",
    "yeswehack": "YesWeHack",
    "generic": "Generic",
}


def _finding_asset(finding: Any, db) -> str:
    log_id = getattr(finding, "log_id", None)
    if log_id:
        try:
            log = db.query(HttpLog).filter(HttpLog.id == int(log_id)).first()
        except Exception:
            log = None
        if log is not None:
            url = str(getattr(log, "url", "") or "").strip()
            if url:
                return url
            host = str(getattr(log, "host", "") or "").strip()
            path = str(getattr(log, "path", "") or "").strip()
            if host:
                return host + path
    evidence_id = str(getattr(finding, "evidence_id", "") or "").strip()
    if evidence_id:
        try:
            ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == evidence_id).first()
        except Exception:
            ev = None
        if ev is not None and getattr(ev, "target_ref", ""):
            return str(ev.target_ref)
    project = str(getattr(finding, "project", "") or "")
    evidence = str(getattr(finding, "evidence", "") or "")
    if evidence:
        first = evidence.splitlines()[0].strip()
        if first:
            return first
    return project or "unknown"


def _impact_text(finding: Any) -> str:
    sev = (str(getattr(finding, "severity", "") or "MEDIUM")).upper()
    title = str(getattr(finding, "title", "") or "Finding")
    desc = str(getattr(finding, "description", "") or "").strip()
    if desc:
        return desc
    return f"A {sev.lower()}-severity issue ({title}) was observed on the affected asset and may be exploited by a remote attacker."


def _md_clean(value: Any) -> str:
    """Flattens line breaks and escapes markdown structural characters in untrusted text."""
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    text = text.replace("\\", "\\\\")
    text = text.replace("`", "\\`").replace("|", "\\|")
    text = re.sub(r"^(\s*)([#>]+)", r"\1\\\2", text)
    text = re.sub(r"^(\s*)([-*+])\s", r"\1\\\2 ", text)
    text = re.sub(r"^(\s*)(\d+)\.\s", r"\1\2\\. ", text)
    return text


def _markdown_report(
    project: str,
    platform: str,
    program_name: str,
    program_url: str,
    compact_findings: List[Dict[str, Any]],
    duplicate_notes: Dict[int, str],
) -> str:
    label = _PLATFORM_LABELS.get(platform, platform.capitalize() if platform else "Generic")
    safe_program = _md_clean(program_name)
    safe_platform = _md_clean(platform)
    safe_project = _md_clean(project)
    safe_program_url = _md_clean(program_url)
    lines: List[str] = []
    lines.append(f"# {safe_program} Vulnerability Report")
    lines.append("")
    lines.append(f"Program: {safe_program} | Platform: {safe_platform} | Project: {safe_project}")
    if safe_program_url:
        lines.append(f"Program URL: {safe_program_url}")
    if platform != "generic":
        lines.append(f"Submission platform: {_md_clean(label)}")
    lines.append("")
    if not compact_findings:
        lines.append("No findings recorded for this project.")
        lines.append("")
    for idx, f in enumerate(compact_findings, start=1):
        fid = f.get("id")
        safe_title = _md_clean(f.get("title") or "Untitled finding")
        safe_severity = _md_clean(f.get("severity") or "MEDIUM")
        safe_category = _md_clean(f.get("category") or "")
        safe_verification = _md_clean(f.get("verification_status") or "UNVERIFIED")
        safe_evidence_id = _md_clean(f.get("evidence_id") or "N/A")
        safe_asset = _md_clean(f.get("affected_asset") or "unknown")
        lines.append(f"## Finding {idx}: {safe_title}")
        lines.append(
            f"- Severity: {safe_severity} | Category: {safe_category} | "
            f"Verification: {safe_verification} | Evidence: {safe_evidence_id}"
        )
        lines.append(f"- Affected asset: {safe_asset}")
        if fid in duplicate_notes:
            lines.append(f"- Duplicate note: {_md_clean(duplicate_notes[fid])}")
        lines.append("")
        lines.append("### Summary")
        lines.append(_md_clean(f.get("description") or f.get("title") or ""))
        lines.append("")
        lines.append("### Steps & Evidence")
        evidence = f.get("evidence") or "No additional evidence recorded."
        lines.append(_md_clean(evidence))
        request_meta = f.get("request") if isinstance(f.get("request"), dict) else None
        if request_meta:
            method = _md_clean(request_meta.get("method") or "")
            url = _md_clean(request_meta.get("url") or "")
            if method or url:
                lines.append("")
                lines.append(f"Observed request: {method} {url}".strip())
        if f.get("payload"):
            lines.append("")
            parameter = _md_clean(f.get("parameter") or "")
            payload = _md_clean(f.get("payload") or "")
            lines.append(f"Payload/parameter: {parameter} {payload}".strip())
        lines.append("")
        lines.append("### Impact")
        lines.append(_md_clean(_impact_text_from_compact(f)))
        lines.append("")
        lines.append("### Remediation")
        lines.append(_md_clean(
            f.get("remediation") or
            "Apply vendor guidance, enforce server-side authorization/validation, and retest after the fix."
        ))
        lines.append("")
        refs: List[str] = []
        if safe_program_url:
            refs.append(f"Program: {safe_program_url}")
        if f.get("control_ref"):
            refs.append(f"Control: {_md_clean(f.get('control_ref'))}")
        if f.get("mitre_attack_id"):
            refs.append(f"MITRE ATT&CK: {_md_clean(f.get('mitre_attack_id'))}")
        if f.get("iec62443_ref"):
            refs.append(f"IEC 62443: {_md_clean(f.get('iec62443_ref'))}")
        if f.get("evidence_id"):
            refs.append(f"Evidence reference: {safe_evidence_id}")
        if f.get("evidence_url"):
            refs.append(f"Evidence link: {_md_clean(f.get('evidence_url'))}")
        lines.append("### References")
        if refs:
            for ref in refs:
                lines.append(f"- {ref}")
        else:
            lines.append("- No external references provided.")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _impact_text_from_compact(f: Dict[str, Any]) -> str:
    description = str(f.get("description") or "").strip()
    if description:
        return description
    sev = str(f.get("severity") or "MEDIUM").upper()
    title = str(f.get("title") or "Finding")
    return f"A {sev.lower()}-severity issue ({title}) was observed on the affected asset and may be exploited by a remote attacker."


def build_program_report(
    project: str,
    finding_ids: Optional[List[int]] = None,
    fmt: str = "markdown",
) -> Dict[str, Any]:
    proj = _norm_project(project)
    fmt_norm = str(fmt or "markdown").strip().lower()
    if fmt_norm not in ("markdown", "text", "json"):
        fmt_norm = "markdown"
    program = get_program(proj)
    platform = (program or {}).get("platform") or "generic"
    program_name = ((program or {}).get("program_name") or proj).strip() or proj
    program_url = (program or {}).get("program_url") or ""

    db = SessionLocal()
    try:
        selected: List[Any] = []
        if finding_ids is not None:
            requested_ids: List[int] = []
            seen = set()
            for raw_id in finding_ids:
                try:
                    fid = int(raw_id)
                except Exception:
                    continue
                if fid in seen:
                    continue
                seen.add(fid)
                requested_ids.append(fid)
            if requested_ids:
                rows = db.query(Finding).filter(Finding.id.in_(requested_ids)).all()
                membership: Dict[int, Any] = {}
                for row in rows:
                    if _finding_belongs_to_project(db, row, proj):
                        membership[int(getattr(row, "id", 0) or 0)] = row
                selected = [membership[fid] for fid in requested_ids if fid in membership]
        else:
            all_findings = _load_project_findings(proj, db=db)
            selected = sorted(all_findings, key=lambda f: int(getattr(f, "id", 0) or 0))[:100]

        compact: List[Dict[str, Any]] = []
        for f in selected:
            log = None
            log_id = getattr(f, "log_id", None)
            if log_id:
                try:
                    log = db.query(HttpLog).filter(HttpLog.id == int(log_id)).first()
                except Exception:
                    log = None
            request_meta = None
            if log is not None:
                request_meta = {
                    "method": getattr(log, "method", "") or "",
                    "url": getattr(log, "url", "") or "",
                }
            evidence_id = str(getattr(f, "evidence_id", "") or "") or None
            compact.append({
                "id": int(getattr(f, "id", 0) or 0),
                "title": getattr(f, "title", "") or "",
                "severity": (getattr(f, "severity", "") or "").upper(),
                "category": getattr(f, "category", "") or "",
                "verification_status": getattr(f, "verification_status", "") or "UNVERIFIED",
                "oracle_name": getattr(f, "oracle_name", "") or "NONE",
                "evidence_id": evidence_id,
                "evidence_url": (f"/api/evidence/{evidence_id}" if evidence_id else ""),
                "affected_asset": _finding_asset(f, db),
                "description": getattr(f, "description", "") or "",
                "remediation": getattr(f, "remediation", "") or "",
                "evidence": getattr(f, "evidence", "") or "",
                "control_ref": getattr(f, "control_ref", "") or "",
                "mitre_attack_id": getattr(f, "mitre_attack_id", "") or "",
                "iec62443_ref": getattr(f, "iec62443_ref", "") or "",
                "platform": getattr(f, "platform", "") or "WEB",
                "parameter": getattr(f, "parameter", "") or "",
                "payload": getattr(f, "payload", "") or "",
                "request": request_meta,
            })

        analysis = _analyze_finding_objects(selected, db, threshold=0.62)
        duplicate_groups = [g for g in analysis["groups"] if g["duplicate_ids"]]
        duplicate_notes: Dict[int, str] = {}
        for g in duplicate_groups:
            for dup_id, score in zip(g["duplicate_ids"], g["scores"]):
                duplicate_notes[int(dup_id)] = (
                    f"similar to finding #{g['canonical_id']} ({g['canonical_title']}) score={score}"
                )
        markdown = _markdown_report(
            proj, platform, program_name, program_url, compact, duplicate_notes
        )
        result = {
            "status": "success",
            "project": proj,
            "format": fmt_norm,
            "platform": platform,
            "program": {
                "platform": platform,
                "program_name": program_name,
                "program_url": program_url,
                "counts": (program or {}).get("counts", {}),
            },
            "finding_count": len(compact),
            "findings": compact,
            "markdown": markdown,
            "duplicates": duplicate_groups,
            "duplicate_groups_count": len(duplicate_groups),
        }
        return result
    finally:
        db.close()
