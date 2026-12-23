"""MOBILE domain static analysis (offline-first, deterministic).

Parses Android APK manifests (text XML or binary AXML) and iOS IPA plists,
runs deterministic static checks (exported components, deep links, backup,
cleartext, network-security config, hardcoded secrets, crypto/WebView misuse,
debuggable/root hardening), persists hash-verified evidence + findings, updates
the MOBILE coverage cells, and exposes planning / role execution helpers for
the engagement orchestrator.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import struct
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from backend.coverage_taxonomy import DOMAIN_CATEGORIES, std_control
from backend.database import (
    SessionLocal,
    MobileApp,
    MobileComponent,
    MobilePermission,
    HttpLog,
)
from backend.domain_coverage import ensure_cells, update_domain_cell
from backend.evidence_store import store_blob, sha256_file, sha256_bytes
from backend.finding_store import record_finding
from backend.oracles.registry import verify_finding
from backend import scope_policy

CATEGORIES: List[str] = list(DOMAIN_CATEGORIES["MOBILE"])

ANDROID_NS = "http://schemas.android.com/apk/res/android"

try:  # keep serialized XML tidy when present
    ET.register_namespace("android", ANDROID_NS)
except Exception:
    pass


def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _a(name: str) -> str:
    return f"{{{ANDROID_NS}}}{name}"


def _attr(el: ET.Element, name: str, default: Any = None) -> Any:
    if el is None:
        return default
    val = el.attrib.get(_a(name))
    if val is None:
        val = el.attrib.get(name)
    return val if val is not None else default


def _localname(tag: str) -> str:
    if not isinstance(tag, str):
        return ""
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in ("true", "1", "yes", "y"):
        return True
    if s in ("false", "0", "no", "n"):
        return False
    return default


# ---------------------------------------------------------------------------
# Manifest parsing
# ---------------------------------------------------------------------------

def _parse_filter_data(d: ET.Element) -> Dict[str, str]:
    return {
        "scheme": _attr(d, "scheme", "") or "",
        "host": _attr(d, "host", "") or "",
        "path_prefix": _attr(d, "pathPrefix", "") or _attr(d, "path", "") or "",
        "path_pattern": _attr(d, "pathPattern", "") or "",
        "port": _attr(d, "port", "") or "",
    }


def _deep_links_from_filter(item: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for d in item.get("data") or []:
        scheme = (d.get("scheme") or "").strip()
        if not scheme:
            continue
        host = (d.get("host") or "").strip()
        path = (d.get("path_prefix") or d.get("path_pattern") or "").strip()
        if host:
            link = f"{scheme}://{host}{path}"
        else:
            link = f"{scheme}://{path.lstrip('/')}" if path else f"{scheme}://"
        out.append(link)
    return out


def _parse_manifest_root(root: ET.Element) -> Dict[str, Any]:
    if _localname(root.tag) != "manifest":
        raise ValueError(f"Unexpected root element: {root.tag}")
    package = _attr(root, "package", root.attrib.get("package", "")) or ""
    version_name = _attr(root, "versionName", "") or ""
    version_code = _attr(root, "versionCode", "") or ""
    min_sdk = ""
    target_sdk = ""
    uses_permissions: List[str] = []
    application = None
    for child in list(root):
        tag = _localname(child.tag)
        if tag == "uses-sdk":
            min_sdk = str(_attr(child, "minSdkVersion", "") or "")
            target_sdk = str(_attr(child, "targetSdkVersion", "") or "")
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            perm = _attr(child, "name", "") or ""
            if perm and perm not in uses_permissions:
                uses_permissions.append(perm)
        elif tag == "application":
            application = child

    debuggable = False
    allow_backup = False
    uses_cleartext = False
    app_label = ""
    nsc = ""
    components: List[Dict[str, Any]] = []
    if application is not None:
        app_label = _attr(application, "label", "") or ""
        debuggable = _as_bool(_attr(application, "debuggable"), False)
        allow_backup = _as_bool(_attr(application, "allowBackup"), False)
        uses_cleartext = _as_bool(_attr(application, "usesCleartextTraffic"), False)
        nsc = _attr(application, "networkSecurityConfig", "") or ""
        for el in list(application):
            ctype = _localname(el.tag)
            if ctype not in ("activity", "activity-alias", "service", "receiver", "provider"):
                continue
            filters: List[Dict[str, Any]] = []
            for itf in list(el):
                if _localname(itf.tag) != "intent-filter":
                    continue
                actions: List[str] = []
                cats: List[str] = []
                datas: List[Dict[str, str]] = []
                for sub in list(itf):
                    stag = _localname(sub.tag)
                    if stag == "action":
                        nm = _attr(sub, "name", "") or ""
                        if nm:
                            actions.append(nm)
                    elif stag == "category":
                        nm = _attr(sub, "name", "") or ""
                        if nm:
                            cats.append(nm)
                    elif stag == "data":
                        datas.append(_parse_filter_data(sub))
                filters.append({"actions": actions, "categories": cats, "data": datas})
            exported_raw = _attr(el, "exported", None)
            if exported_raw is not None:
                exported = _as_bool(exported_raw, False)
            elif ctype == "provider":
                exported = False
            else:
                exported = bool(filters)
            deep_links: List[str] = []
            for itf in filters:
                for link in _deep_links_from_filter(itf):
                    if link not in deep_links:
                        deep_links.append(link)
            components.append({
                "type": ctype,
                "name": _attr(el, "name", "") or "",
                "exported": bool(exported),
                "permission": _attr(el, "permission", "") or "",
                "authorities": _attr(el, "authorities", "") or "",
                "intent_filters": filters,
                "deep_links": deep_links,
            })

    all_deep_links: List[str] = []
    for comp in components:
        for link in comp.get("deep_links") or []:
            if link not in all_deep_links:
                all_deep_links.append(link)

    return {
        "package": package,
        "version": str(version_name or version_code or ""),
        "version_name": str(version_name or ""),
        "version_code": str(version_code or ""),
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "debuggable": debuggable,
        "allow_backup": allow_backup,
        "uses_cleartext": uses_cleartext,
        "uses_permissions": uses_permissions,
        "components": components,
        "deep_links": all_deep_links,
        "network_security_config": nsc,
        "app_label": app_label,
    }


def parse_manifest_xml(xml_text: str) -> Dict[str, Any]:
    """Parses an AndroidManifest.xml text into a normalized dict."""
    if not xml_text or not str(xml_text).strip():
        raise ValueError("Empty AndroidManifest.xml")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as ex:
        raise ValueError(f"Invalid AndroidManifest.xml: {ex}") from ex
    return _parse_manifest_root(root)


def _normalize_manifest(raw: Any) -> Dict[str, Any]:
    if raw is None:
        return {
            "package": "", "version": "", "version_name": "", "version_code": "",
            "min_sdk": "", "target_sdk": "", "debuggable": False, "allow_backup": False,
            "uses_cleartext": False, "uses_permissions": [], "components": [],
            "deep_links": [], "network_security_config": "", "app_label": "",
        }
    if isinstance(raw, str):
        return parse_manifest_xml(raw)
    if not isinstance(raw, dict):
        raise ValueError("Unsupported manifest fixture type")
    m = dict(raw)
    m["package"] = str(m.get("package") or "")
    m["version"] = str(m.get("version") or m.get("version_name") or m.get("version_code") or "")
    m["version_name"] = str(m.get("version_name") or m.get("version") or "")
    m["version_code"] = str(m.get("version_code") or "")
    m["min_sdk"] = str(m.get("min_sdk") or "")
    m["target_sdk"] = str(m.get("target_sdk") or "")
    m["debuggable"] = _as_bool(m.get("debuggable"), False)
    m["allow_backup"] = _as_bool(m.get("allow_backup", m.get("allowBackup")), False)
    m["uses_cleartext"] = _as_bool(m.get("uses_cleartext", m.get("usesCleartextTraffic")), False)
    m["uses_permissions"] = list(m.get("uses_permissions") or [])
    m["network_security_config"] = str(m.get("network_security_config") or "")
    m["app_label"] = str(m.get("app_label") or m.get("label") or "")
    comps: List[Dict[str, Any]] = []
    for c in (m.get("components") or []):
        if not isinstance(c, dict):
            continue
        filters = c.get("intent_filters") or []
        links = list(c.get("deep_links") or [])
        if not links:
            for itf in filters:
                if isinstance(itf, dict):
                    for link in _deep_links_from_filter(itf):
                        if link not in links:
                            links.append(link)
        comps.append({
            "type": str(c.get("type") or "activity"),
            "name": str(c.get("name") or ""),
            "exported": _as_bool(c.get("exported"), False),
            "permission": str(c.get("permission") or ""),
            "authorities": str(c.get("authorities") or ""),
            "intent_filters": filters,
            "deep_links": links,
        })
    m["components"] = comps
    links = list(m.get("deep_links") or [])
    for c in comps:
        for link in c.get("deep_links") or []:
            if link not in links:
                links.append(link)
    m["deep_links"] = links
    return m


# ---------------------------------------------------------------------------
# Binary AXML minimal parser (offline fallback)
# ---------------------------------------------------------------------------

def _read_string_pool(data: bytes, offset: int) -> Tuple[List[str], int]:
    ctype, _hsize, csize = struct.unpack_from("<HHI", data, offset)
    if ctype != 0x0001:
        return [], offset + max(csize, 8)
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, offset + 8
    )
    offsets_base = offset + _hsize
    base = offset + strings_start
    utf8 = bool(flags & 0x100)
    strings: List[str] = []
    for i in range(string_count):
        try:
            off = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
        except struct.error:
            break
        p = base + off
        try:
            if utf8:
                b0 = data[p]
                p += 1
                if b0 & 0x80:
                    p += 1
                b1 = data[p]
                p += 1
                if b1 & 0x80:
                    b1 = ((b1 & 0x7F) << 8) | data[p]
                    p += 1
                raw = data[p:p + b1]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                ln = struct.unpack_from("<H", data, p)[0]
                p += 2
                if ln & 0x8000:
                    ln2 = struct.unpack_from("<H", data, p)[0]
                    p += 2
                    ln = ((ln & 0x7FFF) << 16) | ln2
                raw = data[p:p + ln * 2]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except Exception:
            strings.append("")
    return strings, offset + max(csize, 8)


def _parse_axml_root(data: bytes) -> ET.Element:
    if len(data) < 8:
        raise ValueError("AXML too short")
    ftype, fhs, fsize = struct.unpack_from("<HHI", data, 0)
    if ftype != 0x0003:
        raise ValueError("Not a binary AXML document")
    pos = max(fhs, 8)
    end = min(len(data), fsize if fsize else len(data))
    strings: List[str] = []
    root: Optional[ET.Element] = None
    stack: List[ET.Element] = []
    while pos + 8 <= end:
        try:
            ctype, hsize, csize = struct.unpack_from("<HHI", data, pos)
        except struct.error:
            break
        if csize <= 0:
            break
        if ctype == 0x0001:
            strings, _ = _read_string_pool(data, pos)
        elif ctype == 0x0180:
            pass
        elif ctype == 0x0102:
            try:
                ns_idx, name_idx = struct.unpack_from("<II", data, pos + 16)
                attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
            except struct.error:
                break
            elem_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            if not elem_name:
                raise ValueError("AXML element without name")
            elem = ET.Element(_localname(elem_name))
            abase = pos + 16 + (attr_start or 20)
            for i in range(attr_count):
                ap = abase + i * max(attr_size, 20)
                try:
                    a_ns, a_name, a_raw = struct.unpack_from("<III", data, ap)
                    a_type = data[ap + 15]
                    a_data = struct.unpack_from("<I", data, ap + 16)[0]
                except (struct.error, IndexError):
                    break
                local = strings[a_name] if 0 <= a_name < len(strings) else ""
                ns_uri = strings[a_ns] if 0 <= a_ns < (1 << 31) and a_ns < len(strings) else ""
                if a_raw != 0xFFFFFFFF and a_raw < len(strings):
                    value = strings[a_raw]
                elif a_type == 0x03:
                    value = strings[a_data] if a_data < len(strings) else ""
                elif a_type == 0x12:
                    value = "true" if a_data != 0 else "false"
                elif a_type == 0x10:
                    value = str(struct.unpack("<i", struct.pack("<I", a_data))[0])
                elif a_type == 0x11:
                    value = hex(a_data)
                elif a_type == 0x01:
                    value = ""
                else:
                    value = str(a_data)
                if ns_uri and "android" in ns_uri:
                    elem.attrib[_a(local)] = value
                elif ns_uri:
                    elem.attrib[f"{{{ns_uri}}}{local}"] = value
                else:
                    elem.attrib[local] = value
            if stack:
                stack[-1].append(elem)
            else:
                root = elem
            stack.append(elem)
        elif ctype == 0x0103:
            if stack:
                stack.pop()
        pos += csize
    if root is None:
        raise ValueError("AXML contained no elements")
    return root


def apk_axml_fallback(path: str) -> Dict[str, Any]:
    """Offline APK manifest parser: text XML or binary AXML inside the APK zip."""
    if not path or not os.path.isfile(path):
        raise ValueError(f"APK not found: {path}")
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            manifest_name = None
            for nm in names:
                if nm == "AndroidManifest.xml" or nm.endswith("/AndroidManifest.xml"):
                    manifest_name = nm
                    break
            if not manifest_name:
                raise ValueError("AndroidManifest.xml not found in APK")
            data = zf.read(manifest_name)
    except zipfile.BadZipFile as ex:
        raise ValueError(f"Invalid APK zip: {ex}") from ex
    if not data:
        raise ValueError("AndroidManifest.xml is empty")
    stripped = data.lstrip()
    if stripped.startswith(b"<") or (b"<manifest" in data[:4096] and b"\x00" not in data[:64]):
        try:
            return parse_manifest_xml(data.decode("utf-8", errors="replace"))
        except ValueError:
            pass
    try:
        root = _parse_axml_root(data)
        return _parse_manifest_root(root)
    except Exception as ex:
        raise ValueError(f"Failed to parse binary AndroidManifest.xml: {ex}") from ex


# ---------------------------------------------------------------------------
# iOS IPA plist parser
# ---------------------------------------------------------------------------

def ipa_plist_fallback(path: str) -> Dict[str, Any]:
    """Offline IPA metadata parser (Info.plist + optional entitlements)."""
    if not path or not os.path.isfile(path):
        raise ValueError(f"IPA not found: {path}")
    info_bytes = None
    ent_entries: List[Tuple[str, bytes]] = []
    try:
        with zipfile.ZipFile(path, "r") as zf:
            for nm in zf.namelist():
                low = nm.lower()
                if info_bytes is None and low.startswith("payload/") and low.endswith(".app/info.plist"):
                    info_bytes = zf.read(nm)
                elif low.endswith(".entitlements") or (low.startswith("payload/") and "entitlements" in low and not nm.endswith("/")):
                    try:
                        ent_entries.append((nm, zf.read(nm)))
                    except Exception:
                        pass
    except zipfile.BadZipFile as ex:
        raise ValueError(f"Invalid IPA zip: {ex}") from ex
    if info_bytes is None:
        raise ValueError("Payload/*.app/Info.plist not found in IPA")
    try:
        info = plistlib.loads(info_bytes)
    except Exception as ex:
        raise ValueError(f"Invalid Info.plist: {ex}") from ex
    if not isinstance(info, dict):
        raise ValueError("Info.plist root is not a dict")

    ats = info.get("NSAppTransportSecurity") or {}
    ats_arbitrary = bool(ats.get("NSAllowsArbitraryLoads")) if isinstance(ats, dict) else False
    ats_insecure = bool(ats.get("NSAllowsArbitraryLoadsInWebContent")) if isinstance(ats, dict) else False
    schemes: List[str] = []
    for entry in info.get("CFBundleURLTypes") or []:
        if not isinstance(entry, dict):
            continue
        for scheme in entry.get("CFBundleURLSchemes") or []:
            if scheme and str(scheme) not in schemes:
                schemes.append(str(scheme))

    entitlements: Dict[str, Any] = {}
    for _nm, raw in ent_entries:
        try:
            parsed = plistlib.loads(raw)
            if isinstance(parsed, dict):
                entitlements.update(parsed)
        except Exception:
            continue

    return {
        "bundle_id": str(info.get("CFBundleIdentifier") or ""),
        "version": str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or ""),
        "name": str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or ""),
        "ats_arbitrary_loads": ats_arbitrary or ats_insecure,
        "url_schemes": schemes,
        "minimum_os": str(info.get("MinimumOSVersion") or ""),
        "entitlements": entitlements,
    }


# ---------------------------------------------------------------------------
# File collection + secret / crypto scanning
# ---------------------------------------------------------------------------

_TEXT_EXTS = (
    ".json", ".xml", ".txt", ".properties", ".yaml", ".yml", ".cfg", ".conf",
    ".ini", ".env", ".js", ".html", ".htm", ".csv", ".strings", ".plist",
)

_STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")


def _extract_strings(data: bytes, limit: int = 200000) -> str:
    parts = [m.group(0).decode("ascii", errors="ignore") for m in _STRING_RE.finditer(data)]
    joined = "\n".join(parts)
    return joined[:limit]


def _collect_zip_files(path: str, prefix_filter=None, max_size: int = 2 * 1024 * 1024) -> Dict[str, str]:
    files: Dict[str, str] = {}
    if not path or not os.path.isfile(path):
        return files
    try:
        zf = zipfile.ZipFile(path, "r")
    except Exception:
        return files
    try:
        for info in zf.infolist():
            nm = info.filename
            if info.is_dir() or info.file_size > max_size:
                continue
            low = nm.lower()
            if prefix_filter and not prefix_filter(nm, low):
                continue
            try:
                data = zf.read(nm)
            except Exception:
                continue
            if low.endswith((".dex", ".so")) or b"\x00" in data[:512]:
                if low.endswith((".dex", ".so")):
                    files[nm + "#strings"] = _extract_strings(data)
                continue
            if low.startswith(("assets/", "res/values/", "res/xml/", "res/raw/")) or low.endswith(_TEXT_EXTS):
                files[nm] = data.decode("utf-8", errors="replace")
    finally:
        try:
            zf.close()
        except Exception:
            pass
    return files


SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("private_key_block", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,4000}?-----END [A-Z ]*PRIVATE KEY-----"
        r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    )),
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{35,45}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")),
    ("firebase_url", re.compile(r"https://[a-z0-9-]+\.firebaseio\.com")),
    ("generic_secret_assignment", re.compile(
        r"(?i)\b(api[_-]?key|password|passwd|pwd|secret|client_secret|token|aws_secret_access_key)\b"
        r"\s*[:=]\s*[\"']?([^\s\"',;]{4,})"
    )),
]

CRYPTO_PATTERNS: Dict[str, re.Pattern] = {
    "AES/ECB": re.compile(r"AES/ECB"),
    "ECB": re.compile(r"\bECB\b"),
    "MD5": re.compile(r"\bMD5\b"),
    "SHA-1": re.compile(r"SHA-?1\b"),
    "DES": re.compile(r"\bDES\b"),
}

WEBVIEW_PATTERNS: Dict[str, re.Pattern] = {
    "setAllowFileAccess": re.compile(r"setAllowFileAccess"),
    "addJavascriptInterface": re.compile(r"addJavascriptInterface"),
    "setJavaScriptEnabled": re.compile(r"setJavaScriptEnabled"),
}

ROOT_DETECTION_PATTERNS = re.compile(
    r"isRooted|RootBeer|Magisk|superuser|/system/xbin/su|SafetyNet|PlayIntegrity",
    re.IGNORECASE,
)


def _redact(value: str) -> Tuple[str, str]:
    raw = value or ""
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()
    return f"{raw[:4]}...{digest[:8]}", digest


def scan_secrets(text: str) -> List[Dict[str, Any]]:
    """Scans text for secret patterns, returning redacted detections only."""
    if not text or not isinstance(text, str):
        return []
    detections: List[Dict[str, Any]] = []
    spans: List[Tuple[int, int]] = []
    for pname, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            if pname == "generic_secret_assignment":
                vs, ve = m.span(2)
                raw = m.group(2)
                display_key = m.group(1)
            else:
                vs, ve = m.span(0)
                raw = m.group(0)
                display_key = pname
            if vs < 0 or ve <= vs:
                continue
            if any(not (ve <= s or vs >= e) for s, e in spans):
                continue
            spans.append((vs, ve))
            redacted, _digest = _redact(raw)
            line = text.count("\n", 0, vs) + 1
            detections.append({
                "pattern": pname,
                "key": display_key,
                "line": line,
                "start": vs,
                "end": ve,
                "redacted": redacted,
                "sha256_prefix": hashlib.sha256(
                    raw.encode("utf-8", errors="replace")
                ).hexdigest()[:8],
            })
    detections.sort(key=lambda d: d["start"])
    return detections


def redact_secrets(text: str) -> Tuple[str, List[Dict[str, Any]]]:
    detections = scan_secrets(text or "")
    if not detections:
        return text or "", []
    out: List[str] = []
    last = 0
    for d in detections:
        if d["start"] < last:
            continue
        out.append(text[last:d["start"]])
        out.append(d["redacted"])
        last = d["end"]
    out.append(text[last:])
    return "".join(out), detections


def scan_secret_files(files: Optional[Dict[str, str]]) -> List[Dict[str, Any]]:
    """Scans a mapping of filename -> text content; raw values are never returned."""
    results: List[Dict[str, Any]] = []
    for fname, content in (files or {}).items():
        if not isinstance(content, str):
            content = str(content or "")
        _redacted, dets = redact_secrets(content)
        for d in dets:
            results.append({
                "file": str(fname),
                "pattern": d["pattern"],
                "key": d["key"],
                "line": d["line"],
                "redacted": d["redacted"],
                "sha256_prefix": d["sha256_prefix"],
                "text": f"{d['key']} = {d['redacted']} ({fname}:{d['line']})",
            })
    return results


def _scan_tokens(files: Dict[str, str], patterns: Dict[str, re.Pattern]) -> Dict[str, List[str]]:
    matched: Dict[str, List[str]] = {}
    for fname, content in (files or {}).items():
        if not isinstance(content, str):
            continue
        for token, rx in patterns.items():
            if rx.search(content):
                matched.setdefault(token, []).append(str(fname))
    return matched


# ---------------------------------------------------------------------------
# Persistence helpers
# ---------------------------------------------------------------------------

def _upsert_app(
    db,
    project: str,
    campaign_id: str,
    package: str,
    *,
    platform: str = "android",
    version: str = "",
    app_label: str = "",
    path: str = "",
    sha256: str = "",
    debuggable: bool = False,
    allow_backup: bool = False,
    uses_cleartext: bool = False,
    min_sdk: str = "",
    target_sdk: str = "",
) -> MobileApp:
    proj = _norm_project(project)
    app = (
        db.query(MobileApp)
        .filter(
            MobileApp.project == proj,
            MobileApp.package == (package or ""),
            MobileApp.platform == (platform or "android"),
        )
        .first()
    )
    if not app:
        app = MobileApp(project=proj, campaign_id=campaign_id or "", package=package or "",
                        platform=platform or "android")
        db.add(app)
    if campaign_id:
        app.campaign_id = campaign_id
    app.version = version or app.version or ""
    app.app_label = app_label or app.app_label or ""
    app.path = path or app.path or ""
    app.sha256 = sha256 or app.sha256 or ""
    app.debuggable = bool(debuggable)
    app.allow_backup = bool(allow_backup)
    app.uses_cleartext = bool(uses_cleartext)
    app.min_sdk = str(min_sdk or "")
    app.target_sdk = str(target_sdk or "")
    db.commit()
    db.refresh(app)
    return app


def _replace_components(db, app: MobileApp, components: List[Dict[str, Any]],
                        permissions: List[str], manifest_ev_id: str = "") -> None:
    db.query(MobileComponent).filter(MobileComponent.app_id == app.id).delete(synchronize_session=False)
    db.query(MobilePermission).filter(MobilePermission.app_id == app.id).delete(synchronize_session=False)
    for comp in components or []:
        db.add(MobileComponent(
            project=app.project,
            app_id=app.id,
            type=str(comp.get("type") or "activity")[:32],
            name=str(comp.get("name") or "")[:512],
            exported=bool(comp.get("exported")),
            intent_filters_json=json.dumps(comp.get("intent_filters") or [], default=str),
            deep_links_json=json.dumps(comp.get("deep_links") or [], default=str),
            permission=str(comp.get("permission") or "")[:255],
            evidence_id=manifest_ev_id or "",
        ))
    for perm in permissions or []:
        if not perm:
            continue
        db.add(MobilePermission(
            project=app.project,
            app_id=app.id,
            name=str(perm)[:255],
            protection_level="",
        ))
    db.commit()


def _emit_finding(
    db,
    project: str,
    campaign_id: str,
    *,
    title: str,
    severity: str,
    category: str,
    evidence_id: str,
    evidence_text: str,
    description: str = "",
    remediation: str = "",
) -> Optional[Dict[str, Any]]:
    res = record_finding(
        project,
        title,
        severity,
        category,
        "MOBILE",
        evidence_id,
        evidence_text=evidence_text,
        description=description,
        remediation=remediation,
        control_ref=std_control("MOBILE", category),
        db=db,
    )
    if res.get("status") != "created":
        return None
    finding = dict(res.get("finding") or {})
    fid = finding.get("id")
    verification = {}
    if fid:
        try:
            verification = verify_finding(finding_id=fid, db=db)
        except Exception as ex:
            verification = {"verdict": "INCONCLUSIVE", "reason": str(ex)}
    finding["oracle_verdict"] = verification.get("verdict")
    finding["oracle_name"] = verification.get("oracle_name")
    finding["verification"] = verification
    return finding


def _update_cells(
    db,
    project: str,
    campaign_id: str,
    target_id: str,
    findings_by_cat: Dict[str, List[Dict[str, Any]]],
    evidence_by_cat: Dict[str, str],
    checked_categories: List[str],
) -> None:
    ensure_cells(project, campaign_id, "MOBILE", target_id, target_kind="app", db=db)
    checked = set(checked_categories or [])
    for cat in CATEGORIES:
        found = findings_by_cat.get(cat) or []
        if found:
            update_domain_cell(
                status="VULNERABLE",
                evidence_id=evidence_by_cat.get(cat) or found[0].get("evidence_id") or "",
                notes=f"{len(found)} finding(s)",
                project=project,
                domain="MOBILE",
                target_id=target_id,
                category=cat,
                db=db,
            )
        elif cat in checked:
            update_domain_cell(
                status="TESTED",
                notes="checked",
                project=project,
                domain="MOBILE",
                target_id=target_id,
                category=cat,
                db=db,
            )


def _find_network_security_weak(files: Dict[str, str], nsc_attr: str) -> Tuple[bool, str]:
    if not nsc_attr:
        return False, ""
    candidates = []
    for fname, content in files.items():
        low = fname.lower()
        if "network_security_config" in low or "network-security-config" in (content or "")[:2000]:
            candidates.append((fname, content))
    for fname, content in candidates:
        low = (content or "").lower()
        if "cleartexttrafficpermitted=\"true\"" in low or "cleartexttrafficpermitted='true'" in low:
            return True, f"{fname}: cleartextTrafficPermitted=true"
        if 'src="user"' in low or "src='user'" in low:
            return True, f"{fname}: user trust anchors"
    return False, ""


# ---------------------------------------------------------------------------
# Static analysis - APK
# ---------------------------------------------------------------------------

def analyze_apk(
    app_path: str,
    project: str,
    campaign_id: str = "",
    fixture: Optional[Dict[str, Any]] = None,
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    fixture = fixture or {}
    path_exists = bool(app_path) and os.path.isfile(app_path)

    try:
        manifest = None
        if fixture.get("manifest") is not None:
            manifest = _normalize_manifest(fixture.get("manifest"))
        else:
            manifest = apk_axml_fallback(app_path)
    except Exception as ex:
        return {"status": "PARSE_ERROR", "error": str(ex), "path": app_path or ""}

    package = str(
        manifest.get("package") or fixture.get("package") or ""
    ).strip()
    if not package:
        base = os.path.basename(app_path or "") if app_path else ""
        package = os.path.splitext(base)[0] if base else "unknown.package"
    manifest["package"] = package

    scope = scope_policy.check(proj, app_path or package, "apk", package=package)
    if not scope.get("allowed"):
        return {
            "status": "OUT_OF_SCOPE",
            "reason": scope.get("reason", "OUT_OF_SCOPE"),
            "package": package,
            "path": app_path or "",
        }

    sha256 = sha256_file(app_path) if path_exists else sha256_bytes(
        json.dumps(fixture or {}, sort_keys=True, default=str).encode("utf-8")
    )
    tool = "mobile_static_offline"
    decompiled_files: Dict[str, str] = {}
    from backend.worker_exec import is_live_mode
    if is_live_mode(domain="mobile"):
        try:
            from backend.tool_provisioner import ensure
            from backend import worker_exec
            from backend.evidence_store import EVIDENCE_ROOT
            staged = worker_exec.stage_file(app_path) if path_exists else {"ok": False}
            res = ensure("mob.aapt", project=proj)
            if res.get("status") in ("ready", "installed"):
                tool = "mob.aapt"
                if staged.get("ok"):
                    try:
                        worker_exec.run(
                            ["aapt", "dump", "badging", staged["worker_path"]],
                            timeout=30,
                        )
                    except Exception:
                        pass
            # Optional deep static decompilation (jadx) executed in the worker.
            jres = ensure("mob.jadx", project=proj)
            if jres.get("status") in ("ready", "installed") and staged.get("ok"):
                out_host = EVIDENCE_ROOT / "_worker_out" / f"jadx_{sha256[:12]}"
                out_host.mkdir(parents=True, exist_ok=True)
                wout = worker_exec.to_worker_path(str(out_host))
                if wout:
                    jr = worker_exec.run(
                        ["jadx", "-d", wout, "--no-res", staged["worker_path"]],
                        timeout=int(os.getenv("PROXSYNTH_JADX_TIMEOUT", "180")),
                    )
                    if jr.get("ok") or out_host.exists():
                        count = 0
                        for dirpath, _dirs, fnames in os.walk(out_host):
                            for fn in fnames:
                                if count >= 600:
                                    break
                                if not fn.lower().endswith((".java", ".json", ".xml", ".txt", ".smali", ".kt")):
                                    continue
                                fp = os.path.join(dirpath, fn)
                                try:
                                    if os.path.getsize(fp) > 512 * 1024:
                                        continue
                                    rel = os.path.relpath(fp, str(out_host)).replace("\\", "/")
                                    decompiled_files[f"jadx/{rel}"] = open(fp, "r", encoding="utf-8", errors="ignore").read()
                                    count += 1
                                except Exception:
                                    continue
                        if decompiled_files:
                            tool = "jadx"
        except Exception:
            pass

    # Collect files (APK contents + fixture overrides + optional jadx output)
    files: Dict[str, str] = _collect_apk_files(app_path) if path_exists else {}
    if decompiled_files:
        files.update(decompiled_files)
    fx_files = fixture.get("files")
    if isinstance(fx_files, dict):
        for k, v in fx_files.items():
            files[str(k)] = v if isinstance(v, str) else str(v)

    components = manifest.get("components") or []
    permissions = manifest.get("uses_permissions") or []
    deep_links = list(manifest.get("deep_links") or [])
    exported_components = [
        c for c in components if c.get("exported") and not (c.get("permission") or "").strip()
    ]
    nsc_weak, nsc_reason = _find_network_security_weak(
        files, manifest.get("network_security_config") or ""
    )
    crypto_matches = _scan_tokens(files, CRYPTO_PATTERNS)
    webview_matches = _scan_tokens(files, WEBVIEW_PATTERNS)
    secret_hits_by_file: Dict[str, List[Dict[str, Any]]] = {}
    for fname, content in files.items():
        _redacted, dets = redact_secrets(content)
        if dets:
            secret_hits_by_file[fname] = dets
    root_detected = any(
        ROOT_DETECTION_PATTERNS.search(content or "")
        for content in files.values()
    )
    debuggable = bool(manifest.get("debuggable"))
    allow_backup = bool(manifest.get("allow_backup"))
    uses_cleartext = bool(manifest.get("uses_cleartext"))
    root_missing = (not debuggable) and (not root_detected)

    manifest_summary = {
        "verified": True,
        "package": package,
        "platform": "android",
        "sha256": sha256,
        "exported": bool(exported_components),
        "deep_link": bool(deep_links),
        "allow_backup": allow_backup,
        "cleartext": uses_cleartext,
        "network_security_config": bool(nsc_weak),
        "debuggable": debuggable,
        "root_missing": root_missing,
        "webview_unsafe": bool(webview_matches),
        "components": len(components),
    }

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        manifest_excerpt = json.dumps({
            "package": package,
            "version": manifest.get("version", ""),
            "min_sdk": manifest.get("min_sdk", ""),
            "target_sdk": manifest.get("target_sdk", ""),
            "debuggable": debuggable,
            "allow_backup": allow_backup,
            "uses_cleartext": uses_cleartext,
            "network_security_config": manifest.get("network_security_config", ""),
            "uses_permissions": permissions,
            "components": [
                {
                    "type": c.get("type"), "name": c.get("name"),
                    "exported": bool(c.get("exported")),
                    "permission": c.get("permission", ""),
                    "deep_links": c.get("deep_links") or [],
                }
                for c in components
            ],
        }, default=str, sort_keys=True)
        manifest_excerpt, _ = redact_secrets(manifest_excerpt)
        manifest_ev = store_blob(
            proj,
            "MANIFEST_SNIPPET",
            manifest_excerpt,
            filename="AndroidManifest_summary.json",
            campaign_id=campaign_id or "",
            platform="MOBILE",
            target_ref=package,
            summary=manifest_summary,
            raw_excerpt=manifest_excerpt[:2000],
            tool=tool,
            created_by="mobile_static",
            db=db,
        )
        manifest_ev_id = manifest_ev["evidence_id"]

        app = _upsert_app(
            db, proj, campaign_id, package,
            platform="android",
            version=str(manifest.get("version") or ""),
            app_label=str(manifest.get("app_label") or ""),
            path=app_path or "",
            sha256=sha256,
            debuggable=debuggable,
            allow_backup=allow_backup,
            uses_cleartext=uses_cleartext,
            min_sdk=str(manifest.get("min_sdk") or ""),
            target_sdk=str(manifest.get("target_sdk") or ""),
        )
        _replace_components(db, app, components, permissions, manifest_ev_id=manifest_ev_id)

        findings_by_cat: Dict[str, List[Dict[str, Any]]] = {}
        evidence_by_cat: Dict[str, str] = {}

        def add_finding(cat: str, ev_id: str, **kwargs):
            f = _emit_finding(db, proj, campaign_id, category=cat, evidence_id=ev_id, **kwargs)
            if f:
                findings_by_cat.setdefault(cat, []).append(f)
                evidence_by_cat.setdefault(cat, ev_id)
                return f
            return None

        # 1. Exported components without permission
        for comp in exported_components:
            has_filter = bool(comp.get("intent_filters"))
            add_finding(
                "EXPORTED_COMPONENT",
                manifest_ev_id,
                title=f"Exported {comp.get('type')} without permission: {comp.get('name')}",
                severity="HIGH" if has_filter else "MEDIUM",
                evidence_text=(
                    f"Component {comp.get('type')} {comp.get('name')} is exported=true "
                    f"with no android:permission guard (intent-filters={has_filter})."
                ),
                description="An exported Android component can be invoked by other applications.",
                remediation="Set android:exported=false or protect the component with a signature permission.",
            )

        # 2. Deep links
        seen_links: set = set()
        comp_by_link: Dict[str, List[Dict[str, Any]]] = {}
        for comp in components:
            for link in comp.get("deep_links") or []:
                comp_by_link.setdefault(link, []).append(comp)
        for link in deep_links:
            if link in seen_links:
                continue
            seen_links.add(link)
            link_comps = comp_by_link.get(link) or []
            risky = any(
                c.get("exported") and not (c.get("permission") or "").strip()
                for c in link_comps
            ) or not link_comps
            add_finding(
                "DEEP_LINK",
                manifest_ev_id,
                title=f"Deep link / URL scheme registered: {link}",
                severity="HIGH" if risky else "MEDIUM",
                evidence_text=f"Manifest registers deep link {link} ({len(link_comps)} component(s)).",
                description="Custom URL schemes / verified deep links can be triggered by other apps.",
                remediation="Validate and authorize deep link parameters before sensitive actions.",
            )

        # 3. Allow backup
        if allow_backup:
            add_finding(
                "ALLOW_BACKUP",
                manifest_ev_id,
                title="Application allows ADB/cloud backup (allowBackup=true)",
                severity="MEDIUM",
                evidence_text="AndroidManifest application has android:allowBackup=\"true\".",
                description="App data can be extracted via backup mechanisms on debuggable/rooted devices.",
                remediation="Set android:allowBackup=\"false\" or provide a strict backup rules file.",
            )

        # 4. Cleartext traffic
        if uses_cleartext:
            add_finding(
                "CLEARTEXT_TRAFFIC",
                manifest_ev_id,
                title="Application permits cleartext HTTP traffic",
                severity="HIGH",
                evidence_text="AndroidManifest application has android:usesCleartextTraffic=\"true\".",
                description="Cleartext traffic can be intercepted or modified by a network attacker.",
                remediation="Disable cleartext traffic and enforce TLS with a network security config.",
            )

        # 5. Network security config weakness
        if nsc_weak:
            add_finding(
                "NETWORK_SECURITY_CONFIG",
                manifest_ev_id,
                title="Weak network security config allows cleartext/user CAs",
                severity="MEDIUM",
                evidence_text=nsc_reason,
                description="The network security configuration weakens TLS trust or allows cleartext.",
                remediation="Restrict cleartextTrafficPermitted=false and trust only system CAs.",
            )

        # 6. Debuggable / root tamper
        if debuggable:
            add_finding(
                "ROOT_TAMPER_DETECTION",
                manifest_ev_id,
                title="Application is debuggable (android:debuggable=true)",
                severity="MEDIUM",
                evidence_text="AndroidManifest application has android:debuggable=\"true\".",
                description="Debuggable builds allow runtime inspection/attach via adb and JDWP.",
                remediation="Disable debuggable in release builds.",
            )
        elif root_missing:
            add_finding(
                "ROOT_TAMPER_DETECTION",
                manifest_ev_id,
                title="No root/tamper detection indicators found",
                severity="LOW",
                evidence_text="No root/tamper-detection indicators were found in manifest or packaged files.",
                description="The app does not appear to detect rooted/tampered environments.",
                remediation="Add root/tamper detection for high-assurance flows.",
            )

        # 7. Hardcoded secrets (redacted, never persist raw)
        for fname in sorted(secret_hits_by_file):
            dets = secret_hits_by_file[fname]
            redacted_content, _ = redact_secrets(files.get(fname, ""))
            patterns = sorted({d["pattern"] for d in dets})
            ev = store_blob(
                proj,
                "FILE_ARTIFACT",
                redacted_content,
                filename=(os.path.basename(fname).replace("#", "_") or "file") + ".redacted.txt",
                campaign_id=campaign_id or "",
                platform="MOBILE",
                target_ref=package,
                summary={
                    "verified": True,
                    "hardcoded_secret": True,
                    "file": fname,
                    "patterns": patterns,
                    "count": len(dets),
                },
                raw_excerpt=redacted_content[:1000],
                tool=tool,
                created_by="mobile_static",
                db=db,
            )
            ev_id = ev["evidence_id"]
            text_lines = [
                f"{d['key']} = {d['redacted']} ({fname}:{d['line']})" for d in dets
            ]
            add_finding(
                "HARDCODED_SECRET",
                ev_id,
                title=f"Hardcoded secret in {fname} ({', '.join(patterns)})",
                severity="HIGH",
                evidence_text="; ".join(text_lines)[:2000],
                description="Hardcoded credentials/API keys can be extracted from the distributed app package.",
                remediation="Remove secrets from the app bundle, rotate them, and use runtime/provisioned secrets.",
            )

        # 8. Crypto misuse
        if crypto_matches:
            tokens = sorted(crypto_matches)
            ev = store_blob(
                proj,
                "BINARY_SNIPPET",
                json.dumps({"category": "CRYPTO_MISUSE", "tokens": crypto_matches}, sort_keys=True),
                filename="crypto_misuse.json",
                campaign_id=campaign_id or "",
                platform="MOBILE",
                target_ref=package,
                summary={"verified": True, "crypto_misuse": True, "tokens": tokens},
                raw_excerpt=f"Crypto indicators: {', '.join(tokens)}",
                tool=tool,
                created_by="mobile_static",
                db=db,
            )
            ev_id = ev["evidence_id"]
            add_finding(
                "CRYPTO_MISUSE",
                ev_id,
                title=f"Weak cryptography indicators: {', '.join(tokens)}",
                severity="MEDIUM",
                evidence_text="Patterns found: " + ", ".join(
                    f"{t} ({len(crypto_matches[t])} file(s))" for t in tokens
                ),
                description="Use of ECB/DES/MD5/SHA-1 indicates weak cryptographic primitives.",
                remediation="Use authenticated encryption (AES-GCM) and SHA-256+; avoid ECB/DES/MD5/SHA-1.",
            )

        # 9. WebView config
        if webview_matches:
            tokens = sorted(webview_matches)
            ev = store_blob(
                proj,
                "FILE_ARTIFACT",
                json.dumps({"category": "WEBVIEW_CONFIG", "tokens": webview_matches}, sort_keys=True),
                filename="webview_config.json",
                campaign_id=campaign_id or "",
                platform="MOBILE",
                target_ref=package,
                summary={"verified": True, "webview_unsafe": True, "tokens": tokens},
                raw_excerpt=f"WebView indicators: {', '.join(tokens)}",
                tool=tool,
                created_by="mobile_static",
                db=db,
            )
            ev_id = ev["evidence_id"]
            add_finding(
                "WEBVIEW_CONFIG",
                ev_id,
                title=f"Unsafe WebView configuration: {', '.join(tokens)}",
                severity="HIGH",
                evidence_text="Patterns found: " + ", ".join(
                    f"{t} ({len(webview_matches[t])} file(s))" for t in tokens
                ),
                description="Insecure WebView settings can enable file access or JS bridge abuse.",
                remediation="Disable file access, restrict addJavascriptInterface, and validate loaded origins.",
            )

        checked = [
            "EXPORTED_COMPONENT", "DEEP_LINK", "WEBVIEW_CONFIG", "INSECURE_STORAGE",
            "ALLOW_BACKUP", "CLEARTEXT_TRAFFIC", "NETWORK_SECURITY_CONFIG",
            "HARDCODED_SECRET", "CRYPTO_MISUSE", "ROOT_TAMPER_DETECTION",
        ]
        _update_cells(db, proj, campaign_id, package, findings_by_cat, evidence_by_cat, checked)

        all_findings = [f for lst in findings_by_cat.values() for f in lst]
        return {
            "status": "ok",
            "platform": "android",
            "package": package,
            "path": app_path or "",
            "sha256": sha256,
            "tool": tool,
            "app_id": app.id,
            "evidence_id": manifest_ev_id,
            "components": len(components),
            "permissions": len(permissions),
            "deep_links": deep_links,
            "findings": all_findings,
            "finding_categories": sorted(findings_by_cat),
            "cells_updated": CATEGORIES,
        }
    finally:
        if close_db:
            db.close()


def _collect_apk_files(app_path: str) -> Dict[str, str]:
    return _collect_zip_files(
        app_path,
        prefix_filter=lambda nm, low: (
            low.startswith(("assets/", "res/values/", "res/xml/", "res/raw/"))
            or low.endswith(_TEXT_EXTS)
            or low.endswith((".dex", ".so"))
        ),
    )


# ---------------------------------------------------------------------------
# Static analysis - IPA
# ---------------------------------------------------------------------------

def analyze_ipa(
    ipa_path: str,
    project: str,
    campaign_id: str = "",
    fixture: Optional[Dict[str, Any]] = None,
    db=None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    fixture = fixture or {}
    path_exists = bool(ipa_path) and os.path.isfile(ipa_path)

    try:
        if fixture.get("plist") is not None:
            info_raw = fixture.get("plist")
            if isinstance(info_raw, str):
                info = plistlib.loads(info_raw.encode("utf-8"))
            else:
                info = dict(info_raw)
            info.setdefault("bundle_id", fixture.get("package") or "")
            info.setdefault("version", "")
            info.setdefault("name", "")
            info.setdefault("ats_arbitrary_loads", False)
            info.setdefault("url_schemes", [])
            info.setdefault("minimum_os", "")
            info.setdefault("entitlements", {})
        else:
            info = ipa_plist_fallback(ipa_path)
    except Exception as ex:
        return {"status": "PARSE_ERROR", "error": str(ex), "path": ipa_path or ""}

    package = str(info.get("bundle_id") or fixture.get("package") or "").strip()
    if not package:
        base = os.path.basename(ipa_path or "") if ipa_path else ""
        package = os.path.splitext(base)[0] if base else "unknown.bundle"
    info["bundle_id"] = package

    scope = scope_policy.check(proj, ipa_path or package, "ipa", package=package)
    if not scope.get("allowed"):
        return {
            "status": "OUT_OF_SCOPE",
            "reason": scope.get("reason", "OUT_OF_SCOPE"),
            "package": package,
            "path": ipa_path or "",
        }

    sha256 = sha256_file(ipa_path) if path_exists else sha256_bytes(
        json.dumps(fixture or {}, sort_keys=True, default=str).encode("utf-8")
    )
    tool = "ios_plist_offline"
    from backend.worker_exec import is_live_mode
    if is_live_mode(domain="mobile"):
        try:
            from backend.tool_provisioner import ensure
            res = ensure("mob.ios_plist", project=proj)
            if res.get("status") in ("ready", "installed"):
                tool = "mob.ios_plist"
        except Exception:
            pass

    files: Dict[str, str] = {}
    if path_exists:
        files = _collect_zip_files(
            ipa_path,
            prefix_filter=lambda nm, low: (
                low.startswith("payload/") and low.endswith(_TEXT_EXTS)
            ),
        )
    fx_files = fixture.get("files")
    if isinstance(fx_files, dict):
        for k, v in fx_files.items():
            files[str(k)] = v if isinstance(v, str) else str(v)

    ats_arbitrary = bool(info.get("ats_arbitrary_loads"))
    schemes = list(info.get("url_schemes") or [])
    crypto_matches = _scan_tokens(files, CRYPTO_PATTERNS)
    webview_matches = _scan_tokens(files, WEBVIEW_PATTERNS)
    secret_hits_by_file: Dict[str, List[Dict[str, Any]]] = {}
    for fname, content in files.items():
        _redacted, dets = redact_secrets(content)
        if dets:
            secret_hits_by_file[fname] = dets

    summary = {
        "verified": True,
        "package": package,
        "platform": "ios",
        "sha256": sha256,
        "cleartext": ats_arbitrary,
        "deep_link": bool(schemes),
        "url_schemes": schemes,
        "hardcoded_secret": bool(secret_hits_by_file),
        "crypto_misuse": bool(crypto_matches),
        "webview_unsafe": bool(webview_matches),
    }

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        plist_excerpt = json.dumps({
            "bundle_id": package,
            "version": info.get("version", ""),
            "name": info.get("name", ""),
            "minimum_os": info.get("minimum_os", ""),
            "ats_arbitrary_loads": ats_arbitrary,
            "url_schemes": schemes,
        }, sort_keys=True)
        manifest_ev = store_blob(
            proj,
            "MANIFEST_SNIPPET",
            plist_excerpt,
            filename="Info_plist_summary.json",
            campaign_id=campaign_id or "",
            platform="MOBILE",
            target_ref=package,
            summary=summary,
            raw_excerpt=plist_excerpt[:2000],
            tool=tool,
            created_by="mobile_static",
            db=db,
        )
        manifest_ev_id = manifest_ev["evidence_id"]

        app = _upsert_app(
            db, proj, campaign_id, package,
            platform="ios",
            version=str(info.get("version") or ""),
            app_label=str(info.get("name") or ""),
            path=ipa_path or "",
            sha256=sha256,
            debuggable=False,
            allow_backup=False,
            uses_cleartext=ats_arbitrary,
            min_sdk=str(info.get("minimum_os") or ""),
            target_sdk="",
        )
        _replace_components(db, app, [], [], manifest_ev_id=manifest_ev_id)

        findings_by_cat: Dict[str, List[Dict[str, Any]]] = {}
        evidence_by_cat: Dict[str, str] = {}

        def add_finding(cat: str, ev_id: str, **kwargs):
            f = _emit_finding(db, proj, campaign_id, category=cat, evidence_id=ev_id, **kwargs)
            if f:
                findings_by_cat.setdefault(cat, []).append(f)
                evidence_by_cat.setdefault(cat, ev_id)
                return f
            return None

        if ats_arbitrary:
            add_finding(
                "CLEARTEXT_TRAFFIC",
                manifest_ev_id,
                title="App Transport Security allows arbitrary loads",
                severity="HIGH",
                evidence_text="Info.plist NSAppTransportSecurity.NSAllowsArbitraryLoads=true.",
                description="ATS exceptions permit insecure cleartext HTTP connections.",
                remediation="Remove NSAllowsArbitraryLoads and use TLS with strict ATS exceptions.",
            )
        for scheme in schemes:
            add_finding(
                "DEEP_LINK",
                manifest_ev_id,
                title=f"iOS URL scheme registered: {scheme}://",
                severity="MEDIUM",
                evidence_text=f"CFBundleURLTypes registers URL scheme {scheme}.",
                description="Custom URL schemes can be invoked by other apps and may carry untrusted input.",
                remediation="Validate deep-link inputs and consider Universal Links.",
            )

        for fname in sorted(secret_hits_by_file):
            dets = secret_hits_by_file[fname]
            redacted_content, _ = redact_secrets(files.get(fname, ""))
            patterns = sorted({d["pattern"] for d in dets})
            ev = store_blob(
                proj,
                "FILE_ARTIFACT",
                redacted_content,
                filename=(os.path.basename(fname).replace("#", "_") or "file") + ".redacted.txt",
                campaign_id=campaign_id or "",
                platform="MOBILE",
                target_ref=package,
                summary={
                    "verified": True,
                    "hardcoded_secret": True,
                    "file": fname,
                    "patterns": patterns,
                    "count": len(dets),
                },
                raw_excerpt=redacted_content[:1000],
                tool=tool,
                created_by="mobile_static",
                db=db,
            )
            ev_id = ev["evidence_id"]
            text_lines = [f"{d['key']} = {d['redacted']} ({fname}:{d['line']})" for d in dets]
            add_finding(
                "HARDCODED_SECRET",
                ev_id,
                title=f"Hardcoded secret in {fname} ({', '.join(patterns)})",
                severity="HIGH",
                evidence_text="; ".join(text_lines)[:2000],
                description="Hardcoded secrets in the iOS bundle can be extracted by anyone.",
                remediation="Remove secrets from the app bundle, rotate them, and fetch at runtime.",
            )

        if crypto_matches:
            tokens = sorted(crypto_matches)
            ev = store_blob(
                proj, "BINARY_SNIPPET",
                json.dumps({"category": "CRYPTO_MISUSE", "tokens": crypto_matches}, sort_keys=True),
                filename="crypto_misuse.json", campaign_id=campaign_id or "",
                platform="MOBILE", target_ref=package,
                summary={"verified": True, "crypto_misuse": True, "tokens": tokens},
                raw_excerpt=f"Crypto indicators: {', '.join(tokens)}",
                tool=tool, created_by="mobile_static", db=db,
            )
            add_finding(
                "CRYPTO_MISUSE", ev["evidence_id"],
                title=f"Weak cryptography indicators: {', '.join(tokens)}",
                severity="MEDIUM",
                evidence_text="Patterns found: " + ", ".join(
                    f"{t} ({len(crypto_matches[t])} file(s))" for t in tokens
                ),
                description="Use of ECB/DES/MD5/SHA-1 indicates weak cryptographic primitives.",
                remediation="Use modern authenticated encryption and SHA-256+.",
            )

        if webview_matches:
            tokens = sorted(webview_matches)
            ev = store_blob(
                proj, "FILE_ARTIFACT",
                json.dumps({"category": "WEBVIEW_CONFIG", "tokens": webview_matches}, sort_keys=True),
                filename="webview_config.json", campaign_id=campaign_id or "",
                platform="MOBILE", target_ref=package,
                summary={"verified": True, "webview_unsafe": True, "tokens": tokens},
                raw_excerpt=f"WebView indicators: {', '.join(tokens)}",
                tool=tool, created_by="mobile_static", db=db,
            )
            add_finding(
                "WEBVIEW_CONFIG", ev["evidence_id"],
                title=f"Unsafe WebView configuration: {', '.join(tokens)}",
                severity="HIGH",
                evidence_text="Patterns found: " + ", ".join(
                    f"{t} ({len(webview_matches[t])} file(s))" for t in tokens
                ),
                description="Insecure WebView settings can enable file access or JS bridge abuse.",
                remediation="Disable file access and restrict JavaScript bridges/origins.",
            )

        checked = [
            "DEEP_LINK", "WEBVIEW_CONFIG", "CLEARTEXT_TRAFFIC",
            "HARDCODED_SECRET", "CRYPTO_MISUSE",
        ]
        _update_cells(db, proj, campaign_id, package, findings_by_cat, evidence_by_cat, checked)

        all_findings = [f for lst in findings_by_cat.values() for f in lst]
        return {
            "status": "ok",
            "platform": "ios",
            "package": package,
            "path": ipa_path or "",
            "sha256": sha256,
            "tool": tool,
            "app_id": app.id,
            "evidence_id": manifest_ev_id,
            "url_schemes": schemes,
            "findings": all_findings,
            "finding_categories": sorted(findings_by_cat),
        }
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# Role execution
# ---------------------------------------------------------------------------

def _files_from_inputs(inputs: Dict[str, Any]) -> Tuple[str, Dict[str, str]]:
    inputs = inputs or {}
    fixture = inputs.get("fixture") or {}
    app_path = inputs.get("app_path") or inputs.get("path") or fixture.get("app_path") or ""
    files: Dict[str, str] = {}
    if app_path and os.path.isfile(app_path):
        low = str(app_path).lower()
        if low.endswith(".ipa"):
            files = _collect_zip_files(
                app_path,
                prefix_filter=lambda nm, l: l.startswith("payload/") and l.endswith(_TEXT_EXTS),
            )
        else:
            files = _collect_apk_files(app_path)
    fx_files = fixture.get("files") if isinstance(fixture, dict) else None
    if isinstance(fx_files, dict):
        for k, v in fx_files.items():
            files[str(k)] = v if isinstance(v, str) else str(v)
    package = str(
        inputs.get("package")
        or (fixture.get("package") if isinstance(fixture, dict) else "")
        or ""
    )
    if not package and app_path:
        try:
            if str(app_path).lower().endswith(".ipa"):
                package = ipa_plist_fallback(app_path).get("bundle_id", "")
            else:
                package = apk_axml_fallback(app_path).get("package", "")
        except Exception:
            package = os.path.splitext(os.path.basename(app_path))[0]
    return package or "unknown.package", files


async def execute_role(role: str, inputs: Dict[str, Any], project: str, campaign_id: str = "") -> Dict[str, Any]:
    """Offline-first role dispatcher for mobile:* engagement tasks."""
    inputs = inputs or {}
    fixture = inputs.get("fixture") or {}
    norm = (role or "").strip().lower()
    if norm.startswith("mobile:"):
        norm = norm[len("mobile:"):]
    proj = _norm_project(project)
    app_path = inputs.get("app_path") or inputs.get("path") or ""
    package_hint = str(inputs.get("package") or fixture.get("package") or "")

    if norm == "static_manifest":
        low = str(app_path or "").lower()
        platform = str(inputs.get("platform") or fixture.get("platform") or "").lower()
        if low.endswith(".ipa") or platform == "ios":
            res = analyze_ipa(app_path, proj, campaign_id, fixture=fixture)
        else:
            res = analyze_apk(app_path, proj, campaign_id, fixture=fixture)
        res.setdefault("role", "mobile:static_manifest")
        return res

    if norm in ("secret_scan", "crypto_audit", "webview"):
        package, files = _files_from_inputs(inputs)
        package = package_hint or package
        db = SessionLocal()
        try:
            app = (
                db.query(MobileApp)
                .filter(MobileApp.project == proj, MobileApp.package == package)
                .first()
            )
            target_id = package
            findings: List[Dict[str, Any]] = []
            evidence_ids: List[str] = []
            if norm == "secret_scan":
                hits_by_file: Dict[str, List[Dict[str, Any]]] = {}
                for hit in scan_secret_files(files):
                    hits_by_file.setdefault(hit["file"], []).append(hit)
                for fname in sorted(hits_by_file):
                    dets = hits_by_file[fname]
                    redacted_content, _ = redact_secrets(files.get(fname, ""))
                    ev = store_blob(
                        proj, "FILE_ARTIFACT", redacted_content,
                        filename=(os.path.basename(fname).replace("#", "_") or "file") + ".redacted.txt",
                        campaign_id=campaign_id or "", platform="MOBILE", target_ref=package,
                        summary={"verified": True, "hardcoded_secret": True, "file": fname,
                                 "patterns": sorted({d["pattern"] for d in dets}),
                                 "count": len(dets)},
                        raw_excerpt=redacted_content[:1000], tool="mobile_static_offline",
                        created_by="mobile_static", db=db,
                    )
                    evidence_ids.append(ev["evidence_id"])
                    text = "; ".join(f"{d['key']} = {d['redacted']} ({fname}:{d['line']})" for d in dets)
                    f = _emit_finding(
                        db, proj, campaign_id, title=f"Hardcoded secret in {fname}",
                        severity="HIGH", category="HARDCODED_SECRET", evidence_id=ev["evidence_id"],
                        evidence_text=text[:2000],
                        description="Hardcoded secret detected in application files.",
                        remediation="Remove secrets from the bundle and rotate them.",
                    )
                    if f:
                        findings.append(f)
                checked = ["HARDCODED_SECRET"]
                findings_by_cat = {"HARDCODED_SECRET": findings} if findings else {}
                ev_by_cat = {"HARDCODED_SECRET": evidence_ids[0]} if evidence_ids else {}
            elif norm == "crypto_audit":
                matches = _scan_tokens(files, CRYPTO_PATTERNS)
                findings_by_cat = {}
                ev_by_cat = {}
                checked = ["CRYPTO_MISUSE"]
                if matches:
                    tokens = sorted(matches)
                    ev = store_blob(
                        proj, "BINARY_SNIPPET",
                        json.dumps({"category": "CRYPTO_MISUSE", "tokens": matches}, sort_keys=True),
                        filename="crypto_misuse.json", campaign_id=campaign_id or "",
                        platform="MOBILE", target_ref=package,
                        summary={"verified": True, "crypto_misuse": True, "tokens": tokens},
                        raw_excerpt=f"Crypto indicators: {', '.join(tokens)}",
                        tool="mobile_static_offline", created_by="mobile_static", db=db,
                    )
                    evidence_ids.append(ev["evidence_id"])
                    f = _emit_finding(
                        db, proj, campaign_id,
                        title=f"Weak cryptography indicators: {', '.join(tokens)}",
                        severity="MEDIUM", category="CRYPTO_MISUSE", evidence_id=ev["evidence_id"],
                        evidence_text="Patterns found: " + ", ".join(
                            f"{t} ({len(matches[t])} file(s))" for t in tokens
                        ),
                        description="Weak cryptographic indicators found.",
                        remediation="Use modern authenticated encryption and SHA-256+.",
                    )
                    if f:
                        findings.append(f)
                    findings_by_cat["CRYPTO_MISUSE"] = findings
                    ev_by_cat["CRYPTO_MISUSE"] = ev["evidence_id"]
            else:  # webview
                matches = _scan_tokens(files, WEBVIEW_PATTERNS)
                flags = {}
                if isinstance(fixture, dict) and isinstance(fixture.get("webview"), dict):
                    flags = {k: v for k, v in fixture["webview"].items() if v}
                findings_by_cat = {}
                ev_by_cat = {}
                checked = ["WEBVIEW_CONFIG"]
                if matches or flags:
                    ev = store_blob(
                        proj, "FILE_ARTIFACT",
                        json.dumps({"category": "WEBVIEW_CONFIG", "tokens": matches, "flags": flags},
                                   sort_keys=True, default=str),
                        filename="webview_config.json", campaign_id=campaign_id or "",
                        platform="MOBILE", target_ref=package,
                        summary={"verified": True, "webview_unsafe": True,
                                 "tokens": sorted(matches), "flags": sorted(flags)},
                        raw_excerpt=f"WebView indicators: {sorted(matches)} flags={sorted(flags)}",
                        tool="mobile_static_offline", created_by="mobile_static", db=db,
                    )
                    evidence_ids.append(ev["evidence_id"])
                    f = _emit_finding(
                        db, proj, campaign_id,
                        title="Unsafe WebView configuration detected",
                        severity="HIGH", category="WEBVIEW_CONFIG", evidence_id=ev["evidence_id"],
                        evidence_text=f"WebView tokens={sorted(matches)} flags={sorted(flags)}",
                        description="Insecure WebView configuration can enable file/JS bridge abuse.",
                        remediation="Disable file access and restrict JavaScript bridges/origins.",
                    )
                    if f:
                        findings.append(f)
                    findings_by_cat["WEBVIEW_CONFIG"] = findings
                    ev_by_cat["WEBVIEW_CONFIG"] = ev["evidence_id"]

            _update_cells(db, proj, campaign_id, target_id, findings_by_cat, ev_by_cat, checked)
            return {
                "status": "ok",
                "role": f"mobile:{norm}",
                "package": target_id,
                "app_id": app.id if app else None,
                "findings": findings,
                "evidence_ids": evidence_ids,
            }
        finally:
            db.close()

    if norm == "dynamic_component":
        from backend.mobile_dynamic import run_dynamic
        package = package_hint or "unknown.package"
        deeplink = inputs.get("deeplink") or inputs.get("deep_link") or fixture.get("deeplink")
        serial = inputs.get("serial") or fixture.get("serial")
        res = run_dynamic(
            proj, package, deeplink=deeplink, serial=serial,
            campaign_id=campaign_id, fixture=fixture or None,
        )
        res.setdefault("role", "mobile:dynamic_component")
        return res

    if norm == "network_capture":
        package = package_hint or "unknown.package"
        logs: List[Dict[str, Any]] = []
        fx_logs = fixture.get("http_logs") if isinstance(fixture, dict) else None
        for item in (fx_logs or []):
            if isinstance(item, dict):
                logs.append(item)
            elif isinstance(item, str):
                logs.append({"url": item})
        if not logs:
            dbq = SessionLocal()
            try:
                rows = dbq.query(HttpLog).filter(HttpLog.project == proj).order_by(HttpLog.id.desc()).limit(200).all()
                for row in rows:
                    logs.append({"url": row.url, "method": row.method, "status_code": row.status_code,
                                 "host": row.host, "id": row.id})
            finally:
                dbq.close()
        cleartext_logs = [
            l for l in logs if str(l.get("url") or "").lower().startswith("http://")
        ]
        db = SessionLocal()
        try:
            findings: List[Dict[str, Any]] = []
            evidence_ids: List[str] = []
            if cleartext_logs:
                urls = [str(l.get("url") or "") for l in cleartext_logs][:100]
                ev = store_blob(
                    proj, "TOOL_OUTPUT", json.dumps({"cleartext_urls": urls}, sort_keys=True),
                    filename="mobile_cleartext_traffic.json", campaign_id=campaign_id or "",
                    platform="MOBILE", target_ref=package,
                    summary={"verified": True, "cleartext": True, "count": len(urls)},
                    raw_excerpt="\n".join(urls)[:1000],
                    tool="mobile_static_offline", created_by="mobile_static", db=db,
                )
                evidence_ids.append(ev["evidence_id"])
                f = _emit_finding(
                    db, proj, campaign_id,
                    title=f"Cleartext HTTP traffic observed ({len(urls)} request(s))",
                    severity="HIGH", category="CLEARTEXT_TRAFFIC", evidence_id=ev["evidence_id"],
                    evidence_text="; ".join(urls)[:2000],
                    description="App traffic observed over cleartext HTTP.",
                    remediation="Enforce HTTPS/TLS and disable cleartext traffic.",
                )
                if f:
                    findings.append(f)
                findings_by_cat = {"CLEARTEXT_TRAFFIC": findings}
                ev_by_cat = {"CLEARTEXT_TRAFFIC": ev["evidence_id"]}
            else:
                findings_by_cat = {}
                ev_by_cat = {}
            _update_cells(db, proj, campaign_id, package, findings_by_cat, ev_by_cat,
                          ["CLEARTEXT_TRAFFIC"])
            return {
                "status": "ok",
                "role": "mobile:network_capture",
                "package": package,
                "logs_seen": len(logs),
                "cleartext_logs": len(cleartext_logs),
                "findings": findings,
            }
        finally:
            db.close()

    return {"status": "error", "role": role, "reason": "UNKNOWN_ROLE"}


# ---------------------------------------------------------------------------
# Engagement planning
# ---------------------------------------------------------------------------

def build_plan(project: str, campaign_id: str, target: str) -> List[Dict[str, Any]]:
    """Builds mobile:* task specs and seeds the 13 MOBILE coverage cells."""
    proj = _norm_project(project)
    target = str(target or "").strip()
    low = target.lower()
    platform = "ios" if low.endswith(".ipa") else "android"
    app_path = target
    sha256 = ""
    manifest = None
    package = ""

    if low.startswith("mobile://"):
        package = target[len("mobile://"):].strip("/") or "unknown.package"
        platform = "android"
        app_path = ""
    elif target and os.path.isfile(target):
        try:
            if low.endswith(".ipa"):
                info = ipa_plist_fallback(target)
                package = str(info.get("bundle_id") or "")
            else:
                manifest = apk_axml_fallback(target)
                package = str(manifest.get("package") or "")
            sha256 = sha256_file(target)
        except Exception:
            package = ""
    if not package:
        base = os.path.basename(target.rstrip("/\\")) if target else ""
        package = os.path.splitext(base)[0] if base else "unknown.package"
    package = package or "unknown.package"

    db = SessionLocal()
    try:
        _upsert_app(
            db, proj, campaign_id, package,
            platform=platform,
            version=str((manifest or {}).get("version") or ""),
            app_label=str((manifest or {}).get("app_label") or ""),
            path=app_path,
            sha256=sha256,
            debuggable=bool((manifest or {}).get("debuggable")),
            allow_backup=bool((manifest or {}).get("allow_backup")),
            uses_cleartext=bool((manifest or {}).get("uses_cleartext")),
            min_sdk=str((manifest or {}).get("min_sdk") or ""),
            target_sdk=str((manifest or {}).get("target_sdk") or ""),
        )
        ensure_cells(proj, campaign_id, "MOBILE", package, target_kind="app", db=db)
    finally:
        db.close()

    base_inputs = {
        "kind": "mobile",
        "platform": platform,
        "package": package,
        "app_path": app_path,
    }
    specs: List[Dict[str, Any]] = [
        {
            "role": "mobile:static_manifest",
            "objective": f"Inspect {package} manifest/components and seed mobile findings.",
            "dedupe_key": f"mobile:{package}:static_manifest",
            "priority": 10,
            "inputs": dict(base_inputs),
        },
        {
            "role": "mobile:secret_scan",
            "objective": f"Scan {package} packaged files for hardcoded secrets (redacted).",
            "dedupe_key": f"mobile:{package}:secret_scan",
            "priority": 20,
            "inputs": dict(base_inputs),
        },
        {
            "role": "mobile:crypto_audit",
            "objective": f"Audit {package} for weak crypto / insecure WebView APIs.",
            "dedupe_key": f"mobile:{package}:crypto_audit",
            "priority": 25,
            "inputs": dict(base_inputs),
        },
        {
            "role": "mobile:webview",
            "objective": f"Review {package} WebView configuration flags.",
            "dedupe_key": f"mobile:{package}:webview",
            "priority": 30,
            "inputs": dict(base_inputs),
        },
    ]
    if platform != "ios":
        specs.append({
            "role": "mobile:dynamic_component",
            "objective": f"Probe exported components / deep links of {package} on a device.",
            "dedupe_key": f"mobile:{package}:dynamic_component",
            "priority": 35,
            "inputs": dict(base_inputs),
        })
    specs.append({
        "role": "mobile:network_capture",
        "objective": f"Correlate captured HTTP traffic for {package} and flag cleartext.",
        "dedupe_key": f"mobile:{package}:network_capture",
        "priority": 40,
        "inputs": dict(base_inputs),
    })
    return specs
