"""
Proxsynth Target Classifier — detects the platform for engage/recon/audit.

Platforms: web, network, ad, mobile, firmware, ot.
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Dict, Optional

_PLATFORMS = ("auto", "web", "network", "ad", "mobile", "firmware", "ot")
_AD_PORTS = {88, 389, 636, 3268, 3269, 464, 445, 5985, 9389}
_FW_EXT = (".bin", ".img", ".trx", ".squashfs", ".ubi", ".chk", ".rom", ".fw", ".fit", ".itb")
_PCAP_EXT = (".pcap", ".pcapng", ".cap")
_MOBILE_EXT = (".apk", ".ipa", ".aab", ".xapk")
_IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$")


def _looks_like_path(value: str) -> bool:
    v = value.replace("\\", "/")
    if os.path.exists(value):
        return True
    if re.match(r"^[A-Za-z]:/", v):
        return True
    return "/" in v and not v.startswith(("http://", "https://", "ot://"))


def _looks_like_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value.strip(), strict=False)
        return "/" in value.strip()
    except Exception:
        return False


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except Exception:
        return False


def classify_target(target: str, platform: Optional[str] = None) -> Dict[str, Any]:
    p = (platform or "auto").strip().lower()
    raw = (target or "").strip()
    low = raw.lower()

    if p in _PLATFORMS and p not in ("auto", "web"):
        return {"platform": p, "mode": _default_mode(p, raw), "normalized": _strip_scheme(raw, p), "reason": "explicit_platform"}

    if low.startswith("ad://"):
        return {"platform": "ad", "mode": "ad", "normalized": raw[5:], "reason": "ad_scheme"}
    if low.startswith("mobile://"):
        return {"platform": "mobile", "mode": "mobile", "normalized": raw[9:], "reason": "mobile_scheme"}
    if low.startswith("firmware://"):
        rest = raw[11:]
        return {"platform": "firmware", "mode": "firmware", "normalized": rest, "reason": "firmware_scheme"}
    if low.startswith("ot://"):
        return {"platform": "ot", "mode": "ot", "normalized": raw[5:], "reason": "ot_scheme"}

    base = os.path.basename(low.replace("\\", "/"))

    if base.endswith(_MOBILE_EXT):
        return {"platform": "mobile", "mode": "apk" if base.endswith((".apk", ".aab", ".xapk")) else "ipa",
                "normalized": raw, "reason": "mobile_extension"}
    if base.endswith(_PCAP_EXT):
        return {"platform": "ot", "mode": "pcap", "normalized": raw, "reason": "pcap_extension"}
    if base.endswith(_FW_EXT) or low.endswith(".tar.gz") or low.endswith(".tar"):
        if _looks_like_path(raw) or base.endswith(_FW_EXT):
            return {"platform": "firmware", "mode": "firmware", "normalized": raw, "reason": "firmware_extension"}

    if _looks_like_cidr(raw):
        return {"platform": "network", "mode": "cidr", "normalized": raw, "reason": "cidr"}

    if low.startswith(("http://", "https://")):
        return {"platform": "web", "mode": "web", "normalized": raw, "reason": "http_url"}

    # host:port with an AD service port
    m = re.match(r"^(?:[a-z0-9._-]+|\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$", raw, re.I)
    if m:
        port = int(m.group(1))
        host = raw.rsplit(":", 1)[0]
        if port in _AD_PORTS and not _is_ip(host):
            return {"platform": "ad", "mode": "ad", "normalized": host, "reason": f"ad_port_{port}"}
        return {"platform": "network", "mode": "host_port", "normalized": raw, "reason": "host_port"}

    if _IP_HOST_RE.match(raw) or _is_ip(raw):
        return {"platform": "network", "mode": "ip", "normalized": raw.split(":")[0], "reason": "ip_address"}

    if raw.lower().startswith(("smb://", "ldap://", "ldaps://", "kerberos://")):
        return {"platform": "ad", "mode": "ad", "normalized": raw, "reason": "ad_service_scheme"}

    if p == "web":
        return {"platform": "web", "mode": "web", "normalized": raw, "reason": "explicit_web"}

    # bare domain defaults to web recon (existing behaviour)
    if re.match(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$", low):
        return {"platform": "web", "mode": "domain", "normalized": raw, "reason": "domain_default_web"}

    return {"platform": "web", "mode": "web", "normalized": raw, "reason": "default_web"}


def _default_mode(platform: str, raw: str) -> str:
    if platform == "network":
        return "ports"
    if platform == "ot" and raw.lower().endswith(_PCAP_EXT):
        return "pcap"
    return platform


def _strip_scheme(raw: str, platform: str) -> str:
    prefix = f"{platform}://"
    return raw[len(prefix):] if raw.lower().startswith(prefix) else raw
