"""
Proxsynth Tool Catalog — allowlist of external Kali tools per capability.

Adapters reference a capability id only; package names never come from agent input.
Resolution order: apt (Kali) -> pipx (isolated venv) -> pure-Python fallback -> SKIPPED_NO_TOOL.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# capability_id -> spec
CAPABILITIES: Dict[str, Dict[str, Any]] = {
    # ---------------- NETWORK ----------------
    "net.port_scan": {"domain": "NETWORK", "binary": "nmap", "apt_pkg": "nmap", "pipx_pkg": "",
                      "version_cmd": ["nmap", "--version"], "min_version": "", "output_mode": "xml",
                      "fallback_py": "backend.network_scanner.scan_target_ports", "platforms": ["linux"]},
    "net.banner": {"domain": "NETWORK", "binary": "nmap", "apt_pkg": "nmap", "pipx_pkg": "",
                   "version_cmd": ["nmap", "--version"], "min_version": "", "output_mode": "xml",
                   "fallback_py": "backend.network_scanner.grab_service_banner", "platforms": ["linux"]},
    "net.udp_probe": {"domain": "NETWORK", "binary": "nmap", "apt_pkg": "nmap", "pipx_pkg": "",
                      "version_cmd": ["nmap", "--version"], "min_version": "", "output_mode": "xml",
                      "fallback_py": "backend.domain_network.udp_probe_fallback", "platforms": ["linux"]},
    "net.smb": {"domain": "NETWORK", "binary": "nxc", "apt_pkg": "netexec", "pipx_pkg": "netexec",
                "version_cmd": ["nxc", "--version"], "min_version": "", "output_mode": "json",
                "fallback_py": "backend.domain_network.smb_negotiate_fallback", "platforms": ["linux"]},
    "net.ldap_anon": {"domain": "NETWORK", "binary": "ldapsearch", "apt_pkg": "ldap-utils", "pipx_pkg": "",
                      "version_cmd": ["ldapsearch", "-VV"], "min_version": "", "output_mode": "ldif",
                      "fallback_py": "", "platforms": ["linux"]},
    "net.enum4linux": {"domain": "NETWORK", "binary": "enum4linux-ng", "apt_pkg": "enum4linux-ng", "pipx_pkg": "enum4linux-ng",
                       "version_cmd": ["enum4linux-ng", "-h"], "min_version": "", "output_mode": "json",
                       "fallback_py": "", "platforms": ["linux"]},
    "net.snmp": {"domain": "NETWORK", "binary": "snmpwalk", "apt_pkg": "snmp", "pipx_pkg": "",
                 "version_cmd": ["snmpwalk", "-V"], "min_version": "", "output_mode": "text",
                 "fallback_py": "backend.domain_network.snmp_fallback", "platforms": ["linux"]},
    "net.nfs": {"domain": "NETWORK", "binary": "showmount", "apt_pkg": "nfs-common", "pipx_pkg": "",
                "version_cmd": ["showmount", "--version"], "min_version": "", "output_mode": "text",
                "fallback_py": "", "platforms": ["linux"]},
    "net.dns_axfr": {"domain": "NETWORK", "binary": "dig", "apt_pkg": "dnsutils", "pipx_pkg": "",
                     "version_cmd": ["dig", "-v"], "min_version": "", "output_mode": "text",
                     "fallback_py": "backend.domain_network.dns_axfr_fallback", "platforms": ["linux"]},
    "net.tls": {"domain": "NETWORK", "binary": "testssl.sh", "apt_pkg": "testssl.sh", "pipx_pkg": "",
                "version_cmd": ["testssl.sh", "--version"], "min_version": "", "output_mode": "json",
                "fallback_py": "backend.domain_network.tls_handshake_fallback", "platforms": ["linux"]},
    # ---------------- AD ----------------
    "ad.discovery": {"domain": "AD", "binary": "dig", "apt_pkg": "dnsutils", "pipx_pkg": "",
                     "version_cmd": ["dig", "-v"], "min_version": "", "output_mode": "text",
                     "fallback_py": "backend.ad_graph.dns_srv_lookup", "platforms": ["linux"]},
    "ad.smb_domain": {"domain": "AD", "binary": "nxc", "apt_pkg": "netexec", "pipx_pkg": "netexec",
                      "version_cmd": ["nxc", "--version"], "min_version": "", "output_mode": "json",
                      "fallback_py": "", "platforms": ["linux"]},
    "ad.anon_enum": {"domain": "AD", "binary": "enum4linux-ng", "apt_pkg": "enum4linux-ng", "pipx_pkg": "enum4linux-ng",
                     "version_cmd": ["enum4linux-ng", "-h"], "min_version": "", "output_mode": "json",
                     "fallback_py": "backend.ad_graph.ldap_rootdse_fallback", "platforms": ["linux"]},
    "ad.asrep_roast": {"domain": "AD", "binary": "impacket-GetNPUsers", "apt_pkg": "impacket-scripts", "pipx_pkg": "impacket",
                       "version_cmd": ["impacket-GetNPUsers"], "min_version": "", "output_mode": "json",
                       "fallback_py": "", "platforms": ["linux"]},
    "ad.kerberoast": {"domain": "AD", "binary": "impacket-GetUserSPNs", "apt_pkg": "impacket-scripts", "pipx_pkg": "impacket",
                      "version_cmd": ["impacket-GetUserSPNs"], "min_version": "", "output_mode": "json",
                      "fallback_py": "", "platforms": ["linux"]},
    "ad.bloodhound": {"domain": "AD", "binary": "bloodhound-python", "apt_pkg": "bloodhound.py", "pipx_pkg": "bloodhound",
                      "version_cmd": ["bloodhound-python", "--version"], "min_version": "", "output_mode": "zip",
                      "fallback_py": "", "platforms": ["linux"]},
    "ad.certipy": {"domain": "AD", "binary": "certipy", "apt_pkg": "certipy-ad", "pipx_pkg": "certipy-ad",
                   "version_cmd": ["certipy", "-version"], "min_version": "", "output_mode": "json",
                   "fallback_py": "", "platforms": ["linux"]},
    "ad.delegation": {"domain": "AD", "binary": "impacket-findDelegation", "apt_pkg": "impacket-scripts", "pipx_pkg": "impacket",
                      "version_cmd": ["impacket-findDelegation"], "min_version": "", "output_mode": "text",
                      "fallback_py": "backend.ad_graph.ldap_rootdse_fallback", "platforms": ["linux"]},
    "ad.acl_path": {"domain": "AD", "binary": "", "apt_pkg": "", "pipx_pkg": "",
                    "version_cmd": [], "min_version": "", "output_mode": "json",
                    "fallback_py": "backend.ad_graph.acl_abuse_paths", "platforms": ["python"]},
    # ---------------- MOBILE ----------------
    "mob.apktool": {"domain": "MOBILE", "binary": "apktool", "apt_pkg": "apktool", "pipx_pkg": "",
                    "version_cmd": ["apktool", "--version"], "min_version": "", "output_mode": "dir",
                    "fallback_py": "backend.mobile_static.apk_axml_fallback", "platforms": ["linux"]},
    "mob.jadx": {"domain": "MOBILE", "binary": "jadx", "apt_pkg": "jadx", "pipx_pkg": "",
                 "version_cmd": ["jadx", "--version"], "min_version": "", "output_mode": "dir",
                 "fallback_py": "backend.mobile_static.apk_axml_fallback", "platforms": ["linux"]},
    "mob.aapt": {"domain": "MOBILE", "binary": "aapt", "apt_pkg": "aapt", "pipx_pkg": "",
                 "version_cmd": ["aapt", "version"], "min_version": "", "output_mode": "text",
                 "fallback_py": "backend.mobile_static.apk_axml_fallback", "platforms": ["linux"]},
    "mob.adb": {"domain": "MOBILE", "binary": "adb", "apt_pkg": "adb", "pipx_pkg": "",
                "version_cmd": ["adb", "version"], "min_version": "", "output_mode": "text",
                "fallback_py": "", "platforms": ["linux"]},
    "mob.frida": {"domain": "MOBILE", "binary": "frida", "apt_pkg": "frida-tools", "pipx_pkg": "frida-tools",
                  "version_cmd": ["frida", "--version"], "min_version": "", "output_mode": "json",
                  "fallback_py": "", "platforms": ["linux"]},
    "mob.ios_plist": {"domain": "MOBILE", "binary": "plistutil", "apt_pkg": "libplist-utils", "pipx_pkg": "",
                      "version_cmd": ["plistutil", "--version"], "min_version": "", "output_mode": "xml",
                      "fallback_py": "backend.mobile_static.ipa_plist_fallback", "platforms": ["linux"]},
    # ---------------- FIRMWARE ----------------
    "fw.identify": {"domain": "FIRMWARE", "binary": "binwalk", "apt_pkg": "binwalk", "pipx_pkg": "",
                    "version_cmd": ["binwalk", "--version"], "min_version": "", "output_mode": "text",
                    "fallback_py": "backend.firmware_pipeline.magic_identify", "platforms": ["linux"]},
    "fw.extract": {"domain": "FIRMWARE", "binary": "unsquashfs", "apt_pkg": "squashfs-tools", "pipx_pkg": "ubi_reader",
                   "version_cmd": ["unsquashfs", "-version"], "min_version": "", "output_mode": "dir",
                   "fallback_py": "backend.firmware_pipeline.archive_extract_fallback", "platforms": ["linux"]},
    "fw.checksec": {"domain": "FIRMWARE", "binary": "checksec", "apt_pkg": "checksec", "pipx_pkg": "",
                    "version_cmd": ["checksec", "--version"], "min_version": "", "output_mode": "json",
                    "fallback_py": "backend.firmware_pipeline.checksec_fallback", "platforms": ["linux"]},
    "fw.cve": {"domain": "FIRMWARE", "binary": "cve-bin-tool", "apt_pkg": "", "pipx_pkg": "cve-bin-tool",
               "version_cmd": ["cve-bin-tool", "--version"], "min_version": "", "output_mode": "json",
               "fallback_py": "backend.cve_correlator.match_components", "platforms": ["linux"]},
    "fw.emulate": {"domain": "FIRMWARE", "binary": "qemu-mipsel-static", "apt_pkg": "qemu-user-static", "pipx_pkg": "",
                   "version_cmd": ["qemu-mipsel-static", "--version"], "min_version": "", "output_mode": "text",
                   "fallback_py": "", "platforms": ["linux"]},
    # ---------------- OT ----------------
    "ot.pcap": {"domain": "OT", "binary": "tshark", "apt_pkg": "tshark", "pipx_pkg": "",
                "version_cmd": ["tshark", "--version"], "min_version": "", "output_mode": "json",
                "fallback_py": "backend.ot_pcap.pcap_parse_fallback", "platforms": ["linux"]},
    "ot.modbus": {"domain": "OT", "binary": "python3", "apt_pkg": "python3-pymodbus", "pipx_pkg": "pymodbus",
                  "version_cmd": ["python3", "-c", "import pymodbus; print(pymodbus.__version__)"],
                  "python_module": "pymodbus",
                  "min_version": "", "output_mode": "json",
                  "fallback_py": "backend.domain_ot.modbus_raw_fallback", "platforms": ["linux"]},
    "ot.s7": {"domain": "OT", "binary": "python3", "apt_pkg": "python3-snap7", "pipx_pkg": "python-snap7",
              "version_cmd": ["python3", "-c", "import snap7; print('ok')"], "python_module": "snap7",
              "min_version": "",
              "output_mode": "json", "fallback_py": "", "platforms": ["linux"]},
    "ot.dnp3": {"domain": "OT", "binary": "python3", "apt_pkg": "", "pipx_pkg": "pydnp3",
                "version_cmd": ["python3", "-c", "import pydnp3"], "python_module": "pydnp3",
                "min_version": "", "output_mode": "json",
                "fallback_py": "", "platforms": ["linux"]},
    "ot.bacnet": {"domain": "OT", "binary": "python3", "apt_pkg": "", "pipx_pkg": "bacpypes3",
                  "version_cmd": ["python3", "-c", "import bacpypes3"], "python_module": "bacpypes3",
                  "min_version": "", "output_mode": "json",
                  "fallback_py": "", "platforms": ["linux"]},
    "ot.enip": {"domain": "OT", "binary": "python3", "apt_pkg": "", "pipx_pkg": "pycomm3",
                "version_cmd": ["python3", "-c", "import pycomm3"], "python_module": "pycomm3",
                "min_version": "", "output_mode": "json",
                "fallback_py": "", "platforms": ["linux"]},
    "ot.opcua": {"domain": "OT", "binary": "python3", "apt_pkg": "", "pipx_pkg": "asyncua",
                 "version_cmd": ["python3", "-c", "import asyncua"], "python_module": "asyncua",
                 "min_version": "", "output_mode": "json",
                 "fallback_py": "", "platforms": ["linux"]},
    # ---------------- WEB ----------------
    "web.http_probe": {"domain": "WEB", "binary": "httpx", "apt_pkg": "httpx-toolkit", "pipx_pkg": "",
                       "version_cmd": ["httpx", "-version"], "min_version": "", "output_mode": "json",
                       "fallback_py": "", "platforms": ["linux"], "proxy_aware": True},
    "web.http_fetch": {"domain": "WEB", "binary": "curl", "apt_pkg": "curl", "pipx_pkg": "",
                       "version_cmd": ["curl", "--version"], "min_version": "", "output_mode": "text",
                       "fallback_py": "", "platforms": ["linux"], "proxy_aware": True},
    "web.tls_audit": {"domain": "WEB", "binary": "testssl.sh", "apt_pkg": "testssl.sh", "pipx_pkg": "",
                      "version_cmd": ["testssl.sh", "--version"], "min_version": "", "output_mode": "json",
                      "fallback_py": "backend.domain_network.tls_handshake_fallback", "platforms": ["linux"]},
    "web.dns_lookup": {"domain": "WEB", "binary": "dig", "apt_pkg": "dnsutils", "pipx_pkg": "",
                       "version_cmd": ["dig", "-v"], "min_version": "", "output_mode": "text",
                       "fallback_py": "backend.domain_network.dns_axfr_fallback", "platforms": ["linux"]},
}

# Declarative decision metadata keyed by capability id. A safe-default helper below
# fills any missing field so existing adapters and callers never break.
_CAPABILITY_DECISIONS: Dict[str, Dict[str, Any]] = {
    # NETWORK
    "net.port_scan": {"scope_types": ["network"], "noise_level": "medium", "requires_hitl": False,
                      "use_when": "Use when you need to discover open TCP/UDP ports on a scoped host before deeper service enumeration."},
    "net.banner": {"scope_types": ["network"], "noise_level": "low", "requires_hitl": False,
                   "use_when": "Use when you need to fingerprint a service by reading its banner on a known open port."},
    "net.udp_probe": {"scope_types": ["network"], "noise_level": "medium", "requires_hitl": False,
                      "use_when": "Use when UDP services (SNMP, DNS, NTP, TFTP) must be discovered or fingerprinted."},
    "net.smb": {"scope_types": ["network"], "noise_level": "medium", "requires_hitl": False,
                "use_when": "Use when you need SMB signing, dialect, shares, or host information from a Windows/Samba target."},
    "net.ldap_anon": {"scope_types": ["network"], "noise_level": "low", "requires_hitl": False,
                      "use_when": "Use when checking whether a directory server permits anonymous LDAP bind and rootDSE enumeration."},
    "net.enum4linux": {"scope_types": ["network"], "noise_level": "medium", "requires_hitl": False,
                       "use_when": "Use when enumerating SMB/NetBIOS users, shares, groups, and policies on a legacy Windows host."},
    "net.snmp": {"scope_types": ["network"], "noise_level": "low", "requires_hitl": False,
                 "use_when": "Use when a device is suspected of exposing SNMP with default or weak community strings."},
    "net.nfs": {"scope_types": ["network"], "noise_level": "low", "requires_hitl": False,
                "use_when": "Use when checking NFS servers for exported filesystems reachable by the current host."},
    "net.dns_axfr": {"scope_types": ["network"], "noise_level": "low", "requires_hitl": False,
                     "use_when": "Use when testing whether authoritative DNS servers allow an unauthenticated zone transfer."},
    "net.tls": {"scope_types": ["network"], "noise_level": "medium", "requires_hitl": False,
                "use_when": "Use when auditing TLS protocol versions, cipher suites, and certificate weaknesses on a service."},
    # AD
    "ad.discovery": {"scope_types": ["ad"], "noise_level": "passive", "requires_hitl": False,
                     "use_when": "Use when locating Active Directory domain controllers and SRV records from DNS."},
    "ad.smb_domain": {"scope_types": ["ad"], "noise_level": "medium", "requires_hitl": False,
                      "use_when": "Use when querying domain SMB shares, sign-in policy, or host info with domain context."},
    "ad.anon_enum": {"scope_types": ["ad"], "noise_level": "low", "requires_hitl": False,
                     "use_when": "Use when enumerating AD information available without credentials (null session, rootDSE)."},
    "ad.asrep_roast": {"scope_types": ["ad"], "noise_level": "medium", "requires_hitl": False,
                       "use_when": "Use when enumerating AD accounts susceptible to AS-REP roasting without pre-authentication."},
    "ad.kerberoast": {"scope_types": ["ad"], "noise_level": "high", "requires_hitl": True,
                      "use_when": "Use when authorized testing targets service accounts with SPNs that may yield crackable TGS tickets."},
    "ad.bloodhound": {"scope_types": ["ad"], "noise_level": "high", "requires_hitl": False,
                      "use_when": "Use when collecting AD object, group, and ACL data for attack-path analysis."},
    "ad.certipy": {"scope_types": ["ad"], "noise_level": "medium", "requires_hitl": False,
                   "use_when": "Use when enumerating AD Certificate Services templates and enrollment misconfigurations."},
    "ad.delegation": {"scope_types": ["ad"], "noise_level": "low", "requires_hitl": False,
                      "use_when": "Use when finding constrained or unconstrained Kerberos delegation relationships in AD."},
    "ad.acl_path": {"scope_types": ["ad"], "noise_level": "passive", "requires_hitl": False,
                    "use_when": "Use when computing AD ACL abuse paths from previously collected BloodHound/object data."},
    # MOBILE
    "mob.apktool": {"scope_types": ["mobile"], "noise_level": "passive", "requires_hitl": False,
                    "use_when": "Use when decoding an Android APK manifest and resources for static analysis."},
    "mob.jadx": {"scope_types": ["mobile"], "noise_level": "passive", "requires_hitl": False,
                 "use_when": "Use when decompiling Android DEX bytecode into readable Java source for static review."},
    "mob.aapt": {"scope_types": ["mobile"], "noise_level": "passive", "requires_hitl": False,
                 "use_when": "Use when extracting APK package metadata, permissions, and badging with aapt."},
    "mob.adb": {"scope_types": ["mobile"], "noise_level": "low", "requires_hitl": False,
                "use_when": "Use when interacting with an authorized Android device or emulator over ADB."},
    "mob.frida": {"scope_types": ["mobile"], "noise_level": "high", "requires_hitl": True,
                  "use_when": "Use when running authorized dynamic instrumentation hooks against a mobile app at runtime."},
    "mob.ios_plist": {"scope_types": ["mobile"], "noise_level": "passive", "requires_hitl": False,
                      "use_when": "Use when converting or inspecting an iOS IPA Info.plist for static analysis."},
    # FIRMWARE
    "fw.identify": {"scope_types": ["firmware"], "noise_level": "passive", "requires_hitl": False,
                    "use_when": "Use when identifying the magic signature and embedded filesystem of a firmware image."},
    "fw.extract": {"scope_types": ["firmware"], "noise_level": "passive", "requires_hitl": False,
                   "use_when": "Use when extracting a staged firmware image's filesystem for offline inspection."},
    "fw.checksec": {"scope_types": ["firmware"], "noise_level": "passive", "requires_hitl": False,
                    "use_when": "Use when checking firmware binaries for enabled exploit mitigations (NX, PIE, Canary, RELRO)."},
    "fw.cve": {"scope_types": ["firmware"], "noise_level": "passive", "requires_hitl": False,
               "use_when": "Use when correlating extracted firmware components against known vulnerability feeds."},
    "fw.emulate": {"scope_types": ["firmware"], "noise_level": "low", "requires_hitl": False,
                   "use_when": "Use when emulating an extracted firmware binary with QEMU user-mode for behavior inspection."},
    # OT
    "ot.pcap": {"scope_types": ["ot"], "noise_level": "passive", "requires_hitl": False,
                "use_when": "Use when parsing an OT protocol packet capture (Modbus/S7/DNP3) for endpoints and flows."},
    "ot.modbus": {"scope_types": ["ot"], "noise_level": "low", "requires_hitl": False,
                  "use_when": "Use when reading Modbus registers or coil state from an authorized PLC endpoint."},
    "ot.s7": {"scope_types": ["ot"], "noise_level": "low", "requires_hitl": False,
              "use_when": "Use when probing Siemens S7 PLC metadata and CPU state on an authorized OT segment."},
    "ot.dnp3": {"scope_types": ["ot"], "noise_level": "low", "requires_hitl": False,
                "use_when": "Use when inspecting DNP3 outstation capabilities and points on an authorized OT endpoint."},
    "ot.bacnet": {"scope_types": ["ot"], "noise_level": "low", "requires_hitl": False,
                  "use_when": "Use when enumerating BACnet devices and objects on an authorized building-automation network."},
    "ot.enip": {"scope_types": ["ot"], "noise_level": "low", "requires_hitl": False,
                "use_when": "Use when reading EtherNet/IP identity and tags from an authorized industrial controller."},
    "ot.opcua": {"scope_types": ["ot"], "noise_level": "low", "requires_hitl": False,
                 "use_when": "Use when browsing OPC-UA server endpoints and nodes on an authorized OT endpoint."},
    # WEB
    "web.http_probe": {"scope_types": ["web", "api"], "noise_level": "low", "requires_hitl": False,
                       "use_when": "Use when probing a web/API endpoint for status, headers, title, and technology fingerprints.",
                       "proxy_aware": True},
    "web.http_fetch": {"scope_types": ["web", "api"], "noise_level": "passive", "requires_hitl": False,
                       "use_when": "Use when fetching a specific web/API resource to inspect response headers, body, or redirects.",
                       "proxy_aware": True},
    "web.tls_audit": {"scope_types": ["web", "api"], "noise_level": "high", "requires_hitl": False,
                      "use_when": "Use when running a non-destructive TLS configuration and certificate audit against a web service."},
    "web.dns_lookup": {"scope_types": ["web", "api"], "noise_level": "passive", "requires_hitl": False,
                       "use_when": "Use when resolving DNS records (A, AAAA, CNAME, MX, TXT) for a web target domain."},
}

_DEFAULT_SCOPE_BY_DOMAIN = {
    "NETWORK": ["network"],
    "AD": ["ad"],
    "MOBILE": ["mobile"],
    "FIRMWARE": ["firmware"],
    "OT": ["ot"],
    "WEB": ["web", "api"],
}

_SCOPE_ALIASES = {
    "api": "web",
    "http": "web",
    "https": "web",
    "webapp": "web",
}


def _apply_catalog_defaults() -> None:
    """Ensures every CAPABILITIES entry carries safe declarative decision metadata."""
    for cid, spec in CAPABILITIES.items():
        meta = _CAPABILITY_DECISIONS.get(cid, {})
        domain = str(spec.get("domain") or "").upper()
        spec.setdefault("scope_types", list(meta.get("scope_types") or _DEFAULT_SCOPE_BY_DOMAIN.get(domain, [domain.lower() or "network"])))
        spec.setdefault("noise_level", meta.get("noise_level", "low"))
        spec.setdefault("requires_hitl", bool(meta.get("requires_hitl", False)))
        spec.setdefault("use_when", meta.get("use_when", "Use when this capability matches the current engagement scope and objective."))
        spec.setdefault("proxy_aware", bool(meta.get("proxy_aware", domain == "WEB")))


_apply_catalog_defaults()

_DOMAIN_PLATFORMS = {
    "NETWORK": "network",
    "AD": "ad",
    "MOBILE": "mobile",
    "FIRMWARE": "firmware",
    "OT": "ot",
}


def get_capability(capability_id: str) -> Optional[Dict[str, Any]]:
    spec = CAPABILITIES.get(capability_id)
    if not spec:
        return None
    out = dict(spec)
    out["capability_id"] = capability_id
    return out


def list_capabilities(domain: Optional[str] = None) -> List[Dict[str, Any]]:
    items = []
    dom = None
    if domain:
        raw = str(domain).strip().lower()
        dom = _PLATFORM_TO_DOMAIN.get(raw, raw.upper())
    for cid, spec in CAPABILITIES.items():
        if dom and spec.get("domain") != dom:
            continue
        d = dict(spec)
        d["capability_id"] = cid
        d["readable"] = True
        items.append(d)
    return items


_PLATFORM_TO_DOMAIN = {
    "network": "NETWORK", "net": "NETWORK",
    "ad": "AD", "activedirectory": "AD",
    "mobile": "MOBILE", "mob": "MOBILE",
    "firmware": "FIRMWARE", "fw": "FIRMWARE",
    "ot": "OT", "ics": "OT",
    "web": "WEB", "api": "WEB",
}


def capabilities_for_platform(platform: str) -> List[str]:
    """Returns capability ids matching an OS platform, domain, or scope type.

    Matches ``platforms`` (e.g. "linux", "python"), ``domain`` (e.g. "network",
    "web", "api") or declared ``scope_types`` while preserving legacy domain views.
    """
    p = (platform or "").strip().lower()
    if p in ("all", "auto", ""):
        return list(CAPABILITIES.keys())
    scope_p = _SCOPE_ALIASES.get(p, p)
    dom = _PLATFORM_TO_DOMAIN.get(p, _PLATFORM_TO_DOMAIN.get(scope_p, p.upper()))
    out: List[str] = []
    for cid, spec in CAPABILITIES.items():
        platforms = {str(x).strip().lower() for x in (spec.get("platforms") or [])}
        scopes = {str(x).strip().lower() for x in (spec.get("scope_types") or [])}
        if (p in platforms
                or str(spec.get("domain") or "").strip().lower() == p
                or str(spec.get("domain") or "").strip().upper() == dom
                or p in scopes):
            out.append(cid)
    return out


def capabilities_for_domain(domain: str) -> List[str]:
    d = (domain or "").strip()
    dom = _PLATFORM_TO_DOMAIN.get(d.lower(), d.upper())
    return [cid for cid, spec in CAPABILITIES.items() if spec.get("domain") == dom]


def known_worker_binaries() -> set:
    """All non-empty worker binary names declared in CAPABILITIES (single source of truth)."""
    return {str(spec.get("binary") or "").strip() for _cid, spec in CAPABILITIES.items()
            if str(spec.get("binary") or "").strip()}


def recommend_capabilities(domain_or_scope: str, include_unavailable: bool = True) -> List[Dict[str, Any]]:
    """Returns structured capability cards for an agent, filtered by platform/domain/scope."""
    cards: List[Dict[str, Any]] = []
    for cid in capabilities_for_platform(domain_or_scope):
        spec = CAPABILITIES.get(cid) or {}
        if not include_unavailable:
            try:
                from backend.tool_provisioner import probe
                probe_res = probe(cid)
                if probe_res.get("status") not in ("ready", "installed", "fallback"):
                    continue
            except Exception:
                pass
        cards.append({
            "capability_id": cid,
            "domain": spec.get("domain", ""),
            "binary": spec.get("binary", ""),
            "scope_types": list(spec.get("scope_types") or []),
            "noise_level": spec.get("noise_level", "low"),
            "requires_hitl": bool(spec.get("requires_hitl", False)),
            "proxy_aware": bool(spec.get("proxy_aware", False)),
            "use_when": spec.get("use_when", ""),
        })
    return cards


def capability_plan(platform: str) -> Dict[str, Any]:
    """Groups capabilities into apt packages and pipx packages for preflight."""
    cids = capabilities_for_platform(platform)
    apt = sorted({CAPABILITIES[c]["apt_pkg"] for c in cids if CAPABILITIES[c].get("apt_pkg")})
    pipx = sorted({CAPABILITIES[c]["pipx_pkg"] for c in cids if CAPABILITIES[c].get("pipx_pkg") and not CAPABILITIES[c].get("apt_pkg")})
    return {"platform": platform, "capabilities": cids, "apt_packages": apt, "pipx_packages": pipx}
