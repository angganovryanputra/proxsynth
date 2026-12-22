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
}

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
}


def capabilities_for_platform(platform: str) -> List[str]:
    p = (platform or "").strip().lower()
    if p in ("all", "auto", ""):
        return list(CAPABILITIES.keys())
    if p == "web":
        return []
    dom = _PLATFORM_TO_DOMAIN.get(p, p.upper())
    return [cid for cid, spec in CAPABILITIES.items() if spec.get("domain") == dom]


def capabilities_for_domain(domain: str) -> List[str]:
    d = (domain or "").strip()
    dom = _PLATFORM_TO_DOMAIN.get(d.lower(), d.upper())
    return [cid for cid, spec in CAPABILITIES.items() if spec.get("domain") == dom]


def capability_plan(platform: str) -> Dict[str, Any]:
    """Groups capabilities into apt packages and pipx packages for preflight."""
    cids = capabilities_for_platform(platform)
    apt = sorted({CAPABILITIES[c]["apt_pkg"] for c in cids if CAPABILITIES[c].get("apt_pkg")})
    pipx = sorted({CAPABILITIES[c]["pipx_pkg"] for c in cids if CAPABILITIES[c].get("pipx_pkg") and not CAPABILITIES[c].get("apt_pkg")})
    return {"platform": platform, "capabilities": cids, "apt_packages": apt, "pipx_packages": pipx}
