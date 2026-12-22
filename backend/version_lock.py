"""
Proxsynth Version Lock — baseline minimum tool versions for worker capabilities.

``docker/versions.lock`` lists ``<tool>==<version>`` baselines (the minimum
tested versions). This module parses that lock file, compares natural version
strings (including ``x`` wildcards such as ``1.4.x``), and evaluates installed
``ToolCapability`` rows against the locked baseline.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_LOCK_PATH = Path(__file__).resolve().parent.parent / "docker" / "versions.lock"

# Common binary/tool-name aliases mapped to lock file keys.
_BINARY_ALIASES: Dict[str, str] = {
    "nxc": "netexec",
    "netexec": "netexec",
    "certipy": "certipy-ad",
    "bloodhound-python": "bloodhound.py",
    "bloodhound.py": "bloodhound.py",
    "frida": "frida-tools",
    "frida-tools": "frida-tools",
    "testssl": "testssl.sh",
    "testssl.sh": "testssl.sh",
    "impacket-getnpusers": "impacket",
    "impacket-getuserspns": "impacket",
    "impacket-finddelegation": "impacket",
    "tshark": "tshark",
    "cve-bin-tool": "cve-bin-tool",
}


def _lock_path() -> Path:
    override = os.getenv("PROXSYNTH_VERSIONS_LOCK", "").strip()
    return Path(override) if override else _LOCK_PATH


def locked_versions(path: Optional[str] = None) -> Dict[str, str]:
    """Reads the lock file and returns ``{tool: version}`` (comments/blank ignored)."""
    p = Path(path) if path else _lock_path()
    out: Dict[str, str] = {}
    try:
        text = p.read_text(encoding="utf-8")
    except Exception:
        return out
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split("#", 1)[0].strip()
        if "==" not in line:
            continue
        tool, version = line.split("==", 1)
        tool = tool.strip()
        version = version.strip()
        if tool and version:
            out[tool] = version
    return out


def parse_version(value: Any) -> Tuple[int, ...]:
    """Natural numeric version tuple, tolerant of non-numeric suffixes/prefixes.

    Examples: ``"7.993" -> (7, 993)``, ``"1.4.x" -> (1, 4)``,
    ``"nmap version 7.95" -> (7, 95)``, ``"abc" -> ()``.
    """
    if value is None:
        return ()
    m = re.search(r"\d+(?:\.\d+)*", str(value))
    if not m:
        return ()
    parts: List[int] = []
    for chunk in m.group(0).split("."):
        try:
            parts.append(int(chunk))
        except Exception:
            break
    return tuple(parts)


def compare_versions(a: Any, b: Any) -> int:
    """Compares two version strings numerically. Returns -1, 0, or 1."""
    va = parse_version(a)
    vb = parse_version(b)
    if not va and not vb:
        return 0
    if not va:
        return -1
    if not vb:
        return 1
    n = max(len(va), len(vb))
    pa = va + (0,) * (n - len(va))
    pb = vb + (0,) * (n - len(vb))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


def version_satisfies(installed: Any, min_spec: Any) -> bool:
    """True when ``installed >= min_spec`` using numeric prefix comparison."""
    spec = "" if min_spec is None else str(min_spec).strip()
    if not spec:
        return True
    spec_nums = parse_version(spec)
    if not spec_nums:
        # Non-numeric pin/spec with no numeric constraint -> nothing to enforce.
        return True
    inst_nums = parse_version(installed)
    if not inst_nums:
        return False
    return compare_versions(installed, spec) >= 0


def _norm_project(project: Optional[str]) -> Optional[str]:
    if project is None:
        return None
    p = str(project).strip().lower()
    if not p or p in ("all", "*", "any", "global"):
        return None
    return p


def _candidate_names(row: Any) -> List[str]:
    names: List[str] = []
    for raw in (getattr(row, "binary", "") or "", getattr(row, "tool", "") or ""):
        name = str(raw or "").strip().replace("\\", "/").split("/")[-1].lower()
        if name and name not in names:
            names.append(name)
        alias = _BINARY_ALIASES.get(name)
        if alias and alias not in names:
            names.append(alias)
    # Also try raw tool field (may contain a binary name rather than capability id)
    return names


def evaluate_installed_capabilities(project: Optional[str] = None) -> List[Dict[str, Any]]:
    """Compares persisted ToolCapability rows against docker/versions.lock."""
    from backend.database import SessionLocal, ToolCapability

    lock = locked_versions()
    lock_lower = {str(k).strip().lower(): v for k, v in lock.items()}
    proj = _norm_project(project)
    db = SessionLocal()
    try:
        q = db.query(ToolCapability)
        if proj:
            q = q.filter(ToolCapability.project == proj)
        rows = q.all()
    finally:
        db.close()

    result: List[Dict[str, Any]] = []
    for row in rows:
        locked = ""
        for cand in _candidate_names(row):
            if cand in lock_lower:
                locked = lock_lower[cand]
                break
        installed = str(getattr(row, "version", "") or "")
        satisfied = version_satisfies(installed, locked) if locked else True
        result.append({
            "tool": str(getattr(row, "tool", "") or ""),
            "binary": str(getattr(row, "binary", "") or ""),
            "locked": locked,
            "installed": installed,
            "satisfied": bool(satisfied),
        })
    result.sort(key=lambda r: (r["tool"], r["binary"]))
    return result


def version_report(project: Optional[str] = None) -> Dict[str, Any]:
    """Returns the full lock map plus installed capability comparison rows."""
    return {
        "lock": locked_versions(),
        "rows": evaluate_installed_capabilities(project=project),
    }


def main(argv: Optional[List[str]] = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    project = None
    for i, arg in enumerate(args):
        if arg == "--project" and i + 1 < len(args):
            project = args[i + 1]
    try:
        from backend.database import init_db
        init_db()
    except Exception:
        pass
    print(json.dumps(version_report(project=project), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
