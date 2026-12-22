"""
Proxsynth Tool Provisioner — probe + auto-install capabilities inside the Kali worker.

Providers:
- docker : run probe/install via `docker exec <container>` (default worker container)
- local  : probe on host PATH; installs are disabled (Windows host has no apt)
- mock   : deterministic in-memory stub for offline unit tests (no docker/apt calls)
- auto   : docker if the worker container is running, else local
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime
from typing import Any, Dict, List, Optional

from backend.database import SessionLocal, ToolCapability, AgentArtifact
from backend.tool_catalog import CAPABILITIES, capabilities_for_platform, get_capability, list_capabilities

_DEFAULT_CONTAINER = os.getenv("PROXSYNTH_KALI_CONTAINER", "proxsynth-kali-worker")
_INSTALL_TIMEOUT = int(os.getenv("PROXSYNTH_TOOL_INSTALL_TIMEOUT", "300") or 300)


def _container() -> str:
    try:
        from backend.worker_exec import container_name
        return container_name()
    except Exception:
        return (os.getenv("PROXSYNTH_KALI_CONTAINER", _DEFAULT_CONTAINER) or _DEFAULT_CONTAINER).strip()

# In-process memo of mock overrides for tests: {capability_id: status}
_MOCK_STATUS: Dict[str, str] = {}
_PROBE_CACHE: Dict[str, Dict[str, Any]] = {}


def reset_cache() -> None:
    _PROBE_CACHE.clear()
    _MOCK_STATUS.clear()


def set_mock_status(capability_id: str, status: str) -> None:
    _MOCK_STATUS[capability_id] = status


def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _provider() -> str:
    from backend.worker_exec import resolve_provider
    try:
        return resolve_provider()
    except Exception:
        prov = (os.getenv("PROXSYNTH_TOOL_PROVIDER", "auto") or "auto").strip().lower()
        return prov if prov in ("docker", "local", "mock") else "local"


def _docker_container_running(name: str) -> bool:
    try:
        from backend.worker_exec import container_running
        return container_running(name)
    except Exception:
        return False


_container_bootstrapped: Dict[str, bool] = {}


def _bootstrap_container(container: str) -> bool:
    """Installs minimal runtime prerequisites inside a bare Kali container.

    A long-lived ``kalilinux/kali-rolling`` container has no python3/pipx by
    default; provisioner installs them once (under the apt lock) before any
    pipx-based tool or python adapter runs. No image rebuild is required.
    """
    if _container_bootstrapped.get(container):
        return True
    script = (
        "flock /tmp/proxsynth-apt.lock sh -lc '"
        "if ! command -v pipx >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then "
        "DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1; "
        "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates python3 python3-pip pipx curl file unzip jq >/dev/null 2>&1; "
        "fi'"
    )
    res = _docker_exec(container, ["sh", "-lc", script], timeout=max(_INSTALL_TIMEOUT, 120))
    ok = res.get("returncode") == 0
    _container_bootstrapped[container] = ok
    return ok


def _run(cmd: List[str], timeout: int = 30) -> Dict[str, Any]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"returncode": res.returncode, "stdout": (res.stdout or "")[:8000],
                "stderr": (res.stderr or "")[:4000]}
    except subprocess.TimeoutExpired:
        return {"returncode": 124, "stdout": "", "stderr": "timeout"}
    except Exception as ex:
        return {"returncode": 127, "stdout": "", "stderr": str(ex)}


def _docker_exec(container: str, argv: List[str], timeout: int = 30) -> Dict[str, Any]:
    return _run(["docker", "exec", container] + argv, timeout=timeout)


def _python_modules(spec: Dict[str, Any]) -> List[str]:
    raw = spec.get("python_module") or ""
    if not raw:
        return []
    return [m.strip() for m in str(raw).replace("|", ",").split(",") if m.strip()]


def _probe_local_python(spec: Dict[str, Any]) -> Dict[str, Any]:
    import sys
    mods = _python_modules(spec)
    py = sys.executable or "python3"
    for mod in mods:
        res = _run([py, "-c", f"import {mod}"], timeout=10)
        if res.get("returncode") == 0:
            vres = _run([py, "-c", f"import {mod}; print(getattr({mod}, '__version__', 'ok'))"], timeout=10)
            ver = (vres.get("stdout") or "").strip().splitlines()
            return {"found": True, "binary": "python3", "version": (ver[0][:96] if ver else "ok"), "path": py}
    return {"found": False, "binary": "python3", "version": "", "path": ""}


def _probe_docker_python(container: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    mods = _python_modules(spec)
    quoted_mods = " ".join(mods)
    script = (
        f"for py in /usr/bin/python3 /usr/local/bin/python3 /root/.local/share/pipx/venvs/*/bin/python /root/.local/pipx/venvs/*/bin/python; do "
        f"[ -x \"$py\" ] || continue; "
        f"for m in {quoted_mods}; do "
        f"if \"$py\" -c \"import $m\" >/dev/null 2>&1; then echo \"$py\"; echo \"$m\"; exit 0; fi; "
        f"done; done; exit 1"
    )
    res = _docker_exec(container, ["sh", "-lc", script], timeout=15)
    lines = [ln.strip() for ln in (res.get("stdout") or "").splitlines() if ln.strip()]
    if res.get("returncode") != 0 or len(lines) < 2:
        return {"found": False, "binary": "python3", "version": "", "path": ""}
    path, mod = lines[0], lines[1]
    vres = _docker_exec(container, [path, "-c", f"import {mod}; print(getattr({mod}, '__version__', 'ok'))"], timeout=10)
    vlines = [ln.strip() for ln in (vres.get("stdout") or "").splitlines() if ln.strip()]
    return {"found": True, "binary": "python3", "version": (vlines[0][:96] if vlines else "ok"), "path": path}


def _probe_local(spec: Dict[str, Any]) -> Dict[str, Any]:
    if _python_modules(spec):
        return _probe_local_python(spec)
    binary = spec.get("binary") or ""
    if not binary:
        return {"found": False, "binary": "", "version": "", "path": ""}
    path = shutil.which(binary)
    if not path:
        # pipx installs live under ~/.local/bin
        home_bin = os.path.join(os.path.expanduser("~"), ".local", "bin", binary)
        if os.path.exists(home_bin):
            path = home_bin
    if not path:
        return {"found": False, "binary": binary, "version": "", "path": ""}
    version = ""
    vcmd = spec.get("version_cmd") or []
    if vcmd:
        res = _run(vcmd, timeout=10)
        out = (res.get("stdout") or res.get("stderr") or "").strip().splitlines()
        version = out[0][:96] if out else ""
    return {"found": True, "binary": binary, "version": version, "path": path}


def _probe_docker(container: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    if _python_modules(spec):
        return _probe_docker_python(container, spec)
    binary = spec.get("binary") or ""
    if not binary:
        return {"found": False, "binary": "", "version": "", "path": ""}
    # Probe across the image PATH plus the pipx user bin dir.
    script = f"command -v {binary} 2>/dev/null || ([ -x /root/.local/bin/{binary} ] && echo /root/.local/bin/{binary}) || true"
    res = _docker_exec(container, ["sh", "-lc", script], timeout=10)
    path = (res.get("stdout") or "").strip().splitlines()
    path = path[0].strip() if path else ""
    if not path:
        return {"found": False, "binary": binary, "version": "", "path": ""}
    version = ""
    vcmd = list(spec.get("version_cmd") or [])
    if vcmd and path.startswith("/root/.local/bin/") and vcmd[0] == binary:
        vcmd[0] = path
    if vcmd:
        vres = _docker_exec(container, vcmd, timeout=15)
        out = (vres.get("stdout") or vres.get("stderr") or "").strip().splitlines()
        version = out[0][:96] if out else ""
    return {"found": True, "binary": binary, "version": version, "path": path}


def _persist_cap(project: str, cap_id: str, spec: Dict[str, Any], status: str,
                  source: str, version: str = "", path: str = "") -> Dict[str, Any]:
    db = SessionLocal()
    try:
        row = db.query(ToolCapability).filter(
            ToolCapability.tool == cap_id, ToolCapability.project == project
        ).first()
        if not row:
            row = ToolCapability(tool=cap_id, project=project)
            db.add(row)
        row.binary = spec.get("binary") or ""
        row.version = version or ""
        row.path = path or ""
        row.source = source
        row.status = status
        row.installed_at = datetime.now()
        db.commit()
        db.refresh(row)
        return row.to_dict()
    except Exception:
        db.rollback()
        return {"tool": cap_id, "status": status, "source": source, "version": version, "path": path}
    finally:
        db.close()


def probe(capability_id: str, *, project: str = "default", provider: Optional[str] = None) -> Dict[str, Any]:
    """Checks whether a capability binary is available (no installation)."""
    spec = get_capability(capability_id)
    if not spec:
        return {"capability_id": capability_id, "status": "missing", "reason": "UNKNOWN_CAPABILITY"}
    prov = provider or _provider()
    if prov == "mock":
        status = _MOCK_STATUS.get(capability_id, "missing")
        if status == "ready":
            return {"capability_id": capability_id, "status": "ready", "binary": spec.get("binary", ""),
                    "version": "mock-1.0", "path": f"/usr/bin/{spec.get('binary') or capability_id}",
                    "source": "mock"}
        if spec.get("fallback_py"):
            return {"capability_id": capability_id, "status": "fallback", "binary": spec.get("binary", ""),
                    "version": "", "path": "", "source": "fallback",
                    "fallback_py": spec.get("fallback_py", "")}
        return {"capability_id": capability_id, "status": "missing", "binary": spec.get("binary", ""),
                "version": "", "path": "", "source": ""}
    if prov == "docker":
        info = _probe_docker(_container(), spec)
    else:
        info = _probe_local(spec)
    if info.get("found"):
        return {"capability_id": capability_id, "status": "ready", "binary": info.get("binary", ""),
                "version": info.get("version", ""), "path": info.get("path", ""), "source": prov}
    if not spec.get("binary") and spec.get("fallback_py"):
        return {"capability_id": capability_id, "status": "fallback", "binary": "",
                "version": "", "path": "", "source": "fallback"}
    return {"capability_id": capability_id, "status": "missing", "binary": spec.get("binary", ""),
            "version": "", "path": "", "source": ""}


def _install_apt(container: str, apt_pkg: str) -> Dict[str, Any]:
    lock_cmd = (
        f"flock /tmp/proxsynth-apt.lock sh -lc "
        f"'DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1; "
        f"DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {apt_pkg}'"
    )
    return _docker_exec(container, ["sh", "-lc", lock_cmd], timeout=_INSTALL_TIMEOUT)


def _install_pipx(container: str, pipx_pkg: str) -> Dict[str, Any]:
    _bootstrap_container(container)
    lock_cmd = (
        f"flock /tmp/proxsynth-apt.lock sh -lc "
        f"'export PATH=/root/.local/bin:$PATH; PIP_NO_INPUT=1 pipx install --force {pipx_pkg}'"
    )
    return _docker_exec(container, ["sh", "-lc", lock_cmd], timeout=_INSTALL_TIMEOUT)


def ensure(
    capability_id: str,
    *,
    project: str = "default",
    provider: Optional[str] = None,
    allow_install: Optional[bool] = None,
) -> Dict[str, Any]:
    """Resolves a capability: ready -> installed -> fallback -> missing."""
    spec = get_capability(capability_id)
    if not spec:
        return {"capability_id": capability_id, "status": "missing", "reason": "UNKNOWN_CAPABILITY"}
    prov = provider or _provider()
    proj = _norm_project(project)

    if prov == "mock":
        res = probe(capability_id, project=proj, provider="mock")
        _persist_cap(proj, capability_id, spec, res["status"], res.get("source", "mock"),
                     res.get("version", ""), res.get("path", ""))
        return res

    res = probe(capability_id, project=proj, provider=prov)
    if res.get("status") in ("ready", "fallback"):
        _persist_cap(proj, capability_id, spec, res["status"],
                     "preinstalled" if res.get("status") == "ready" else "fallback",
                     res.get("version", ""), res.get("path", ""))
        return res

    _raw_auto = os.getenv("PROXSYNTH_TOOL_AUTOPROVISION")
    if _raw_auto is None or _raw_auto == "":
        autoprovision = (prov == "docker")
    else:
        autoprovision = _raw_auto.strip().lower() in ("1", "true", "yes", "on")
    if allow_install is None:
        allow_install = autoprovision
    offline = os.getenv("PROXSYNTH_TOOL_OFFLINE", "0").strip().lower() in ("1", "true", "yes", "on")

    if prov == "docker" and allow_install and not offline:
        cname = _container()
        _bootstrap_container(cname)
        installed = False
        source = ""
        if spec.get("apt_pkg"):
            ires = _install_apt(cname, spec["apt_pkg"])
            installed = ires.get("returncode") == 0
            source = "apt"
        if not installed and spec.get("pipx_pkg"):
            ires = _install_pipx(cname, spec["pipx_pkg"])
            installed = ires.get("returncode") == 0
            source = "pipx"
        if installed:
            _PROBE_CACHE.pop(capability_id, None)
            res2 = probe(capability_id, project=proj, provider="docker")
            if res2.get("status") == "ready":
                res2["source"] = source
                _persist_cap(proj, capability_id, spec, "installed", source, res2.get("version", ""), res2.get("path", ""))
                res2["status"] = "installed"
                return res2

    if spec.get("fallback_py"):
        _persist_cap(proj, capability_id, spec, "fallback", "fallback")
        return {"capability_id": capability_id, "status": "fallback", "binary": spec.get("binary", ""),
                "version": "", "path": "", "source": "fallback",
                "fallback_py": spec.get("fallback_py", "")}

    _persist_cap(proj, capability_id, spec, "missing", "")
    return {"capability_id": capability_id, "status": "missing", "binary": spec.get("binary", ""),
            "version": "", "path": "", "source": "", "reason": "TOOL_UNAVAILABLE"}


def ensure_capabilities(
    platform: str,
    *,
    project: str = "default",
    campaign_id: str = "",
    provider: Optional[str] = None,
    allow_install: Optional[bool] = None,
) -> Dict[str, Any]:
    """Preflight for a platform (or domain). Returns per-capability status + capability gaps."""
    p = (platform or "").strip().lower()
    ids = capabilities_for_platform(p)
    results: Dict[str, Any] = {}
    gaps: List[str] = []
    degraded: List[str] = []
    for cid in ids:
        try:
            r = ensure(cid, project=project, provider=provider, allow_install=allow_install)
        except Exception as ex:
            r = {"capability_id": cid, "status": "missing", "reason": str(ex)}
        results[cid] = {k: r.get(k) for k in ("status", "binary", "version", "path", "source", "fallback_py", "reason") if r.get(k) is not None}
        if r.get("status") == "missing":
            gaps.append(cid)
        elif r.get("status") == "fallback":
            degraded.append(cid)
    summary = {
        "platform": p,
        "total": len(ids),
        "ready": sum(1 for r in results.values() if r.get("status") in ("ready", "installed")),
        "fallback": degraded,
        "gaps": gaps,
        "capabilities": results,
    }
    try:
        from backend.agent_runtime import add_artifact
        if campaign_id:
            add_artifact(campaign_id=campaign_id, kind="capability_plan", payload=summary, project=project)
        if gaps:
            add_artifact(campaign_id=campaign_id or "adhoc", kind="capability_gap",
                         payload={"platform": p, "gaps": gaps, "degraded": degraded}, project=project)
    except Exception:
        pass
    return summary


def get_capability_status(project: str = "default") -> List[Dict[str, Any]]:
    proj = _norm_project(project)
    db = SessionLocal()
    try:
        rows = db.query(ToolCapability).filter(ToolCapability.project == proj).all()
        return [r.to_dict() for r in rows]
    finally:
        db.close()
