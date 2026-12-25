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
import re
import shutil
import subprocess
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from backend.database import SessionLocal, ToolCapability, AgentArtifact
from backend.tool_catalog import (
    CAPABILITIES,
    capabilities_for_platform,
    get_capability,
    list_capabilities,
    known_worker_binaries,
)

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


def _native_pentest_host() -> bool:
    try:
        from backend.worker_exec import is_native_pentest_os
        return bool(is_native_pentest_os())
    except Exception:
        return False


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


_PACKAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.+\-]{0,63}$")
_CUSTOM_INSTALL_SOURCES = ("apt", "pipx")


def validate_package_name(package_name: Any) -> Tuple[bool, str]:
    """Validates a custom package name against the strict allowlist-safe regex."""
    if not isinstance(package_name, str) or not package_name:
        return False, "package_name is required"
    if package_name != package_name.strip():
        return False, "package_name must not contain leading or trailing whitespace"
    if not _PACKAGE_NAME_RE.fullmatch(package_name):
        return False, (r"invalid package name: must match ^[a-z0-9][a-z0-9.+\-]{0,63}$ "
                       "(no spaces, flags, URLs, path separators, or shell metacharacters)")
    return True, ""


def _catalog_capability_for_package(package_name: str, source: str) -> Optional[str]:
    if get_capability(package_name):
        return package_name
    for cid, spec in CAPABILITIES.items():
        if source == "apt" and str(spec.get("apt_pkg") or "") == package_name:
            return cid
        if source == "pipx" and str(spec.get("pipx_pkg") or "") == package_name:
            return cid
    return None


def _custom_install_details(source: str, package_name: str, container: str) -> Dict[str, str]:
    return {"source": source, "package": package_name, "container": container}


def _find_custom_install_approval(
    project: str,
    package_name: str,
    source: str,
    container: str,
    approval_id: Optional[str] = None,
    consume: bool = True,
) -> Dict[str, Any]:
    """Finds an operator-approved tool_install approval and optionally consumes it atomically."""
    from backend import hitl
    from backend.database import HitlApproval

    details = _custom_install_details(source, package_name, container)
    fp = hitl.action_fingerprint(project, "tool_install", package_name, details)
    now = hitl._utcnow()
    db = SessionLocal()
    try:
        q = db.query(HitlApproval).filter(
            HitlApproval.project == project,
            HitlApproval.action_type == "tool_install",
            HitlApproval.target == package_name,
        )
        if approval_id:
            row = q.filter(HitlApproval.request_id == approval_id).first()
            rows = [row] if row else []
        else:
            rows = q.filter(HitlApproval.status.in_(["APPROVED", "DENIED"])).order_by(HitlApproval.id.desc()).all()
        for row in rows:
            if hitl._row_fingerprint(row) != fp:
                continue
            if hitl._is_expired(row, now):
                if row.status == "APPROVED":
                    row.status = "EXPIRED"
                    db.commit()
                continue
            if row.status == "APPROVED":
                consumed = False
                if consume:
                    # Atomic single-use claim: only one concurrent caller can flip
                    # APPROVED -> CONSUMED; the loser re-evaluates remaining rows.
                    updated = (
                        db.query(HitlApproval)
                        .filter(
                            HitlApproval.id == row.id,
                            HitlApproval.status == "APPROVED",
                        )
                        .update(
                            {HitlApproval.status: "CONSUMED", HitlApproval.consumed_at: now},
                            synchronize_session=False,
                        )
                    )
                    if updated != 1:
                        db.rollback()
                        continue
                    consumed = True
                    try:
                        from backend.audit_log import append_entry
                        append_entry(
                            project=project,
                            actor_type="SYSTEM",
                            actor_id="tool_provisioner",
                            action="HITL_CONSUMED",
                            resource_type="hitl_approval",
                            resource_id=row.request_id,
                            details={
                                "action_type": "tool_install",
                                "target": package_name,
                                "action_fingerprint": fp,
                                "package": package_name,
                                "source": source,
                                "container": container,
                            },
                            db=db,
                        )
                    except Exception:
                        pass
                    db.commit()
                    db.refresh(row)
                else:
                    db.commit()
                return {"approved": True, "request_id": row.request_id, "consumed": consumed,
                        "single_use": True, "action_fingerprint": fp, "status": row.status}
            if row.status == "DENIED":
                db.commit()
                return {"approved": False, "denied": True, "request_id": row.request_id,
                        "action_fingerprint": fp}
        db.commit()
        return {"approved": False, "action_fingerprint": fp}
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        raise
    finally:
        db.close()


def _record_custom_install_artifact(project: str, approval_id: str, package_name: str,
                                    source: str, container: str, exit_code: int,
                                    output: str, status: str) -> None:
    try:
        from backend.agent_runtime import add_artifact
        add_artifact(
            campaign_id=f"tool_install:{project}",
            kind="tool_install",
            project=project,
            payload={
                "approval_id": approval_id,
                "package_name": package_name,
                "package": package_name,
                "source": source,
                "container": container,
                "exit_code": exit_code,
                "status": status,
                "output": (output or "")[:2000],
            },
        )
    except Exception:
        pass


def _execute_custom_install(container: str, package_name: str, source: str,
                            provider: Optional[str] = None) -> Dict[str, Any]:
    """Executes a custom install with argument-array execution (never raw sh -c).

    Docker mode runs inside the worker via ``docker exec``. Native local mode
    never invokes sudo: non-root apt installs are refused with an actionable
    hint; pipx runs in user space via the host binary.
    """
    prov = (provider or "docker").strip().lower()
    if prov == "local":
        if source == "apt":
            geteuid = getattr(os, "geteuid", None)
            is_root = bool(callable(geteuid) and geteuid() == 0)
            if not is_root:
                hint = f"sudo apt update && sudo apt install -y {package_name}"
                return {
                    "returncode": 126, "stdout": "",
                    "stderr": "Refusing to run apt-get/sudo as non-root on native host",
                    "refused": "REFUSED_NON_ROOT", "hint": hint,
                }
            upd = _run(["flock", "/tmp/proxsynth-apt.lock", "apt-get", "update", "-qq"],
                       timeout=_INSTALL_TIMEOUT)
            res = _run(["flock", "/tmp/proxsynth-apt.lock", "apt-get", "install",
                        "-y", "--no-install-recommends", "--", package_name],
                       timeout=_INSTALL_TIMEOUT)
            res["update_returncode"] = upd.get("returncode")
            return res
        pipx_path = shutil.which("pipx")
        if not pipx_path:
            return {
                "returncode": 127, "stdout": "", "stderr": "pipx not found on native host",
                "refused": "PIPX_MISSING",
                "hint": "Install pipx in user space, then run: pipx install " + package_name,
            }
        return _run([pipx_path, "install", "--", package_name], timeout=_INSTALL_TIMEOUT)
    env_flags = ["-e", "DEBIAN_FRONTEND=noninteractive"]
    if source == "apt":
        # Refresh package indexes under the shared apt lock, then install from an argv array.
        update_cmd = ["docker", "exec"] + env_flags + [
            container, "flock", "/tmp/proxsynth-apt.lock", "apt-get", "update", "-qq",
        ]
        upd = _run(update_cmd, timeout=_INSTALL_TIMEOUT)
        install_cmd = ["docker", "exec"] + env_flags + [
            container, "flock", "/tmp/proxsynth-apt.lock", "apt-get", "install",
            "-y", "--no-install-recommends", "--", package_name,
        ]
        res = _run(install_cmd, timeout=_INSTALL_TIMEOUT)
        res["update_returncode"] = upd.get("returncode")
        return res
    # pipx: ensure a fresh stock Kali container has python3/pipx before installing.
    _bootstrap_container(container)
    pipx_cmd = ["docker", "exec", "-e",
                "PATH=/root/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                container, "pipx", "install", "--", package_name]
    return _run(pipx_cmd, timeout=_INSTALL_TIMEOUT)

def request_or_execute_custom_install(
    project: str = "default",
    package_name: str = "",
    source: str = "apt",
    reason: str = "",
    approval_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Tier-2 custom package install: allowlisted capabilities auto-provision (Tier 1);
    any non-catalog package fails closed behind single-use human HITL approval.
    """
    def _invalid(code: str, message: str) -> Dict[str, Any]:
        return {"status": "error", "error": code, "reason": code, "message": message}

    ok, msg = validate_package_name(package_name)
    if not ok:
        return _invalid("INVALID_PACKAGE_NAME", msg)
    src = (source or "apt").strip().lower()
    if src not in _CUSTOM_INSTALL_SOURCES:
        return _invalid("INVALID_SOURCE", f"source must be one of {list(_CUSTOM_INSTALL_SOURCES)}")
    proj = _norm_project(project)

    # Tier 1: package already maps to an allowlisted CAPABILITIES entry.
    catalog_cid = _catalog_capability_for_package(package_name, src)
    if catalog_cid:
        res = dict(ensure(catalog_cid, project=proj) or {})
        res["tier"] = "catalog"
        res["capability_id"] = catalog_cid
        res["package"] = package_name
        res["source"] = src
        return res

    # Tier 2: custom package requires serialized, fingerprint-bound human approval.
    cname = _container()
    details = _custom_install_details(src, package_name, cname)
    from backend import hitl
    prov = _provider()
    consume = (prov != "mock")
    approval = _find_custom_install_approval(
        proj, package_name, src, cname, approval_id=approval_id, consume=consume,
    )
    fp = approval.get("action_fingerprint") or hitl.action_fingerprint(
        proj, "tool_install", package_name, details,
    )
    if not approval.get("approved"):
        if approval.get("denied"):
            return {
                "status": "DENIED",
                "reason": "OPERATOR_DENIED",
                "approval_id": approval.get("request_id", ""),
                "package": package_name,
                "source": src,
                "action_fingerprint": fp,
                "message": "Prior operator decision was DENIED; a fresh approval is required.",
            }
        pend = hitl.request_approval(
            proj, "tool_install", package_name, details,
            risk_level="HIGH", requested_by="agent",
        )
        return {
            "status": "PENDING_HITL",
            "approval_id": pend.get("request_id", ""),
            "package": package_name,
            "source": src,
            "container": cname,
            "action_fingerprint": fp,
            "reason": reason or "",
            "message": (f"Custom package install '{package_name}' ({src}) requires explicit "
                        "operator approval before execution."),
            "approval": pend,
        }

    approval_request_id = approval.get("request_id", "")
    if prov == "mock":
        return {
            "status": "APPROVED",
            "provider": "mock",
            "tier": "custom_hitl",
            "approval_id": approval_request_id,
            "package": package_name,
            "source": src,
            "container": cname,
            "message": "Mock provider: custom install approved (simulated, not executed).",
        }

    if not approval_request_id:
        return _invalid("APPROVAL_MISSING", "Approved tool_install request id missing")

    exec_res = _execute_custom_install(cname, package_name, src, provider=prov)
    exit_code = int(exec_res.get("returncode", 1) or 0)
    output = ((exec_res.get("stdout") or "") + "\n" + (exec_res.get("stderr") or "")).strip()
    refused = exec_res.get("refused")
    status = "INSTALLED" if exit_code == 0 else ("FAILED")
    result = {
        "status": status,
        "tier": "custom_hitl",
        "approval_id": approval_request_id,
        "package": package_name,
        "source": src,
        "container": cname,
        "exit_code": exit_code,
        "output": output[:4000],
        "installed": exit_code == 0,
    }
    if refused:
        hint = exec_res.get("hint", "")
        result.update({
            "status": refused,
            "reason": refused,
            "error": refused,
            "hint": hint,
            "message": (f"Custom install '{package_name}' ({src}) was refused in native local mode. "
                        + (hint or "Run it manually with appropriate privileges.")),
        })
    _record_custom_install_artifact(proj, approval_request_id, package_name, src, cname,
                                    exit_code, output, result["status"])
    return result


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

    if prov == "local" and _native_pentest_host():
        # Least-privilege native host mode: never invoke sudo/apt-get silently.
        pipx_path = shutil.which("pipx")
        auto_enabled = (allow_install and (os.getenv("PROXSYNTH_TOOL_AUTOPROVISION", "").strip().lower() in ("1", "true", "yes", "on")))
        if spec.get("pipx_pkg") and auto_enabled and not offline and pipx_path:
            ires = _run([pipx_path, "install", "--", spec["pipx_pkg"]], timeout=_INSTALL_TIMEOUT)
            if ires.get("returncode") == 0:
                _PROBE_CACHE.pop(capability_id, None)
                res2 = probe(capability_id, project=proj, provider="local")
                if res2.get("status") == "ready":
                    res2["source"] = "pipx"
                    _persist_cap(proj, capability_id, spec, "installed", "pipx",
                                 res2.get("version", ""), res2.get("path", ""))
                    res2["status"] = "installed"
                    return res2
        apt_pkg = str(spec.get("apt_pkg") or "").strip()
        if apt_pkg:
            hint = f"sudo apt update && sudo apt install -y {apt_pkg}"
            _persist_cap(proj, capability_id, spec, "missing", "")
            return {
                "capability_id": capability_id,
                "status": "missing",
                "binary": spec.get("binary", ""),
                "version": "", "path": "", "source": "native_local",
                "reason": "MISSING_HOST_PKG",
                "hint": hint,
                "message": f"Missing native package '{apt_pkg}'. Install manually: {hint}",
            }
        if spec.get("pipx_pkg"):
            pkg = str(spec.get("pipx_pkg") or "")
            hint = f"pipx install {pkg}"
            _persist_cap(proj, capability_id, spec, "missing", "")
            return {
                "capability_id": capability_id,
                "status": "missing",
                "binary": spec.get("binary", ""),
                "version": "", "path": "", "source": "native_local",
                "reason": "MISSING_HOST_PKG",
                "hint": hint,
                "message": f"Missing native pipx tool '{pkg}'. Install manually: {hint}",
            }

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
