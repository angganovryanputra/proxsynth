"""
Proxsynth Worker Execution Bridge — runs external Kali tools inside the long-lived
Kali worker container (``docker exec``) so the Windows/host core never needs the
tools installed locally, and the container never bakes Proxsynth code.

Environment:
  PROXSYNTH_TOOL_PROVIDER   auto | docker | local | mock   (default auto)
  PROXSYNTH_KALI_CONTAINER  container name (default proxsynth-kali-worker)
  PROXSYNTH_WORKER_WORKDIR  container working dir (default /work)
  PROXSYNTH_EVIDENCE_DIR    host evidence root (mounted at /work/evidence)

Path model:
  host evidence dir ``<root>/evidence``  <->  container ``/work/evidence``
  arbitrary host files are staged into ``<evidence>/_worker_stage/<sha12>/<name>``
  and handed to the container as ``/work/evidence/_worker_stage/<sha12>/<name>``.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.evidence_store import EVIDENCE_ROOT

_CONTAINER_ENV = "PROXSYNTH_KALI_CONTAINER"
_DEFAULT_WORKDIR = "/work"
_WORKER_EVIDENCE = "/work/evidence"


def container_name() -> str:
    return (os.getenv(_CONTAINER_ENV, "proxsynth-kali-worker") or "proxsynth-kali-worker").strip()


def workdir() -> str:
    return (os.getenv("PROXSYNTH_WORKER_WORKDIR", _DEFAULT_WORKDIR) or _DEFAULT_WORKDIR).strip()


def docker_available() -> bool:
    return shutil.which("docker") is not None


def container_running(name: Optional[str] = None) -> bool:
    if not docker_available():
        return False
    cname = name or container_name()
    try:
        res = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", cname],
            capture_output=True, text=True, timeout=8,
        )
        return res.returncode == 0 and "true" in (res.stdout or "").lower()
    except Exception:
        return False


def resolve_provider(provider: Optional[str] = None) -> str:
    p = (provider or os.getenv("PROXSYNTH_TOOL_PROVIDER", "auto") or "auto").strip().lower()
    if p in ("docker", "local", "mock"):
        return p
    if p == "auto":
        return "docker" if container_running() else "local"
    return "local"


def worker_evidence_root() -> str:
    return (os.getenv("PROXSYNTH_WORKER_EVIDENCE", _WORKER_EVIDENCE) or _WORKER_EVIDENCE).rstrip("/")


def to_worker_path(host_path: str) -> Optional[str]:
    """Maps a path under the host evidence root to its container path, else None."""
    if not host_path:
        return None
    try:
        root = EVIDENCE_ROOT.resolve()
        p = Path(host_path).resolve()
        rel = p.relative_to(root)
    except Exception:
        return None
    rel_posix = rel.as_posix()
    return f"{worker_evidence_root()}/{rel_posix}" if rel_posix and rel_posix != "." else worker_evidence_root()


def stage_file(host_path: str, *, staging_root: Optional[Path] = None) -> Dict[str, Any]:
    """Ensures a host file is visible inside the worker, returning host + worker paths.

    Files already under the evidence root are mapped directly; everything else is
    content-addressed and copied into ``evidence/_worker_stage/<sha12>/<name>``.
    """
    src = Path(host_path or "")
    if not src.exists() or not src.is_file():
        return {"ok": False, "reason": "FILE_NOT_FOUND", "host_path": host_path, "worker_path": ""}
    mapped = to_worker_path(str(src))
    if mapped:
        return {"ok": True, "host_path": str(src), "worker_path": mapped, "staged": False}
    digest = hashlib.sha256()
    with open(src, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    sha = digest.hexdigest()
    base = staging_root or (EVIDENCE_ROOT / "_worker_stage")
    dest_dir = Path(base) / sha[:12]
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c if (c.isalnum() or c in "._-") else "_" for c in src.name) or "artifact.bin"
    dest = dest_dir / safe_name
    needs_copy = not dest.exists() or dest.stat().st_size != src.stat().st_size
    if needs_copy:
        tmp = dest_dir / f".{safe_name}.{os.getpid()}.{os.urandom(4).hex()}.tmp"
        try:
            shutil.copyfile(src, tmp)
            os.replace(tmp, dest)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except Exception:
                pass
    worker = to_worker_path(str(dest)) or f"{worker_evidence_root()}/_worker_stage/{sha[:12]}/{safe_name}"
    return {"ok": True, "host_path": str(dest), "worker_path": worker, "staged": True, "sha256": sha}


def _worker_cwd(cwd: Optional[str]) -> str:
    if not cwd:
        return workdir()
    mapped = to_worker_path(cwd)
    return mapped or workdir()


def run(
    argv: List[str],
    *,
    timeout: int = 60,
    cwd: Optional[str] = None,
    input_text: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    provider: Optional[str] = None,
    container: Optional[str] = None,
    workdir_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Runs ``argv`` in the selected provider and normalizes the result."""
    if not argv:
        return {"ok": False, "returncode": 127, "stdout": "", "stderr": "empty argv",
                "provider": "none", "argv": [], "duration_ms": 0}
    prov = resolve_provider(provider)
    started = time.time()
    argv = [str(a) for a in argv]

    if prov == "mock":
        return {"ok": True, "returncode": 0, "stdout": "", "stderr": "",
                "provider": "mock", "argv": argv, "duration_ms": 0}

    proc_env: Optional[Dict[str, str]] = None
    if prov == "docker":
        cname = container or container_name()
        cmd: List[str] = ["docker", "exec", "-i"]
        if workdir_override:
            cmd += ["-w", workdir_override]
        else:
            cmd += ["-w", _worker_cwd(cwd)]
        eff_env: Dict[str, str] = {}
        for key in ("ADB_SERVER_SOCKET", "HTTP_PROXY", "HTTPS_PROXY"):
            val = os.getenv(key)
            if val:
                eff_env[key] = val
        eff_env.update({str(k): str(v) for k, v in (env or {}).items() if v is not None})
        # Pass env NAMES only through docker exec (values travel in the docker CLI
        # process environment), so secrets never appear in argv/process lists.
        for k in eff_env:
            cmd += ["-e", k]
        cmd += [cname] + argv
        if eff_env:
            proc_env = os.environ.copy()
            proc_env.update(eff_env)
    else:
        cmd = list(argv)
        if env:
            proc_env = os.environ.copy()
            proc_env.update({str(k): str(v) for k, v in env.items() if v is not None})

    try:
        res = subprocess.run(
            cmd,
            input=(input_text.encode("utf-8") if input_text is not None else None),
            capture_output=True,
            text=(input_text is None),
            timeout=max(1, int(timeout)),
            env=proc_env,
        )
        return {
            "ok": res.returncode == 0,
            "returncode": res.returncode,
            "stdout": (res.stdout or "") if isinstance(res.stdout, str) else (res.stdout or b"").decode("utf-8", "replace"),
            "stderr": (res.stderr or "") if isinstance(res.stderr, str) else (res.stderr or b"").decode("utf-8", "replace"),
            "provider": prov,
            "argv": argv,
            "duration_ms": int((time.time() - started) * 1000),
        }
    except subprocess.TimeoutExpired as ex:
        out = ex.stdout.decode("utf-8", "replace") if isinstance(ex.stdout, bytes) else (ex.stdout or "")
        return {"ok": False, "returncode": 124, "stdout": out or "", "stderr": "timeout",
                "provider": prov, "argv": argv, "duration_ms": int((time.time() - started) * 1000)}
    except Exception as ex:
        return {"ok": False, "returncode": 127, "stdout": "", "stderr": str(ex),
                "provider": prov, "argv": argv, "duration_ms": int((time.time() - started) * 1000)}


def status() -> Dict[str, Any]:
    """Reports provider/container reachability for diagnostics and dashboards."""
    cname = container_name()
    running = container_running(cname)
    return {
        "provider": resolve_provider(),
        "docker_cli": docker_available(),
        "container": cname,
        "container_running": running,
        "worker_evidence_root": worker_evidence_root(),
        "host_evidence_root": str(EVIDENCE_ROOT),
        "workdir": workdir(),
    }
