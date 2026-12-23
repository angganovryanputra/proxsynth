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
import sys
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


_CONTAINER_RUNNING_TTL_SECONDS = 10.0
_container_running_cache: Dict[str, Tuple[float, bool]] = {}


def clear_container_running_cache() -> None:
    """Clears the short-TTL ``container_running`` cache (used by tests and after worker start/stop)."""
    _container_running_cache.clear()


def container_running(name: Optional[str] = None) -> bool:
    if not docker_available():
        return False
    cname = name or container_name()
    now = time.time()
    cached = _container_running_cache.get(cname)
    if cached is not None and (now - cached[0]) < _CONTAINER_RUNNING_TTL_SECONDS:
        return cached[1]
    running = False
    try:
        res = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", cname],
            capture_output=True, text=True, timeout=8,
        )
        running = res.returncode == 0 and "true" in (res.stdout or "").lower()
    except Exception:
        running = False
    _container_running_cache[cname] = (now, running)
    return running


_TRUTHY_ENV = {"1", "true", "yes", "on"}
_FALSY_ENV = {"0", "false", "no", "off"}


def is_live_mode(domain: Optional[str] = None) -> bool:
    """Centralized live-execution decision with deterministic test guards.

    Precedence:
      1. Any explicit falsy domain/PROXSYNTH_LIVE env value -> False.
      2. Any explicit truthy value (or "auto" falls through) -> True.
      3. Mock provider / unittest / pytest / PROXSYNTH_TESTING=1 -> False.
      4. Runtime auto mode: True only when the Kali worker container is running
         (container_running is cached for 10s).
    """
    dom = (domain or "").strip().lower()
    names = ["PROXSYNTH_LIVE"]
    if dom == "ot":
        names = ["PROXSYNTH_OT_LIVE", "PROXSYNTH_LIVE"]
    elif dom == "network":
        names = ["PROXSYNTH_NETWORK_LIVE", "PROXSYNTH_LIVE"]
    explicit = []
    for n in names:
        val = os.getenv(n)
        if val is not None and val.strip() != "":
            explicit.append(val.strip().lower())
    if any(v in _FALSY_ENV for v in explicit):
        return False
    if any(v in _TRUTHY_ENV for v in explicit):
        return True
    if (os.getenv("PROXSYNTH_TOOL_PROVIDER", "").strip().lower() == "mock"
            or "unittest" in sys.modules
            or "pytest" in sys.modules
            or os.getenv("PROXSYNTH_TESTING", "").strip() == "1"):
        return False
    return bool(container_running())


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


_WORKER_CA_CONTAINER_DEFAULT = "/work/ca/proxsynth_ca.crt"


def _host_ca_file() -> Optional[str]:
    """Resolves a host Root CA certificate path without triggering CA creation."""
    env_ca = (os.getenv("PROXSYNTH_WORKER_CA_PATH", "") or "").strip()
    if env_ca:
        return env_ca
    try:
        from backend.paths import get_ca_dir
        ca_dir = str(get_ca_dir(create=False))
    except Exception:
        ca_dir = str(Path(__file__).resolve().parent.parent / ".proxsynth_ca")
    for fname in ("proxsynth_ca.crt", "proxynth_ca.crt"):
        cand = os.path.join(ca_dir, fname)
        if os.path.isfile(cand):
            return cand
    return None


def build_web_proxy_env(
    proxy_port: Optional[int] = None,
    ca_container_path: str = _WORKER_CA_CONTAINER_DEFAULT,
) -> Dict[str, str]:
    """Builds per-command proxy + Root CA environment for containerized Web tools.

    Docker Compose deliberately leaves HTTP_PROXY/HTTPS_PROXY unset globally so
    apt/pipx provisioning never routes through the MITM proxy. Only proxy-aware
    commands (``domain="WEB"`` / ``inject_proxy=True``) receive these variables.
    """
    raw_port = proxy_port
    if raw_port is None:
        raw_port = os.getenv("PROXSYNTH_PROXY_PORT", "8088")
    try:
        port = int(raw_port)
    except Exception:
        port = 8088
    proxy_url = f"http://host.docker.internal:{port}"
    env: Dict[str, str] = {
        "HTTP_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "https_proxy": proxy_url,
        "NO_PROXY": "localhost,127.0.0.1,host.docker.internal",
        "no_proxy": "localhost,127.0.0.1,host.docker.internal",
    }
    host_ca = _host_ca_file()
    if host_ca and os.path.isfile(host_ca):
        env["SSL_CERT_FILE"] = ca_container_path
        env["REQUESTS_CA_BUNDLE"] = ca_container_path
        env["CURL_CA_BUNDLE"] = ca_container_path
    return env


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
    inject_proxy: bool = False,
    domain: Optional[str] = None,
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
    dom = (domain or "").strip().upper()
    inject_flag = (os.getenv("PROXSYNTH_WORKER_PROXY_INJECT", "1") or "1").strip().lower()
    inject_disabled = inject_flag in ("0", "false", "no", "off")
    should_inject_proxy = bool(inject_proxy) or (dom == "WEB" and not inject_disabled)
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
        proxy_injected_keys = set()
        if should_inject_proxy:
            proxy_env = build_web_proxy_env()
            eff_env.update(proxy_env)
            proxy_injected_keys.update(proxy_env.keys())
        explicit_env = {str(k): str(v) for k, v in (env or {}).items() if v is not None}
        eff_env.update(explicit_env)
        for k in eff_env:
            if k in proxy_injected_keys and k not in explicit_env:
                # Proxy-aware Web commands receive explicit -e KEY=VALUE flags.
                cmd += ["-e", f"{k}={eff_env[k]}"]
            else:
                # Pass env NAMES only for general env (values travel in the docker CLI
                # process environment), so secrets never appear in argv/process lists.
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
        "live_mode": is_live_mode(),
        "web_proxy_env_ready": bool(_host_ca_file()),
    }
