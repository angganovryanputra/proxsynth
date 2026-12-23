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

_NATIVE_PENTEST_IDS = {"kali", "parrot", "blackarch"}
_native_os_cache: Optional[Dict[str, Any]] = None


def clear_native_os_cache() -> None:
    """Clears cached native-OS detection (for deterministic tests / host changes)."""
    global _native_os_cache
    _native_os_cache = None


def _read_os_release_text() -> str:
    for candidate in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(candidate, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except Exception:
            continue
    return ""


def _parse_os_release(text: str) -> Dict[str, Any]:
    fields: Dict[str, str] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip().upper()
        val = val.strip().strip('"').strip("'")
        fields[key] = val
    os_id = (fields.get("ID") or "").strip().lower()
    id_like_tokens = [t.strip().lower() for t in (fields.get("ID_LIKE") or "").split() if t.strip()]
    pretty = fields.get("PRETTY_NAME") or ""
    return {"id": os_id, "id_like": id_like_tokens, "pretty_name": pretty}


def _native_result(is_native: bool, os_id: str, id_like: Optional[List[str]] = None,
                   pretty_name: str = "", source: str = "os-release") -> Dict[str, Any]:
    matched_id = ""
    if is_native:
        if os_id in _NATIVE_PENTEST_IDS:
            matched_id = os_id
        else:
            for tok in (id_like or []):
                if tok in _NATIVE_PENTEST_IDS:
                    matched_id = tok
                    break
        if not matched_id:
            matched_id = os_id or "kali"
    return {
        "is_native_pentest_os": bool(is_native),
        "native_pentest_os": bool(is_native),
        "id": os_id or "",
        "os_id": os_id or "",
        "native_os_id": matched_id,
        "id_like": list(id_like or []),
        "pretty_name": pretty_name or "",
        "source": source,
    }


def detect_native_pentest_os() -> Dict[str, Any]:
    """Detects WSL Kali / Kali VM / Bare-Metal Kali, Parrot or BlackArch hosts.

    Returns a structured, JSON-safe dict. Explicit override for tests/force:
    ``PROXSYNTH_NATIVE_OS_OVERRIDE=kali|parrot|blackarch|0|false``.
    """
    global _native_os_cache
    override = (os.getenv("PROXSYNTH_NATIVE_OS_OVERRIDE", "") or "").strip().lower()
    if override:
        if override in _FALSY_ENV:
            return _native_result(False, "", [], "native override disabled", source="env")
        if override in _TRUTHY_ENV:
            return _native_result(True, "kali", [], "Kali Linux (override)", source="env")
        tokens = [t for t in override.replace(",", " ").split() if t]
        matched = next((t for t in tokens if t in _NATIVE_PENTEST_IDS), "")
        if matched:
            return _native_result(True, matched, [matched], f"{matched} (override)", source="env")
        return _native_result(False, override, tokens, "", source="env")
    if _native_os_cache is not None:
        return dict(_native_os_cache)
    if not sys.platform.startswith("linux"):
        res = _native_result(False, "", [], "", source="non-linux")
        _native_os_cache = res
        return dict(res)
    parsed = _parse_os_release(_read_os_release_text())
    os_id = parsed.get("id", "")
    id_like = parsed.get("id_like", [])
    pretty = parsed.get("pretty_name", "")
    is_native = (os_id in _NATIVE_PENTEST_IDS) or any(tok in _NATIVE_PENTEST_IDS for tok in id_like)
    res = _native_result(is_native, os_id, id_like, pretty)
    _native_os_cache = res
    return dict(res)


def is_native_pentest_os() -> bool:
    try:
        return bool(detect_native_pentest_os().get("is_native_pentest_os"))
    except Exception:
        return False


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
    if container_running():
        return True
    try:
        return bool(resolve_provider() == "local" and is_native_pentest_os())
    except Exception:
        return False


def resolve_provider(provider: Optional[str] = None) -> str:
    raw = provider if provider is not None else os.getenv("PROXSYNTH_TOOL_PROVIDER", "auto")
    p = (raw or "auto").strip().lower()
    if p in ("docker", "local", "mock"):
        return p
    if p == "auto":
        try:
            if container_running():
                return "docker"
        except Exception:
            pass
        if is_native_pentest_os():
            return "local"
        return "local"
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


def build_local_web_proxy_env(proxy_port: Optional[int] = None) -> Dict[str, str]:
    """Proxy + Root CA env for native-host WEB tool execution (no Docker)."""
    raw_port = proxy_port
    if raw_port is None:
        raw_port = os.getenv("PROXSYNTH_PROXY_PORT", "8088")
    try:
        port = int(raw_port)
    except Exception:
        port = 8088
    proxy_url = f"http://127.0.0.1:{port}"
    env: Dict[str, str] = {
        "HTTP_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "https_proxy": proxy_url,
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
    }
    host_ca = _host_ca_file()
    if host_ca and os.path.isfile(host_ca):
        env["SSL_CERT_FILE"] = host_ca
        env["REQUESTS_CA_BUNDLE"] = host_ca
        env["CURL_CA_BUNDLE"] = host_ca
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
        local_env: Dict[str, str] = {}
        if prov == "local" and should_inject_proxy:
            local_env.update(build_local_web_proxy_env())
        if env:
            local_env.update({str(k): str(v) for k, v in env.items() if v is not None})
        if local_env:
            proc_env = os.environ.copy()
            proc_env.update(local_env)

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
    """Reports provider/container/native-OS mode for diagnostics and dashboards."""
    cname = container_name()
    prov = resolve_provider()
    running = container_running(cname)
    native_info = {}
    try:
        native_info = detect_native_pentest_os() or {}
    except Exception:
        native_info = {}
    try:
        native = bool(is_native_pentest_os())
    except Exception:
        native = bool(native_info.get("is_native_pentest_os"))
    native_os_id = str(native_info.get("native_os_id") or ("kali" if native else ""))
    if prov == "mock":
        worker_mode = "mock"
    elif running:
        worker_mode = "docker"
    elif prov == "local" and native:
        worker_mode = "native_local"
    else:
        worker_mode = "web_only"
    return {
        "provider": prov,
        "docker_cli": docker_available(),
        "container": cname,
        "container_running": running,
        "native_pentest_os": native,
        "native_os_id": native_os_id,
        "worker_mode": worker_mode,
        "worker_evidence_root": worker_evidence_root(),
        "host_evidence_root": str(EVIDENCE_ROOT),
        "workdir": workdir(),
        "live_mode": is_live_mode(),
        "web_proxy_env_ready": bool(_host_ca_file()),
    }
