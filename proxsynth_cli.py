#!/usr/bin/env python3
"""
Proxsynth Unified Cross-OS CLI (zero extra dependencies, argparse + stdlib).

Commands:
  proxsynth up [--port 8000] [--proxy-port 8088] [--no-worker] [--reload]
  proxsynth doctor [--json]
  proxsynth connect <harness> [--transport http|stdio] [--mode hexagon|power|ultra|full]
                              [--project default] [--install|--print]

Designed for Windows PowerShell, macOS, Linux and WSL with zero WSL/Windows friction.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from datetime import datetime, timezone

REPO_DIR = os.path.dirname(os.path.abspath(__file__))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)


def _venv_python() -> str:
    """Resolve project venv python (Windows venv | WSL .venv-wsl | POSIX venv)."""
    if os.name == "nt":
        cand = os.path.join(REPO_DIR, "venv", "Scripts", "python.exe")
        if os.path.isfile(cand):
            return cand
        return sys.executable
    for rel in ((".venv-wsl", "bin", "python3"), (".venv-wsl", "bin", "python"),
                ("venv", "bin", "python3"), ("venv", "bin", "python")):
        cand = os.path.join(REPO_DIR, *rel)
        if os.path.isfile(cand):
            return cand
    return sys.executable


def _port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def _docker_cli_available() -> bool:
    return shutil.which("docker") is not None


def _docker_daemon_ok() -> bool:
    if not _docker_cli_available():
        return False
    try:
        res = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=4,
            cwd=REPO_DIR,
        )
        return res.returncode == 0
    except Exception:
        return False


def _container_running_direct() -> bool:
    if not _docker_cli_available():
        return False
    cname = os.getenv("PROXSYNTH_KALI_CONTAINER", "proxsynth-kali-worker") or "proxsynth-kali-worker"
    try:
        res = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", cname],
            capture_output=True, text=True, timeout=5, cwd=REPO_DIR,
        )
        return res.returncode == 0 and "true" in (res.stdout or "").lower()
    except Exception:
        return False


def _ensure_worker(no_worker: bool = False) -> dict:
    info = {"status": "OFFLINE", "note": "", "docker_cli": _docker_cli_available(), "daemon": False,
            "worker_mode": "web_only", "native_os_id": ""}
    native, native_id = _native_pentest_info()
    explicit_provider = (os.getenv("PROXSYNTH_TOOL_PROVIDER", "") or "").strip().lower()
    if native and explicit_provider != "docker":
        label = native_id.capitalize() if native_id else "Kali"
        info["status"] = "NATIVE_LOCAL"
        info["worker_mode"] = "native_local"
        info["native_os_id"] = native_id
        info["note"] = (f"Native {label} (Zero-Docker) live mode - local host tools active; "
                        "set PROXSYNTH_TOOL_PROVIDER=docker to use Docker isolation.")
        return info
    if no_worker:
        info["note"] = "skipped via --no-worker (web-only mode)"
        return info
    if not info["docker_cli"]:
        info["note"] = "Docker CLI not found; continuing in web-only mode"
        return info
    if not _docker_daemon_ok():
        info["note"] = "Docker daemon unreachable; continuing in web-only mode"
        return info
    info["daemon"] = True
    if _container_running_direct():
        info["status"] = "RUNNING"
        info["note"] = "existing Kali worker container detected"
        return info
    try:
        from backend.paths import (
            get_ca_dir,
            get_docker_compose_path,
            get_evidence_root,
            get_proxsynth_home,
            repo_root,
        )
        compose_path = get_docker_compose_path()
        compose_file = str(compose_path) if compose_path else ""
        home_dir = get_proxsynth_home(create=True)
        evidence_dir = get_evidence_root()
        ca_dir = get_ca_dir(create=True)
        if os.path.normcase(os.path.abspath(str(home_dir))) != os.path.normcase(os.path.abspath(str(repo_root()))):
            pipx_state_dir = home_dir / "docker_state" / "pipx"
        else:
            pipx_state_dir = repo_root() / "docker" / "state" / "pipx"
    except Exception:
        compose_file = os.path.join(REPO_DIR, "docker", "docker-compose.yml")
        home_dir = Path(REPO_DIR)
        evidence_dir = home_dir / "evidence"
        ca_dir = home_dir / ".proxsynth_ca"
        pipx_state_dir = home_dir / "docker" / "state" / "pipx"
    if compose_file and os.path.isfile(compose_file):
        try:
            evidence_dir.mkdir(parents=True, exist_ok=True)
            ca_dir.mkdir(parents=True, exist_ok=True)
            pipx_state_dir.mkdir(parents=True, exist_ok=True)
            compose_env = os.environ.copy()
            compose_env["PROXSYNTH_EVIDENCE_HOST"] = str(evidence_dir)
            compose_env["PROXSYNTH_CA_HOST"] = str(ca_dir)
            compose_env["PROXSYNTH_PIPX_STATE_HOST"] = str(pipx_state_dir)
            res = subprocess.run(
                ["docker", "compose", "-f", compose_file, "up", "-d"],
                capture_output=True, text=True, timeout=180, cwd=REPO_DIR, env=compose_env,
            )
            if res.returncode != 0:
                info["note"] = "docker compose up -d failed; continuing in web-only mode"
        except Exception as ex:
            info["note"] = f"docker compose invocation failed ({ex}); continuing in web-only mode"
    else:
        info["note"] = "docker/docker-compose.yml missing; continuing in web-only mode"
    if _container_running_direct():
        info["status"] = "RUNNING"
        info["note"] = "Kali worker started via docker compose"
    else:
        info["status"] = "OFFLINE"
        if not info["note"]:
            info["note"] = "worker container not running; continuing in web-only mode"
    return info


def _effective_live_mode() -> bool:
    try:
        from backend.worker_exec import is_live_mode, clear_container_running_cache
        clear_container_running_cache()
        return bool(is_live_mode())
    except Exception:
        return False


def _runtime_home():
    try:
        from backend.paths import get_proxsynth_home
        return get_proxsynth_home()
    except Exception:
        return Path(REPO_DIR)


def _runtime_paths() -> dict:
    try:
        from backend.paths import get_runtime_paths
        return get_runtime_paths()
    except Exception:
        base = _runtime_home()
        return {"home": str(base), "db": str(base / "proxsynth.db"),
                "ca_dir": str(base / ".proxsynth_ca"), "evidence": str(base / "evidence")}


def _extract_version() -> str:
    try:
        from backend.update_manager import PROXSYNTH_VERSION
        return str(PROXSYNTH_VERSION)
    except Exception:
        return "unknown"


def _native_pentest_info():
    try:
        from backend.worker_exec import is_native_pentest_os, detect_native_pentest_os
        native = bool(is_native_pentest_os())
        info = detect_native_pentest_os() or {}
        native_id = str(info.get("native_os_id") or "")
        return native, native_id
    except Exception:
        return False, ""


def run_up(args) -> int:
    port = int(args.port or 8000)
    proxy_port = int(args.proxy_port or 8088)
    tool_mode = (os.getenv("PROXSYNTH_TOOL_MODE", "hexagon") or "hexagon").strip().lower()
    worker = _ensure_worker(no_worker=bool(args.no_worker))
    auto_live = _effective_live_mode()

    summary = [
        ("Dashboard URL", f"http://127.0.0.1:{port}"),
        ("Forward Proxy", f"127.0.0.1:{proxy_port}"),
        ("MCP HTTP URL", f"http://127.0.0.1:{port}/mcp"),
        ("MCP SSE URL", f"http://127.0.0.1:{port}/mcp/sse"),
        ("Active MCP Mode", tool_mode),
        ("Kali Worker", worker["status"]),
        ("Auto-Live", "ENABLED" if auto_live else "DISABLED"),
    ]
    width = max(len(k) for k, _ in summary) + 1
    print("=" * 72)
    print(f"  PROXSYNTH {_extract_version()} - Startup Summary")
    print("=" * 72)
    for k, v in summary:
        print(f"  {k.ljust(width)}: {v}")
    if worker.get("note"):
        print(f"  {'Note'.ljust(width)}: {worker['note']}")
    print("=" * 72)
    try:
        sys.stdout.flush()
    except Exception:
        pass

    if getattr(args, "dry_run", False):
        return 0

    env = os.environ.copy()
    env["PROXSYNTH_DASHBOARD_PORT"] = str(port)
    env["PROXSYNTH_PROXY_PORT"] = str(proxy_port)
    env.setdefault("PROXSYNTH_BACKEND_URL", f"http://127.0.0.1:{port}")
    env.setdefault("PROXSYNTH_TOOL_MODE", tool_mode)
    py = _venv_python()
    cmd = [py, "-m", "uvicorn", "backend.app:app", "--host", "127.0.0.1", "--port", str(port)]
    if getattr(args, "reload", False):
        cmd.append("--reload")
    try:
        return int(subprocess.call(cmd, cwd=REPO_DIR, env=env))
    except KeyboardInterrupt:
        return 0


def _check(status: str, message: str, hint: str = "") -> dict:
    return {"status": status, "message": message, "hint": hint}


def collect_doctor_report() -> dict:
    checks = {}
    native_pentest, native_os_id = _native_pentest_info()
    explicit_provider = (os.getenv("PROXSYNTH_TOOL_PROVIDER", "") or "").strip().lower()
    native_local_mode = bool(native_pentest and explicit_provider != "mock" and explicit_provider != "docker")
    worker_mode = "native_local" if native_local_mode else ("mock" if explicit_provider == "mock" else "web_only")

    # Python & venv
    pyver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    checks["python"] = _check(
        "PASS" if sys.version_info >= (3, 10) else "FAIL",
        f"Python {pyver} ({sys.executable})",
        "" if sys.version_info >= (3, 10) else "Install Python 3.10-3.13",
    )
    active_venv = (sys.prefix != getattr(sys, "base_prefix", sys.prefix))
    detected_py = _venv_python()
    venv_exists = os.path.normcase(os.path.abspath(detected_py)) != os.path.normcase(os.path.abspath(sys.executable)) or active_venv
    if active_venv or venv_exists:
        checks["venv"] = _check("PASS", f"Virtual environment detected ({detected_py})")
    else:
        checks["venv"] = _check("WARN", "Project virtual environment not detected; using system Python",
                                "Run install.ps1 / install.sh (WSL uses .venv-wsl)")

    # SQLite DB + WAL
    runtime_paths = _runtime_paths()
    db_path = runtime_paths["db"]
    if not os.path.isfile(db_path):
        checks["sqlite"] = _check("FAIL", f"SQLite database not found at {db_path}",
                                  "Run `proxsynth up` or initialize the dashboard once")
    else:
        try:
            uri = "file:" + urllib.parse.quote(os.path.abspath(db_path).replace("\\", "/")) + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=2.0)
            try:
                jm = con.execute("PRAGMA journal_mode").fetchone()
                mode = (jm[0] if jm else "").lower()
            finally:
                con.close()
            if mode == "wal":
                checks["sqlite"] = _check("PASS", f"proxsynth.db accessible; journal_mode=wal ({os.path.getsize(db_path)} bytes)")
            else:
                checks["sqlite"] = _check("WARN", f"proxsynth.db accessible but journal_mode={mode or 'unknown'}",
                                          "Enable WAL with dashboard startup or `PRAGMA journal_mode=WAL`")
        except Exception as ex:
            checks["sqlite"] = _check("FAIL", f"SQLite DB inaccessible: {ex}", "Check file permissions / locks")

    # Root CA
    ca_dir = runtime_paths["ca_dir"]
    ca_parent = os.path.dirname(ca_dir)
    ca_candidates = [
        os.path.join(ca_dir, "proxsynth_ca.crt"),
        os.path.join(ca_dir, "proxynth_ca.crt"),
        os.path.join(ca_parent, ".proxynth_ca", "proxynth_ca.crt"),
    ]
    ca_found = next((c for c in ca_candidates if os.path.isfile(c)), None)
    if ca_found:
        checks["root_ca"] = _check("PASS", f"Root CA certificate present: {ca_found}")
    else:
        checks["root_ca"] = _check("WARN", "Root CA certificate not found under .proxsynth_ca/",
                                   "Run `proxsynth up` once or install the Root CA via dashboard Settings")

    # Ports
    dash_port = int(os.getenv("PROXSYNTH_DASHBOARD_PORT", "8000") or 8000)
    proxy_port = int(os.getenv("PROXSYNTH_PROXY_PORT", "8088") or 8088)
    dash_open = _port_open("127.0.0.1", dash_port)
    proxy_open = _port_open("127.0.0.1", proxy_port)
    if dash_open and proxy_open:
        checks["ports"] = _check("PASS", f"Dashboard/MCP :{dash_port} listening; Forward Proxy :{proxy_port} listening")
    elif dash_open or proxy_open:
        checks["ports"] = _check("WARN", f"Dashboard :{dash_port} {'listening' if dash_open else 'free'}; Forward Proxy :{proxy_port} {'listening' if proxy_open else 'free'}",
                                 "Start both with `proxsynth up`")
    else:
        checks["ports"] = _check("WARN", f"Ports free (:{dash_port}, :{proxy_port}) - Proxsynth is not running",
                                 "Start with `proxsynth up`")

    # Docker CLI / daemon and Worker container (native Kali Zero-Docker aware)
    cname = os.getenv("PROXSYNTH_KALI_CONTAINER", "proxsynth-kali-worker") or "proxsynth-kali-worker"
    if native_local_mode:
        native_label = native_os_id.capitalize() if native_os_id else "Kali"
        checks["docker_cli"] = _check("PASS", "Docker not required (Native %s host mode)" % native_label)
        checks["docker_daemon"] = _check("PASS", "Docker daemon not required (Native %s host mode)" % native_label)
        checks["worker"] = _check(
            "PASS",
            f"Native {native_label} host detected \u2014 local tools active (Docker not required)",
        )
        checks["worker_mount"] = _check("PASS", "Native host mode: /work/evidence container mount not required")
        checks["live_mode"] = _check(
            "PASS",
            "is_live_mode() = ENABLED (Native %s local tools active; Docker not required)" % native_label,
        )
        worker_mode = "native_local"
        docker_cli = False
        docker_daemon = False
    else:
        docker_cli = _docker_cli_available()
        checks["docker_cli"] = _check("PASS" if docker_cli else "WARN",
                                      "Docker CLI found" if docker_cli else "Docker CLI not found in PATH",
                                      "" if docker_cli else "Install Docker Desktop (Windows/macOS) or Docker Engine + compose plugin (Linux/WSL)")
        docker_daemon = _docker_daemon_ok() if docker_cli else False
        if docker_cli and docker_daemon:
            checks["docker_daemon"] = _check("PASS", "Docker daemon reachable")
        else:
            checks["docker_daemon"] = _check("WARN", "Docker daemon not reachable" if docker_cli else "Docker daemon unavailable (CLI missing)",
                                             "Start Docker Desktop / `sudo systemctl start docker`")

        worker_running = _container_running_direct() if docker_daemon else False
        if worker_running:
            checks["worker"] = _check("PASS", f"Kali worker container '{cname}' is RUNNING")
            mount_ok = False
            mount_msg = "Unable to inspect worker mounts"
            try:
                res = subprocess.run(
                    ["docker", "inspect", "-f", "{{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}", cname],
                    capture_output=True, text=True, timeout=5, cwd=REPO_DIR,
                )
                mounts = (res.stdout or "").strip()
                if res.returncode == 0 and "/work/evidence" in mounts:
                    mount_ok = True
                    mount_msg = "Worker /work/evidence mount verified"
                elif res.returncode == 0:
                    mount_msg = f"Worker running but /work/evidence mount not found (mounts: {mounts or 'none'})"
            except Exception as ex:
                mount_msg = f"Worker mount inspection failed: {ex}"
            checks["worker_mount"] = _check("PASS" if mount_ok else "WARN", mount_msg,
                                            "" if mount_ok else "Recreate worker with `docker compose -f docker/docker-compose.yml up -d`")
            worker_mode = "mock" if explicit_provider == "mock" else "docker"
        else:
            checks["worker"] = _check("WARN", f"Kali worker container '{cname}' not running",
                                      "Run `proxsynth up` (auto-starts worker when Docker is available)")
            checks["worker_mount"] = _check("WARN", "Worker not running; /work/evidence mount unverified",
                                            "Start worker with docker compose -f docker/docker-compose.yml up -d")
            worker_mode = "mock" if explicit_provider == "mock" else "web_only"

        # Effective live mode
        try:
            from backend.worker_exec import is_live_mode
            live = bool(is_live_mode())
        except Exception:
            live = False
        checks["live_mode"] = _check(
            "PASS" if live else "WARN",
            f"is_live_mode() = {'ENABLED' if live else 'DISABLED'} (auto-live activates when worker runs; disabled under unit tests/mock)",
            "" if live else "Start the Kali worker or set PROXSYNTH_LIVE=1 for explicit live mode",
        )

    # Optional ADB server reachability
    adb_env = os.getenv("ADB_SERVER_SOCKET", "").strip()
    adb_host, adb_port = "127.0.0.1", 5037
    if adb_env:
        try:
            if adb_env.startswith("tcp:"):
                parts = adb_env[4:].split(":")
                if len(parts) >= 2:
                    adb_host, adb_port = parts[0], int(parts[1])
            elif ":" in adb_env:
                h, p = adb_env.rsplit(":", 1)
                adb_host, adb_port = h, int(p)
        except Exception:
            adb_host, adb_port = "127.0.0.1", 5037
    adb_ok = _port_open(adb_host, adb_port, timeout=0.25)
    checks["adb"] = _check("PASS" if adb_ok else "WARN",
                           f"ADB server reachable at {adb_host}:{adb_port}" if adb_ok else f"Optional ADB server not reachable at {adb_host}:{adb_port}",
                           "" if adb_ok else "Start `adb start-server` (or set ADB_SERVER_SOCKET) for dynamic mobile testing")

    # Live /api/mcp/info if dashboard running
    if dash_open:
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{dash_port}/api/mcp/info")
            api_key = os.getenv("PROXSYNTH_API_KEY", "").strip()
            if api_key:
                req.add_header("X-Proxsynth-Key", api_key)
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                info = json.loads(resp.read().decode("utf-8", errors="replace"))
            checks["mcp_info"] = _check("PASS", f"/api/mcp/info reachable: mode={info.get('tool_mode')} transports={info.get('transports')} tools={info.get('tool_count')}")
        except Exception as ex:
            checks["mcp_info"] = _check("WARN", f"Dashboard port open but /api/mcp/info failed: {ex}",
                                        "Verify PROXSYNTH_API_KEY or dashboard startup logs")
    else:
        checks["mcp_info"] = _check("WARN", "Dashboard not running; skipped live /api/mcp/info check",
                                    "Start with `proxsynth up`")

    # Aliases for ergonomic consumption
    checks["database"] = checks["sqlite"]
    checks["ca"] = checks["root_ca"]
    if native_local_mode:
        docker_combined = "PASS"
        checks["docker"] = _check("PASS", "Docker not required (Native %s Zero-Docker live mode)" % (native_os_id.capitalize() if native_os_id else "Kali"))
    else:
        docker_combined = "PASS" if (docker_cli and docker_daemon) else "WARN"
        checks["docker"] = _check(docker_combined,
                                  "Docker CLI + daemon ready" if docker_combined == "PASS" else "Docker unavailable (web-only mode possible)",
                                  "" if docker_combined == "PASS" else "Install/start Docker for Kali worker domains")

    core_names = ["python", "venv", "sqlite", "root_ca", "ports", "docker_cli", "docker_daemon",
                  "worker", "worker_mount", "live_mode", "adb", "mcp_info"]
    counts = {"PASS": 0, "WARN": 0, "FAIL": 0}
    for name in core_names:
        st = checks[name]["status"]
        counts[st] = counts.get(st, 0) + 1
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "proxsynth_version": _extract_version(),
        "home": runtime_paths["home"],
        "paths": runtime_paths,
        "python": {"version": pyver, "executable": sys.executable, "venv_python": detected_py},
        "native_pentest_os": bool(native_pentest),
        "native_os_id": str(native_os_id or ""),
        "worker_mode": worker_mode,
        "ok": counts["FAIL"] == 0,
        "summary": counts,
        "checks": checks,
    }


def run_doctor(args) -> int:
    report = collect_doctor_report()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
    else:
        print("=" * 72)
        print(f"  PROXSYNTH {report['proxsynth_version']} - Doctor Report")
        print("=" * 72)
        for name, item in report["checks"].items():
            if name in ("database", "ca", "docker"):
                continue
            print(f"[{item['status']:4}] {name}: {item['message']}")
            if item.get("hint"):
                print(f"         hint: {item['hint']}")
        s = report["summary"]
        print("-" * 72)
        print(f"  Summary: {s['PASS']} PASS, {s['WARN']} WARN, {s['FAIL']} FAIL")
        print("=" * 72)
    return 0 if report.get("ok", True) else 1


def run_connect(args) -> int:
    harness = args.harness
    candidates = [
        os.path.join(REPO_DIR, "scripts", "configure_agent.py"),
        os.path.join(sys.prefix, "share", "proxsynth", "configure_agent.py"),
        os.path.join(sys.base_prefix, "share", "proxsynth", "configure_agent.py"),
        os.path.join(getattr(sys, "prefix", ""), "scripts", "configure_agent.py"),
    ]
    script = next((p for p in candidates if os.path.isfile(p)), candidates[0])
    if not os.path.isfile(script):
        print(f"[!] Missing configurator: {script}", file=sys.stderr)
        return 2
    workdir = REPO_DIR if os.path.isdir(os.path.join(REPO_DIR, "scripts")) else os.path.dirname(script)
    cmd = [sys.executable, script, "--transport", args.transport, "--mode", args.mode,
           "--project", args.project]
    if getattr(args, "host", None):
        cmd += ["--host", args.host]
    if getattr(args, "port", None):
        cmd += ["--port", str(args.port)]
    if getattr(args, "output", None):
        cmd += ["--output", args.output]
    if getattr(args, "install", False):
        cmd += ["--install", harness]
    else:
        cmd += ["--print", harness]
    try:
        return int(subprocess.call(cmd, cwd=workdir))
    except KeyboardInterrupt:
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proxsynth",
        description="Proxsynth unified CLI: up | doctor | connect",
    )
    sub = parser.add_subparsers(dest="command")

    p_up = sub.add_parser("up", help="Start dashboard + proxy + mounted /mcp and ensure Kali worker")
    p_up.add_argument("--port", type=int, default=8000, help="Dashboard/MCP port (default: 8000)")
    p_up.add_argument("--proxy-port", type=int, default=8088, help="Forward proxy port (default: 8088)")
    p_up.add_argument("--no-worker", action="store_true", help="Do not start the Kali Docker worker")
    p_up.add_argument("--reload", action="store_true", help="Run uvicorn with --reload (development)")
    p_up.add_argument("--dry-run", action="store_true", help="Print startup summary without launching uvicorn")
    p_up.set_defaults(func=run_up)

    p_doc = sub.add_parser("doctor", help="Read-only health check with remediation hints")
    p_doc.add_argument("--json", action="store_true", help="Emit structured JSON report")
    p_doc.set_defaults(func=run_doctor)

    p_conn = sub.add_parser("connect", help="Generate/install MCP config for an agent harness")
    p_conn.add_argument("harness", help="claude | opencode | cursor | windsurf | hermes | oh-my-pi | omp | deepseek | generic")
    p_conn.add_argument("--transport", choices=["http", "stdio"], default="http")
    p_conn.add_argument("--mode", choices=["hexagon", "power", "ultra", "full"], default="hexagon")
    p_conn.add_argument("--project", default="default")
    p_conn.add_argument("--host", default=None)
    p_conn.add_argument("--port", type=int, default=None)
    p_conn.add_argument("--output", default=None)
    p_conn.add_argument("--install", action="store_true", help="Install into agent config instead of printing")
    p_conn.add_argument("--print", dest="print_config", action="store_true", help="Print config block (default)")
    p_conn.set_defaults(func=run_connect, transport_default="http")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
