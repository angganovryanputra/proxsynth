"""
Proxsynth runtime path resolution.

Supports ``PROXSYNTH_HOME`` for installed deployments (``uv tool install`` / ``pipx``)
while preserving the repository-root layout for git checkouts and local development.

Resolution order for the runtime home:
  1. ``PROXSYNTH_HOME`` environment variable (expanded; created on demand).
  2. Repository root when running from a writable git checkout that contains
     ``pyproject.toml`` and ``backend/`` (backward compatibility).
  3. ``~/.proxsynth`` for installed tool environments.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Optional

_REPO_ROOT = Path(__file__).resolve().parent.parent


def repo_root() -> Path:
    return _REPO_ROOT


def _is_writable_dir(path: Path) -> bool:
    try:
        if not path.is_dir():
            return False
        if os.access(path, os.W_OK):
            return True
        probe = path / f".proxsynth_write_probe_{os.getpid()}"
        probe.write_text("", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except Exception:
        return False


def get_proxsynth_home(create: bool = False) -> Path:
    """Returns the active Proxsynth runtime home directory."""
    env_home = (os.getenv("PROXSYNTH_HOME", "") or "").strip()
    if env_home:
        home = Path(os.path.expanduser(env_home))
        if create:
            home.mkdir(parents=True, exist_ok=True)
        return home
    checkout = _REPO_ROOT
    if (checkout / "pyproject.toml").is_file() and (checkout / "backend").is_dir() and _is_writable_dir(checkout):
        return checkout
    home = Path(os.path.expanduser("~")) / ".proxsynth"
    if create:
        home.mkdir(parents=True, exist_ok=True)
    return home


def get_db_path() -> Path:
    """Resolves the SQLite database path (PROXSYNTH_DB_PATH legacy override first)."""
    env_path = (os.getenv("PROXSYNTH_DB_PATH") or os.getenv("PROX" + "YNTH_DB_PATH") or "").strip()
    if env_path:
        return Path(os.path.expanduser(env_path))
    return get_proxsynth_home() / "proxsynth.db"


def get_ca_dir(create: bool = False) -> Path:
    """Resolves the Root CA directory (``.proxsynth_ca`` inside the active home)."""
    ca_dir = get_proxsynth_home(create=create) / ".proxsynth_ca"
    if create:
        ca_dir.mkdir(parents=True, exist_ok=True)
    return ca_dir


def get_evidence_root() -> Path:
    """Resolves the evidence root directory.

    Preserves the historical ``PROXSYNTH_EVIDENCE_DIR`` semantics (a parent
    directory containing ``evidence/``); otherwise uses ``<home>/evidence``.
    """
    env_dir = (os.getenv("PROXSYNTH_EVIDENCE_DIR", "") or "").strip()
    if env_dir:
        return Path(os.path.expanduser(env_dir)) / "evidence"
    return get_proxsynth_home() / "evidence"


def get_frontend_dir() -> Optional[Path]:
    """Resolves the Proxsynth web console directory for checkouts and wheel installs."""
    env_dir = (os.getenv("PROXSYNTH_FRONTEND_DIR", "") or "").strip()
    if env_dir:
        p = Path(os.path.expanduser(env_dir))
        if p.is_dir():
            return p
    root = repo_root()
    candidates = [
        root / "frontend",
        Path(sys.prefix) / "frontend",
        Path(sys.base_prefix) / "frontend",
    ]
    for cand in candidates:
        try:
            if cand.is_dir():
                return cand
        except Exception:
            continue
    return None


def get_docker_compose_path() -> Optional[Path]:
    """Resolves docker-compose.yml for checkouts and wheel/installed deployments."""
    env_file = (os.getenv("PROXSYNTH_DOCKER_COMPOSE_FILE", "") or "").strip()
    if env_file:
        p = Path(os.path.expanduser(env_file))
        if p.is_file():
            return p
    root = repo_root()
    candidates = [
        root / "docker" / "docker-compose.yml",
        Path(sys.prefix) / "docker" / "docker-compose.yml",
        Path(sys.base_prefix) / "docker" / "docker-compose.yml",
    ]
    for cand in candidates:
        try:
            if cand.is_file():
                return cand
        except Exception:
            continue
    return None


def get_runtime_paths(create: bool = False) -> dict:
    home = get_proxsynth_home(create=create)
    frontend = get_frontend_dir()
    compose = get_docker_compose_path()
    return {
        "home": str(home),
        "db": str(get_db_path()),
        "ca_dir": str(get_ca_dir(create=create)),
        "evidence": str(get_evidence_root()),
        "frontend_dir": str(frontend) if frontend else "",
        "docker_compose": str(compose) if compose else "",
    }

