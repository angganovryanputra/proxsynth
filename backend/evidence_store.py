"""
Proxsynth Evidence Store — hash-verified proof artifacts for every domain.

Artifacts are stored under ``evidence/{project}/{campaign}/{sha256[:12]}/{filename}``
and registered as ``EvidenceRecord`` rows so the anti-hallucination gate can verify
that a non-HTTP finding is grounded in a real, unmodified observation.
"""

from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import os
import re
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from backend.database import SessionLocal, EvidenceRecord, ProtocolExchange

EVIDENCE_ROOT = Path(os.getenv("PROXSYNTH_EVIDENCE_DIR", "") or Path(__file__).resolve().parent.parent) / "evidence"

_DEFAULT_MAX_MB = float(os.getenv("PROXSYNTH_EVIDENCE_MAX_MB", "500") or 500)


def _clean_name(name: str) -> str:
    base = os.path.basename(name or "artifact.bin")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._") or "artifact.bin"
    return safe[:120]


_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def is_safe_evidence_path(path_str: Any, project: Optional[str] = None, require_relative: bool = False):
    """Confines a stored/imported evidence path to the configured evidence root.

    Returns ``(True, resolved_path_str)`` when safe, or ``(False, reason)`` when the
    path is absolute/drive/UNC (when ``require_relative`` is set), contains ``..``,
    or resolves outside ``EVIDENCE_ROOT`` (and the project's evidence subdirectory
    when ``project`` is supplied).
    """
    if not path_str or not isinstance(path_str, str):
        return False, "empty_path"
    raw = path_str.strip()
    if not raw or "\x00" in raw:
        return False, "invalid_path"
    if _DRIVE_RE.match(raw) or raw.startswith(("\\\\", "//")):
        if require_relative:
            return False, "absolute_or_drive_path_rejected"
    p = Path(raw)
    if any(part == ".." for part in p.parts):
        return False, "path_traversal_rejected"
    if require_relative and p.is_absolute():
        return False, "absolute_or_drive_path_rejected"
    root = EVIDENCE_ROOT.resolve()
    if not p.is_absolute():
        p = root / p
    try:
        resolved = p.resolve(strict=False)
    except Exception:
        return False, "unresolvable_path"
    try:
        resolved.relative_to(root)
    except ValueError:
        return False, "outside_evidence_root_rejected"
    if project:
        proj_root = (root / _clean_name(project)).resolve()
        try:
            resolved.relative_to(proj_root)
        except ValueError:
            return False, "outside_project_evidence_dir_rejected"
    return True, str(resolved)


def _max_bytes() -> int:
    try:
        return int(float(os.getenv("PROXSYNTH_EVIDENCE_MAX_MB", str(_DEFAULT_MAX_MB))) * 1024 * 1024)
    except Exception:
        return int(_DEFAULT_MAX_MB * 1024 * 1024)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data or b"").hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def store_blob(
    project: str = "default",
    kind: str = "TOOL_OUTPUT",
    content: Optional[bytes | str] = None,
    *,
    source_path: Optional[str] = None,
    filename: str = "",
    campaign_id: str = "",
    platform: str = "WEB",
    target_ref: str = "",
    summary: Optional[Dict[str, Any]] = None,
    raw_excerpt: str = "",
    tool: str = "",
    tool_version: str = "",
    created_by: str = "system",
    mime: str = "",
    db=None,
) -> Dict[str, Any]:
    """Stores a content blob or copies an existing file into the evidence store.

    Returns the persisted EvidenceRecord dict (including ``evidence_id`` and ``sha256``).
    """
    proj = _norm_project(project)
    if source_path:
        src = Path(source_path)
        data_size = src.stat().st_size if src.exists() else 0
        if data_size > _max_bytes():
            raise ValueError(f"Evidence blob exceeds PROXSYNTH_EVIDENCE_MAX_MB ({data_size} bytes)")
        digest = sha256_file(str(src)) if src.exists() else sha256_bytes(b"")
        fname = _clean_name(filename or src.name)
    else:
        if isinstance(content, str):
            raw = content.encode("utf-8", errors="replace")
        else:
            raw = content or b""
        if len(raw) > _max_bytes():
            raise ValueError(f"Evidence blob exceeds PROXSYNTH_EVIDENCE_MAX_MB ({len(raw)} bytes)")
        digest = sha256_bytes(raw)
        fname = _clean_name(filename or f"{kind.lower()}_{digest[:8]}.bin")

    camp = (campaign_id or "adhoc").strip() or "adhoc"
    dest_dir = EVIDENCE_ROOT / _clean_name(proj) / _clean_name(camp) / digest[:12]
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / fname
    if source_path and Path(source_path).exists():
        if not dest.exists() or dest.stat().st_size != Path(source_path).stat().st_size:
            import shutil
            shutil.copyfile(source_path, dest)
        size = dest.stat().st_size
    elif source_path:
        size = 0
    else:
        if not dest.exists():
            dest.write_bytes(raw)
        size = dest.stat().st_size

    if not mime:
        mime = mimetypes.guess_type(fname)[0] or "text/plain"

    evidence_id = str(uuid.uuid4())
    record = EvidenceRecord(
        evidence_id=evidence_id,
        project=proj,
        campaign_id=camp,
        kind=(kind or "TOOL_OUTPUT").upper(),
        platform=(platform or "WEB").upper(),
        target_ref=target_ref or "",
        sha256=digest,
        path=str(dest),
        size_bytes=size,
        mime=mime,
        summary_json=json.dumps(summary or {}, default=str),
        raw_excerpt=(raw_excerpt or (content if isinstance(content, str) else ""))[:4000],
        tool=tool or "",
        tool_version=tool_version or "",
        created_by=created_by or "system",
    )
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        db.add(record)
        db.commit()
        db.refresh(record)
        return record.to_dict(include_excerpt=True)
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def get_evidence(evidence_id: str, db=None) -> Optional[EvidenceRecord]:
    if not evidence_id:
        return None
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        return db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == evidence_id).first()
    finally:
        if close_db:
            db.close()


def verify_evidence(evidence_id: str, db=None) -> Dict[str, Any]:
    """Recomputes the hash of the stored artifact and compares it with the record."""
    rec = get_evidence(evidence_id, db=db)
    if not rec:
        return {"valid": False, "reason": "EVIDENCE_NOT_FOUND", "evidence_id": evidence_id}
    computed = ""
    try:
        if rec.path:
            safe_path, resolved = is_safe_evidence_path(rec.path)
            if not safe_path:
                # Defense in depth: never read files outside the evidence root.
                return {
                    "valid": False,
                    "reason": f"EVIDENCE_PATH_OUTSIDE_ROOT: {resolved}",
                    "evidence_id": evidence_id,
                    "sha256": rec.sha256,
                    "computed": "",
                    "kind": rec.kind,
                    "platform": rec.platform,
                }
            p = Path(resolved)
            if p.exists() and p.is_file():
                computed = sha256_file(str(p))
        if not computed and rec.raw_excerpt:
            computed = sha256_bytes(rec.raw_excerpt.encode("utf-8", errors="replace"))
    except Exception as ex:
        return {"valid": False, "reason": f"EVIDENCE_READ_ERROR: {ex}", "evidence_id": evidence_id}
    ok = bool(computed) and computed == (rec.sha256 or "")
    return {
        "valid": ok,
        "reason": "OK" if ok else "HASH_MISMATCH",
        "evidence_id": evidence_id,
        "sha256": rec.sha256,
        "computed": computed,
        "kind": rec.kind,
        "platform": rec.platform,
    }


def store_exchange(
    project: str = "default",
    *,
    dst: str = "",
    dst_port: Optional[int] = None,
    src: str = "",
    src_port: Optional[int] = None,
    protocol: str = "",
    transport: str = "tcp",
    request: bytes | str = b"",
    response: bytes | str = b"",
    parsed: Optional[Dict[str, Any]] = None,
    status: str = "",
    duration_ms: int = 0,
    tool: str = "",
    tool_version: str = "",
    campaign_id: str = "",
    platform: str = "NETWORK",
    target_ref: str = "",
    db=None,
) -> Dict[str, Any]:
    """Stores a raw non-HTTP protocol exchange plus a hash-backed EvidenceRecord."""
    def _b64(v):
        if isinstance(v, str):
            v = v.encode("utf-8", errors="replace")
        return base64.b64encode(v or b"").decode("ascii")

    req_b64 = _b64(request)
    resp_b64 = _b64(response)
    summary = {
        "protocol": protocol,
        "dst": dst,
        "dst_port": dst_port,
        "status": status,
        "parsed": parsed or {},
        "request_b64": req_b64[:4096],
        "response_b64": resp_b64[:4096],
    }
    raw_blob = json.dumps(summary, sort_keys=True, default=str)
    ev = store_blob(
        project=project,
        kind="PROTOCOL_EXCHANGE",
        content=raw_blob,
        filename=f"{protocol or 'exchange'}_{dst or 'target'}_{dst_port or 0}.json",
        campaign_id=campaign_id,
        platform=platform,
        target_ref=target_ref or f"{dst}:{dst_port}",
        summary=summary,
        raw_excerpt=raw_blob,
        tool=tool,
        tool_version=tool_version,
        created_by="adapter",
        mime="application/json",
        db=db,
    )
    ex = ProtocolExchange(
        exchange_id=str(uuid.uuid4()),
        project=_norm_project(project),
        campaign_id=campaign_id or "",
        evidence_id=ev["evidence_id"],
        src=src or "",
        dst=dst or "",
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol or "",
        transport=transport or "tcp",
        request_b64=req_b64,
        response_b64=resp_b64,
        parsed_json=json.dumps(parsed or {}, default=str),
        status=status or "",
        duration_ms=int(duration_ms or 0),
        tool=tool or "",
        tool_version=tool_version or "",
    )
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        db.add(ex)
        db.commit()
        db.refresh(ex)
        out = ex.to_dict()
        out["evidence"] = ev
        return out
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()
