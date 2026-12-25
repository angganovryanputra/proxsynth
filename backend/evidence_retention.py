"""
Proxsynth Evidence Retention — age/size-based pruning for EvidenceRecord rows.

Rules:
- Evidence files are only unlinked when their resolved path is inside EVIDENCE_ROOT.
- Missing files never crash pruning; the DB row is still eligible for removal.
- Optional env fallbacks: PROXSYNTH_EVIDENCE_MAX_AGE_DAYS and
  PROXSYNTH_EVIDENCE_MAX_TOTAL_MB.
- CLI: python -m backend.evidence_retention --project X --max-age-days N \
       --max-total-mb M --dry-run
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.database import EvidenceRecord, SessionLocal, init_db
from backend.evidence_store import EVIDENCE_ROOT


def _naive(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    try:
        if dt.tzinfo is not None:
            return dt.replace(tzinfo=None)
    except Exception:
        pass
    return dt


def _env_number(name: str) -> Optional[float]:
    raw = os.getenv(name, "")
    if raw is None or str(raw).strip() == "":
        return None
    try:
        return float(str(raw).strip())
    except Exception:
        return None


def _norm_project(project: Optional[str]) -> Optional[str]:
    if project is None:
        return None
    p = str(project).strip()
    if not p or p.lower() in ("all", "*", "any", "global"):
        return None
    return p.lower()


def prune_evidence(
    project: Optional[str] = None,
    max_age_days: Optional[float] = None,
    max_total_mb: Optional[float] = None,
    dry_run: bool = False,
    now: Optional[datetime] = None,
    keep_referenced: bool = True,
) -> Dict[str, Any]:
    """Prunes EvidenceRecord rows (and their files) by age and/or total size."""
    if max_age_days is None:
        max_age_days = _env_number("PROXSYNTH_EVIDENCE_MAX_AGE_DAYS")
    if max_total_mb is None:
        max_total_mb = _env_number("PROXSYNTH_EVIDENCE_MAX_TOTAL_MB")

    now_dt = _naive(now) if now is not None else datetime.now()
    if now_dt is None:
        now_dt = datetime.now()
    proj_filter = _norm_project(project)
    root = EVIDENCE_ROOT.resolve()

    db = SessionLocal()
    try:
        q = db.query(EvidenceRecord)
        if proj_filter:
            q = q.filter(EvidenceRecord.project == proj_filter)
        rows = q.all()

        infos: List[Dict[str, Any]] = []
        for row in rows:
            raw_path = str(getattr(row, "path", "") or "")
            file_size = 0
            exists = False
            inside = False
            resolved_path = ""
            if raw_path:
                try:
                    rp = Path(raw_path).resolve()
                    rp.relative_to(root)
                    inside = True
                    resolved_path = str(rp)
                    if rp.exists() and rp.is_file():
                        exists = True
                        file_size = int(rp.stat().st_size)
                except Exception:
                    inside = False
                    exists = False
                    resolved_path = ""
            row_size = 0
            try:
                row_size = int(getattr(row, "size_bytes", 0) or 0)
            except Exception:
                row_size = 0
            effective_size = file_size if exists else row_size
            created = _naive(getattr(row, "created_at", None)) or datetime.min
            infos.append({
                "row": row,
                "path": raw_path,
                "resolved_path": resolved_path,
                "inside": inside,
                "exists": exists,
                "file_size": file_size if (exists and inside) else 0,
                "size": effective_size,
                "created": created,
            })

        infos.sort(key=lambda x: (x["created"], getattr(x["row"], "id", 0) or 0))

        candidates: List[Dict[str, Any]] = []
        remaining: List[Dict[str, Any]] = []

        if max_age_days is not None:
            cutoff = now_dt - timedelta(days=float(max_age_days))
            for info in infos:
                if info["created"] < cutoff:
                    candidates.append(info)
                else:
                    remaining.append(info)
        else:
            remaining = list(infos)

        if max_total_mb is not None:
            limit_bytes = int(float(max_total_mb) * 1024 * 1024)
            total = sum(i["size"] for i in remaining)
            while total > limit_bytes and remaining:
                victim = remaining.pop(0)  # oldest first
                candidates.append(victim)
                total -= victim["size"]

        candidate_ids = {id(i) for i in candidates}
        remaining_infos = [i for i in infos if id(i) not in candidate_ids]

        if keep_referenced and candidates:
            from backend.database import Finding
            cand_ev = [i["row"].evidence_id for i in candidates if getattr(i["row"], "evidence_id", None)]
            referenced = set()
            if cand_ev:
                referenced = {
                    r[0] for r in db.query(Finding.evidence_id)
                    .filter(Finding.evidence_id.in_(cand_ev)).all()
                    if r[0]
                }
            if referenced:
                kept = [i for i in candidates if i["row"].evidence_id in referenced]
                candidates = [i for i in candidates if i["row"].evidence_id not in referenced]
                remaining_infos.extend(kept)

        deleted_records = 0
        deleted_files = 0
        freed_bytes = 0

        for info in candidates:
            row_removed = False
            file_removed = False
            if dry_run:
                row_removed = True
                file_removed = bool(info.get("exists") and info.get("inside"))
            else:
                try:
                    resolved_path = info.get("resolved_path") or ""
                    if info.get("exists") and info.get("inside") and resolved_path:
                        os.unlink(resolved_path)
                        file_removed = True
                except FileNotFoundError:
                    file_removed = False
                except Exception:
                    file_removed = False
                try:
                    db.delete(info["row"])
                    row_removed = True
                except Exception:
                    row_removed = False
            if file_removed:
                deleted_files += 1
                freed_bytes += int(info.get("file_size") or 0)
            if row_removed:
                deleted_records += 1

        if not dry_run and deleted_records:
            db.commit()

        return {
            "deleted_records": deleted_records,
            "deleted_files": deleted_files,
            "freed_bytes": freed_bytes,
            "remaining_bytes": sum(int(i.get("size") or 0) for i in remaining_infos),
            "dry_run": bool(dry_run),
        }
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        raise
    finally:
        db.close()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Prune Proxsynth evidence records/files.")
    parser.add_argument("--project", default=None)
    parser.add_argument("--max-age-days", type=float, default=None)
    parser.add_argument("--max-total-mb", type=float, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        init_db()
    except Exception:
        pass
    res = prune_evidence(
        project=args.project,
        max_age_days=args.max_age_days,
        max_total_mb=args.max_total_mb,
        dry_run=args.dry_run,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
