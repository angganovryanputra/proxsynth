"""
Proxsynth Project Bundle Export/Import — portable JSON bundle for handoff/archival.

Contains project settings, EngagementScope, findings, evidence metadata/hashes,
and optionally HTTP logs. Evidence artifact blobs stay in evidence/; hashes and paths
are preserved so the recipient can verify provenance.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import uuid
import zipfile
from datetime import datetime
from typing import Any, Dict, Optional

from backend.database import (
    SessionLocal, Project, EngagementScope, Finding, EvidenceRecord, HttpLog,
    DomainCoverageCell, TargetAsset, TargetService, TargetEndpoint,
    EngagementInput, HitlApproval, EngagementAuditLog,
)
from backend.evidence_store import is_safe_evidence_path


def _row_dicts(db, model, project: str):
    rows = db.query(model).filter(model.project == project).all()
    out = []
    for r in rows:
        if hasattr(r, "to_dict"):
            out.append(r.to_dict())
        else:
            out.append({c.name: getattr(r, c.name) for c in r.__table__.columns})
    return out


def export_bundle(project: str, include_http_logs: bool = False, db=None) -> Dict[str, Any]:
    proj = (project or "default").strip().lower() or "default"
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        p = db.query(Project).filter(Project.name == proj).first()
        scope = db.query(EngagementScope).filter(EngagementScope.project == proj).first()
        ev_rows = db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).all()
        ev_ids = [e.evidence_id for e in ev_rows]
        findings = []
        if ev_ids:
            findings.extend(db.query(Finding).filter(Finding.evidence_id.in_(ev_ids)).all())
        log_rows = db.query(HttpLog).filter(HttpLog.project == proj).all()
        log_ids = [l.id for l in log_rows]
        if log_ids:
            findings.extend(db.query(Finding).filter(Finding.log_id.in_(log_ids)).all())
        # dedupe findings (including manual/operator findings stored with explicit project)
        seen = set()
        f_out = []
        for f in findings:
            if f.id in seen:
                continue
            seen.add(f.id)
            f_out.append(f.to_dict())
        for f in db.query(Finding).filter(Finding.project == proj).all():
            if f.id in seen:
                continue
            seen.add(f.id)
            f_out.append(f.to_dict())
        bundle: Dict[str, Any] = {
            "format": "proxsynth-project-bundle",
            "version": 1,
            "exported_at": datetime.now().isoformat(),
            "project": p.to_dict() if p else {"name": proj, "description": ""},
            "engagement_scope": scope.to_dict() if scope else None,
            "findings": f_out,
            "evidence": [e.to_dict(include_excerpt=False) for e in ev_rows],
            "domain_coverage": _row_dicts(db, DomainCoverageCell, proj),
            "engagement_inputs": _row_dicts(db, EngagementInput, proj),
            "hitl_approvals": _row_dicts(db, HitlApproval, proj),
            "audit_log": _row_dicts(db, EngagementAuditLog, proj),
            "http_logs": ([l.to_dict() for l in log_rows] if include_http_logs else []),
            "counts": {
                "findings": len(f_out), "evidence": len(ev_rows),
                "http_logs": len(log_rows) if include_http_logs else 0,
            },
        }
        return bundle
    finally:
        if close_db:
            db.close()


def import_bundle(bundle: Any, project_override: Optional[str] = None, db=None, log_audit: bool = True) -> Dict[str, Any]:
    if isinstance(bundle, str):
        bundle = json.loads(bundle)
    if not isinstance(bundle, dict) or bundle.get("format") != "proxsynth-project-bundle":
        return {"status": "error", "message": "Invalid Proxsynth project bundle format"}
    pdata = dict(bundle.get("project") or {})
    proj = (project_override or pdata.get("name") or "default").strip().lower()
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        p = db.query(Project).filter(Project.name == proj).first()
        if not p:
            p = Project(name=proj, description=pdata.get("description", ""))
            db.add(p)
        p.description = pdata.get("description", p.description or "")
        # Security invariant: imported projects always fail closed. Untrusted bundle
        # metadata cannot opt a workspace into permissive lab mode.
        p.strict_mode = True
        p.lab_permissive = False
        p.scope_enabled = True
        if "allowed_hosts" in pdata and pdata.get("lab_permissive") is not True:
            p.allowed_hosts = json.dumps(pdata.get("allowed_hosts") or [])
        else:
            p.allowed_hosts = json.dumps([])
        p.blocked_patterns = json.dumps(pdata.get("blocked_patterns") or [])
        db.flush()
        sc = bundle.get("engagement_scope")
        if isinstance(sc, dict):
            sc_row = db.query(EngagementScope).filter(EngagementScope.project == proj).first()
            if not sc_row:
                sc_row = EngagementScope(project=proj)
                db.add(sc_row)
            for k in ("allowed_cidrs", "denied_cidrs", "allowed_ports", "allowed_domains",
                      "denied_domains", "allowed_sid_prefixes", "allowed_packages",
                      "allowed_package_cert_hashes", "allowed_firmware_hashes",
                      "allowed_ot_endpoints", "ot_register_ranges", "device_serials"):
                if k in sc:
                    val = sc.get(k)
                    if not isinstance(val, list):
                        val = [] if val in (None, "") else [val]
                    setattr(sc_row, k, json.dumps(val))
            if "ot_write_policy" in sc:
                pol = str(sc.get("ot_write_policy") or "read_only").strip().lower()
                sc_row.ot_write_policy = pol if pol in ("read_only", "allowlist") else "read_only"
            # Imported scopes always remain strict/fail-closed (no permissive override).
            sc_row.strict_mode = True
            sc_row.default_policy = "deny"
            db.flush()
        ev_imported = 0
        ev_ids = set()
        ev_id_map = {}
        for e_raw in bundle.get("evidence") or []:
            e = dict(e_raw or {})
            eid = e.get("evidence_id")
            if not eid:
                continue
            existing_ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == eid).first()
            if existing_ev is not None:
                if (existing_ev.project or "").strip().lower() == proj:
                    # Duplicate within the same project: reuse existing row safely.
                    ev_ids.add(eid)
                    continue
                # Cross-project evidence_id collision: issue a fresh id for this tenant.
                new_eid = str(uuid.uuid4())
                ev_id_map[eid] = new_eid
                e["evidence_id"] = new_eid
                eid = new_eid
            raw_path = e.get("path", "") or ""
            safe_rel_path = ""
            path_reject_reason = ""
            if raw_path:
                safe_ok, resolved_or_reason = is_safe_evidence_path(raw_path, project=proj, require_relative=True)
                if safe_ok:
                    # Keep a normalized relative path inside the project's evidence directory.
                    try:
                        from pathlib import Path as _Path
                        from backend.evidence_store import EVIDENCE_ROOT as _EV_ROOT
                        safe_rel_path = str(_Path(resolved_or_reason).relative_to(_EV_ROOT.resolve())).replace("\\", "/")
                    except Exception:
                        safe_rel_path = ""
                        path_reject_reason = "path_normalization_failed"
                else:
                    path_reject_reason = str(resolved_or_reason or "path_rejected")
            summary_obj = e.get("summary")
            if not isinstance(summary_obj, dict):
                summary_obj = {"summary": summary_obj} if summary_obj is not None else {}
            if raw_path and not safe_rel_path:
                summary_obj = dict(summary_obj)
                summary_obj["_import_external_metadata"] = True
                summary_obj["_import_path_rejected"] = path_reject_reason
            db.add(EvidenceRecord(
                evidence_id=eid, project=proj, campaign_id=e.get("campaign_id", ""),
                kind=e.get("kind", "TOOL_OUTPUT"), platform=e.get("platform", "WEB"),
                target_ref=e.get("target_ref", ""), sha256=e.get("sha256", ""),
                path=safe_rel_path, size_bytes=e.get("size_bytes", 0),
                mime=e.get("mime", "text/plain"),
                summary_json=json.dumps(summary_obj, default=str),
                raw_excerpt=e.get("raw_excerpt", ""),
                tool=e.get("tool", ""), tool_version=e.get("tool_version", ""),
                created_by=e.get("created_by", "bundle_import"),
            ))
            ev_ids.add(eid)
            ev_imported += 1
        logs_imported = 0
        log_map = {}
        for l in bundle.get("http_logs") or []:
            old_id = l.get("id")
            existing = None
            row = HttpLog(
                project=proj, agent_id=l.get("agent_id", "primary_agent"),
                source=l.get("source", "HTTP_CLIENT"), method=l.get("method", "GET"),
                url=l.get("url", ""), host=l.get("host", ""), path=l.get("path", "/"),
                request_headers=json.dumps(l.get("request_headers") or {}) if not isinstance(l.get("request_headers"), str) else l.get("request_headers", "{}"),
                request_body=l.get("request_body", "") or "",
                response_headers=json.dumps(l.get("response_headers") or {}) if not isinstance(l.get("response_headers"), str) else l.get("response_headers", "{}"),
                response_body=l.get("response_body", "") or "",
                status_code=l.get("status_code", 0) or 0, duration_ms=l.get("duration_ms", 0) or 0,
                flag_status=l.get("flag_status", "CLEAN") or "CLEAN",
                reasoning=l.get("reasoning", "") or "",
            )
            db.add(row)
            db.flush()
            log_map[old_id] = row.id
            logs_imported += 1
        f_imported = 0
        for f_raw in bundle.get("findings") or []:
            f = dict(f_raw or {})
            raw_ev = f.get("evidence_id")
            if raw_ev in ev_id_map:
                f["evidence_id"] = ev_id_map[raw_ev]
                raw_ev = f["evidence_id"]
            ev_id = raw_ev if raw_ev in ev_ids else None
            log_id = log_map.get(f.get("log_id")) if f.get("log_id") else None
            dup = None
            if ev_id:
                dup = db.query(Finding).filter(Finding.evidence_id == ev_id, Finding.title == f.get("title")).first()
            elif log_id:
                dup = db.query(Finding).filter(Finding.log_id == log_id, Finding.title == f.get("title")).first()
            if dup is None and (ev_id or log_id):
                dup = db.query(Finding).filter(Finding.project == proj, Finding.title == f.get("title")).first()
            elif dup is None:
                dup = db.query(Finding).filter(Finding.project == proj, Finding.title == f.get("title")).first()
            if dup:
                continue
            db.add(Finding(
                log_id=log_id, evidence_id=ev_id or None,
                project=proj,
                platform=f.get("platform", "WEB"), control_ref=f.get("control_ref", ""),
                mitre_attack_id=f.get("mitre_attack_id", ""), iec62443_ref=f.get("iec62443_ref", ""),
                title=f.get("title", "Imported finding"), severity=f.get("severity", "MEDIUM"),
                category=f.get("category", "GENERAL"), evidence=f.get("evidence", ""),
                description=f.get("description", ""), remediation=f.get("remediation", ""),
                verification_status=f.get("verification_status", "UNVERIFIED"),
                oracle_name=f.get("oracle_name", "NONE"), oracle_verdict=f.get("oracle_verdict"),
                oracle_meta=json.dumps(f.get("oracle_meta") or {}) if isinstance(f.get("oracle_meta"), (dict, list)) else (f.get("oracle_meta") or None),
            ))
            f_imported += 1
        db.commit()
        if log_audit:
            try:
                from backend.audit_log import append_entry
                append_entry(proj, "OPERATOR", "bundle_import", "BUNDLE_IMPORTED",
                             "project", proj, {"findings": f_imported, "evidence": ev_imported, "http_logs": logs_imported}, db=db)
            except Exception:
                pass
        return {"status": "success", "project": proj, "findings_imported": f_imported,
                "evidence_imported": ev_imported, "http_logs_imported": logs_imported}
    except Exception as ex:
        db.rollback()
        return {"status": "error", "message": str(ex)}
    finally:
        if close_db:
            db.close()


def export_bundle_zip(project: str, include_http_logs: bool = False, db=None) -> bytes:
    """Builds a portable .zip containing bundle.json plus all verified safe evidence files.

    Safety: only files whose EvidenceRecord.path resolves inside the project's
    evidence directory (``is_safe_evidence_path``) and whose sha256 matches the
    recorded hash are included. Unsafe/out-of-root/mismatched paths are skipped.
    """
    from pathlib import Path
    from backend.evidence_store import EVIDENCE_ROOT, sha256_file
    proj = (project or "default").strip().lower() or "default"
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        bundle = export_bundle(proj, include_http_logs=include_http_logs, db=db)
        buf = io.BytesIO()
        root = EVIDENCE_ROOT.resolve()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bundle.json", json.dumps(bundle, default=str, indent=2))
            ev_rows = db.query(EvidenceRecord).filter(EvidenceRecord.project == proj).all()
            for e in ev_rows:
                if not e.path:
                    continue
                safe_ok, resolved_or_reason = is_safe_evidence_path(e.path, project=proj)
                if not safe_ok:
                    continue
                fp = Path(resolved_or_reason)
                if not fp.exists() or not fp.is_file():
                    continue
                if e.sha256:
                    try:
                        if sha256_file(str(fp)).lower() != str(e.sha256).lower():
                            continue
                    except Exception:
                        continue
                try:
                    rel = fp.relative_to(root).as_posix()
                except Exception:
                    continue
                if not rel or ".." in rel.split("/") or rel.startswith("/"):
                    continue
                zf.write(str(fp), arcname="evidence/" + rel)
        return buf.getvalue()
    finally:
        if close_db:
            db.close()


def _zip_limits():
    def _mb(name, default_mb):
        try:
            return max(1, int(float(os.getenv(name, str(default_mb))))) * 1024 * 1024
        except Exception:
            return default_mb * 1024 * 1024
    try:
        max_entries = max(1, int(os.getenv("PROXSYNTH_BUNDLE_ZIP_MAX_ENTRIES", "500")))
    except Exception:
        max_entries = 500
    try:
        max_ratio = max(1.0, float(os.getenv("PROXSYNTH_BUNDLE_ZIP_MAX_RATIO", "200")))
    except Exception:
        max_ratio = 200.0
    return {
        "max_compressed": _mb("PROXSYNTH_BUNDLE_ZIP_MAX_MB", 50),
        "max_uncompressed": _mb("PROXSYNTH_BUNDLE_ZIP_MAX_UNCOMPRESSED_MB", 150),
        "max_entries": max_entries,
        "max_ratio": max_ratio,
    }


def _zip_entry_unsafe(name: str) -> bool:
    if not name or "\x00" in name:
        return True
    if "\\" in name or name.startswith("/") or name.startswith("//"):
        return True
    if re.match(r"^[A-Za-z]:", name):
        return True
    parts = name.split("/")
    if any(p == ".." for p in parts):
        return True
    return False


def _zip_entry_is_symlink(info: "zipfile.ZipInfo") -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return mode == 0o120000


def import_bundle_zip(zip_bytes: bytes, project_override: Optional[str] = None, db=None) -> Dict[str, Any]:
    """Securely imports a portable .zip bundle (bundle.json + evidence/ files).

    Defenses: upload/uncompressed size and entry-count caps, compression-ratio
    zip-bomb guard, required root bundle.json manifest, Zip Slip/symlink rejection,
    destination confinement under EVIDENCE_ROOT/<target_project>, SHA-256 hash
    verification per EvidenceRecord, and fail-closed scope defaults via import_bundle.
    """
    import zipfile as _zf
    from backend.evidence_store import EVIDENCE_ROOT, _clean_name

    if not isinstance(zip_bytes, (bytes, bytearray)):
        return {"status": "error", "message": "Zip bundle payload must be bytes"}
    zip_bytes = bytes(zip_bytes)
    limits = _zip_limits()
    if len(zip_bytes) > limits["max_compressed"]:
        return {"status": "error", "message": "Zip bundle exceeds maximum compressed size"}
    try:
        zf = _zf.ZipFile(io.BytesIO(zip_bytes))
    except Exception as ex:
        return {"status": "error", "message": f"Invalid zip archive: {ex}"}

    close_db = db is None
    extracted_files = []
    try:
        infos = zf.infolist()
        if len(infos) > limits["max_entries"]:
            return {"status": "error", "message": "Zip bundle exceeds maximum entry count"}
        declared_total = sum(max(0, int(i.file_size or 0)) for i in infos)
        if declared_total > limits["max_uncompressed"]:
            return {"status": "error", "message": "Zip bundle exceeds maximum uncompressed size"}
        for info in infos:
            fs = max(0, int(info.file_size or 0))
            cs = max(0, int(info.compress_size or 0))
            if fs > 1024 * 1024:
                if cs == 0:
                    return {"status": "error", "message": "Suspicious compression ratio in zip entry"}
                if (fs / cs) > limits["max_ratio"]:
                    return {"status": "error", "message": "Suspicious compression ratio in zip entry"}

        # Required root manifest
        manifest_info = None
        for info in infos:
            if info.filename == "bundle.json" and not info.is_dir():
                if _zip_entry_is_symlink(info):
                    return {"status": "error", "message": "bundle.json cannot be a symlink"}
                manifest_info = info
                break
        if manifest_info is None:
            return {"status": "error", "message": "bundle.json manifest missing at zip root"}
        if int(manifest_info.file_size or 0) > min(limits["max_uncompressed"], 20 * 1024 * 1024):
            return {"status": "error", "message": "bundle.json manifest is too large"}
        try:
            manifest_bytes = zf.read(manifest_info)
            bundle = json.loads(manifest_bytes.decode("utf-8"))
        except Exception as ex:
            return {"status": "error", "message": f"Invalid bundle.json manifest: {ex}"}
        if not isinstance(bundle, dict) or bundle.get("format") != "proxsynth-project-bundle":
            return {"status": "error", "message": "Invalid Proxsynth project bundle format"}
        pdata = dict(bundle.get("project") or {})
        proj = (project_override or pdata.get("name") or "default").strip().lower()
        if not re.match(r"^[a-z0-9][a-z0-9._-]{0,99}$", proj):
            return {"status": "error", "message": "Invalid target project name"}

        # Collect validated evidence entries (never extract yet).
        zip_evidence = []
        rejected_entries = 0
        total_read = 0
        for info in infos:
            name = info.filename
            if info.is_dir() or name == "bundle.json":
                continue
            if not name.startswith("evidence/"):
                rejected_entries += 1
                continue
            if _zip_entry_unsafe(name) or _zip_entry_is_symlink(info):
                rejected_entries += 1
                continue
            rel_parts = [p for p in name[len("evidence/"):].split("/") if p not in ("", ".")]
            if not rel_parts or any(p == ".." for p in rel_parts):
                rejected_entries += 1
                continue
            fs = max(0, int(info.file_size or 0))
            if total_read + fs > limits["max_uncompressed"]:
                return {"status": "error", "message": "Zip bundle exceeds maximum uncompressed size"}
            data = b""
            try:
                with zf.open(info) as src:
                    chunks = []
                    got = 0
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        got += len(chunk)
                        total_read += len(chunk)
                        if total_read > limits["max_uncompressed"] or (fs and got > fs):
                            return {"status": "error", "message": "Zip entry exceeds declared or allowed size"}
                        chunks.append(chunk)
                    data = b"".join(chunks)
            except Exception:
                rejected_entries += 1
                continue
            zip_evidence.append({
                "name": name,
                "rel": "/".join(rel_parts),
                "parts": rel_parts,
                "basename": rel_parts[-1],
                "bytes": data,
                "sha256": hashlib.sha256(data).hexdigest(),
            })

        # Match bundle EvidenceRecord entries to validated zip evidence entries.
        bundle_copy = json.loads(json.dumps(bundle))
        bundle_ev = bundle_copy.get("evidence") or []
        by_rel = {z["rel"]: z for z in zip_evidence}
        by_name = {z["name"]: z for z in zip_evidence}
        by_base = {}
        for z in zip_evidence:
            by_base.setdefault(z["basename"], []).append(z)
        used_zip = set()
        extracted_evidence = 0
        hash_mismatch = 0
        skipped_evidence = 0
        for e in bundle_ev:
            if not isinstance(e, dict):
                continue
            raw_path = str(e.get("path") or "")
            norm = raw_path.replace("\\", "/").strip()
            candidates = []
            if norm.startswith("evidence/"):
                if norm in by_name:
                    candidates = [by_name[norm]]
            elif norm and not re.match(r"^[A-Za-z]:", norm) and not norm.startswith("/"):
                norm_rel = norm.lstrip("./")
                if norm_rel in by_rel:
                    candidates = [by_rel[norm_rel]]
            if not candidates and norm:
                base = norm.split("/")[-1]
                base_matches = list(by_base.get(base, []))
                if len(base_matches) == 1:
                    candidates = base_matches
                elif len(base_matches) > 1:
                    want_sha = str(e.get("sha256") or "").lower()
                    candidates = [z for z in base_matches if not want_sha or z["sha256"] == want_sha] or base_matches[:1]
            if not candidates:
                # No matching zip entry: let import_bundle sanitize/clear path.
                continue
            z = candidates[0]
            used_zip.add(id(z))
            if e.get("sha256") and str(e.get("sha256")).lower() != z["sha256"].lower():
                hash_mismatch += 1
                skipped_evidence += 1
                e["path"] = ""
                summ = e.get("summary") if isinstance(e.get("summary"), dict) else {}
                summ = dict(summ)
                summ["_import_hash_mismatch"] = True
                e["summary"] = summ
                continue
            parts = z["parts"]
            basename = _clean_name(parts[-1])
            campaign = _clean_name(parts[1]) if len(parts) >= 3 else "bundle_import"
            sha_dir = _clean_name(parts[2]) if len(parts) >= 4 else z["sha256"][:12]
            dest_rel = f"{_clean_name(proj)}/{campaign}/{sha_dir}/{basename}"
            safe_ok, resolved_or_reason = is_safe_evidence_path(dest_rel, project=proj, require_relative=True)
            if not safe_ok:
                rejected_entries += 1
                skipped_evidence += 1
                e["path"] = ""
                continue
            from pathlib import Path as _Path
            dest_abs = _Path(resolved_or_reason)
            try:
                dest_abs.parent.mkdir(parents=True, exist_ok=True)
                dest_abs.write_bytes(z["bytes"])
                extracted_files.append(dest_abs)
            except Exception:
                rejected_entries += 1
                skipped_evidence += 1
                e["path"] = ""
                continue
            e["path"] = dest_rel
            extracted_evidence += 1

        # Any zip evidence entries not referenced by bundle metadata are ignored.
        referenced = len(used_zip)
        unreferenced = len(zip_evidence) - referenced
        if unreferenced > 0:
            skipped_evidence += unreferenced

        res = import_bundle(bundle_copy, project_override=proj, db=db, log_audit=False)
        if res.get("status") == "error":
            for fp in extracted_files:
                try:
                    if fp.exists():
                        fp.unlink()
                except Exception:
                    pass
            return res
        res = dict(res)
        res["extracted_evidence"] = extracted_evidence
        res["hash_mismatch"] = hash_mismatch
        res["skipped_evidence"] = skipped_evidence
        res["rejected_entries"] = rejected_entries
        return res
    except Exception as ex:
        for fp in extracted_files:
            try:
                if fp.exists():
                    fp.unlink()
            except Exception:
                pass
        return {"status": "error", "message": str(ex)}
    finally:
        try:
            zf.close()
        except Exception:
            pass

