"""
Proxsynth FIRMWARE Domain Pipeline — offline-capable firmware identification,
extraction, SBOM, secret scanning, update/debug/secure-boot audits, CVE correlation,
coverage-cell updates, task planning and role execution.

All heavy work has pure-Python offline fallbacks so the domain pack is testable
without binwalk/unsquashfs/checksec/cve-bin-tool/qemu. Live tools are used only
when PROXSYNTH_LIVE=1 and the tool provisioner reports them ready.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import os
import posixpath
import re
import shutil
import struct
import subprocess
import tarfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from backend.coverage_taxonomy import DOMAIN_CATEGORIES, std_control
from backend.database import (
    SessionLocal,
    FirmwareImage,
    FirmwareComponent,
    FirmwareVulnerability,
    FirmwareSecret,
    FirmwareUpdate,
)
from backend.domain_coverage import ensure_cells, update_domain_cell
from backend.evidence_store import EVIDENCE_ROOT, store_blob
from backend.finding_store import record_finding
from backend.cve_correlator import import_cves, match_components

try:
    from backend.oracles import verify_finding
except Exception:  # pragma: no cover
    from backend.oracles.registry import verify_finding  # type: ignore

CATEGORIES: List[str] = list(DOMAIN_CATEGORIES.get("FIRMWARE", []))

_ARCH_MAP = {
    2: "sparc", 3: "x86", 8: "mips", 10: "mipsel", 20: "ppc", 21: "ppc64",
    22: "s390", 40: "arm", 42: "sh", 50: "ia64", 62: "x86_64",
    183: "aarch64", 243: "riscv",
}

_ELF_MAGIC = b"\x7fELF"


def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _clean_path(raw: Any) -> str:
    p = str(raw or "").strip()
    if p.lower().startswith("firmware://"):
        p = p[11:]
    return p


def _live_enabled() -> bool:
    from backend.worker_exec import is_live_mode
    return is_live_mode(domain="firmware")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data or b"").hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = float(len(data))
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return round(h, 4)


def _detect_format(head: bytes) -> str:
    if head.startswith(b"hsqs"):
        return "squashfs"
    if head.startswith(b"UBI#"):
        return "ubifs"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06") or head.startswith(b"PK\x07\x08"):
        return "zip"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    if head.startswith(b"CRAM") or head.startswith(b"\x45\x3d\xcd\x28"):
        return "cramfs"
    if head.startswith(b"\xd0\x0d\xfe\xed"):
        return "cramfs"
    if head.startswith(b"\x85\x19") or head.startswith(b"\x19\x85"):
        return "jffs2"
    if head.startswith(_ELF_MAGIC):
        return "elf"
    return "unknown"


def magic_identify(path: str) -> Dict[str, Any]:
    """Magic-byte firmware identification + sha256/size/entropy (fallback for fw.identify)."""
    raw = _clean_path(path)
    out: Dict[str, Any] = {
        "format": "unknown",
        "sha256": "",
        "size": 0,
        "filename": os.path.basename(raw.replace("\\", "/")),
        "entropy": 0.0,
    }
    p = Path(raw)
    if not raw or not p.exists() or not p.is_file():
        out["error"] = "FILE_NOT_FOUND"
        return out
    try:
        size = p.stat().st_size
        with open(p, "rb") as fh:
            head = fh.read(4096)
        out["format"] = _detect_format(head)
        out["size"] = size
        out["entropy"] = _entropy(head)
        out["sha256"] = _sha256_file(raw)
    except Exception as ex:
        out["error"] = str(ex)
    return out


def _safe_member_target(dest: Path, member_name: str) -> Optional[Tuple[Path, str]]:
    if not member_name:
        return None
    name = member_name.replace("\\", "/")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    dest_root = dest.resolve()
    target = (dest_root / Path(*parts)).resolve()
    try:
        target.relative_to(dest_root)
    except ValueError:
        return None
    return target, "/".join(parts)


def archive_extract_fallback(path: str, dest_dir: str) -> List[str]:
    """Safely extracts zip/tar/gzip archives without path traversal; else returns []."""
    raw = _clean_path(path)
    src = Path(raw)
    dest = Path(str(dest_dir))
    if not raw or not src.exists() or not src.is_file():
        return []
    try:
        dest.mkdir(parents=True, exist_ok=True)
    except Exception:
        return []

    rels: List[str] = []
    try:
        with open(src, "rb") as fh:
            magic = fh.read(262)
        is_zip = magic.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
        is_gzip = magic.startswith(b"\x1f\x8b")
        if is_zip:
            try:
                with zipfile.ZipFile(src) as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        # skip unix symlinks
                        mode = (info.external_attr >> 16) & 0o170000
                        if mode == 0o120000:
                            continue
                        safe = _safe_member_target(dest, info.filename)
                        if safe is None:
                            continue
                        target, rel = safe
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(info) as zin, open(target, "wb") as zout:
                            shutil.copyfileobj(zin, zout)
                        rels.append(rel)
                return sorted(set(rels))
            except Exception:
                return []

        is_tar = False
        try:
            is_tar = tarfile.is_tarfile(str(src))
        except Exception:
            is_tar = False
        if is_tar:
            try:
                with tarfile.open(src, "r:*") as tf:
                    for member in tf.getmembers():
                        if not member.isfile():
                            continue
                        safe = _safe_member_target(dest, member.name)
                        if safe is None:
                            continue
                        target, rel = safe
                        if member.size > 256 * 1024 * 1024:
                            continue
                        fobj = tf.extractfile(member)
                        if fobj is None:
                            continue
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with fobj, open(target, "wb") as zout:
                            shutil.copyfileobj(fobj, zout)
                        rels.append(rel)
                return sorted(set(rels))
            except Exception:
                return []

        if is_gzip:
            base = os.path.basename(raw)
            if base.lower().endswith(".gz"):
                base = base[:-3]
            if base.lower().endswith(".tgz"):
                base = base[:-4] + ".tar"
            base = base or "decompressed.bin"
            safe = _safe_member_target(dest, base)
            if safe is None:
                return []
            target, rel = safe
            target.parent.mkdir(parents=True, exist_ok=True)
            with gzip.open(src, "rb") as zin, open(target, "wb") as zout:
                shutil.copyfileobj(zin, zout)
            return [rel]
    except Exception:
        return sorted(set(rels))
    return []


# ----------------------------------------------------------------------------
# ELF checksec fallback
# ----------------------------------------------------------------------------

def _checksec_defaults() -> Dict[str, Any]:
    return {"nx": True, "pie": False, "canary": False, "relro": "none"}


def _parse_elf_checksec(data: bytes) -> Dict[str, Any]:
    out = _checksec_defaults()
    if len(data) < 16 or data[:4] != _ELF_MAGIC:
        return out
    ei_class = data[4]
    ei_data = data[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        return out
    try:
        if ei_class == 1:  # ELF32
            e_type = struct.unpack_from(endian + "H", data, 16)[0]
            e_phoff = struct.unpack_from(endian + "I", data, 28)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 42)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 44)[0]
            ph_fmt = endian + "IIIIIIII"
            flags_idx = 6
        elif ei_class == 2:  # ELF64
            e_type = struct.unpack_from(endian + "H", data, 16)[0]
            e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 54)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 56)[0]
            ph_fmt = endian + "IIQQQQQQ"
            flags_idx = 1
        else:
            return out
    except Exception:
        return out

    ph_size = struct.calcsize(ph_fmt)
    step = e_phentsize if e_phentsize and e_phentsize >= ph_size else ph_size
    has_stack = False
    stack_exec = False
    has_relro = False
    bind_now = b"BIND_NOW" in data
    dyn_info: Optional[Tuple[int, int]] = None

    if e_phoff and e_phnum and e_phoff < len(data):
        for i in range(min(int(e_phnum), 512)):
            off = int(e_phoff) + i * step
            if off + ph_size > len(data):
                break
            try:
                vals = struct.unpack_from(ph_fmt, data, off)
            except Exception:
                break
            p_type = vals[0]
            p_flags = vals[flags_idx]
            if p_type == 0x6474E551:  # PT_GNU_STACK
                has_stack = True
                if p_flags & 0x1:  # PF_X
                    stack_exec = True
            elif p_type == 0x6474E552:  # PT_GNU_RELRO
                has_relro = True
            elif p_type == 2:  # PT_DYNAMIC
                # offsets: ELF32 p_offset=1, p_filesz=4; ELF64 p_offset=2, p_filesz=5
                p_offset = vals[1] if ei_class == 1 else vals[2]
                p_filesz = vals[4] if ei_class == 1 else vals[5]
                dyn_info = (int(p_offset), int(p_filesz))

    if dyn_info and not bind_now:
        dyn_off, dyn_sz = dyn_info
        dyn_fmt = endian + ("iI" if ei_class == 1 else "qQ")
        dyn_size = struct.calcsize(dyn_fmt)
        end = min(len(data), dyn_off + dyn_sz) if dyn_sz else len(data)
        pos = dyn_off
        count = 0
        while pos + dyn_size <= end and count < 512:
            try:
                tag, val = struct.unpack_from(dyn_fmt, data, pos)
            except Exception:
                break
            pos += dyn_size
            count += 1
            if tag == 0:  # DT_NULL
                break
            if tag == 24:  # DT_BIND_NOW
                bind_now = True
                break
            if tag == 30 and (val & 0x8):  # DT_FLAGS & DF_BIND_NOW
                bind_now = True
                break
            if tag == 0x6FFFFFFB and (val & 0x1):  # DT_FLAGS_1 & DF_1_NOW
                bind_now = True
                break

    out["nx"] = not (has_stack and stack_exec)
    out["pie"] = (e_type == 3)
    out["canary"] = (b"__stack_chk_fail" in data) or (b"__stack_chk_guard" in data)
    if has_relro and bind_now:
        out["relro"] = "full"
    elif has_relro:
        out["relro"] = "partial"
    else:
        out["relro"] = "none"
    return out


def checksec_fallback(elf_path: str) -> Dict[str, Any]:
    """Pure-python ELF hardening inspection fallback for fw.checksec."""
    try:
        raw = _clean_path(elf_path)
        if not raw or not os.path.isfile(raw):
            return _checksec_defaults()
        with open(raw, "rb") as fh:
            data = fh.read()
        return _parse_elf_checksec(data)
    except Exception:
        return _checksec_defaults()


# ----------------------------------------------------------------------------
# Image identification / extraction
# ----------------------------------------------------------------------------

def _get_image(db, project: str, image_id: Optional[int]) -> Optional[FirmwareImage]:
    q = db.query(FirmwareImage).filter(FirmwareImage.project == project)
    if image_id is not None:
        return q.filter(FirmwareImage.id == int(image_id)).first()
    return q.order_by(FirmwareImage.id.desc()).first()


def identify_image(path: str, project: str, campaign_id: str = "", db=None) -> Dict[str, Any]:
    """Scope-checked firmware identification; stores evidence and upserts FirmwareImage."""
    proj = _norm_project(project)
    raw = _clean_path(path)
    info = magic_identify(raw)
    if info.get("error") == "FILE_NOT_FOUND":
        return {
            "status": "ERROR", "error": "FILE_NOT_FOUND", "reason": "FILE_NOT_FOUND",
            "path": raw, "format": "unknown", "sha256": "",
        }

    from backend.scope_policy import check
    sc = check(proj, raw, "firmware", firmware_hash=info.get("sha256", ""))
    if not sc.get("allowed"):
        reason = sc.get("reason") or "OUT_OF_SCOPE"
        return {
            "status": "OUT_OF_SCOPE", "error": reason, "reason": reason,
            "allowed": False, "path": raw, "sha256": info.get("sha256", ""),
        }

    summary = {
        "format": info.get("format", "unknown"),
        "sha256": info.get("sha256", ""),
        "size": info.get("size", 0),
        "entropy": info.get("entropy", 0.0),
        "filename": info.get("filename", ""),
        "verified": True,
    }
    ev_id = ""
    try:
        ev = store_blob(
            proj, kind="FILE_ARTIFACT", source_path=raw,
            filename=info.get("filename") or "firmware.bin",
            campaign_id=campaign_id, platform="FIRMWARE", target_ref=raw,
            summary=summary, tool="firmware_pipeline.magic_identify",
            tool_version="1.0", db=db,
        )
        ev_id = ev["evidence_id"]
    except Exception:
        # Large artifacts: keep a compact JSON manifest as evidence instead of copying.
        ev = store_blob(
            proj, kind="FILE_ARTIFACT", content=json.dumps(summary, default=str),
            filename=f"{info.get('filename') or 'firmware'}.identify.json",
            campaign_id=campaign_id, platform="FIRMWARE", target_ref=raw,
            summary=summary, tool="firmware_pipeline.magic_identify",
            tool_version="1.0", db=db,
        )
        ev_id = ev["evidence_id"]

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        row = (
            db.query(FirmwareImage)
            .filter(FirmwareImage.project == proj, FirmwareImage.sha256 == info.get("sha256", ""))
            .first()
        )
        if row is None:
            row = FirmwareImage(
                project=proj, sha256=info.get("sha256", ""), extraction_status="identified",
            )
            db.add(row)
        row.campaign_id = campaign_id or row.campaign_id or ""
        row.path = raw
        row.filename = info.get("filename", "") or row.filename or ""
        row.format = info.get("format", "unknown")
        row.evidence_id = ev_id
        if (row.extraction_status or "") in ("", "pending", None):
            row.extraction_status = "identified"
        db.commit()
        db.refresh(row)
        out = row.to_dict()
        out.update({
            "status": "IDENTIFIED",
            "image_id": row.id,
            "entropy": info.get("entropy", 0.0),
            "size": info.get("size", 0),
            "evidence_id": ev_id,
        })
        return out
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def list_files(rootfs: Optional[str]) -> List[str]:
    if not rootfs:
        return []
    root = Path(str(rootfs))
    if not root.exists() or not root.is_dir():
        return []
    out: List[str] = []
    try:
        for dirpath, _dirnames, filenames in os.walk(root):
            for fname in filenames:
                full = os.path.join(dirpath, fname)
                rel = os.path.relpath(full, root).replace("\\", "/")
                out.append(rel)
    except Exception:
        return sorted(out)
    return sorted(out)


def read_text_files(rootfs: Optional[str], max_files: int = 500, max_bytes: int = 1024 * 1024) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not rootfs:
        return out
    root = Path(str(rootfs))
    if not root.exists() or not root.is_dir():
        return out
    limit_files = max(1, int(max_files))
    limit_bytes = max(1, int(max_bytes))
    for rel in list_files(str(root)):
        if len(out) >= limit_files:
            break
        full = root / rel
        try:
            if full.stat().st_size > limit_bytes:
                data = full.read_bytes()[:limit_bytes]
            else:
                data = full.read_bytes()
        except Exception:
            continue
        if b"\x00" in data:
            continue
        out[rel] = data.decode("utf-8", errors="ignore")
    return out


def _binwalk_extract(project: str, row: FirmwareImage, root: Path) -> Tuple[List[str], str]:
    """Live binwalk automatic extraction fallback (only when PROXSYNTH_LIVE=1).

    Returns ``(files, effective_root)``; empty list on any failure so callers
    can keep the offline ``extract_unavailable`` status.
    """
    if not _live_enabled():
        return [], ""
    raw = row.path or ""
    if not raw or not os.path.isfile(raw):
        return [], ""
    try:
        from backend.tool_provisioner import ensure
        from backend import worker_exec

        cap = ensure("fw.identify", project=project)
        if (cap or {}).get("status") not in ("ready", "installed"):
            return [], ""
        staged = worker_exec.stage_file(raw)
        if not staged.get("ok") or not staged.get("worker_path"):
            return [], ""
        worker_file = str(staged.get("worker_path") or "")
        worker_parent = posixpath.dirname(worker_file) or worker_exec.worker_evidence_root()
        worker_exec.run(
            ["binwalk", "-e", "--run-as=root", "-C", worker_parent, worker_file],
            timeout=180,
        )
        host_staged = Path(str(staged.get("host_path") or ""))
        if not host_staged.name:
            return [], ""
        extracted_dir = host_staged.parent / f"_{host_staged.name}.extracted"
        if not extracted_dir.exists() or not extracted_dir.is_dir():
            return [], ""
        try:
            root.mkdir(parents=True, exist_ok=True)
            for child in extracted_dir.iterdir():
                if child.is_symlink():
                    continue
                dest = root / child.name
                if child.is_dir():
                    shutil.copytree(child, dest, dirs_exist_ok=True, symlinks=False)
                elif child.is_file():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(child, dest)
        except Exception:
            ext_files = list_files(str(extracted_dir))
            if ext_files:
                return ext_files, str(extracted_dir)
            return [], ""
        files = list_files(str(root))
        if not files:
            ext_files = list_files(str(extracted_dir))
            if ext_files:
                return ext_files, str(extracted_dir)
        return files, (str(root) if files else "")
    except Exception:
        return [], ""


def extract_image(project: str, image_id: Optional[int] = None, campaign_id: str = "", dest_root=None, db=None) -> Dict[str, Any]:
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        row = _get_image(db, proj, image_id)
        if row is None:
            return {"status": "IMAGE_NOT_FOUND", "error": "IMAGE_NOT_FOUND", "image_id": image_id}

        from backend.scope_policy import check
        sc = check(proj, row.path or "", "firmware", firmware_hash=row.sha256 or "")
        if not sc.get("allowed"):
            reason = sc.get("reason") or "OUT_OF_SCOPE"
            return {"status": "OUT_OF_SCOPE", "error": reason, "reason": reason,
                    "image_id": row.id, "rootfs_path": "", "files": []}

        shorthash = (row.sha256 or _sha256_bytes(str(row.id).encode()))[:12]
        if dest_root:
            root = Path(str(dest_root))
        else:
            camp = campaign_id or row.campaign_id or "adhoc"
            root = EVIDENCE_ROOT / proj / camp / f"fw_{shorthash}" / "rootfs"
        root.mkdir(parents=True, exist_ok=True)

        fmt = row.format or "unknown"
        if fmt in ("unknown", "") or fmt == "fixture":
            info = magic_identify(row.path or "")
            if info.get("format") and info.get("format") != "unknown":
                fmt = info["format"]

        files: List[str] = []
        status = "extract_unavailable"
        effective_root = ""

        if fmt == "directory" and row.path and os.path.isdir(row.path):
            files = list_files(row.path)
            status = "extracted"
            effective_root = row.path
        elif fmt in ("zip", "tar", "gzip"):
            files = archive_extract_fallback(row.path or "", str(root))
            if files:
                status = "extracted"
                effective_root = str(root)
            else:
                status = "extract_unavailable"
        elif fmt in ("squashfs", "ubifs", "cramfs", "jffs2"):
            if _live_enabled():
                try:
                    from backend.tool_provisioner import ensure
                    from backend import worker_exec
                    cap = ensure("fw.extract", project=proj)
                    if cap.get("status") in ("ready", "installed"):
                        prov = worker_exec.resolve_provider()
                        if prov == "docker":
                            staged = worker_exec.stage_file(row.path or "")
                            wroot = worker_exec.to_worker_path(str(root))
                            if staged.get("ok") and wroot and fmt == "squashfs":
                                wres = worker_exec.run(
                                    ["unsquashfs", "-f", "-d", wroot, staged["worker_path"]],
                                    timeout=180, provider="docker",
                                )
                                if wres.get("ok"):
                                    files = list_files(str(root))
                                    status = "extracted"
                                    effective_root = str(root)
                            elif staged.get("ok") and wroot and fmt == "ubifs":
                                for binary in ("ubireader_extract_files", "ubireader_extract_images"):
                                    wres = worker_exec.run(
                                        [binary, "-o", wroot, staged["worker_path"]],
                                        timeout=180, provider="docker",
                                    )
                                    if wres.get("ok"):
                                        files = list_files(str(root))
                                        status = "extracted"
                                        effective_root = str(root)
                                        break
                        else:
                            binary = cap.get("path") or shutil.which("unsquashfs")
                            if binary and fmt == "squashfs":
                                res = subprocess.run(
                                    [binary, "-f", "-d", str(root), row.path],
                                    capture_output=True, text=True, timeout=180,
                                )
                                if res.returncode == 0:
                                    files = list_files(str(root))
                                    status = "extracted"
                                    effective_root = str(root)
                except Exception:
                    pass
            if status != "extracted":
                status = "extract_unavailable"

        if status != "extracted" and _live_enabled() and (
            fmt in ("unknown", "binwalk")
            or fmt in ("zip", "tar", "gzip", "squashfs", "ubifs", "cramfs", "jffs2")
        ):
            bw_files, bw_root = _binwalk_extract(proj, row, root)
            if bw_files:
                files = bw_files
                status = "extracted"
                effective_root = bw_root

        summary = {
            "verified": status == "extracted",
            "format": fmt,
            "files": len(files),
            "status": status,
            "rootfs_path": effective_root,
        }
        try:
            ev = store_blob(
                proj, kind="FIRMWARE_EXTRACT",
                content=json.dumps({"files": files[:200], "file_count": len(files),
                                    "status": status, "format": fmt}, default=str),
                filename=f"fw_extract_{shorthash}.json",
                campaign_id=campaign_id or row.campaign_id or "",
                platform="FIRMWARE", target_ref=row.sha256 or str(row.id),
                summary=summary, tool="firmware_pipeline.extract_image",
                tool_version="1.0", db=db,
            )
            ev_id = ev["evidence_id"]
        except Exception:
            ev_id = ""

        row.rootfs_path = effective_root
        row.extraction_status = status
        if campaign_id and not row.campaign_id:
            row.campaign_id = campaign_id
        db.commit()
        db.refresh(row)
        return {
            "status": status,
            "image_id": row.id,
            "rootfs_path": effective_root,
            "files": files,
            "format": fmt,
            "evidence_id": ev_id,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ----------------------------------------------------------------------------
# SBOM
# ----------------------------------------------------------------------------

_BUSYBOX_VERSION_RE = re.compile(r"BusyBox\s+v?([0-9][0-9A-Za-z._-]*)", re.I)


def _cpe23(vendor: str, name: str, version: str) -> str:
    def slug(v: str, fallback: str) -> str:
        s = re.sub(r"[^a-z0-9._-]+", "_", (v or "").strip().lower()).strip("_")
        return s or fallback
    return f"cpe:2.3:a:{slug(vendor, '*')}:{slug(name, 'unknown')}:{slug(version, '*')}:*:*:*:*:*:*:*"


def _elf_arch(data: bytes) -> str:
    if len(data) < 20 or data[:4] != _ELF_MAGIC:
        return ""
    endian = "<" if data[5] == 1 else ">" if data[5] == 2 else "<"
    try:
        machine = struct.unpack_from(endian + "H", data, 18)[0]
    except Exception:
        return ""
    return _ARCH_MAP.get(machine, f"machine_{machine}")


def _parse_status_packages(text: str) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for block in re.split(r"\r?\n\r?\n+", text or ""):
        fields: Dict[str, str] = {}
        for line in block.splitlines():
            if not line.strip():
                continue
            if line[:1] in (" ", "\t"):
                continue
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k.strip().lower()] = v.strip()
        name = fields.get("package", "")
        if name:
            out.append({"name": name, "version": fields.get("version", ""), "arch": fields.get("architecture", "")})
    return out


def _parse_os_release(text: str) -> Dict[str, str]:
    data: Dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip().strip('"').strip("'")
    return data


def build_sbom(project: str, image_id: int, campaign_id: str = "", rootfs: Optional[str] = None, db=None, text_files: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Scans extracted firmware for packages/binaries and writes FirmwareComponent rows."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        image = _get_image(db, proj, image_id)
        if image is None:
            return {"components": 0, "by_type": {}, "error": "IMAGE_NOT_FOUND"}
        root = rootfs or image.rootfs_path or ""

        text_map: Dict[str, str] = {}
        entries: List[Tuple[str, bytes, Optional[str]]] = []  # rel, bytes, full_path

        if text_files is not None:
            for rel, val in (text_files or {}).items():
                rel_n = str(rel).replace("\\", "/").lstrip("/")
                if isinstance(val, bytes):
                    b = val
                    txt = val.decode("utf-8", errors="ignore")
                else:
                    txt = str(val)
                    b = txt.encode("utf-8", errors="ignore")
                text_map[rel_n] = txt
                entries.append((rel_n, b, None))
        elif root and os.path.isdir(root):
            base = Path(root)
            disk_text = read_text_files(root)
            for rel, txt in disk_text.items():
                text_map[rel] = txt
            for rel in list_files(root):
                full = str(base / rel)
                b = b""
                try:
                    sz = os.path.getsize(full)
                    with open(full, "rb") as fh:
                        b = fh.read(min(sz, 16 * 1024 * 1024))
                except Exception:
                    b = b""
                entries.append((rel, b, full))

        # existing component cache keyed by (type, name, path)
        existing_rows = db.query(FirmwareComponent).filter(
            FirmwareComponent.project == proj,
            FirmwareComponent.image_id == int(image.id),
        ).all()
        cache: Dict[Tuple[str, str, str], FirmwareComponent] = {}
        for r in existing_rows:
            cache[((r.type or ""), (r.name or ""), (r.path or ""))] = r

        def upsert(ctype: str, name: str, version: str = "", path: str = "", arch: str = "",
                   checksec: Optional[Dict[str, Any]] = None, cpe: str = "") -> Optional[FirmwareComponent]:
            nm = (name or "").strip()
            if not nm:
                return None
            key = (ctype, nm, path or "")
            row = cache.get(key)
            cs_json = json.dumps(checksec or {}) if checksec else "{}"
            cpe_val = cpe or _cpe23(image.vendor or "", nm, version or "")
            if row is None:
                row = db.query(FirmwareComponent).filter(
                    FirmwareComponent.project == proj,
                    FirmwareComponent.image_id == int(image.id),
                    FirmwareComponent.type == ctype,
                    FirmwareComponent.name == nm,
                    FirmwareComponent.path == (path or ""),
                ).first()
                if row is None:
                    row = FirmwareComponent(
                        project=proj, image_id=int(image.id), type=ctype, name=nm,
                        version=version or "", path=path or "", arch=arch or "",
                        checksec_json=cs_json, cpe=cpe_val,
                    )
                    db.add(row)
                    db.flush()
            else:
                if version:
                    row.version = version
                if arch:
                    row.arch = arch
                if checksec:
                    row.checksec_json = cs_json
                if cpe_val:
                    row.cpe = cpe_val
            cache[key] = row
            return row

        # 1) os-release files
        for rel in ("etc/os-release", "usr/lib/os-release"):
            txt = text_map.get(rel)
            if not txt:
                continue
            kv = _parse_os_release(txt)
            name = kv.get("ID") or kv.get("NAME") or "os"
            version = kv.get("VERSION_ID") or kv.get("VERSION") or ""
            upsert("package", name, version=version, path=rel)
        if "etc/openwrt_release" in text_map:
            kv = _parse_os_release(text_map["etc/openwrt_release"])
            name = kv.get("DISTRIB_ID") or "openwrt"
            version = kv.get("DISTRIB_RELEASE") or ""
            upsert("package", name, version=version, path="etc/openwrt_release")
        if "etc/openwrt_version" in text_map:
            ver = (text_map["etc/openwrt_version"] or "").strip().splitlines()
            if ver:
                upsert("package", "openwrt", version=ver[0].strip(), path="etc/openwrt_version")

        # 2) opkg/dpkg status files
        for rel in ("usr/lib/opkg/status", "var/lib/opkg/status", "var/lib/dpkg/status"):
            txt = text_map.get(rel)
            if not txt:
                continue
            for pkg in _parse_status_packages(txt):
                upsert("package", pkg["name"], version=pkg["version"],
                       path=rel, arch=pkg.get("arch", ""))

        # 3) BusyBox version detection across all text/binary content
        busybox_version = ""
        busybox_source = ""
        for rel, b, _full in entries:
            txt = text_map.get(rel)
            hay = txt if txt is not None else b.decode("latin-1", errors="ignore")
            m = _BUSYBOX_VERSION_RE.search(hay or "")
            if not m:
                try:
                    m2 = _BUSYBOX_VERSION_RE.search(b.decode("latin-1", errors="ignore"))
                except Exception:
                    m2 = None
                m = m or m2
            if m and m.group(1):
                busybox_version = m.group(1).strip("._-")
                busybox_source = rel
                break

        # 4) /etc/*version* files
        for rel, txt in text_map.items():
            base = os.path.basename(rel).lower()
            in_etc = rel.lower().startswith("etc/")
            if not in_etc or "version" not in base:
                continue
            if base in ("os-release",):
                continue
            lines = [ln.strip() for ln in (txt or "").splitlines() if ln.strip()]
            if not lines:
                continue
            first = lines[0]
            if "=" in first:
                k, v = first.split("=", 1)
                nm = k.strip() or re.sub(r"[._-]?version.*$", "", base, flags=re.I)
                upsert("package", nm, version=v.strip().strip('"'), path=rel)
            else:
                m = re.search(r"v?([0-9][0-9A-Za-z._+-]*)", first)
                ver = m.group(1) if m else first[:64]
                nm = re.sub(r"([._-]?version.*|\.txt)$", "", base, flags=re.I) or "firmware"
                if nm in ("version", ""):
                    nm = "firmware"
                upsert("package", nm, version=ver, path=rel)

        # 5) ELF binaries
        elf_rows: List[FirmwareComponent] = []
        for rel, b, full in entries:
            if len(b) < 4 or b[:4] != _ELF_MAGIC:
                continue
            basename = os.path.basename(rel)
            name = basename.lower() if basename.lower() in ("busybox",) else basename
            arch = _elf_arch(b[:64])
            version = ""
            m = _BUSYBOX_VERSION_RE.search(b.decode("latin-1", errors="ignore"))
            if m:
                version = m.group(1).strip("._-")
            elif name.lower() == "busybox" and busybox_version:
                version = busybox_version
            cs = checksec_fallback(full) if full else _parse_elf_checksec(b[:4080])
            row = upsert("binary", name, version=version, path=rel, arch=arch, checksec=cs)
            if row is not None:
                elf_rows.append(row)

        # 6) Ensure BusyBox exists as a package component with detected version
        if busybox_version:
            has_bb_pkg = any(
                (r.type == "package" and (r.name or "").lower() == "busybox")
                for r in cache.values()
            )
            if not has_bb_pkg:
                pkg_path = busybox_source if busybox_source and not busybox_source.endswith("busybox") else ""
                upsert("package", "busybox", version=busybox_version, path=pkg_path)
            # Backfill version on busybox binary components if they lacked it
            for key, row in list(cache.items()):
                if key[0] == "binary" and (row.name or "").lower() == "busybox" and not (row.version or ""):
                    row.version = busybox_version

        db.commit()

        all_rows = db.query(FirmwareComponent).filter(
            FirmwareComponent.project == proj,
            FirmwareComponent.image_id == int(image.id),
        ).all()
        by_type = Counter((r.type or "unknown") for r in all_rows)
        return {"components": len(all_rows), "by_type": dict(by_type)}
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ----------------------------------------------------------------------------
# Secret scanning
# ----------------------------------------------------------------------------

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
_PASSWORD_RE = re.compile(r"(?im)\b(?:password|passwd|pwd)\s*[:=]\s*[\"']?([^\s\"'#;,]{3,})")
_WIFI_RE = re.compile(r"(?im)\b(?:wifi[_ -]?psk|wpa[_ -]?psk|wifi[_ -]?password|wpa[_ -]?passphrase|psk|passphrase)\s*[:=]\s*[\"']?([^\s\"'#;,]{3,})")
_APIKEY_RE = re.compile(r"(?im)\b(?:api[_ -]?key|apikey|access[_ -]?token|auth[_ -]?token|secret[_ -]?key)\s*[:=]\s*[\"']?([^\s\"'#;,]{6,})")
_AKIA_RE = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
_AIZA_RE = re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,})\b")
_HEX32_RE = re.compile(r"\b([a-fA-F0-9]{32,128})\b")
_AWS_SECRET_RE = re.compile(r"(?im)aws[_ -]?secret[_ -]?access[_ -]?key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{20,})")
_SHADOW_HASH_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+):(\$[^\s:]+):")
_PASSWD_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+):([^:\s][^:]*)(?::|$)")
_SHADOW_RESPONSE_RE = re.compile(r"^[A-Za-z0-9_.-]+:\$[0-9A-Za-z]+\$")


def _redact_secret(value: str, digest: str) -> str:
    if len(value) > 4:
        return f"{value[:4]}...{digest[:8]}"
    return f"***...{digest[:8]}"


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def scan_secrets(project: str, image_id: int, campaign_id: str = "", rootfs: Optional[str] = None, text_files: Optional[Dict[str, str]] = None, db=None) -> Dict[str, Any]:
    """Finds hardcoded secrets in firmware text files, stores only hashed/redacted values."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        image = _get_image(db, proj, image_id)
        if text_files is None:
            rf = rootfs or (image.rootfs_path if image else "")
            text_files = read_text_files(rf) if rf else {}
        target_ref = (image.sha256 if image else "") or str(image_id)

        found: List[Dict[str, str]] = []
        seen: set = set()

        def add(kind: str, value: str, rel: str, line: int, context: str = "") -> None:
            val = (value or "").strip().strip('"').strip("'")
            if not val or len(val) < 2:
                return
            key = (kind, val)
            if key in seen:
                return
            seen.add(key)
            found.append({
                "kind": kind, "value": val, "location": f"{rel}:{line}",
                "context": (context or "").strip()[:200],
            })

        for rel, raw_text in sorted((text_files or {}).items()):
            rel_s = str(rel).replace("\\", "/")
            text = raw_text.decode("utf-8", errors="ignore") if isinstance(raw_text, bytes) else str(raw_text or "")
            base = os.path.basename(rel_s).lower()

            # 1) private key blocks (mask spans so inner lines don't trigger other rules)
            masked_chars = list(text)
            for m in _PRIVATE_KEY_RE.finditer(text):
                val = m.group(0).strip()
                add("private_key", val, rel_s, _line_of(text, m.start()))
                for i in range(m.start(), m.end()):
                    if masked_chars[i] != "\n":
                        masked_chars[i] = " "
            masked = "".join(masked_chars)

            # 2) shadow hash lines
            if base == "shadow" or base.startswith("shadow-"):
                for lineno, line in enumerate(masked.splitlines(), start=1):
                    sm = _SHADOW_HASH_RE.match(line)
                    if sm:
                        h = sm.group(2)
                        if h and h not in ("*", "!", "!!"):
                            add("shadow_hash", h, rel_s, lineno, line)

            # 3) password file weak entries
            if base == "passwd":
                for lineno, line in enumerate(masked.splitlines(), start=1):
                    if line.strip().startswith("#"):
                        continue
                    pm = _PASSWD_LINE_RE.match(line)
                    if pm:
                        field = (pm.group(2) or "").strip()
                        if field and field not in ("x", "*", "!", "!!", "x:") and not field.startswith("$"):
                            add("password", field, rel_s, lineno, line)

            # 4) line-oriented regex scan
            for lineno, line in enumerate(masked.splitlines(), start=1):
                if _SHADOW_RESPONSE_RE.match(line):
                    continue
                for rx in (_WIFI_RE, _PASSWORD_RE, _AWS_SECRET_RE, _APIKEY_RE):
                    for m in rx.finditer(line):
                        kind = "wifi_psk" if rx is _WIFI_RE else ("api_key" if rx in (_AWS_SECRET_RE, _APIKEY_RE) else "password")
                        add(kind, m.group(1), rel_s, lineno, line)
                for rx in (_AKIA_RE, _AIZA_RE, _HEX32_RE):
                    for m in rx.finditer(line):
                        add("api_key", m.group(1), rel_s, lineno, line)

        created = 0
        findings_out: List[Dict[str, Any]] = []
        by_kind: Counter = Counter()

        for item in found:
            kind = item["kind"]
            value = item["value"]
            vh = _sha256_bytes(value.encode("utf-8", errors="replace"))
            redacted = _redact_secret(value, vh)
            loc = item["location"]

            existing = db.query(FirmwareSecret).filter(
                FirmwareSecret.project == proj,
                FirmwareSecret.image_id == int(image.id if image else (image_id or 0)),
                FirmwareSecret.kind == kind,
                FirmwareSecret.value_hash == vh,
            ).first()
            if existing is not None:
                continue

            ev = store_blob(
                proj, kind="BINARY_SNIPPET",
                content=json.dumps({
                    "kind": kind, "location": loc, "value_hash": vh,
                    "redacted_value": redacted,
                }, default=str),
                filename=f"secret_{kind}_{vh[:8]}.json",
                campaign_id=campaign_id, platform="FIRMWARE", target_ref=target_ref,
                summary={
                    "verified": True, "secret_kind": kind, "location": loc,
                    "value_hash": vh, "redacted_value": redacted,
                },
                tool="firmware_pipeline.scan_secrets", tool_version="1.0", db=db,
            )
            ev_id = ev["evidence_id"]

            sec = FirmwareSecret(
                project=proj,
                image_id=int(image.id if image else (image_id or 0)),
                kind=kind, location=loc, value_hash=vh,
                redacted_value=redacted, evidence_id=ev_id,
            )
            db.add(sec)
            db.flush()
            created += 1
            by_kind[kind] += 1

            category = "PRIVATE_KEY" if kind == "private_key" else "HARDCODED_CREDS"
            severity = "HIGH" if kind in ("private_key", "wifi_psk", "api_key", "shadow_hash") else "MEDIUM"
            rf = record_finding(
                proj,
                title=f"Firmware {kind.replace('_', ' ')} exposed in {rel_s}",
                severity=severity, category=category, platform="FIRMWARE",
                evidence_id=ev_id,
                evidence_text=f"{kind} at {loc} (redacted: {redacted})",
                description=f"Hardcoded {kind} material was observed in firmware file {loc}.",
                remediation="Remove embedded secrets, rotate exposed credentials/keys, and use secure provisioning.",
                control_ref=std_control("FIRMWARE", category),
                db=db,
            )
            if rf.get("status") == "created":
                fid = rf["finding"]["id"]
                vr = verify_finding(finding_id=fid, project=proj, db=db)
                findings_out.append({
                    "finding_id": fid, "category": category, "kind": kind,
                    "location": loc, "evidence_id": ev_id,
                    "verdict": vr.get("verdict"), "oracle_name": vr.get("oracle_name"),
                })
            else:
                findings_out.append({
                    "status": rf.get("status"), "error": rf.get("error_code"),
                    "category": category, "kind": kind, "evidence_id": ev_id,
                })

        db.commit()
        return {"secrets": created, "findings": findings_out, "by_kind": dict(by_kind)}
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ----------------------------------------------------------------------------
# Update mechanism audit
# ----------------------------------------------------------------------------

_UPDATE_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]}]+")
_SIG_KEYWORD_RE = re.compile(r"(?i)\b(?:gpg|gpgv|openssl\s+dgst|verify|verification|sha256sum|sha256|signature|signed|sig)\b")


def audit_update_mechanism(project: str, image_id: int, campaign_id: str = "", text_files: Optional[Dict[str, str]] = None, db=None) -> Dict[str, Any]:
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        image = _get_image(db, proj, image_id)
        if text_files is None:
            rf = (image.rootfs_path if image else "") or ""
            text_files = read_text_files(rf) if rf else {}
        target_ref = (image.sha256 if image else "") or str(image_id)
        updates_out: List[Dict[str, Any]] = []
        findings_out: List[Dict[str, Any]] = []
        urls_out: List[Dict[str, Any]] = []
        seen_urls: set = set()

        for rel, raw_text in sorted((text_files or {}).items()):
            rel_s = str(rel).replace("\\", "/")
            text = raw_text.decode("utf-8", errors="ignore") if isinstance(raw_text, bytes) else str(raw_text or "")
            matches = list(_UPDATE_URL_RE.finditer(text))
            if not matches:
                continue
            has_sig = bool(_SIG_KEYWORD_RE.search(text))
            if re.search(r"(?i)gpg", text):
                mechanism = "gpg_signature"
            elif re.search(r"(?i)openssl\s+dgst", text):
                mechanism = "openssl_digest_signature"
            elif has_sig:
                mechanism = "signature_or_digest_verify"
            else:
                mechanism = "unsigned_or_unknown"
            for m in matches:
                url = m.group(0).rstrip(".,;")
                if url in seen_urls:
                    continue
                seen_urls.add(url)
                line = _line_of(text, m.start())
                loc = f"{rel_s}:{line}"
                transport = "https" if url.lower().startswith("https://") else "http"
                sig_val = True if has_sig else None
                urls_out.append({"url": url, "transport": transport, "location": loc})

                row = db.query(FirmwareUpdate).filter(
                    FirmwareUpdate.project == proj,
                    FirmwareUpdate.image_id == int(image.id if image else (image_id or 0)),
                    FirmwareUpdate.url == url,
                ).first()
                if row is None:
                    row = FirmwareUpdate(
                        project=proj,
                        image_id=int(image.id if image else (image_id or 0)),
                        url=url, transport=transport,
                        signature_verified=sig_val, mechanism=mechanism,
                    )
                    db.add(row)
                    db.flush()
                else:
                    row.transport = transport
                    row.signature_verified = sig_val
                    row.mechanism = mechanism
                updates_out.append(row.to_dict())

                if transport == "http":
                    ev = store_blob(
                        proj, kind="TOOL_OUTPUT",
                        content=json.dumps({
                            "url": url, "transport": "http", "insecure_http": True,
                            "location": loc, "mechanism": mechanism,
                        }, default=str),
                        filename=f"update_http_{_sha256_bytes(url.encode())[:8]}.json",
                        campaign_id=campaign_id, platform="FIRMWARE", target_ref=target_ref,
                        summary={
                            "verified": True, "insecure_http": True, "url": url,
                            "transport": "http", "location": loc,
                            "mechanism": mechanism,
                        },
                        tool="firmware_pipeline.audit_update_mechanism",
                        tool_version="1.0", db=db,
                    )
                    ev_id = ev["evidence_id"]
                    rf = record_finding(
                        proj,
                        title=f"Insecure firmware update transport (HTTP): {url}",
                        severity="HIGH", category="UPDATE_MECHANISM", platform="FIRMWARE",
                        evidence_id=ev_id,
                        evidence_text=f"Update URL {url} referenced at {loc} uses plaintext HTTP.",
                        description="Firmware update URL is served over plaintext HTTP, enabling MITM/tampering.",
                        remediation="Use HTTPS for update delivery and enforce cryptographic signature verification.",
                        control_ref=std_control("FIRMWARE", "UPDATE_MECHANISM"),
                        db=db,
                    )
                    if rf.get("status") == "created":
                        fid = rf["finding"]["id"]
                        vr = verify_finding(finding_id=fid, project=proj, db=db)
                        findings_out.append({
                            "finding_id": fid, "category": "UPDATE_MECHANISM",
                            "url": url, "location": loc, "evidence_id": ev_id,
                            "verdict": vr.get("verdict"), "oracle_name": vr.get("oracle_name"),
                        })

        db.commit()
        return {
            "updates": len(updates_out),
            "urls": urls_out,
            "update_records": updates_out,
            "findings": findings_out,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ----------------------------------------------------------------------------
# Init / debug interface audit
# ----------------------------------------------------------------------------

_INIT_MARKERS = (
    ("telnetd", re.compile(r"\btelnetd\b")),
    ("console=tty", re.compile(r"console=tty[A-Za-z0-9,._-]*")),
    ("debug", re.compile(r"\bdebug\b", re.I)),
    ("/bin/sh", re.compile(r"/bin/sh\b")),
)


def _is_init_file(rel: str) -> bool:
    r = (rel or "").replace("\\", "/").lower().lstrip("/")
    base = os.path.basename(r)
    if "init.d/" in r or "etc/init/" in r or "etc/rc" in r:
        return True
    if base in ("inittab", "rcs", "rc.local", "rc.sysinit", "profile"):
        return True
    if base.startswith("rc") or "init" in base:
        return True
    return False


def audit_init_and_debug(project: str, image_id: int, campaign_id: str = "", text_files: Optional[Dict[str, str]] = None, db=None) -> Dict[str, Any]:
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        image = _get_image(db, proj, image_id)
        if text_files is None:
            rf = (image.rootfs_path if image else "") or ""
            text_files = read_text_files(rf) if rf else {}
        target_ref = (image.sha256 if image else "") or str(image_id)
        markers_out: List[Dict[str, str]] = []
        findings_out: List[Dict[str, Any]] = []
        seen: set = set()

        for rel, raw_text in sorted((text_files or {}).items()):
            rel_s = str(rel).replace("\\", "/")
            if not _is_init_file(rel_s):
                continue
            text = raw_text.decode("utf-8", errors="ignore") if isinstance(raw_text, bytes) else str(raw_text or "")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for marker, rx in _INIT_MARKERS:
                    m = rx.search(line)
                    if not m:
                        continue
                    loc = f"{rel_s}:{lineno}"
                    key = (marker, loc)
                    if key in seen:
                        continue
                    seen.add(key)
                    markers_out.append({"marker": marker, "location": loc})
                    ev = store_blob(
                        proj, kind="TOOL_OUTPUT",
                        content=json.dumps({
                            "debug_interface": True, "marker": marker,
                            "location": loc, "excerpt": line.strip()[:200],
                        }, default=str),
                        filename=f"debug_{_sha256_bytes((loc + marker).encode())[:8]}.json",
                        campaign_id=campaign_id, platform="FIRMWARE", target_ref=target_ref,
                        summary={
                            "verified": True, "debug_interface": True,
                            "marker": marker, "location": loc,
                        },
                        tool="firmware_pipeline.audit_init_and_debug",
                        tool_version="1.0", db=db,
                    )
                    ev_id = ev["evidence_id"]
                    rf = record_finding(
                        proj,
                        title=f"Debug interface/default shell marker '{marker}' in {rel_s}",
                        severity="HIGH" if marker in ("telnetd", "/bin/sh") else "MEDIUM",
                        category="DEBUG_INTERFACE", platform="FIRMWARE",
                        evidence_id=ev_id,
                        evidence_text=f"{marker} observed at {loc}",
                        description=f"Init/configuration file {loc} references debug marker {marker}.",
                        remediation="Disable telnetd/debug shells and serial console shells in production firmware.",
                        control_ref=std_control("FIRMWARE", "DEBUG_INTERFACE"),
                        db=db,
                    )
                    if rf.get("status") == "created":
                        fid = rf["finding"]["id"]
                        vr = verify_finding(finding_id=fid, project=proj, db=db)
                        findings_out.append({
                            "finding_id": fid, "category": "DEBUG_INTERFACE",
                            "marker": marker, "location": loc, "evidence_id": ev_id,
                            "verdict": vr.get("verdict"), "oracle_name": vr.get("oracle_name"),
                        })

        db.commit()
        return {"markers": markers_out, "findings": findings_out}
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ----------------------------------------------------------------------------
# Secure boot audit
# ----------------------------------------------------------------------------

_SECURE_BOOT_RE = re.compile(
    r"(?i)\b(?:secure[_-]?boot|verified[_-]?boot|dm[-_]?verity|android[_-]?verified[_-]?boot|\bavb\b|"
    r"efi[ _-]?secure[ _-]?boot|efuse|\botp\b|bootloader[ _-]?lock|fit[ _-]?signature|anti[_-]?rollback)\b"
)
_SECURE_BOOT_DISABLED_RE = re.compile(
    r"(?i)(?:secure[_-]?boot|verified[_-]?boot)\s*[:=]\s*(?:0|false|no|off|disabled)\b|secure[_-]?boot[ _-]?disabled"
)


def audit_secure_boot(project: str, image_id: int, campaign_id: str = "", text_files: Optional[Dict[str, str]] = None, db=None) -> Dict[str, Any]:
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        image = _get_image(db, proj, image_id)
        if text_files is None:
            rf = (image.rootfs_path if image else "") or ""
            text_files = read_text_files(rf) if rf else {}
        target_ref = (image.sha256 if image else "") or str(image_id)
        markers_out: List[Dict[str, str]] = []
        disabled_marker = ""
        files_scanned = 0

        for rel, raw_text in sorted((text_files or {}).items()):
            rel_s = str(rel).replace("\\", "/")
            files_scanned += 1
            text = raw_text.decode("utf-8", errors="ignore") if isinstance(raw_text, bytes) else str(raw_text or "")
            for lineno, line in enumerate(text.splitlines(), start=1):
                dm = _SECURE_BOOT_DISABLED_RE.search(line)
                if dm and not disabled_marker:
                    disabled_marker = f"secure_boot_disabled:{rel_s}:{lineno}"
                for m in _SECURE_BOOT_RE.finditer(line):
                    markers_out.append({"marker": m.group(0), "location": f"{rel_s}:{lineno}"})

        enabled = bool(markers_out) and not disabled_marker
        if enabled:
            return {"secure_boot": True, "enabled": True, "markers": markers_out, "findings": []}

        marker = disabled_marker or "no_secure_boot_indicators"
        ev = store_blob(
            proj, kind="TOOL_OUTPUT",
            content=json.dumps({
                "secure_boot": False, "disabled": True, "marker": marker,
                "files_scanned": files_scanned,
            }, default=str),
            filename=f"secure_boot_{_sha256_bytes((target_ref + marker).encode())[:8]}.json",
            campaign_id=campaign_id, platform="FIRMWARE", target_ref=target_ref,
            summary={
                "verified": True, "secure_boot": False, "disabled": True,
                "marker": marker, "files_scanned": files_scanned,
            },
            tool="firmware_pipeline.audit_secure_boot",
            tool_version="1.0", db=db,
        )
        ev_id = ev["evidence_id"]
        rf = record_finding(
            proj,
            title="Secure boot not enforced / not detected in firmware",
            severity="MEDIUM", category="SECURE_BOOT", platform="FIRMWARE",
            evidence_id=ev_id,
            evidence_text=f"Secure boot verification indicators absent or disabled ({marker}) across {files_scanned} files.",
            description="No active secure/verified boot, dm-verity, or signature enforcement marker was observed.",
            remediation="Enable hardware root of trust, verified boot, and signed firmware images.",
            control_ref=std_control("FIRMWARE", "SECURE_BOOT"),
            db=db,
        )
        findings_out: List[Dict[str, Any]] = []
        if rf.get("status") == "created":
            fid = rf["finding"]["id"]
            vr = verify_finding(finding_id=fid, project=proj, db=db)
            findings_out.append({
                "finding_id": fid, "category": "SECURE_BOOT", "marker": marker,
                "evidence_id": ev_id, "verdict": vr.get("verdict"),
                "oracle_name": vr.get("oracle_name"),
            })
        db.commit()
        return {"secure_boot": False, "enabled": False, "markers": markers_out,
                "marker": marker, "findings": findings_out}
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ----------------------------------------------------------------------------
# CycloneDX SBOM export
# ----------------------------------------------------------------------------

def to_cyclonedx(project: str, image_id: int, db=None) -> Dict[str, Any]:
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        image = _get_image(db, proj, image_id)
        rows = db.query(FirmwareComponent).filter(
            FirmwareComponent.project == proj,
            FirmwareComponent.image_id == int(image_id),
        ).all()
        components = []
        for c in rows:
            comp = {
                "type": "library",
                "name": c.name or "unknown",
                "version": c.version or "unknown",
                "bom-ref": f"pkg:{c.type or 'component'}/{c.name or 'unknown'}@{c.version or 'unknown'}#{c.id}",
            }
            if c.cpe:
                comp["cpe"] = c.cpe
            components.append(comp)
        metadata: Dict[str, Any] = {
            "tools": [{
                "vendor": "Proxsynth",
                "name": "proxsynth-firmware-pipeline",
                "version": "1.0",
            }],
        }
        if image is not None:
            metadata["component"] = {
                "type": "firmware",
                "name": image.filename or "firmware",
                "version": image.version or "unknown",
                "hashes": [{"alg": "SHA-256", "content": image.sha256 or ""}],
            }
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": metadata,
            "components": components,
        }
    finally:
        if close_db:
            db.close()


# ----------------------------------------------------------------------------
# Fixture / directory image helpers
# ----------------------------------------------------------------------------

def _fixture_files_map(fixture_files: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in (fixture_files or {}).items():
        rel = str(k).replace("\\", "/").lstrip("/")
        if isinstance(v, bytes):
            out[rel] = v.decode("utf-8", errors="ignore")
        else:
            out[rel] = str(v)
    return out


def _ensure_fixture_image(db, project: str, fixture_files: Dict[str, Any], campaign_id: str, path_hint: str = "") -> Tuple[Optional[FirmwareImage], Dict[str, Any]]:
    files = _fixture_files_map(fixture_files)
    h = hashlib.sha256()
    for k in sorted(files.keys()):
        h.update(k.encode("utf-8", errors="replace"))
        h.update(b"\x00")
        h.update(files[k].encode("utf-8", errors="replace"))
        h.update(b"\x00")
    sha = h.hexdigest()

    from backend.scope_policy import check
    sc = check(project, path_hint or f"fixture://{sha[:12]}", "firmware", firmware_hash=sha)
    if not sc.get("allowed"):
        reason = sc.get("reason") or "OUT_OF_SCOPE"
        return None, {"status": "OUT_OF_SCOPE", "error": reason, "reason": reason, "sha256": sha}

    row = db.query(FirmwareImage).filter(
        FirmwareImage.project == project, FirmwareImage.sha256 == sha,
    ).first()
    ev = store_blob(
        project, kind="FILE_ARTIFACT",
        content=json.dumps({
            "manifest": sorted(files.keys()),
            "file_count": len(files),
            "sha256": sha,
        }, default=str),
        filename=f"fixture_manifest_{sha[:8]}.json",
        campaign_id=campaign_id, platform="FIRMWARE", target_ref=sha,
        summary={
            "verified": True, "format": "fixture", "sha256": sha,
            "file_count": len(files), "files": sorted(files.keys())[:100],
        },
        tool="firmware_pipeline.fixture", tool_version="1.0", db=db,
    )
    ev_id = ev["evidence_id"]
    if row is None:
        row = FirmwareImage(
            project=project, campaign_id=campaign_id,
            path=path_hint or f"fixture://{sha[:12]}",
            filename=os.path.basename(_clean_path(path_hint)) or f"fixture_{sha[:8]}.bin",
            sha256=sha, format="fixture", extraction_status="extracted",
            rootfs_path="", evidence_id=ev_id,
        )
        db.add(row)
        db.flush()
    else:
        if campaign_id and not row.campaign_id:
            row.campaign_id = campaign_id
        row.extraction_status = "extracted"
        row.evidence_id = ev_id or row.evidence_id
    db.commit()
    db.refresh(row)
    return row, {"status": "IDENTIFIED", "image_id": row.id, "sha256": sha}


def _ensure_directory_image(db, project: str, directory: str, campaign_id: str) -> Tuple[Optional[FirmwareImage], Dict[str, Any]]:
    base = Path(directory)
    h = hashlib.sha256()
    for rel in list_files(directory):
        h.update(rel.encode("utf-8", errors="replace"))
        h.update(b"\x00")
        try:
            with open(base / rel, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
        except Exception:
            pass
        h.update(b"\x00")
    sha = h.hexdigest()

    from backend.scope_policy import check
    sc = check(project, directory, "firmware", firmware_hash=sha)
    if not sc.get("allowed"):
        reason = sc.get("reason") or "OUT_OF_SCOPE"
        return None, {"status": "OUT_OF_SCOPE", "error": reason, "reason": reason, "sha256": sha}

    row = db.query(FirmwareImage).filter(
        FirmwareImage.project == project, FirmwareImage.sha256 == sha,
    ).first()
    ev = store_blob(
        project, kind="FILE_ARTIFACT",
        content=json.dumps({"directory": directory, "sha256": sha,
                            "files": list_files(directory)[:200]}, default=str),
        filename=f"dir_manifest_{sha[:8]}.json",
        campaign_id=campaign_id, platform="FIRMWARE", target_ref=directory,
        summary={"verified": True, "format": "directory", "sha256": sha},
        tool="firmware_pipeline.directory", tool_version="1.0", db=db,
    )
    ev_id = ev["evidence_id"]
    if row is None:
        row = FirmwareImage(
            project=project, campaign_id=campaign_id, path=directory,
            filename=base.name or "rootfs", sha256=sha, format="directory",
            extraction_status="extracted", rootfs_path=directory, evidence_id=ev_id,
        )
        db.add(row)
        db.flush()
    else:
        if campaign_id and not row.campaign_id:
            row.campaign_id = campaign_id
        row.extraction_status = "extracted"
        row.rootfs_path = directory
        row.evidence_id = ev_id or row.evidence_id
    db.commit()
    db.refresh(row)
    return row, {"status": "IDENTIFIED", "image_id": row.id, "sha256": sha}


# ----------------------------------------------------------------------------
# CVE correlation -> findings
# ----------------------------------------------------------------------------

def _cve_category(component_name: str) -> str:
    nm = (component_name or "").lower()
    if "busybox" in nm:
        return "BUSYBOX_CVE"
    if any(tok in nm for tok in ("kernel", "linux")):
        return "KERNEL_CVE"
    return "OUTDATED_COMPONENT_CVE"


_CVE_TOKEN_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _norm_severity(value: Any) -> str:
    s = str(value or "").strip().upper()
    if s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"):
        return s
    try:
        score = float(value)
    except Exception:
        return "MEDIUM"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _parse_cve_bin_tool_json(data: Any) -> List[Dict[str, Any]]:
    """Tolerant parser for cve-bin-tool JSON output.

    Accepts raw JSON text, a parsed object, or a file path; returns normalized
    ``{cve_id, product, version, severity}`` records without duplicates.
    """
    obj: Any = data
    if isinstance(data, (str, os.PathLike)):
        text = str(data)
        try:
            obj = json.loads(text)
        except Exception:
            obj = None
            if text and os.path.isfile(text):
                try:
                    with open(text, "r", encoding="utf-8", errors="replace") as fh:
                        obj = json.load(fh)
                except Exception:
                    obj = None
        if obj is None:
            return []

    out: List[Dict[str, Any]] = []
    seen = set()

    def add(cve_val: Any, product: str, version: str, severity: Any) -> None:
        raw = str(cve_val or "").strip()
        m = _CVE_TOKEN_RE.search(raw)
        if not m:
            return
        cve_id = m.group(0).upper()
        prod = str(product or "").strip()
        ver = str(version or "").strip()
        sev = _norm_severity(severity)
        key = (cve_id, prod.lower(), ver)
        if key in seen:
            return
        seen.add(key)
        out.append({
            "cve_id": cve_id, "product": prod, "version": ver, "severity": sev,
        })

    def walk(node: Any, ctx_product: str = "", ctx_version: str = "",
             ctx_severity: Any = "", depth: int = 0) -> None:
        if depth > 8:
            return
        if isinstance(node, list):
            for item in node:
                walk(item, ctx_product, ctx_version, ctx_severity, depth + 1)
            return
        if not isinstance(node, dict):
            return
        pkg_node = node.get("package")
        if isinstance(pkg_node, dict):
            product = str(
                pkg_node.get("name") or pkg_node.get("product") or
                node.get("product") or node.get("component") or
                node.get("name") or ctx_product or ""
            ).strip()
            pkg_version = str(pkg_node.get("version") or "")
        else:
            product = str(
                node.get("product") or pkg_node or
                node.get("component") or node.get("name") or ctx_product or ""
            ).strip()
            pkg_version = ""
        version = str(
            node.get("version") or node.get("package_version") or
            pkg_version or ctx_version or ""
        ).strip()
        severity = node.get("severity") or node.get("cvss_severity") or ctx_severity
        cve = node.get("cve_number") or node.get("cve_id") or node.get("cve") or node.get("id")
        if isinstance(cve, str):
            add(cve, product, version, severity)
        elif isinstance(cve, list):
            for entry in cve:
                if isinstance(entry, str):
                    add(entry, product, version, severity)
                elif isinstance(entry, dict):
                    walk(entry, product, version, severity, depth + 1)
        elif isinstance(cve, dict):
            walk(cve, product, version, severity, depth + 1)
        skip = {
            "product", "package", "component", "name", "version", "package_version",
            "severity", "cvss_severity", "cve_number", "cve_id", "cve", "id",
        }
        for key, val in node.items():
            if key in skip:
                continue
            if isinstance(val, (list, dict)):
                walk(val, product, version, severity, depth + 1)

    walk(obj)
    return out


def _emit_cve_findings(
    db,
    project: str,
    image: Optional[FirmwareImage],
    campaign_id: str,
    vulns: List[Dict[str, Any]],
    *,
    tool: str = "backend.cve_correlator.match_components",
) -> List[Dict[str, Any]]:
    findings_out: List[Dict[str, Any]] = []
    image_sha = (image.sha256 if image is not None else "") or ""
    image_ref = image_sha or (str(image.id) if image is not None else "0")
    seen_findings = set()
    for v in vulns:
        cve_id = str(v.get("cve_id") or "")
        comp_name = str(v.get("component_name") or "")
        comp_version = str(v.get("component_version") or "")
        severity = _norm_severity(v.get("severity") or "MEDIUM")
        category = _cve_category(comp_name)
        fkey = (cve_id.upper(), comp_name.lower(), comp_version)
        if fkey in seen_findings:
            continue
        seen_findings.add(fkey)
        ev = store_blob(
            project, kind="TOOL_OUTPUT",
            content=json.dumps({
                "cve_id": cve_id, "component": comp_name,
                "component_version": comp_version, "severity": severity,
                "summary": v.get("summary", ""), "verified": True,
                "project": project, "source": v.get("source", tool),
            }, default=str),
            filename=f"cve_{cve_id}_{_sha256_bytes(comp_name.encode())[:6]}.json",
            campaign_id=campaign_id, platform="FIRMWARE",
            target_ref=image_ref,
            summary={
                "verified": True, "cve_id": cve_id, "component": comp_name,
                "component_version": comp_version, "severity": severity,
                "project": project,
            },
            tool=tool, tool_version="1.0", db=db,
        )
        ev_id = ev["evidence_id"]
        rf = record_finding(
            project,
            title=f"{cve_id} affects {comp_name} {comp_version}".strip(),
            severity=severity, category=category, platform="FIRMWARE",
            evidence_id=ev_id,
            evidence_text=f"{cve_id} matched component {comp_name} {comp_version}",
            description=(v.get("summary") or f"{cve_id} affects component {comp_name}."),
            remediation="Upgrade the affected component to a patched version.",
            control_ref=std_control("FIRMWARE", category),
            db=db,
        )
        if rf.get("status") == "created":
            fid = rf["finding"]["id"]
            vr = verify_finding(finding_id=fid, project=project, db=db)
            findings_out.append({
                "finding_id": fid, "category": category, "cve_id": cve_id,
                "component": comp_name, "component_version": comp_version,
                "evidence_id": ev_id, "verdict": vr.get("verdict"),
                "oracle_name": vr.get("oracle_name"),
            })
        else:
            findings_out.append({
                "status": rf.get("status"), "error": rf.get("error_code"),
                "category": category, "cve_id": cve_id, "evidence_id": ev_id,
            })
    return findings_out


def cve_bin_tool_scan(
    project: str,
    image_id: Optional[int] = None,
    rootfs: Optional[str] = None,
    paths: Optional[List[str]] = None,
    db=None,
    campaign_id: str = "",
) -> Dict[str, Any]:
    """Live cve-bin-tool scan through the worker; persists CVEs/vulns/findings."""
    proj = _norm_project(project)
    empty: Dict[str, Any] = {
        "status": "SKIPPED_OFFLINE", "scanned": 0, "records": [],
        "vulnerabilities": [], "findings": [],
    }
    if not _live_enabled():
        return empty
    try:
        from backend.tool_provisioner import ensure
        from backend import worker_exec
        cap = ensure("fw.cve", project=proj)
    except Exception as ex:
        return {**empty, "status": "SKIPPED_NO_TOOL", "reason": str(ex)}
    if (cap or {}).get("status") not in ("ready", "installed"):
        return {**empty, "status": "SKIPPED_NO_TOOL",
                "tool_status": (cap or {}).get("status", "missing"),
                "reason": "TOOL_UNAVAILABLE"}

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        image: Optional[FirmwareImage] = None
        if image_id is not None:
            try:
                image = _get_image(db, proj, int(image_id))
            except Exception:
                image = None
        img_id = int(image.id) if image is not None else int(image_id or 0)
        root = rootfs or (image.rootfs_path if image is not None else "") or ""
        if not root and image is not None and image.path and os.path.isdir(image.path):
            root = image.path

        inputs: List[str] = []

        def _add_input(host_path: str) -> None:
            try:
                if not host_path or not os.path.exists(host_path):
                    return
                wp = worker_exec.to_worker_path(host_path)
                if not wp and os.path.isfile(host_path):
                    staged = worker_exec.stage_file(host_path)
                    if staged.get("ok"):
                        wp = staged.get("worker_path") or ""
                if not wp and os.path.isdir(host_path):
                    for rel in list_files(host_path):
                        fp = os.path.join(host_path, rel)
                        if not os.path.isfile(fp):
                            continue
                        try:
                            with open(fp, "rb") as fh:
                                if fh.read(4) != _ELF_MAGIC:
                                    continue
                        except Exception:
                            continue
                        staged = worker_exec.stage_file(fp)
                        if staged.get("ok"):
                            wp = staged.get("worker_path") or ""
                            break
                if wp and wp not in inputs:
                    inputs.append(wp)
            except Exception:
                pass

        if root:
            _add_input(str(root))
        if isinstance(paths, (list, tuple)):
            for p in paths:
                _add_input(str(p))
        elif paths:
            _add_input(str(paths))
        if not inputs:
            return {**empty, "status": "SKIPPED_NO_INPUT"}

        seed = "|".join([str(image_id or ""), str(root or "")] + inputs)
        digest = _sha256_bytes(seed.encode("utf-8", errors="replace"))[:12]
        out_dir = EVIDENCE_ROOT / "_worker_out"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_host = out_dir / f"cve_{digest}.json"
        try:
            if out_host.exists():
                out_host.unlink()
        except Exception:
            pass
        out_worker = worker_exec.to_worker_path(str(out_host)) or (
            f"{worker_exec.worker_evidence_root()}/_worker_out/{out_host.name}"
        )
        cmd = [
            "cve-bin-tool", "--format", "json", "--output-file", out_worker,
            "-q", "--disable-version-check",
        ] + inputs
        run = worker_exec.run(cmd, timeout=300)
        raw_json = ""
        if out_host.exists() and out_host.is_file():
            try:
                raw_json = out_host.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw_json = ""
        if not raw_json:
            stdout = str((run or {}).get("stdout") or "").strip()
            if stdout.startswith("[") or stdout.startswith("{"):
                raw_json = stdout
        if not raw_json:
            return {
                **empty, "status": "FAILED",
                "reason": str((run or {}).get("stderr") or "NO_OUTPUT")[:500],
                "tool_status": (cap or {}).get("status"),
            }
        records = _parse_cve_bin_tool_json(raw_json)
        if records:
            try:
                cve_rows = [{
                    "cve_id": r["cve_id"],
                    "vendor": r["product"],
                    "product": r["product"],
                    "version_start": "",
                    "version_end": "",
                    "severity": r["severity"],
                    "cvss": "",
                    "summary": f"{r['product']} {r['version']} affected by {r['cve_id']}".strip(),
                    "source": "cve-bin-tool",
                } for r in records]
                import_cves(cve_rows, db=db)
            except Exception:
                try:
                    db.rollback()
                except Exception:
                    pass

        vulns_out: List[Dict[str, Any]] = []
        for r in records:
            cve_id = r["cve_id"]
            product = r["product"]
            version = r["version"]
            severity = r["severity"]
            comp = None
            if product:
                comp = (
                    db.query(FirmwareComponent)
                    .filter(
                        FirmwareComponent.project == proj,
                        FirmwareComponent.image_id == img_id,
                        FirmwareComponent.name == product,
                    )
                    .first()
                )
            row = (
                db.query(FirmwareVulnerability)
                .filter(
                    FirmwareVulnerability.project == proj,
                    FirmwareVulnerability.image_id == img_id,
                    FirmwareVulnerability.component_name == product,
                    FirmwareVulnerability.cve_id == cve_id,
                )
                .first()
            )
            if row is None:
                row = FirmwareVulnerability(
                    project=proj, image_id=img_id,
                    component_id=int(comp.id) if comp is not None else 0,
                    component_name=product, cve_id=cve_id,
                    source="cve-bin-tool", severity=severity, cpe="",
                )
                db.add(row)
            else:
                row.source = "cve-bin-tool"
                row.severity = severity or row.severity or "MEDIUM"
                if comp is not None:
                    row.component_id = int(comp.id)
            db.flush()
            vd = row.to_dict()
            vd.update({
                "component_name": product,
                "component_version": version,
                "severity": severity,
                "source": "cve-bin-tool",
                "summary": f"{product} {version} affected by {cve_id}".strip(),
                "matched_by": "cve-bin-tool",
            })
            vulns_out.append(vd)
        db.commit()
        findings_out = _emit_cve_findings(
            db, proj, image, campaign_id=campaign_id, vulns=vulns_out, tool="cve-bin-tool",
        )
        return {
            "status": "COMPLETED",
            "scanned": len(records),
            "records": records,
            "vulnerabilities": vulns_out,
            "findings": findings_out,
            "output_file": str(out_host),
            "provider": (run or {}).get("provider"),
        }
    except Exception as ex:
        try:
            db.rollback()
        except Exception:
            pass
        return {**empty, "status": "FAILED", "reason": str(ex)}
    finally:
        if close_db:
            db.close()


def _correlate_and_find(
    db, project: str, image: FirmwareImage, campaign_id: str,
    rootfs: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    if _live_enabled():
        scan = cve_bin_tool_scan(
            project, image_id=image.id, rootfs=rootfs, db=db,
            campaign_id=campaign_id,
        )
        if scan.get("status") == "COMPLETED":
            return scan.get("vulnerabilities") or [], scan.get("findings") or []
    vulns = match_components(project, image_id=image.id, db=db)
    findings_out = _emit_cve_findings(
        db, project, image, campaign_id, vulns,
        tool="backend.cve_correlator.match_components",
    )
    return vulns, findings_out


# ----------------------------------------------------------------------------
# QEMU user-mode emulation
# ----------------------------------------------------------------------------

_QEMU_BY_MACHINE: Dict[int, Tuple[str, str]] = {
    8: ("mips", "qemu-mips-static"),
    10: ("mipsel", "qemu-mipsel-static"),
    40: ("arm", "qemu-arm-static"),
    183: ("aarch64", "qemu-aarch64-static"),
    3: ("i386", "qemu-i386-static"),
    62: ("x86_64", "qemu-x86_64-static"),
}


def _elf_machine(path: str) -> Optional[int]:
    try:
        with open(path, "rb") as fh:
            head = fh.read(20)
        if len(head) < 20 or head[:4] != _ELF_MAGIC:
            return None
        endian = "<" if head[5] == 1 else ">" if head[5] == 2 else "<"
        return struct.unpack_from(endian + "H", head, 18)[0]
    except Exception:
        return None


def _qemu_for_elf(path: str) -> Tuple[str, str]:
    machine = _elf_machine(path)
    if machine is None:
        return "", ""
    return _QEMU_BY_MACHINE.get(int(machine), ("", ""))


def _find_emulation_candidate(
    rootfs: str, binary: Optional[str] = None,
) -> Tuple[str, str, str, str]:
    """Returns ``(rel_path, host_path, arch, qemu_binary)`` for a rootfs ELF."""
    if not rootfs or not os.path.isdir(rootfs):
        return "", "", "", ""
    if binary:
        raw_bin = str(binary).replace("\\", "/")
        candidates: List[Tuple[str, str]] = []
        if os.path.isabs(str(binary)):
            candidates.append((os.path.basename(raw_bin), str(binary)))
        rel_guess = raw_bin.lstrip("/")
        candidates.append((rel_guess, os.path.join(rootfs, rel_guess.replace("/", os.sep))))
        for rel, fp in candidates:
            if not os.path.isfile(fp):
                continue
            arch, qemu = _qemu_for_elf(fp)
            if not qemu:
                continue
            try:
                rel2 = os.path.relpath(fp, rootfs).replace("\\", "/")
                if not rel2.startswith(".."):
                    rel = rel2
            except Exception:
                pass
            return rel.lstrip("/"), fp, arch, qemu
        return "", "", "", ""
    skip_ext = (".so", ".ko", ".a", ".o", ".png", ".jpg", ".jpeg", ".gz", ".xz", ".zip")
    for rel in list_files(rootfs):
        low = rel.lower()
        if low.endswith(skip_ext):
            continue
        fp = os.path.join(rootfs, rel.replace("/", os.sep))
        if not os.path.isfile(fp):
            continue
        arch, qemu = _qemu_for_elf(fp)
        if arch and qemu:
            return rel, fp, arch, qemu
    return "", "", "", ""


def emulate_image(
    project: str,
    image_id: Optional[int] = None,
    campaign_id: str = "",
    binary: Optional[str] = None,
    rootfs: Optional[str] = None,
    fixture: Optional[Dict[str, Any]] = None,
    timeout: int = 20,
    db=None,
) -> Dict[str, Any]:
    """Fixture replay or live qemu-user emulation of a firmware ELF binary."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        fx = fixture if isinstance(fixture, dict) else None
        image: Optional[FirmwareImage] = None
        if image_id is not None:
            image = _get_image(db, proj, int(image_id))
            if image is None:
                return {"status": "IMAGE_NOT_FOUND", "error": "IMAGE_NOT_FOUND",
                        "image_id": image_id}
        else:
            image = _get_image(db, proj, None)

        root = _clean_path(rootfs) if rootfs else ""
        if not root and fx:
            root = _clean_path(fx.get("rootfs") or fx.get("rootfs_path") or "")
        if image is None and root and os.path.isdir(root):
            image, info = _ensure_directory_image(db, proj, root, campaign_id)
            if image is None:
                return {**info, "status": info.get("status", "OUT_OF_SCOPE")}
        if image is None and fx and fx.get("emulated") is True:
            sha = _sha256_bytes(json.dumps({
                "project": proj, "output": str(fx.get("output") or ""),
                "arch": str(fx.get("arch") or ""),
            }, sort_keys=True, default=str).encode("utf-8", errors="replace"))
            image = FirmwareImage(
                project=proj, campaign_id=campaign_id or "", path="fixture://emulate",
                filename="emulate_fixture.bin", sha256=sha, format="fixture",
                extraction_status="extracted", rootfs_path=root or "",
            )
            db.add(image)
            db.commit()
            db.refresh(image)
        if image is None:
            return {"status": "IMAGE_NOT_FOUND", "error": "IMAGE_NOT_FOUND",
                    "image_id": image_id}
        if not root:
            root = image.rootfs_path or ""
        if not root and image.path and os.path.isdir(image.path):
            root = image.path

        from backend.scope_policy import check
        sc = check(proj, image.path or root or "", "firmware",
                   firmware_hash=image.sha256 or "")
        if not sc.get("allowed"):
            reason = sc.get("reason") or "OUT_OF_SCOPE"
            return {"status": "OUT_OF_SCOPE", "error": reason, "reason": reason,
                    "image_id": image.id}

        target_key = image.sha256 or image.filename or str(image.id)
        fixture_mode = bool(fx and fx.get("emulated") is True)

        if fixture_mode:
            output = str(fx.get("output") or "")
            arch = str(fx.get("arch") or "")
            if not arch and root and os.path.isdir(root):
                _rel, _fp, det_arch, _qemu = _find_emulation_candidate(root, binary)
                arch = det_arch or ""
            arch = arch or "unknown"
            summary = {
                "verified": True, "emulated": True, "arch": arch,
                "output": output[:4000], "image_id": image.id,
                "returncode": fx.get("returncode", 0),
            }
            ev = store_blob(
                proj, kind="TOOL_OUTPUT",
                content=json.dumps({
                    "verified": True, "emulated": True, "arch": arch,
                    "output": output[:20000], "image_id": image.id,
                }, default=str),
                filename=f"fw_emulate_{_sha256_bytes(target_key.encode())[:12]}.json",
                campaign_id=campaign_id or image.campaign_id or "",
                platform="FIRMWARE", target_ref=target_key, summary=summary,
                tool="firmware_pipeline.emulate_image", tool_version="fixture",
                created_by="firmware_pipeline", db=db,
            )
            ev_id = ev["evidence_id"]
            low = output.lower()
            category = "DEBUG_INTERFACE" if ("telnetd" in low or "shell" in low) else "CONFIG_SERVICE_AUDIT"
            rf = record_finding(
                proj,
                title=f"Emulated firmware exposed {category.lower().replace('_', ' ')}",
                severity="HIGH" if category == "DEBUG_INTERFACE" else "MEDIUM",
                category=category, platform="FIRMWARE", evidence_id=ev_id,
                evidence_text=output[:1500] or "fixture emulated=true",
                description=f"QEMU emulation output indicates {category} behavior.",
                remediation="Disable debug shells/services and restrict exposed interfaces.",
                control_ref=std_control("FIRMWARE", category), db=db,
            )
            findings_out: List[Dict[str, Any]] = []
            if rf.get("status") == "created":
                fid = rf["finding"]["id"]
                vr = verify_finding(finding_id=fid, project=proj, db=db)
                findings_out.append({
                    "finding_id": fid, "category": category,
                    "evidence_id": ev_id, "verdict": vr.get("verdict"),
                    "oracle_name": vr.get("oracle_name"),
                })
            else:
                findings_out.append({
                    "status": rf.get("status"), "error": rf.get("error_code"),
                    "category": category, "evidence_id": ev_id,
                })
            ensure_cells(proj, campaign_id, "FIRMWARE", target_key,
                         target_kind="image", db=db)
            cell_upd = update_domain_cell(
                project=proj, domain="FIRMWARE", target_id=target_key,
                category=category, status="EMULATED", evidence_id=ev_id,
                notes=f"emulated ({arch})", db=db,
            )
            return {
                "status": "EMULATED", "emulated": True, "fixture": True,
                "image_id": image.id, "rootfs_path": root, "arch": arch,
                "output": output[:4000], "evidence_id": ev_id,
                "category": category, "findings": findings_out,
                "verdict": findings_out[0].get("verdict") if findings_out else None,
                "cell": {"status": "EMULATED", "evidence_id": ev_id,
                         "updated": bool(cell_upd.get("updated"))},
            }

        if not _live_enabled():
            return {
                "status": "SKIPPED_OFFLINE", "image_id": image.id,
                "reason": "qemu-user live emulation is unavailable in offline mode",
            }
        try:
            from backend.tool_provisioner import ensure
            from backend import worker_exec
            cap = ensure("fw.emulate", project=proj)
        except Exception as ex:
            return {"status": "SKIPPED_NO_TOOL", "reason": str(ex), "image_id": image.id}
        if (cap or {}).get("status") not in ("ready", "installed"):
            return {
                "status": "SKIPPED_NO_TOOL", "image_id": image.id,
                "tool_status": (cap or {}).get("status", "missing"),
            }
        if not root or not os.path.isdir(root):
            return {"status": "SKIPPED_NO_ROOTFS", "image_id": image.id}
        rel, _fp, arch, qemu_bin = _find_emulation_candidate(root, binary)
        if not qemu_bin:
            return {"status": "NO_EMULATABLE_ELF", "image_id": image.id,
                    "rootfs_path": root}
        worker_rootfs = worker_exec.to_worker_path(root)
        if not worker_rootfs:
            return {"status": "SKIPPED_PATH_NOT_MAPPED", "image_id": image.id,
                    "rootfs_path": root}
        worker_binary = posixpath.join(worker_rootfs, rel.replace("\\", "/").lstrip("/"))
        try:
            eff_timeout = max(1, int(float(timeout or 20)))
        except Exception:
            eff_timeout = 20
        run = worker_exec.run(
            [qemu_bin, "-L", worker_rootfs, worker_binary],
            timeout=eff_timeout,
        )
        stdout = str((run or {}).get("stdout") or "")
        stderr = str((run or {}).get("stderr") or "")
        output = (stdout + ("\n" + stderr if stderr else "")).strip()
        summary = {
            "verified": True, "emulated": True, "arch": arch, "binary": rel,
            "output": output[:4000], "image_id": image.id,
            "returncode": (run or {}).get("returncode"),
            "provider": (run or {}).get("provider"),
        }
        ev = store_blob(
            proj, kind="TOOL_OUTPUT",
            content=json.dumps({
                "verified": True, "emulated": True, "arch": arch,
                "binary": rel, "output": output[:20000],
                "returncode": (run or {}).get("returncode"),
                "image_id": image.id,
            }, default=str),
            filename=f"fw_emulate_{_sha256_bytes((target_key + rel).encode())[:12]}.json",
            campaign_id=campaign_id or image.campaign_id or "",
            platform="FIRMWARE", target_ref=target_key, summary=summary,
            tool="firmware_pipeline.emulate_image", tool_version="qemu",
            created_by="firmware_pipeline", db=db,
        )
        ev_id = ev["evidence_id"]
        low = output.lower()
        debug = ("telnetd" in low or "shell" in low)
        service_tokens = ("service", "daemon", "telnetd", "httpd", "shell")
        findings_out = []
        category = ""
        if any(tok in low for tok in service_tokens):
            category = "DEBUG_INTERFACE" if debug else "CONFIG_SERVICE_AUDIT"
            rf = record_finding(
                proj,
                title=f"Emulated binary {rel} exposed {category.lower().replace('_', ' ')}",
                severity="HIGH" if debug else "MEDIUM",
                category=category, platform="FIRMWARE", evidence_id=ev_id,
                evidence_text=output[:1500],
                description=f"QEMU emulation of {rel} ({arch}) produced service/debug output.",
                remediation="Disable debug shells/services and restrict exposed interfaces.",
                control_ref=std_control("FIRMWARE", category), db=db,
            )
            if rf.get("status") == "created":
                fid = rf["finding"]["id"]
                vr = verify_finding(finding_id=fid, project=proj, db=db)
                findings_out.append({
                    "finding_id": fid, "category": category,
                    "evidence_id": ev_id, "verdict": vr.get("verdict"),
                    "oracle_name": vr.get("oracle_name"),
                })
            else:
                findings_out.append({
                    "status": rf.get("status"), "error": rf.get("error_code"),
                    "category": category, "evidence_id": ev_id,
                })
            ensure_cells(proj, campaign_id, "FIRMWARE", target_key,
                         target_kind="image", db=db)
            update_domain_cell(
                project=proj, domain="FIRMWARE", target_id=target_key,
                category=category, status="EMULATED", evidence_id=ev_id,
                notes=f"emulated {rel} ({arch})", db=db,
            )
        return {
            "status": "EMULATED", "emulated": True, "fixture": False,
            "image_id": image.id, "rootfs_path": root, "arch": arch,
            "binary": rel, "output": output[:4000], "evidence_id": ev_id,
            "category": category, "findings": findings_out,
            "returncode": (run or {}).get("returncode"),
            "verdict": findings_out[0].get("verdict") if findings_out else None,
        }
    except Exception as ex:
        try:
            db.rollback()
        except Exception:
            pass
        return {"status": "ERROR", "error": str(ex)}
    finally:
        if close_db:
            db.close()


# ----------------------------------------------------------------------------
# Full offline audit pipeline
# ----------------------------------------------------------------------------

def audit_firmware_offline(project: str, path_or_dir: Optional[str] = None, image_id: Optional[int] = None, campaign_id: str = "", fixture_files: Optional[Dict[str, Any]] = None, db=None) -> Dict[str, Any]:
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        image: Optional[FirmwareImage] = None
        text_files: Optional[Dict[str, Any]] = None
        rootfs = ""
        fixture_mode = False

        if fixture_files:
            image, info = _ensure_fixture_image(db, proj, fixture_files, campaign_id, path_hint=path_or_dir or "")
            if image is None:
                return info
            fixture_mode = True
            text_files = _fixture_files_map(fixture_files)
        elif image_id:
            image = _get_image(db, proj, int(image_id))
            if image is None:
                return {"status": "IMAGE_NOT_FOUND", "error": "IMAGE_NOT_FOUND", "image_id": image_id}
            rootfs = image.rootfs_path or ""
            if not rootfs and image.path and os.path.isfile(image.path) and image.format in ("zip", "tar", "gzip"):
                er = extract_image(proj, image.id, campaign_id, db=db)
                if er.get("status") == "OUT_OF_SCOPE":
                    return er
                db.refresh(image)
                rootfs = image.rootfs_path or ""
        elif path_or_dir:
            raw = _clean_path(path_or_dir)
            if os.path.isdir(raw):
                image, info = _ensure_directory_image(db, proj, raw, campaign_id)
                if image is None:
                    return info
                rootfs = raw
            else:
                ir = identify_image(raw, proj, campaign_id, db=db)
                if ir.get("status") in ("OUT_OF_SCOPE", "ERROR"):
                    return ir
                image = _get_image(db, proj, int(ir["id"]))
                if image is None:
                    return {"status": "ERROR", "error": "IMAGE_NOT_FOUND"}
                er = extract_image(proj, image.id, campaign_id, db=db)
                if er.get("status") == "OUT_OF_SCOPE":
                    return er
                db.refresh(image)
                rootfs = image.rootfs_path or ""
        else:
            return {"status": "NO_INPUT", "error": "NO_INPUT"}

        if text_files is None:
            text_files = read_text_files(rootfs) if rootfs else {}

        sbom = build_sbom(proj, image.id, campaign_id, rootfs=rootfs or None, db=db,
                          text_files=text_files if fixture_mode else None)
        secrets_res = scan_secrets(proj, image.id, campaign_id, text_files=text_files, db=db)
        update_res = audit_update_mechanism(proj, image.id, campaign_id, text_files=text_files, db=db)
        debug_res = audit_init_and_debug(proj, image.id, campaign_id, text_files=text_files, db=db)
        secure_res = audit_secure_boot(proj, image.id, campaign_id, text_files=text_files, db=db)
        vulns, cve_findings = _correlate_and_find(
            db, proj, image, campaign_id, rootfs=rootfs or None,
        )

        all_findings: List[Dict[str, Any]] = []
        for res in (secrets_res, update_res, debug_res, secure_res):
            all_findings.extend(res.get("findings") or [])
        all_findings.extend(cve_findings or [])

        findings_by_cat: Dict[str, List[Dict[str, Any]]] = {}
        for f in all_findings:
            cat = (f.get("category") or "").upper()
            if cat:
                findings_by_cat.setdefault(cat, []).append(f)

        target_key = image.sha256 or image.filename or str(image.id)
        ensure_cells(proj, campaign_id, "FIRMWARE", target_key, target_kind="image", db=db)

        cells_out: Dict[str, Dict[str, Any]] = {}
        for cat in CATEGORIES:
            hits = findings_by_cat.get(cat) or []
            if hits:
                status = "VULNERABLE"
                ev_id = str(hits[0].get("evidence_id") or "")
                notes = f"{len(hits)} finding(s) from offline firmware audit"
            else:
                status = "TESTED"
                ev_id = image.evidence_id or ""
                notes = "checked by offline firmware audit; no findings"
            upd = update_domain_cell(
                project=proj, domain="FIRMWARE", target_id=target_key,
                category=cat, status=status, evidence_id=ev_id, notes=notes, db=db,
            )
            cells_out[cat] = {"status": status, "evidence_id": ev_id,
                              "updated": bool(upd.get("updated"))}

        return {
            "status": "COMPLETED",
            "image_id": image.id,
            "sha256": image.sha256,
            "target_key": target_key,
            "rootfs_path": rootfs,
            "sbom": sbom,
            "secrets": secrets_res,
            "update": update_res,
            "debug": debug_res,
            "secure_boot": secure_res,
            "vulnerabilities": vulns,
            "cve": {"vulnerabilities": vulns, "findings": cve_findings},
            "cells": cells_out,
            "findings": all_findings,
            "finding_count": len(all_findings),
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ----------------------------------------------------------------------------
# Role execution
# ----------------------------------------------------------------------------

_ROLE_OBJECTIVES = {
    "fw:identify": "Identify firmware format, hash and entropy.",
    "fw:extract": "Extract firmware archive/rootfs safely and record evidence.",
    "fw:sbom": "Inventory packages, ELF binaries and hardening into SBOM.",
    "fw:secrets": "Scan firmware files for hardcoded secrets and private keys.",
    "fw:update_audit": "Audit update URLs and signature verification mechanisms.",
    "fw:debug_audit": "Audit init scripts for telnetd/debug/console shell exposure.",
    "fw:cve_correlate": "Correlate SBOM components with local CVE feed.",
    "fw:emulate": "Emulate firmware binaries with qemu-user when live.",
}


async def execute_role(role: str, inputs: Dict[str, Any], project: str, campaign_id: str = "") -> Dict[str, Any]:
    role_l = (role or "").strip().lower()
    inp = inputs or {}
    proj = _norm_project(project)
    if role_l == "fw:emulate":
        fx = inp.get("fixture") if isinstance(inp.get("fixture"), dict) else None
        emu_db = SessionLocal()
        try:
            emu_image_id = inp.get("image_id")
            emu_rootfs = inp.get("rootfs") or inp.get("rootfs_path") or ""
            if fx and not fx.get("emulated") and not emu_image_id:
                files = fx.get("files") if isinstance(fx.get("files"), dict) else fx
                image, info = _ensure_fixture_image(
                    emu_db, proj, files, campaign_id,
                    path_hint=_clean_path(inp.get("path") or inp.get("target") or ""),
                )
                if image is None:
                    return {**info, "role": role}
                emu_image_id = image.id
            res = emulate_image(
                proj, image_id=emu_image_id, campaign_id=campaign_id,
                binary=inp.get("binary"), rootfs=emu_rootfs or None,
                fixture=fx,
                timeout=inp.get("timeout") or 20, db=emu_db,
            )
            res["role"] = role
            return res
        finally:
            emu_db.close()
    if role_l not in _ROLE_OBJECTIVES:
        return {"status": "UNKNOWN_ROLE", "role": role, "reason": "UNKNOWN_ROLE"}

    db = SessionLocal()
    try:
        fixture_files = inp.get("fixture_files")
        if not fixture_files and isinstance(inp.get("fixture"), dict):
            fx = inp["fixture"]
            fixture_files = fx.get("files") if isinstance(fx.get("files"), dict) else fx

        path = _clean_path(inp.get("path") or inp.get("target") or "")
        image_id = inp.get("image_id")
        image: Optional[FirmwareImage] = None
        text_files: Optional[Dict[str, Any]] = None
        rootfs = ""
        fixture_mode = False

        if fixture_files:
            image, info = _ensure_fixture_image(db, proj, fixture_files, campaign_id, path_hint=path or "")
            if image is None:
                return {**info, "role": role}
            fixture_mode = True
            text_files = _fixture_files_map(fixture_files)
        elif image_id:
            image = _get_image(db, proj, int(image_id))
            if image is None:
                return {"status": "IMAGE_NOT_FOUND", "error": "IMAGE_NOT_FOUND", "role": role}
            rootfs = image.rootfs_path or ""
        elif path:
            if os.path.isdir(path):
                image, info = _ensure_directory_image(db, proj, path, campaign_id)
                if image is None:
                    return {**info, "role": role}
                rootfs = path
            elif role_l == "fw:identify":
                ir = identify_image(path, proj, campaign_id, db=db)
                if ir.get("status") in ("OUT_OF_SCOPE", "ERROR"):
                    return {**ir, "role": role}
                image = _get_image(db, proj, int(ir["id"]))
                return {
                    "status": "IDENTIFIED", "role": role, "image_id": ir.get("id"),
                    "sha256": ir.get("sha256"), "format": ir.get("format"),
                    "filename": ir.get("filename"), "entropy": ir.get("entropy"),
                    "size": ir.get("size"), "evidence_id": ir.get("evidence_id"),
                    "image": ir,
                }
            else:
                ir = identify_image(path, proj, campaign_id, db=db)
                if ir.get("status") in ("OUT_OF_SCOPE", "ERROR"):
                    return {**ir, "role": role}
                image = _get_image(db, proj, int(ir["id"]))
                if image is None:
                    return {"status": "ERROR", "error": "IMAGE_NOT_FOUND", "role": role}
        else:
            return {"status": "NO_INPUT", "error": "NO_INPUT", "role": role}

        # fw:identify on existing image / fixture / image_id
        if role_l == "fw:identify":
            return {
                "status": "IDENTIFIED", "role": role, "image_id": image.id,
                "sha256": image.sha256, "format": image.format,
                "filename": image.filename, "path": image.path,
                "evidence_id": image.evidence_id, "image": image.to_dict(),
            }

        # Extraction for archive/directory formats (needed by sbom and audits)
        need_extract = role_l in ("fw:extract", "fw:sbom", "fw:secrets", "fw:update_audit",
                                  "fw:debug_audit", "fw:secure_boot", "fw:cve_correlate")
        extract_res: Dict[str, Any] = {}
        if not fixture_mode and need_extract:
            if role_l == "fw:extract" or not rootfs:
                if image.path and os.path.exists(image.path):
                    extract_res = extract_image(proj, image.id, campaign_id, db=db)
                    if extract_res.get("status") == "OUT_OF_SCOPE":
                        return {**extract_res, "role": role}
                    db.refresh(image)
                    rootfs = extract_res.get("rootfs_path") or image.rootfs_path or ""
                elif not rootfs:
                    rootfs = image.rootfs_path or ""
            if role_l == "fw:extract":
                if image.format == "directory":
                    files = list_files(image.path)
                    return {"status": "extracted", "role": role, "image_id": image.id,
                            "rootfs_path": image.path, "files": files, "format": "directory"}
                out = dict(extract_res)
                out["role"] = role
                out["image_id"] = image.id
                return out

        if text_files is None and rootfs:
            text_files = read_text_files(rootfs)

        if role_l == "fw:sbom":
            out = build_sbom(proj, image.id, campaign_id, rootfs=rootfs or None, db=db,
                             text_files=text_files if fixture_mode else None)
            return {"status": "COMPLETED", "role": role, "image_id": image.id,
                    **out}

        if role_l == "fw:secrets":
            out = scan_secrets(proj, image.id, campaign_id, text_files=text_files, db=db)
            return {"status": "COMPLETED", "role": role, "image_id": image.id, **out}

        if role_l == "fw:update_audit":
            out = audit_update_mechanism(proj, image.id, campaign_id,
                                         text_files=text_files, db=db)
            return {"status": "COMPLETED", "role": role, "image_id": image.id, **out}

        if role_l == "fw:debug_audit":
            out = audit_init_and_debug(proj, image.id, campaign_id,
                                       text_files=text_files, db=db)
            return {"status": "COMPLETED", "role": role, "image_id": image.id, **out}

        if role_l == "fw:secure_boot":
            out = audit_secure_boot(proj, image.id, campaign_id,
                                    text_files=text_files, db=db)
            return {"status": "COMPLETED", "role": role, "image_id": image.id, **out}

        if role_l == "fw:cve_correlate":
            comp_count = db.query(FirmwareComponent).filter(
                FirmwareComponent.project == proj,
                FirmwareComponent.image_id == int(image.id),
            ).count()
            if comp_count == 0:
                build_sbom(proj, image.id, campaign_id, rootfs=rootfs or None, db=db,
                           text_files=text_files if fixture_mode else None)
            vulns, findings_out = _correlate_and_find(
                db, proj, image, campaign_id, rootfs=rootfs or None,
            )
            return {
                "status": "COMPLETED", "role": role, "image_id": image.id,
                "vulnerabilities": vulns, "findings": findings_out,
                "count": len(findings_out),
            }

        return {"status": "COMPLETED", "role": role, "image_id": image.id}
    except Exception as ex:
        try:
            db.rollback()
        except Exception:
            pass
        return {"status": "ERROR", "error": str(ex), "role": role}
    finally:
        db.close()


# ----------------------------------------------------------------------------
# Planning
# ----------------------------------------------------------------------------

_PLAN_ROLES = (
    ("fw:identify", 90),
    ("fw:extract", 85),
    ("fw:sbom", 80),
    ("fw:secrets", 75),
    ("fw:update_audit", 70),
    ("fw:debug_audit", 68),
    ("fw:cve_correlate", 60),
    ("fw:emulate", 50),
)


def build_plan(project: str, campaign_id: str, target: str) -> List[Dict[str, Any]]:
    proj = _norm_project(project)
    raw_target = str(target or "").strip()
    path = _clean_path(raw_target)
    filename = os.path.basename(path.replace("\\", "/")) if path else ""
    sha = ""
    image: Optional[FirmwareImage] = None

    if path and os.path.isfile(path):
        try:
            info = magic_identify(path)
            sha = info.get("sha256", "") or ""
            db = SessionLocal()
            try:
                row = db.query(FirmwareImage).filter(
                    FirmwareImage.project == proj, FirmwareImage.sha256 == sha,
                ).first() if sha else None
                if row is None:
                    row = FirmwareImage(
                        project=proj, campaign_id=campaign_id, path=path,
                        filename=info.get("filename") or filename,
                        sha256=sha, format=info.get("format", "unknown"),
                        extraction_status="identified", evidence_id="",
                    )
                    db.add(row)
                else:
                    if campaign_id and not row.campaign_id:
                        row.campaign_id = campaign_id
                    if not row.format or row.format == "unknown":
                        row.format = info.get("format", "unknown")
                db.commit()
                db.refresh(row)
                image = row
            except Exception:
                db.rollback()
            finally:
                db.close()
        except Exception:
            pass

    target_key = sha or filename or raw_target or "firmware"
    try:
        ensure_cells(proj, campaign_id, "FIRMWARE", target_key, target_kind="image")
    except Exception:
        pass

    specs: List[Dict[str, Any]] = []
    for role, priority in _PLAN_ROLES:
        inputs: Dict[str, Any] = {"path": path, "target": raw_target}
        if image is not None:
            inputs["image_id"] = image.id
        specs.append({
            "role": role,
            "objective": _ROLE_OBJECTIVES.get(role, role),
            "dedupe_key": f"{role}:{target_key}",
            "priority": priority,
            "inputs": inputs,
        })
    return specs
