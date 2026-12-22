"""
Proxsynth CVE Correlator — offline SBOM-to-CVE matching against local CveRecord feeds.

Used by the FIRMWARE domain (fw.cve capability fallback). Deterministic and offline:
no network access is required; feeds are imported into the SQLite ``cve_records`` table.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from backend.database import SessionLocal, CveRecord, FirmwareComponent, FirmwareVulnerability


def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _clean_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def load_cve_feed(path_or_list: Union[str, os.PathLike, Iterable[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Loads CVE records from a Python list or a JSON file path.

    Each record: {cve_id, cpe, vendor, product, version_start, version_end,
    severity, cvss, summary, source}.
    """
    raw: Any = path_or_list
    if isinstance(path_or_list, (str, os.PathLike)):
        path = str(path_or_list)
        if not path or not os.path.exists(path):
            return []
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except Exception:
            return []
    if isinstance(raw, dict):
        for key in ("cves", "records", "items", "data"):
            if isinstance(raw.get(key), list):
                raw = raw[key]
                break
        else:
            raw = [raw] if raw.get("cve_id") else []
    if not isinstance(raw, (list, tuple)):
        return []

    out: List[Dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        cve_id = _clean_str(item.get("cve_id") or item.get("id") or item.get("CVE"))
        if not cve_id:
            continue
        out.append({
            "cve_id": cve_id,
            "cpe": _clean_str(item.get("cpe")),
            "vendor": _clean_str(item.get("vendor")),
            "product": _clean_str(item.get("product")),
            "version_start": _clean_str(item.get("version_start") or item.get("start")),
            "version_end": _clean_str(item.get("version_end") or item.get("end")),
            "severity": (_clean_str(item.get("severity")) or "MEDIUM").upper(),
            "cvss": _clean_str(item.get("cvss")),
            "summary": _clean_str(item.get("summary") or item.get("description")),
            "source": _clean_str(item.get("source")) or "local",
        })
    return out


def import_cves(records: Union[str, os.PathLike, Iterable[Dict[str, Any]]], db=None) -> int:
    """Upserts CVE records; returns the number of newly inserted records.

    Duplicate key: (cve_id, vendor, product, version_start) — existing rows are
    refreshed with the latest fields rather than duplicated.
    """
    feed = load_cve_feed(records)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    inserted = 0
    try:
        for rec in feed:
            row = (
                db.query(CveRecord)
                .filter(
                    CveRecord.cve_id == rec["cve_id"],
                    CveRecord.vendor == rec["vendor"],
                    CveRecord.product == rec["product"],
                    CveRecord.version_start == rec["version_start"],
                )
                .first()
            )
            if row is None:
                row = CveRecord(
                    cve_id=rec["cve_id"],
                    vendor=rec["vendor"],
                    product=rec["product"],
                    version_start=rec["version_start"],
                )
                db.add(row)
                inserted += 1
            row.cpe = rec["cpe"]
            row.version_end = rec["version_end"]
            row.severity = rec["severity"]
            row.cvss = rec["cvss"]
            row.summary = rec["summary"]
            row.source = rec["source"]
        db.commit()
        return inserted
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def _parse_version(v: Any) -> Tuple[Any, ...]:
    """Natural version parse: ``"1.2.3"`` -> ``(1, 2, 3)``; letters kept as strings."""
    if v is None:
        return ()
    s = str(v).strip()
    if not s:
        return ()
    tokens = re.findall(r"\d+|[A-Za-z]+", s)
    out: List[Any] = []
    for tok in tokens:
        if tok.isdigit():
            out.append(int(tok))
        else:
            out.append(tok.lower())
    return tuple(out)


def _cmp_key(token: Any) -> Tuple[int, Any]:
    if token is None:
        return (-1, 0)
    if isinstance(token, int):
        return (0, token)
    return (1, str(token))


def _compare_versions(a: Any, b: Any) -> int:
    pa = _parse_version(a)
    pb = _parse_version(b)
    n = max(len(pa), len(pb))
    for i in range(n):
        ta = pa[i] if i < len(pa) else None
        tb = pb[i] if i < len(pb) else None
        ka = _cmp_key(ta)
        kb = _cmp_key(tb)
        if ka[0] != kb[0]:
            return -1 if ka[0] < kb[0] else 1
        if ka[1] != kb[1]:
            return -1 if ka[1] < kb[1] else 1
    return 0


def version_in_range(version: Any, start: Any = "", end: Any = "") -> bool:
    """True when version lies within [start, end]; empty bounds are open."""
    s = _clean_str(start)
    e = _clean_str(end)
    v = _clean_str(version)
    if not s and not e:
        return True
    if not v:
        return False
    if s and _compare_versions(v, s) < 0:
        return False
    if e and _compare_versions(v, e) > 0:
        return False
    return True


def _cpe_matches(comp_cpe: str, rec_cpe: str) -> bool:
    a = (comp_cpe or "").strip().lower()
    b = (rec_cpe or "").strip().lower()
    if not a or not b:
        return False
    if a == b:
        return True
    if a.startswith(b) or b.startswith(a):
        return True
    pa = a.split(":")
    pb = b.split(":")
    # cpe:2.3:part:vendor:product:version...
    if len(pa) > 4 and len(pb) > 4:
        if pa[4] and pa[4] == pb[4]:
            if not pa[3] or not pb[3] or pa[3] == pb[3] or pa[3] == "*" or pb[3] == "*":
                return True
    return False


def _component_matches_record(comp: FirmwareComponent, rec: CveRecord) -> Tuple[bool, bool]:
    """Returns (matched, matched_via_cpe)."""
    name_l = (comp.name or "").strip().lower()
    cpe_l = (comp.cpe or "").strip().lower()
    product_l = (rec.product or "").strip().lower()
    rec_cpe = (rec.cpe or "").strip().lower()

    matched = False
    via_cpe = False
    if product_l and product_l in name_l:
        matched = True
    if not matched and cpe_l and rec_cpe and _cpe_matches(cpe_l, rec_cpe):
        matched = True
        via_cpe = True
    if not matched and cpe_l and product_l:
        parts = cpe_l.split(":")
        if len(parts) > 4 and parts[4] == product_l:
            matched = True
            via_cpe = True
    if not matched and cpe_l and rec_cpe:
        # product token inside record cpe while component cpe matches base prefix
        if product_l and product_l in rec_cpe and product_l in cpe_l:
            matched = True
            via_cpe = True
    if not matched:
        return False, False
    if not version_in_range(comp.version or "", rec.version_start or "", rec.version_end or ""):
        return False, False
    return True, via_cpe


def match_components(project: str, image_id: Optional[int] = None, db=None) -> List[Dict[str, Any]]:
    """Matches FirmwareComponent rows against CveRecord and persists FirmwareVulnerability."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        cq = db.query(FirmwareComponent).filter(FirmwareComponent.project == proj)
        if image_id is not None:
            cq = cq.filter(FirmwareComponent.image_id == int(image_id))
        components = cq.all()
        cve_records = db.query(CveRecord).all()

        results: List[Dict[str, Any]] = []
        seen_pairs = set()
        for comp in components:
            comp_name_key = (comp.name or "").strip().lower()
            for rec in cve_records:
                matched, via_cpe = _component_matches_record(comp, rec)
                if not matched:
                    continue
                key = (int(comp.image_id or 0), comp_name_key, rec.cve_id.upper())
                if key in seen_pairs:
                    continue
                seen_pairs.add(key)

                source = "sbom" if via_cpe or (comp.cpe and "cpe:" in (comp.cpe or "").lower()) else "version"
                existing = (
                    db.query(FirmwareVulnerability)
                    .filter(
                        FirmwareVulnerability.project == proj,
                        FirmwareVulnerability.image_id == int(comp.image_id or 0),
                        FirmwareVulnerability.component_name == (comp.name or ""),
                        FirmwareVulnerability.cve_id == rec.cve_id,
                    )
                    .first()
                )
                if existing is None:
                    existing = FirmwareVulnerability(
                        project=proj,
                        image_id=int(comp.image_id or 0),
                        component_id=int(comp.id),
                        component_name=comp.name or "",
                        cve_id=rec.cve_id,
                        source=source,
                        severity=(rec.severity or "MEDIUM").upper(),
                        cpe=comp.cpe or rec.cpe or "",
                    )
                    db.add(existing)
                    db.flush()
                else:
                    existing.severity = (rec.severity or existing.severity or "MEDIUM").upper()
                    existing.cpe = comp.cpe or rec.cpe or existing.cpe
                    existing.component_name = comp.name or existing.component_name

                out = existing.to_dict()
                out.update({
                    "component_version": comp.version or "",
                    "summary": rec.summary or "",
                    "cvss": rec.cvss or "",
                    "matched_by": "cpe" if via_cpe else "product_name",
                })
                results.append(out)
        db.commit()
        return results
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# Feed import helpers (OSV / NVD 2.0 / direct records)
# ---------------------------------------------------------------------------

_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")


def _severity_from_score(score: Any) -> str:
    try:
        s = float(score)
    except Exception:
        return ""
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    return "LOW"


def _mk_record(cve_id: str, vendor: str, product: str, version_start: str,
               version_end: str, severity: str, cvss: str, summary: str,
               source: str, cpe: str = "") -> Dict[str, Any]:
    sev = _clean_str(severity).upper()
    if sev not in _SEVERITIES:
        sev = _severity_from_score(severity) or "MEDIUM"
    return {
        "cve_id": _clean_str(cve_id).upper(),
        "cpe": _clean_str(cpe),
        "vendor": _clean_str(vendor),
        "product": _clean_str(product),
        "version_start": _clean_str(version_start),
        "version_end": _clean_str(version_end),
        "severity": sev or "MEDIUM",
        "cvss": _clean_str(cvss),
        "summary": _clean_str(summary),
        "source": source or "local",
    }


def _osv_severity(vuln: Dict[str, Any]) -> str:
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict):
        sev = _clean_str(db_spec.get("severity")).upper()
        if sev in _SEVERITIES:
            return sev
    sev_raw = vuln.get("severity")
    if isinstance(sev_raw, str):
        sev = _clean_str(sev_raw).upper()
        if sev in _SEVERITIES:
            return sev
    if isinstance(sev_raw, list):
        for item in sev_raw:
            if not isinstance(item, dict):
                continue
            for key in ("score", "value"):
                val = _clean_str(item.get(key))
                if not val:
                    continue
                if val.upper() in _SEVERITIES:
                    return val.upper()
                mapped = _severity_from_score(val)
                if mapped:
                    return mapped
            label = _clean_str(item.get("type")).upper()
            if label in _SEVERITIES:
                return label
    return "MEDIUM"


def _osv_summary(vuln: Dict[str, Any]) -> str:
    return _clean_str(
        vuln.get("summary") or vuln.get("details") or vuln.get("description")
    )[:4000]


def _normalize_osv(vulns: Iterable[Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for vuln in vulns or []:
        if not isinstance(vuln, dict):
            continue
        cve_id = _clean_str(vuln.get("id") or vuln.get("cve_id"))
        aliases = vuln.get("aliases") or []
        if isinstance(aliases, list):
            for alias in aliases:
                if re.match(r"^CVE-\d{4}-\d{4,}$", _clean_str(alias), re.I):
                    cve_id = _clean_str(alias).upper()
                    break
        if not cve_id:
            continue
        severity = _osv_severity(vuln)
        summary = _osv_summary(vuln)
        affected = vuln.get("affected")
        if not isinstance(affected, list):
            affected = []

        emitted = False
        for aff in affected:
            if not isinstance(aff, dict):
                continue
            pkg = aff.get("package")
            if isinstance(pkg, dict):
                product = _clean_str(pkg.get("name"))
            else:
                product = _clean_str(pkg or aff.get("product") or "")
            if not product:
                continue
            ranges = aff.get("ranges")
            if not isinstance(ranges, list) or not ranges:
                out.append(_mk_record(cve_id, "", product, "", "", severity, "",
                                      summary, "osv"))
                emitted = True
                continue
            for rng in ranges:
                if not isinstance(rng, dict):
                    continue
                events = rng.get("events")
                if not isinstance(events, list):
                    events = []
                vstart = ""
                vend = ""
                for ev in events:
                    if not isinstance(ev, dict):
                        continue
                    if "introduced" in ev and not vstart:
                        intro = _clean_str(ev.get("introduced"))
                        if intro and intro != "0":
                            vstart = intro
                    if not vend:
                        fixed = _clean_str(ev.get("fixed") or ev.get("last_affected"))
                        if fixed:
                            vend = fixed
                out.append(_mk_record(cve_id, "", product, vstart, vend, severity, "",
                                      summary, "osv"))
                emitted = True
        if not emitted:
            out.append(_mk_record(cve_id, "", "", "", "", severity, "", summary, "osv"))
    return out


def _nvd_record_for_item(item: Any) -> List[Dict[str, Any]]:
    if not isinstance(item, dict):
        return []
    cve = item.get("cve") if isinstance(item.get("cve"), dict) else item
    if not isinstance(cve, dict):
        return []
    cve_id = _clean_str(cve.get("id") or cve.get("cve_id"))
    if not cve_id:
        return []
    summary = ""
    descriptions = cve.get("descriptions") or []
    if isinstance(descriptions, list):
        for desc in descriptions:
            if isinstance(desc, dict) and str(desc.get("lang", "")).lower().startswith("en"):
                summary = _clean_str(desc.get("value"))
                break
        if not summary:
            for desc in descriptions:
                if isinstance(desc, dict) and desc.get("value"):
                    summary = _clean_str(desc.get("value"))
                    break
    severity = ""
    cvss = ""
    metrics = cve.get("metrics")
    if isinstance(metrics, dict):
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key)
            if not isinstance(arr, list) or not arr:
                continue
            first = arr[0] if isinstance(arr[0], dict) else {}
            cvss_data = first.get("cvssData") if isinstance(first.get("cvssData"), dict) else {}
            sev = _clean_str(first.get("baseSeverity") or cvss_data.get("baseSeverity")).upper()
            score = cvss_data.get("baseScore")
            if score is not None:
                cvss = _clean_str(score)
                if not sev:
                    sev = _severity_from_score(score)
            if sev:
                severity = sev
                if cvss:
                    break
            if cvss and not severity:
                severity = _severity_from_score(cvss) or "MEDIUM"
    if not severity:
        severity = "MEDIUM"

    cpe_matches: List[Dict[str, Any]] = []
    configurations = cve.get("configurations") or []
    if isinstance(configurations, list):
        for cfg in configurations:
            if not isinstance(cfg, dict):
                continue
            for node in cfg.get("nodes") or []:
                if not isinstance(node, dict):
                    continue
                for cm in node.get("cpeMatch") or []:
                    if isinstance(cm, dict) and cm.get("criteria"):
                        cpe_matches.append(cm)
    out: List[Dict[str, Any]] = []
    for cm in cpe_matches:
        criteria = _clean_str(cm.get("criteria"))
        parts = criteria.split(":")
        vendor = parts[3] if len(parts) > 4 else ""
        product = parts[4] if len(parts) > 4 else ""
        if vendor in ("*", "-"):
            vendor = ""
        if product in ("*", "-"):
            product = ""
        vstart = _clean_str(cm.get("versionStartIncluding") or cm.get("versionStartExcluding"))
        vend = _clean_str(cm.get("versionEndExcluding") or cm.get("versionEndIncluding"))
        cpe = ":".join(parts[:6]) if len(parts) >= 6 else criteria
        out.append(_mk_record(cve_id, vendor, product, vstart, vend, severity,
                              cvss, summary, "nvd", cpe))
    if not out:
        out.append(_mk_record(cve_id, "", "", "", "", severity, cvss,
                              summary, "nvd"))
    return out


def _normalize_feed(raw: Any) -> List[Dict[str, Any]]:
    if isinstance(raw, list):
        dict_items = [x for x in raw if isinstance(x, dict)]
        if not dict_items:
            return []
        # NVD-style list of {"cve": {...}} entries
        if any(isinstance(x.get("cve"), dict) for x in dict_items):
            out: List[Dict[str, Any]] = []
            for item in dict_items:
                out.extend(_nvd_record_for_item(item))
            return out
        # OSV-style list of vulnerability objects
        osv_like = any(
            ("affected" in x or "database_specific" in x or "aliases" in x or
             (isinstance(x.get("severity"), list)) or
             ("id" in x and "product" not in x and "vendor" not in x and "cve_id" not in x))
            for x in dict_items
        )
        if osv_like and not any(x.get("cve_id") or x.get("product") for x in dict_items):
            return _normalize_osv(dict_items)
        return load_cve_feed(raw)
    if isinstance(raw, dict):
        if isinstance(raw.get("vulns"), list):
            return _normalize_osv(raw["vulns"])
        if isinstance(raw.get("vulnerabilities"), list):
            out = []
            for item in raw["vulnerabilities"]:
                out.extend(_nvd_record_for_item(item))
            return out
        return load_cve_feed(raw)
    return []


def import_feed_file(path: Union[str, os.PathLike], db=None) -> int:
    """Imports a local CVE feed JSON file (direct / OSV / NVD 2.0)."""
    try:
        with open(str(path), "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except Exception:
        return 0
    records = _normalize_feed(raw)
    if not records:
        return 0
    return import_cves(records, db=db)


if __name__ == "__main__":
    import sys

    args = list(sys.argv[1:])
    if args and args[0] == "import" and len(args) >= 2:
        try:
            count = import_feed_file(args[1])
            print(json.dumps({"status": "ok", "inserted": count, "path": args[1]}))
        except Exception as ex:
            print(json.dumps({"status": "error", "error": str(ex), "path": args[1]}))
            raise SystemExit(1)
    elif args and args[0] == "count":
        _db = SessionLocal()
        try:
            print(json.dumps({"count": _db.query(CveRecord).count()}))
        finally:
            _db.close()
    else:
        print(json.dumps({"usage": "python -m backend.cve_correlator import <file> | count"}))
        raise SystemExit(2)
