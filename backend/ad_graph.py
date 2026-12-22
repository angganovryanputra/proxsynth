"""
Proxsynth Active Directory Domain Pack.

Offline-first AD graph, BloodHound/Certipy/NetExec importers, roast output
parsers, ACL/delegation/DCSync/ADCS/trust analysis, coverage-aware audit flow,
role execution and task planning.

No function in this module performs network I/O unless explicitly invoked via
the small ``dns_srv_lookup`` / ``ldap_rootdse_fallback`` helpers (which are
guarded, short-timeout, optional-tool wrappers).
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import func, or_

from backend.database import (
    ADCertificateTemplate,
    ADDomainInfo,
    ADEdge,
    ADObject,
    EvidenceRecord,
    SessionLocal,
)
from backend.coverage_taxonomy import DOMAIN_CATEGORIES, std_control
from backend.scope_policy import check as scope_check

CATEGORIES: List[str] = list(DOMAIN_CATEGORIES.get("AD", []))

ABUSE_RELATIONS = {
    "genericall",
    "genericwrite",
    "writedacl",
    "writeowner",
    "forcechangepassword",
    "owns",
    "allextendedrights",
    "addkeycredentiallink",
    "self",
    "writeaccountrestrictions",
}

# Extra relations considered abuse-like for graph path enrichment.
_EXTRA_GRAPH_RELATIONS = ABUSE_RELATIONS | {
    "dcsync",
    "getchanges",
    "getchangesall",
    "allowedtodelegate",
    "allowedtoact",
    "readlapspassword",
    "writeaccountrestrictions",
    "gplink",
}

DCSYNC_RELATIONS = {"dcsync", "getchanges", "getchangesall"}

BH_CATEGORIES = {
    "ACL_ABUSE_PATH",
    "DELEGATION",
    "GPO_ABUSE",
    "LAPS_EXPOSURE",
    "SESSION_HIJACK_EXPOSURE",
    "DEFENDER_EXPOSURE",
}

ROLE_ONLY_CATEGORIES: Dict[str, List[str]] = {
    "ad:anon_enum": ["ANON_LDAP_ENUM", "USERNAME_ENUM", "PASSWORD_POLICY", "SMB_SIGNING_RELAY"],
    "ad:roast_audit": ["ASREP_ROASTABLE", "KERBEROASTABLE"],
    "ad:bloodhound": ["GPO_ABUSE", "LAPS_EXPOSURE", "SESSION_HIJACK_EXPOSURE", "DEFENDER_EXPOSURE"],
    "ad:acl_pathfind": ["ACL_ABUSE_PATH"],
    "ad:adcs_audit": ["ADCS_ESC"],
    "ad:delegation_audit": ["DELEGATION"],
    "ad:trust_audit": ["TRUST_ABUSE"],
}


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------
def _norm_project(project: Optional[str]) -> str:
    p = (project or "default").strip().lower()
    return p if p and p not in ("all", "*", "any", "global") else "default"


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in ("", "false", "0", "no", "none", "null", "[]", "{}")
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) > 0
    return bool(value)


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return "\n".join(_as_text(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value, default=str)
    return str(value)


def _clean_domain(value: Any) -> str:
    d = str(value or "").strip()
    if not d:
        return ""
    low = d.lower()
    for scheme in ("ad://", "ldap://", "ldaps://", "smb://", "kerberos://", "http://", "https://"):
        if low.startswith(scheme):
            d = d[len(scheme):]
            low = d.lower()
            break
    d = d.split("/")[0].split("\\")[0]
    d = re.sub(r":\d+$", "", d)
    return d.strip().strip(".").lower()


def _flag_lookup(flags: Dict[str, Any], *names: str) -> Tuple[bool, Any]:
    if not isinstance(flags, dict):
        return False, None
    lower = {str(k).lower(): v for k, v in flags.items()}
    for n in names:
        key = n.lower()
        if key in lower:
            return True, lower[key]
    return False, None


def _resolve_path(payload: Any) -> Any:
    if isinstance(payload, str):
        s = payload.strip()
        if s and os.path.isfile(s):
            with open(s, "r", encoding="utf-8-sig", errors="replace") as fh:
                return json.load(fh)
    return payload


def _load_json_any(payload: Any) -> Any:
    if isinstance(payload, (dict, list)):
        return payload
    if isinstance(payload, (bytes, bytearray)):
        return json.loads(bytes(payload).decode("utf-8-sig", errors="replace"))
    if isinstance(payload, Path):
        payload = str(payload)
    if isinstance(payload, str):
        s = payload.strip()
        if s and os.path.isfile(s):
            with open(s, "r", encoding="utf-8-sig", errors="replace") as fh:
                return json.load(fh)
        return json.loads(s)
    return None


# ---------------------------------------------------------------------------
# ADObject / ADEdge upserts
# ---------------------------------------------------------------------------
def _upsert_ad_object_row(db, proj: str, campaign_id: str, fields: Dict[str, Any]) -> ADObject:
    sid = str(fields.get("sid") or "").strip()
    name = str(fields.get("name") or "").strip()
    sam = str(fields.get("samaccountname") or fields.get("sam_account_name") or "").strip()
    domain = _clean_domain(fields.get("domain") or "")
    if not name and sam:
        name = sam
    object_type = str(fields.get("object_type") or fields.get("type") or "user").strip().lower() or "user"

    row = None
    if sid:
        row = db.query(ADObject).filter(ADObject.project == proj, ADObject.sid == sid).first()
    if row is None and name:
        row = (
            db.query(ADObject)
            .filter(ADObject.project == proj, func.lower(ADObject.name) == name.lower())
            .first()
        )
    if row is None and sam:
        row = (
            db.query(ADObject)
            .filter(ADObject.project == proj, func.lower(ADObject.samaccountname) == sam.lower())
            .first()
        )
    if row is None:
        row = ADObject(project=proj, campaign_id=campaign_id or "", domain=domain, object_type=object_type)
        db.add(row)

    if campaign_id:
        row.campaign_id = campaign_id

    for key in ("domain", "object_type", "name", "samaccountname", "dn", "sid", "spn", "description"):
        raw_val = fields.get(key)
        if key == "domain":
            raw_val = domain
        if raw_val is None:
            continue
        if isinstance(raw_val, str) and raw_val == "" and key != "description":
            continue
        setattr(row, key, str(raw_val))

    existing_flags = _parse_json(getattr(row, "flags_json", "{}"), {})
    if not isinstance(existing_flags, dict):
        existing_flags = {}
    new_flags: Dict[str, Any] = {}
    if isinstance(fields.get("flags"), dict):
        new_flags.update(fields["flags"])
    if fields.get("flags_json"):
        parsed = _parse_json(fields.get("flags_json"), {})
        if isinstance(parsed, dict):
            new_flags.update(parsed)
    if new_flags:
        existing_flags.update(new_flags)
    # Normalize commonly inspected flags
    if "is_admin_count" in existing_flags and not isinstance(existing_flags["is_admin_count"], bool):
        try:
            existing_flags["is_admin_count"] = bool(int(existing_flags["is_admin_count"]))
        except Exception:
            existing_flags["is_admin_count"] = bool(existing_flags["is_admin_count"])
    if existing_flags:
        row.flags_json = json.dumps(existing_flags, default=str, sort_keys=True)
    elif not row.flags_json:
        row.flags_json = "{}"
    db.flush()
    return row


def _upsert_ad_edge_row(
    db,
    proj: str,
    campaign_id: str,
    src: str,
    dst: str,
    relation: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> ADEdge:
    src_s = str(src or "").strip()
    dst_s = str(dst or "").strip()
    rel_s = str(relation or "").strip()
    if not src_s or not dst_s or not rel_s:
        raise ValueError("src, dst and relation are required")
    row = (
        db.query(ADEdge)
        .filter(
            ADEdge.project == proj,
            func.lower(ADEdge.src) == src_s.lower(),
            func.lower(ADEdge.dst) == dst_s.lower(),
            func.lower(ADEdge.relation) == rel_s.lower(),
        )
        .first()
    )
    if row is None:
        row = ADEdge(
            project=proj,
            campaign_id=campaign_id or "",
            src=src_s,
            dst=dst_s,
            relation=rel_s,
            metadata_json="{}",
        )
        db.add(row)
    if campaign_id:
        row.campaign_id = campaign_id
    existing = _parse_json(row.metadata_json, {})
    if not isinstance(existing, dict):
        existing = {}
    if isinstance(metadata, dict) and metadata:
        existing.update(metadata)
    row.metadata_json = json.dumps(existing, default=str, sort_keys=True)
    db.flush()
    return row


def upsert_ad_object(project: str, campaign_id: str = "", **fields: Any) -> int:
    """Insert/update an AD object keyed by (project, sid or name). Returns row id."""
    proj = _norm_project(project)
    db = fields.pop("db", None)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        row = _upsert_ad_object_row(db, proj, campaign_id, fields)
        db.commit()
        db.refresh(row)
        return int(row.id)
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def upsert_ad_edge(
    project: str,
    campaign_id: str = "",
    src: str = "",
    dst: str = "",
    relation: str = "",
    metadata: Optional[Dict[str, Any]] = None,
) -> int:
    """Insert/update an AD edge keyed by (project, src, dst, relation). Returns row id."""
    proj = _norm_project(project)
    db = SessionLocal()
    try:
        row = _upsert_ad_edge_row(db, proj, campaign_id, src, dst, relation, metadata)
        db.commit()
        db.refresh(row)
        return int(row.id)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _upsert_domain_info_db(
    db,
    proj: str,
    campaign_id: str,
    domain: str,
    *,
    functional_level: Any = None,
    password_policy: Any = None,
    signing: Any = None,
    trusts: Any = None,
) -> Optional[ADDomainInfo]:
    dom = _clean_domain(domain)
    if not dom:
        return None
    row = (
        db.query(ADDomainInfo)
        .filter(ADDomainInfo.project == proj, func.lower(ADDomainInfo.domain) == dom)
        .first()
    )
    if row is None:
        row = ADDomainInfo(project=proj, campaign_id=campaign_id or "", domain=dom)
        db.add(row)
    if campaign_id:
        row.campaign_id = campaign_id
    if functional_level not in (None, ""):
        row.functional_level = str(functional_level)
    if password_policy is not None:
        existing = _parse_json(row.password_policy_json, {}) or {}
        if isinstance(password_policy, dict) and isinstance(existing, dict):
            merged = dict(existing)
            merged.update(password_policy)
        else:
            merged = password_policy
        row.password_policy_json = json.dumps(merged, default=str)
    if signing not in (None, ""):
        row.signing = str(signing)
    if trusts is not None:
        if isinstance(trusts, str):
            parsed = _parse_json(trusts, None)
            if isinstance(parsed, (list, dict)):
                trusts = parsed if isinstance(parsed, list) else [parsed]
            else:
                trusts = [trusts] if trusts.strip() else []
        elif isinstance(trusts, dict):
            trusts = [trusts]
        if not isinstance(trusts, list):
            trusts = [trusts]
        existing_trusts = _parse_json(row.trusts_json, []) or []
        if not isinstance(existing_trusts, list):
            existing_trusts = [existing_trusts]
        merged_trusts = list(existing_trusts)
        seen = {json.dumps(t, default=str, sort_keys=True) for t in merged_trusts}
        for t in trusts:
            key = json.dumps(t, default=str, sort_keys=True)
            if key not in seen:
                seen.add(key)
                merged_trusts.append(t)
        row.trusts_json = json.dumps(merged_trusts, default=str)
    if not row.password_policy_json:
        row.password_policy_json = "{}"
    if not row.trusts_json:
        row.trusts_json = "[]"
    db.flush()
    return row


# ---------------------------------------------------------------------------
# BloodHound ZIP / folder importer
# ---------------------------------------------------------------------------
_BH_KINDS = ("users", "groups", "computers", "ous", "gpos", "domains", "containers")
_BH_OBJECT_TYPES = {
    "users": "user",
    "groups": "group",
    "computers": "computer",
    "ous": "ou",
    "gpos": "gpo",
    "domains": "domain",
    "containers": "container",
}

_BH_FLAG_KEYS = {
    "enabled",
    "description",
    "dontreqpreauth",
    "admincount",
    "highvalue",
    "sensitive",
    "unconstraineddelegation",
    "trustedfordelegation",
    "trusted_for_delegation",
    "msds-allowedtodelegateto",
    "msds_allowed_to_delegate_to",
    "msds-allowedtoactonbehalfofotheridentity",
    "allowedtodelegate",
    "allowedtoact",
    "allowed_to_act",
    "useraccountcontrol",
    "user_account_control",
    "serviceprincipalnames",
    "pwdlastset",
    "lastlogon",
    "sidhistory",
    "primarygroupid",
    "functionallevel",
    "functional_level",
    "gpcfileSysPath".lower(),
    "gplink",
    "gpoptions",
    "minpwdlength",
    "pwdhistorylength",
    "pwdproperties",
    "lockoutthreshold",
    "lockoutduration",
    "lockoutobservationwindow",
    "maxpwdage",
    "minpwdage",
    "passwordcomplexity",
    "trustdirection",
    "trusttype",
    "trustattributes",
    "trustpartner",
    "isaclprotected",
}


def _bh_kind_from_name(name: str) -> Optional[str]:
    base = str(name or "").replace("\\", "/").rstrip("/").split("/")[-1].lower()
    if not base.endswith(".json"):
        return None
    for kind in _BH_KINDS:
        if base == f"{kind}.json" or base.endswith(f"_{kind}.json") or base.endswith(f"-{kind}.json"):
            return kind
    return None


def _bh_items(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        for key in ("data", "objects", "items", "results"):
            if isinstance(payload.get(key), list):
                return [x for x in payload[key] if isinstance(x, dict)]
        if any(k in payload for k in ("Properties", "ObjectIdentifier", "Aces", "Members")):
            return [payload]
        vals = [v for v in payload.values() if isinstance(v, dict)]
        if vals and all("Properties" in v or "ObjectIdentifier" in v for v in vals):
            return vals
    return []


def _extract_bh_entries(source: Any) -> List[Tuple[str, Any]]:
    entries: List[Tuple[str, Any]] = []

    def add_payload(kind: Optional[str], payload: Any) -> None:
        if isinstance(payload, dict) and kind is None:
            handled = False
            for k in _BH_KINDS:
                if isinstance(payload.get(k), (list, dict)):
                    entries.append((k, payload[k]))
                    handled = True
            if handled:
                return
        if kind is not None:
            entries.append((kind, payload))
            return
        # Best-effort guess for a single unnamed JSON file.
        items = _bh_items(payload)
        if items:
            if any("Members" in it for it in items if isinstance(it, dict)):
                entries.append(("groups", payload))
            elif any("Properties" in it for it in items if isinstance(it, dict)):
                entries.append(("users", payload))

    def parse_json_bytes(raw: bytes) -> Any:
        try:
            return json.loads(raw.decode("utf-8-sig", errors="replace"))
        except Exception:
            return None

    if isinstance(source, (bytes, bytearray)):
        try:
            with zipfile.ZipFile(io.BytesIO(bytes(source))) as zf:
                for name in sorted(zf.namelist()):
                    kind = _bh_kind_from_name(name)
                    if not kind:
                        continue
                    payload = parse_json_bytes(zf.read(name))
                    if payload is not None:
                        add_payload(kind, payload)
        except zipfile.BadZipFile:
            payload = parse_json_bytes(bytes(source))
            if payload is not None:
                add_payload(None, payload)
        return entries

    if isinstance(source, (dict, list)):
        add_payload(None, source)
        return entries

    if source is None:
        return entries

    p = Path(str(source))
    if p.is_dir():
        for f in sorted(p.rglob("*.json")):
            kind = _bh_kind_from_name(f.name)
            if not kind:
                continue
            try:
                payload = json.loads(f.read_text(encoding="utf-8-sig", errors="replace"))
            except Exception:
                continue
            add_payload(kind, payload)
        return entries

    if p.exists() and p.is_file():
        if p.suffix.lower() == ".zip":
            with zipfile.ZipFile(str(p)) as zf:
                for name in sorted(zf.namelist()):
                    kind = _bh_kind_from_name(name)
                    if not kind:
                        continue
                    payload = parse_json_bytes(zf.read(name))
                    if payload is not None:
                        add_payload(kind, payload)
            return entries
        if p.suffix.lower() == ".json":
            try:
                payload = json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
            except Exception:
                return entries
            add_payload(_bh_kind_from_name(p.name), payload)
            return entries
        # Unknown file: try zip container
        try:
            with zipfile.ZipFile(str(p)) as zf:
                for name in sorted(zf.namelist()):
                    kind = _bh_kind_from_name(name)
                    if not kind:
                        continue
                    payload = parse_json_bytes(zf.read(name))
                    if payload is not None:
                        add_payload(kind, payload)
        except Exception:
            pass
    return entries


def _bh_oid(value: Any) -> str:
    if isinstance(value, dict):
        for key in ("SID", "sid", "Value", "value", "ObjectIdentifier", "objectIdentifier"):
            if value.get(key):
                return str(value[key]).strip()
        return ""
    if value is None:
        return ""
    return str(value).strip()


def _bh_extract_flags(props: Dict[str, Any], name: str, sam: str) -> Tuple[Dict[str, Any], str]:
    flags: Dict[str, Any] = {}
    for k, v in (props or {}).items():
        lk = str(k).lower()
        if lk in _BH_FLAG_KEYS:
            flags[lk] = v
    if "enabled" in props:
        flags["enabled"] = bool(props.get("enabled"))
    elif "enabled" not in flags:
        flags["enabled"] = True
    dontreq = False
    for key in ("dontreqpreauth", "dont_req_preauth", "dontreqpreauth_flag"):
        if key in props:
            dontreq = bool(props.get(key))
            break
    flags["dontreqpreauth"] = dontreq
    admincount = 0
    for key in ("admincount", "admin_count", "isadmincount"):
        if key in props:
            try:
                admincount = int(props.get(key) or 0)
            except Exception:
                admincount = 1 if _truthy(props.get(key)) else 0
            break
    flags["admincount"] = admincount
    flags["is_admin_count"] = bool(admincount > 0)
    admin_markers = ("domain admins", "enterprise admins", "administrators")
    is_da = any(m in (name or "").lower() or m in (sam or "").lower() for m in ("domain admins",))
    flags["is_domain_admin"] = bool(is_da or ("domain admins" in (name or "").lower()) or ("domain admins" in (sam or "").lower()))
    # normalized aliases for delegation checks
    if "unconstraineddelegation" in props:
        flags["unconstraineddelegation"] = bool(props.get("unconstraineddelegation"))
    if "trustedfordelegation" in props or "trusted_for_delegation" in props:
        flags["trusted_for_delegation"] = bool(props.get("trustedfordelegation", props.get("trusted_for_delegation")))
        flags["trustedfordelegation"] = flags["trusted_for_delegation"]
    desc = props.get("description") or ""
    return flags, str(desc)


def import_bloodhound_zip(source: Any, project: str, campaign_id: str = "", db=None) -> Dict[str, int]:
    """Import BloodHound JSON files from a zip, folder, single JSON or bytes."""
    proj = _norm_project(project)
    entries = _extract_bh_entries(source)
    counts = {"users": 0, "groups": 0, "computers": 0, "ous": 0, "gpos": 0, "edges": 0}
    if not entries:
        return counts

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        parsed_entries: List[Dict[str, Any]] = []
        sid_to_name: Dict[str, str] = {}
        alias_to_name: Dict[str, str] = {}
        unique_kinds: Dict[str, set] = {k: set() for k in ("users", "groups", "computers", "ous", "gpos")}
        domain_records: List[Dict[str, Any]] = []

        for kind, payload in entries:
            for item in _bh_items(payload):
                props = item.get("Properties") if isinstance(item.get("Properties"), dict) else {}
                otype = _BH_OBJECT_TYPES.get(kind, "user")
                sid = _bh_oid(
                    item.get("ObjectIdentifier")
                    or item.get("SID")
                    or item.get("ObjectSid")
                    or props.get("objectid")
                    or props.get("sid")
                )
                name_raw = (
                    props.get("name")
                    or props.get("Name")
                    or item.get("Name")
                    or item.get("name")
                    or props.get("displayname")
                    or ""
                )
                sam = (
                    props.get("samaccountname")
                    or props.get("samAccountName")
                    or props.get("sam_account_name")
                    or item.get("SamAccountName")
                    or ""
                )
                name = str(name_raw or sam or sid or "").strip()
                sam_s = str(sam or "").strip()
                if not sam_s and "@" in name:
                    sam_s = name.split("@", 1)[0]
                if not name:
                    name = sam_s or sid
                if not name:
                    continue
                dom = ""
                for dk in ("domain", "domainname", "domain_name"):
                    if props.get(dk):
                        dom = _clean_domain(props.get(dk))
                        break
                if not dom and "@" in name:
                    dom = _clean_domain(name.split("@", 1)[1])
                if not dom and kind == "domains":
                    dom = _clean_domain(name)
                flags, description = _bh_extract_flags(props, name, sam_s)
                flags["bloodhound_type"] = otype
                spn_list = props.get("serviceprincipalnames") or props.get("servicePrincipalNames") or []
                spn = ""
                if isinstance(spn_list, (list, tuple)):
                    spn = ", ".join(str(x) for x in spn_list if x)
                elif spn_list:
                    spn = str(spn_list)
                sid_to_name[sid] = name if sid else ""
                if sid:
                    sid_to_name[str(sid)] = name
                alias_to_name[name.lower()] = name
                if sam_s:
                    alias_to_name[sam_s.lower()] = name
                if sid:
                    alias_to_name[str(sid).lower()] = name
                rec = {
                    "kind": kind,
                    "object_type": otype,
                    "item": item,
                    "props": props,
                    "sid": sid,
                    "name": name,
                    "sam": sam_s,
                    "domain": dom,
                    "flags": flags,
                    "description": description,
                    "spn": spn,
                }
                parsed_entries.append(rec)
                if kind in unique_kinds:
                    unique_kinds[kind].add((sid or name).lower())
                if kind == "domains":
                    domain_records.append(rec)

        rows_by_alias: Dict[str, ADObject] = {}
        for rec in parsed_entries:
            row = _upsert_ad_object_row(
                db,
                proj,
                campaign_id,
                {
                    "domain": rec["domain"] or (rec["name"].split("@", 1)[1].lower() if "@" in rec["name"] else ""),
                    "object_type": rec["object_type"],
                    "name": rec["name"],
                    "samaccountname": rec["sam"],
                    "dn": rec["props"].get("distinguishedname") or rec["props"].get("dn") or "",
                    "sid": rec["sid"],
                    "spn": rec["spn"],
                    "description": rec["description"],
                    "flags": rec["flags"],
                },
            )
            rows_by_alias[rec["name"].lower()] = row
            if rec["sam"]:
                rows_by_alias[rec["sam"].lower()] = row
            if rec["sid"]:
                rows_by_alias[rec["sid"].lower()] = row

        for rec in domain_records:
            props = rec["props"]
            domain_records_pwd = {}
            for key in (
                "minpwdlength", "pwdhistorylength", "pwdproperties", "lockoutthreshold",
                "lockoutduration", "lockoutobservationwindow", "maxpwdage", "minpwdage",
                "passwordcomplexity",
            ):
                if key in props and props.get(key) is not None:
                    domain_records_pwd[key] = props.get(key)
            trusts = rec["item"].get("Trusts") if isinstance(rec["item"], dict) else None
            if trusts is None:
                trusts = props.get("trusts")
            _upsert_domain_info_db(
                db,
                proj,
                campaign_id,
                rec["domain"] or rec["name"],
                functional_level=props.get("functionallevel") or props.get("functional_level"),
                password_policy=domain_records_pwd or None,
                trusts=trusts if trusts is not None else None,
            )

        def resolve_ref(ref: Any = "", name_hint: Any = "") -> str:
            for candidate in (ref, name_hint):
                if candidate is None:
                    continue
                s = _bh_oid(candidate) if isinstance(candidate, dict) else str(candidate).strip()
                if not s:
                    continue
                if s in sid_to_name and sid_to_name[s]:
                    return sid_to_name[s]
                if s.lower() in alias_to_name:
                    return alias_to_name[s.lower()]
            for candidate in (name_hint, ref):
                if candidate is None:
                    continue
                s = _bh_oid(candidate) if isinstance(candidate, dict) else str(candidate).strip()
                if s:
                    return s
            return ""

        edges: List[Tuple[str, str, str, Dict[str, Any]]] = []
        seen_edges: set = set()

        def add_edge(src: str, dst: str, relation: str, md: Optional[Dict[str, Any]] = None) -> None:
            src_s = str(src or "").strip()
            dst_s = str(dst or "").strip()
            rel_s = str(relation or "").strip()
            if not src_s or not dst_s or not rel_s:
                return
            key = (src_s.lower(), dst_s.lower(), rel_s.lower())
            if key in seen_edges:
                return
            seen_edges.add(key)
            edges.append((src_s, dst_s, rel_s, md or {}))

        for rec in parsed_entries:
            item = rec["item"]
            obj_name = rec["name"]
            members = item.get("Members")
            if isinstance(members, list):
                for m in members:
                    if isinstance(m, str):
                        m_sid = m if m.upper().startswith("S-1-") else ""
                        m_name = resolve_ref(m, m)
                        if not m_sid and not m_name:
                            continue
                        add_edge(
                            m_name,
                            obj_name,
                            "MEMBER_OF",
                            {"source": "bloodhound_member", "member_sid": m_sid},
                        )
                    elif isinstance(m, dict):
                        m_sid = _bh_oid(
                            m.get("ObjectIdentifier")
                            or m.get("ObjectId")
                            or m.get("SID")
                            or m.get("sid")
                        )
                        m_name = resolve_ref(m_sid, m.get("Name") or m.get("name") or m.get("ObjectName") or "")
                        add_edge(
                            m_name,
                            obj_name,
                            "MEMBER_OF",
                            {"source": "bloodhound_member", "member_sid": m_sid},
                        )

            aces = item.get("Aces")
            if isinstance(aces, list):
                for ace in aces:
                    if not isinstance(ace, dict):
                        continue
                    right = str(ace.get("RightName") or ace.get("right") or ace.get("Right") or "").strip()
                    if not right:
                        continue
                    p_sid = _bh_oid(ace.get("PrincipalSID") or ace.get("PrincipalId") or ace.get("principal_sid"))
                    p_name = resolve_ref(p_sid, ace.get("PrincipalName") or ace.get("principal_name") or "")
                    t_sid = _bh_oid(ace.get("ObjectSID") or ace.get("ObjectId") or ace.get("object_sid"))
                    t_name = resolve_ref(t_sid, ace.get("ObjectName") or ace.get("object_name") or "")
                    if not p_name or not t_name:
                        continue
                    rel = "MEMBER_OF" if right.lower() in ("memberof", "member_of") else right
                    add_edge(
                        p_name,
                        t_name,
                        rel,
                        {
                            "source": "bloodhound_ace",
                            "principal_sid": p_sid,
                            "object_sid": t_sid,
                            "right": right,
                        },
                    )

        # Group GPO links (when present)
        for rec in parsed_entries:
            item = rec["item"]
            for link_key in ("GPOChanges", "GpLink", "gplink"):
                val = item.get(link_key)
                if isinstance(val, list):
                    for g in val:
                        gname = resolve_ref(g, g if isinstance(g, str) else "")
                        if gname:
                            add_edge(rec["name"], gname, "GPLink", {"source": "bloodhound_gplink"})
                elif isinstance(val, str) and val:
                    for g in re.findall(r"\[LDAP://[^;,\]]+;", val):
                        gname = g.rstrip(";").split(",")[0].replace("LDAP://", "") if "LDAP://" in g else g
                        add_edge(rec["name"], gname, "GPLink", {"source": "bloodhound_gplink"})

        for src, dst, rel, md in edges:
            _upsert_ad_edge_row(db, proj, campaign_id, src, dst, rel, md)

        # Mark principals that are members of Domain Admins.
        da_members: List[str] = []
        for src, dst, rel, _md in edges:
            if rel.upper() == "MEMBER_OF" and "domain admins" in dst.lower():
                da_members.append(src)
        for ref in da_members:
            key = ref.lower()
            row = rows_by_alias.get(key)
            if row is None:
                row = (
                    db.query(ADObject)
                    .filter(
                        ADObject.project == proj,
                        or_(
                            func.lower(ADObject.name) == key,
                            func.lower(ADObject.samaccountname) == key,
                            func.lower(ADObject.sid) == key,
                        ),
                    )
                    .first()
                )
            if row is not None:
                flags = _parse_json(row.flags_json, {})
                if not isinstance(flags, dict):
                    flags = {}
                flags["is_domain_admin"] = True
                row.flags_json = json.dumps(flags, default=str, sort_keys=True)

        counts["users"] = len(unique_kinds["users"])
        counts["groups"] = len(unique_kinds["groups"])
        counts["computers"] = len(unique_kinds["computers"])
        counts["ous"] = len(unique_kinds["ous"])
        counts["gpos"] = len(unique_kinds["gpos"])
        counts["edges"] = len(edges)
        db.commit()
        return counts
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# Certipy importer
# ---------------------------------------------------------------------------
def _certipy_to_str_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v is not None]
    if isinstance(value, dict):
        out = []
        for k, v in value.items():
            if isinstance(v, (dict, list)):
                out.append(str(k))
            else:
                out.append(str(k))
        return out
    if isinstance(value, str):
        return [value] if value.strip() else []
    return [str(value)]


def _extract_esc_flags(entry: Dict[str, Any]) -> List[str]:
    flags: set = set()

    def add_from(val: Any) -> None:
        if isinstance(val, dict):
            for k, v in val.items():
                ks = str(k).strip()
                if re.fullmatch(r"ESC\d+", ks, re.I):
                    if _truthy(v):
                        flags.add(ks.upper())
                else:
                    add_from(v)
        elif isinstance(val, list):
            for item in val:
                add_from(item)
        elif isinstance(val, str):
            for m in re.findall(r"\b(ESC(?:1[0-6]|[1-9]))\b", val, re.I):
                flags.add(m.upper())

    for key in ("[!] Vulnerabilities", "Vulnerabilities", "vulnerabilities", "ESC", "esc"):
        if key in entry and entry.get(key) is not None:
            add_from(entry.get(key))
    for k, v in entry.items():
        if re.fullmatch(r"ESC\d+", str(k).strip(), re.I) and _truthy(v):
            flags.add(str(k).strip().upper())
        if not flags:
            try:
                add_from(entry)
            except Exception:
                pass
    return sorted(flags, key=lambda x: int(re.sub(r"\D", "", x) or 0))


def _iter_certipy_templates(payload: Any) -> List[Tuple[str, Dict[str, Any]]]:
    out: List[Tuple[str, Dict[str, Any]]] = []
    if not isinstance(payload, dict):
        if isinstance(payload, list):
            for idx, entry in enumerate(payload):
                if isinstance(entry, dict):
                    name = entry.get("Template Name") or entry.get("template") or entry.get("name") or f"template_{idx}"
                    out.append((str(name), entry))
        return out
    section = None
    for key in ("Certificate Templates", "certificate_templates", "certificateTemplates", "Templates", "templates"):
        if isinstance(payload.get(key), (dict, list)):
            section = payload[key]
            break
    if section is None:
        if any(k in payload for k in ("Template Name", "Enrollment Rights", "[!] Vulnerabilities", "Enabled", "Client Authentication")):
            name = payload.get("Template Name") or payload.get("template") or payload.get("name") or "unknown"
            return [(str(name), payload)]
        section = payload
    if isinstance(section, list):
        for idx, entry in enumerate(section):
            if isinstance(entry, dict):
                name = entry.get("Template Name") or entry.get("template") or entry.get("name") or f"template_{idx}"
                out.append((str(name), entry))
    elif isinstance(section, dict):
        for key, entry in section.items():
            if not isinstance(entry, dict):
                continue
            name = entry.get("Template Name") or entry.get("template") or entry.get("name") or key
            out.append((str(name), entry))
    return out


def import_certipy_json(payload: Any, project: str, campaign_id: str = "", db=None) -> Dict[str, int]:
    """Import ``certipy find -json`` output into ADCertificateTemplate rows."""
    proj = _norm_project(project)
    data = _load_json_any(payload)
    if data is None:
        return {"templates": 0, "esc": 0}
    templates = _iter_certipy_templates(data)
    if not templates:
        return {"templates": 0, "esc": 0}

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        seen: Dict[str, Dict[str, Any]] = {}
        for name, entry in templates:
            key = name.strip().lower()
            esc = _extract_esc_flags(entry)
            rights_raw = (
                entry.get("Enrollment Rights")
                if "Enrollment Rights" in entry
                else entry.get("enrollment_rights")
                if "enrollment_rights" in entry
                else entry.get("EnrollmentRights")
                if "EnrollmentRights" in entry
                else (
                    (entry.get("Permissions") or {}).get("Enrollment Rights")
                    if isinstance(entry.get("Permissions"), dict)
                    else None
                )
            )
            rights = _certipy_to_str_list(rights_raw)
            if key in seen:
                # Merge duplicate template references
                old = seen[key]
                old["esc"] = sorted(set(old["esc"]) | set(esc), key=lambda x: int(re.sub(r"\D", "", x) or 0))
                old["rights"] = sorted(set(old["rights"]) | set(rights))
                continue
            seen[key] = {"name": name, "esc": esc, "rights": rights, "entry": entry}

        esc_count = 0
        for key, rec in seen.items():
            row = (
                db.query(ADCertificateTemplate)
                .filter(
                    ADCertificateTemplate.project == proj,
                    func.lower(ADCertificateTemplate.name) == rec["name"].lower(),
                )
                .first()
            )
            if row is None:
                row = ADCertificateTemplate(project=proj, campaign_id=campaign_id or "", name=rec["name"])
                db.add(row)
            if campaign_id:
                row.campaign_id = campaign_id
            row.name = rec["name"]
            row.esc_flags = json.dumps(rec["esc"])
            row.enrollment_rights = json.dumps(rec["rights"])
            row.raw_json = json.dumps(rec["entry"], default=str)
            if rec["esc"]:
                esc_count += 1
        db.commit()
        return {"templates": len(seen), "esc": esc_count}
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# NetExec JSON importer
# ---------------------------------------------------------------------------
def import_nxc_json(payload: Any, project: str, campaign_id: str = "", db=None) -> Dict[str, int]:
    """Import NetExec JSON (host/users/groups) into ADObject/ADEdge rows."""
    proj = _norm_project(project)
    data = _load_json_any(payload)
    if data is None:
        return {"users": 0, "groups": 0, "computers": 0, "edges": 0}

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        users_seen: set = set()
        groups_seen: set = set()
        computers_seen: set = set()
        edges_seen: set = set()

        def upsert_obj(fields: Dict[str, Any]) -> None:
            _upsert_ad_object_row(db, proj, campaign_id, fields)

        def process_user(u: Any, domain: str = "", parent_flags: Optional[Dict[str, Any]] = None) -> None:
            if isinstance(u, str):
                uname = u.strip()
                if not uname:
                    return
                info: Dict[str, Any] = {"username": uname}
            elif isinstance(u, dict):
                info = u
                uname = str(
                    info.get("username") or info.get("user") or info.get("samaccountname")
                    or info.get("name") or info.get("account") or ""
                ).strip()
                if not uname:
                    return
            else:
                return
            dom = _clean_domain(info.get("domain") or domain)
            sam = str(info.get("samaccountname") or uname.split("@", 1)[0]).strip()
            flags: Dict[str, Any] = {}
            for k in ("admin", "is_admin", "pwned", "enabled", "sid", "rid", "description"):
                if k in info:
                    flags[k] = info[k]
            for k in ("password", "hash", "ntlm"):
                if k in info:
                    flags["credential_captured"] = True
            if parent_flags:
                flags.update(parent_flags)
            upsert_obj({
                "domain": dom,
                "object_type": "user",
                "name": uname,
                "samaccountname": sam,
                "sid": info.get("sid") or "",
                "description": info.get("description") or "",
                "flags": flags,
            })
            users_seen.add(uname.lower())

        def process_group(g: Any, domain: str = "", parent_flags: Optional[Dict[str, Any]] = None) -> None:
            if isinstance(g, str):
                gname = g.strip()
                info: Dict[str, Any] = {"name": gname}
                if not gname:
                    return
            elif isinstance(g, dict):
                info = g
                gname = str(
                    info.get("name") or info.get("group") or info.get("groupname")
                    or info.get("samaccountname") or ""
                ).strip()
                if not gname:
                    return
            else:
                return
            dom = _clean_domain(info.get("domain") or domain)
            flags: Dict[str, Any] = {}
            for k in ("sid", "rid", "description", "member_count"):
                if k in info:
                    flags[k] = info[k]
            if parent_flags:
                flags.update(parent_flags)
            upsert_obj({
                "domain": dom,
                "object_type": "group",
                "name": gname,
                "samaccountname": info.get("samaccountname") or gname.split("@", 1)[0],
                "sid": info.get("sid") or "",
                "description": info.get("description") or "",
                "flags": flags,
            })
            groups_seen.add(gname.lower())
            members = info.get("members") or info.get("Members") or []
            if isinstance(members, str):
                members = [m.strip() for m in members.split(",") if m.strip()]
            if isinstance(members, list):
                for m in members:
                    mname = m.get("username") or m.get("name") if isinstance(m, dict) else str(m)
                    mname = str(mname or "").strip()
                    if not mname:
                        continue
                    key = (mname.lower(), gname.lower(), "member_of")
                    if key not in edges_seen:
                        edges_seen.add(key)
                        _upsert_ad_edge_row(db, proj, campaign_id, mname, gname, "MEMBER_OF", {"source": "nxc"})

        def process_host(entry: Dict[str, Any]) -> None:
            domain = _clean_domain(entry.get("domain") or entry.get("domain_name") or entry.get("domainname") or "")
            host = str(entry.get("host") or entry.get("hostname") or entry.get("ip") or "").strip()
            if host:
                flags = {}
                for k in ("os", "hostname", "ip", "signing", "smb_signing", "smbv1", "null_session", "admin"):
                    if k in entry:
                        flags[k] = entry[k]
                upsert_obj({
                    "domain": domain,
                    "object_type": "computer",
                    "name": host,
                    "samaccountname": entry.get("hostname") or host,
                    "description": entry.get("os") or "",
                    "flags": flags,
                })
                computers_seen.add(host.lower())
            for key in ("users", "Users"):
                val = entry.get(key)
                if isinstance(val, list):
                    for u in val:
                        process_user(u, domain)
                elif isinstance(val, dict):
                    for k, v in val.items():
                        if isinstance(v, dict):
                            d = dict(v)
                            d.setdefault("username", k)
                            process_user(d, domain)
                        else:
                            process_user({"username": k, "info": v}, domain)
            for key in ("groups", "Groups"):
                val = entry.get(key)
                if isinstance(val, list):
                    for g in val:
                        process_group(g, domain)
                elif isinstance(val, dict):
                    for k, v in val.items():
                        if isinstance(v, dict):
                            d = dict(v)
                            d.setdefault("name", k)
                            process_group(d, domain)
                        else:
                            process_group({"name": k, "members": v if isinstance(v, list) else []}, domain)
            if not any(k in entry for k in ("users", "Users", "groups", "Groups", "hosts", "data", "results")):
                if any(k in entry for k in ("username", "user", "samaccountname")):
                    process_user(entry, domain)
                elif any(k in entry for k in ("group", "groupname")) or ("name" in entry and "members" in entry):
                    process_group(entry, domain)

        def walk(obj: Any) -> None:
            if isinstance(obj, dict):
                for key in ("hosts", "data", "results", "items"):
                    if isinstance(obj.get(key), list):
                        for e in obj[key]:
                            if isinstance(e, dict):
                                process_host(e)
                        return
                process_host(obj)
            elif isinstance(obj, list):
                for entry in obj:
                    if isinstance(entry, dict):
                        walk(entry)
                    elif isinstance(entry, str):
                        process_user(entry)

        walk(data)
        db.commit()
        return {
            "users": len(users_seen),
            "groups": len(groups_seen),
            "computers": len(computers_seen),
            "edges": len(edges_seen),
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# ASREP / Kerberoast output parsers
# ---------------------------------------------------------------------------
_ASREP_TOKEN_RE = re.compile(r"\$krb5asrep\$\d*\$\*?([^:@\s$]+)(?:@([^:\s,]+))?", re.I)
_KRB5TGS_RE = re.compile(
    r"\$krb5tgs\$\d+\$\*?([^$*\s]+)\$([^$*\s]+)\$([^$*]*)\*?\$([^\s]+)?",
    re.I,
)
_KRB5TGS_FALLBACK_RE = re.compile(r"\$krb5tgs\$\d*\$\*?([^@$:\s]+)[@$:]([^:$*\s]+)", re.I)


def parse_asrep_output(text: str) -> List[Dict[str, str]]:
    """Extract ``$krb5asrep$`` roastable principals from impacket GetNPUsers output."""
    raw = _as_text(text)
    if not raw or "$krb5asrep$" not in raw.lower():
        return []
    out: List[Dict[str, str]] = []
    seen: set = set()
    for line in raw.splitlines():
        if "$krb5asrep$" not in line.lower():
            continue
        token = line.strip()
        m = _ASREP_TOKEN_RE.search(token)
        user = ""
        domain = ""
        if m:
            user = m.group(1) or ""
            domain = m.group(2) or ""
        if (not user or not domain):
            um = re.search(r"([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+)", token)
            if um:
                user = user or um.group(1)
                domain = domain or um.group(2)
        if not user:
            continue
        user = user.strip()
        domain = domain.strip().strip(",")
        key = (user.lower(), domain.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "samaccountname": user,
            "domain": domain,
            "hash": token,
            "line": token,
        })
    return out


def parse_kerberoast_output(text: str) -> List[Dict[str, str]]:
    """Extract ``$krb5tgs$`` Kerberoastable principals from impacket output."""
    raw = _as_text(text)
    if not raw or "$krb5tgs$" not in raw.lower():
        return []
    out: List[Dict[str, str]] = []
    seen: set = set()
    for line in raw.splitlines():
        if "$krb5tgs$" not in line.lower():
            continue
        token = line.strip()
        user = ""
        domain = ""
        spn = ""
        m = _KRB5TGS_RE.search(token)
        if m:
            user = m.group(1) or ""
            domain = m.group(2) or ""
            spn = (m.group(3) or "").strip("*")
        if not user or not domain:
            fm = _KRB5TGS_FALLBACK_RE.search(token)
            if fm:
                user = user or fm.group(1)
                domain = domain or fm.group(2)
        if not user:
            continue
        key = (user.lower(), domain.lower(), spn.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "samaccountname": user,
            "domain": domain,
            "spn": spn,
            "hash": token,
            "line": token,
        })
    return out


# ---------------------------------------------------------------------------
# Safe offline/live-guarded discovery helpers
# ---------------------------------------------------------------------------
def dns_srv_lookup(domain: str, service: str = "_ldap._tcp.dc._msdcs", timeout: float = 2.0) -> Dict[str, Any]:
    """Resolve SRV records via dnspython or dig with short timeouts. Never hangs."""
    dom = _clean_domain(domain)
    if not dom:
        return {"ok": False, "srv": [], "reason": "EMPTY_DOMAIN"}
    service_s = str(service or "_ldap._tcp.dc._msdcs").strip().strip(".")
    if service_s.lower().endswith("." + dom):
        qname = service_s
    else:
        qname = f"{service_s}.{dom}"
    try:
        import dns.resolver  # type: ignore

        resolver = dns.resolver.Resolver()
        resolver.timeout = max(0.2, float(timeout))
        resolver.lifetime = max(0.5, float(timeout) * 1.5)
        answers = resolver.resolve(qname, "SRV")
        srv = []
        for r in answers:
            srv.append({
                "priority": int(getattr(r, "priority", 0) or 0),
                "weight": int(getattr(r, "weight", 0) or 0),
                "port": int(getattr(r, "port", 0) or 0),
                "target": str(getattr(r, "target", r)).rstrip("."),
            })
        return {"ok": bool(srv), "srv": srv, "query": qname, "source": "dnspython"}
    except Exception:
        pass
    dig = shutil.which("dig")
    if dig:
        try:
            res = subprocess.run(
                [dig, "+short", "SRV", qname],
                capture_output=True, text=True, timeout=max(1.0, float(timeout) + 1.0),
            )
            if res.returncode == 0 and (res.stdout or "").strip():
                srv = []
                for line in res.stdout.strip().splitlines():
                    parts = line.split()
                    if len(parts) >= 4:
                        try:
                            srv.append({
                                "priority": int(parts[0]),
                                "weight": int(parts[1]),
                                "port": int(parts[2]),
                                "target": parts[3].rstrip("."),
                            })
                        except Exception:
                            continue
                if srv:
                    return {"ok": True, "srv": srv, "query": qname, "source": "dig"}
        except Exception:
            pass
    return {"ok": False, "srv": [], "query": qname, "reason": "NO_DNS_RESULT"}


def ldap_rootdse_fallback(host: str, port: int = 389, base_dn: str = "") -> Dict[str, Any]:
    """Minimal rootDSE read using ldapsearch when available; safe timeout, no hang."""
    host_s = _clean_domain(host) or str(host or "").strip()
    if not host_s:
        return {"ok": False, "entries": [], "reason": "EMPTY_HOST"}
    ldapsearch = shutil.which("ldapsearch")
    if not ldapsearch:
        return {"ok": False, "entries": [], "reason": "NO_LDAPSEARCH"}
    try:
        uri = f"ldap://{host_s}:{int(port or 389)}"
        cmd = [ldapsearch, "-x", "-H", uri, "-s", "base", "-b", base_dn or "", "-LLL"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
        if res.returncode != 0:
            return {"ok": False, "entries": [], "reason": f"LDAPSEARCH_RC_{res.returncode}"}
        entries: List[Dict[str, Any]] = []
        current: Dict[str, Any] = {}
        for line in (res.stdout or "").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                if current:
                    entries.append(current)
                    current = {}
                continue
            if ":" in line:
                k, v = line.split(":", 1)
                v = v.strip()
                if k.lower() in current:
                    old = current[k.lower()]
                    if isinstance(old, list):
                        old.append(v)
                    else:
                        current[k.lower()] = [old, v]
                else:
                    current[k.lower()] = v
        if current:
            entries.append(current)
        return {"ok": bool(entries), "entries": entries, "reason": "OK" if entries else "EMPTY_RESULT"}
    except Exception as ex:
        return {"ok": False, "entries": [], "reason": f"LDAPSEARCH_ERROR: {ex}"}


# ---------------------------------------------------------------------------
# Graph queries
# ---------------------------------------------------------------------------
def _ad_objects(db, proj: str) -> List[ADObject]:
    return db.query(ADObject).filter(ADObject.project == proj).order_by(ADObject.id.asc()).all()


def _ad_edges(db, proj: str) -> List[ADEdge]:
    return db.query(ADEdge).filter(ADEdge.project == proj).order_by(ADEdge.id.asc()).all()


def _build_alias_maps(objects: List[ADObject]):
    alias: Dict[str, ADObject] = {}
    for obj in objects:
        for key in (obj.sid, obj.name, obj.samaccountname):
            if key:
                alias.setdefault(str(key).lower(), obj)
    return alias


def _node_label(label: Any, alias: Dict[str, ADObject]) -> str:
    s = str(label or "").strip()
    obj = alias.get(s.lower()) if s else None
    if obj is not None:
        return obj.name or obj.samaccountname or obj.sid or s
    return s


def _node_is_admin_target(label: str, alias: Dict[str, ADObject], strong: bool = True) -> bool:
    low = (label or "").lower()
    obj = alias.get(low)
    if obj is not None:
        nm = (obj.name or "").lower()
        sam = (obj.samaccountname or "").lower()
        if "domain admins" in nm or "domain admins" in sam:
            return True
        if obj.object_type == "domain":
            return True
        if obj.object_type == "group" and "admin" in nm or (obj.object_type == "group" and "admin" in sam):
            return True
        flags = _parse_json(obj.flags_json, {})
        if isinstance(flags, dict) and flags.get("is_domain_admin"):
            if strong:
                return obj.object_type == "domain" or (obj.object_type == "group" and "admin" in (nm + " " + sam))
            return True
        if not strong:
            if "admin" in nm and obj.object_type in ("group", "domain"):
                return True
        return False
    if "domain admins" in low or "enterprise admins" in low:
        return True
    if not strong and "admin" in low:
        return True
    return False


def _bfs_find_path(
    start_label: str,
    edges: List[ADEdge],
    alias: Dict[str, ADObject],
    strong: bool,
) -> Optional[Dict[str, Any]]:
    display: Dict[str, str] = {}
    adjacency: Dict[str, List[Tuple[str, ADEdge]]] = {}
    for e in edges:
        s = _node_label(e.src, alias)
        d = _node_label(e.dst, alias)
        sk = s.strip().lower()
        dk = d.strip().lower()
        if not sk or not dk:
            continue
        display.setdefault(sk, s)
        display.setdefault(dk, d)
        adjacency.setdefault(sk, []).append((dk, e))
    start_raw = str(start_label or "").strip()
    start_obj = alias.get(start_raw.lower()) if start_raw else None
    if start_obj is not None:
        start_disp = start_obj.name or start_obj.samaccountname or start_obj.sid or start_raw
    else:
        start_disp = display.get(start_raw.lower(), start_raw)
    start_key = start_disp.strip().lower()
    if not start_key:
        return None
    display.setdefault(start_key, start_disp)
    if _node_is_admin_target(start_disp, alias, strong=strong):
        return {"path": [start_disp], "edges": [], "hops": 0, "found": True}

    from collections import deque

    q = deque([start_key])
    visited = {start_key}
    parent: Dict[str, Tuple[str, ADEdge]] = {}
    target_key = None
    while q:
        cur = q.popleft()
        for nxt, edge in adjacency.get(cur, []):
            if nxt in visited:
                continue
            visited.add(nxt)
            parent[nxt] = (cur, edge)
            nxt_label = display.get(nxt, nxt)
            if _node_is_admin_target(nxt_label, alias, strong=strong):
                target_key = nxt
                q.clear()
                break
            q.append(nxt)
    if target_key is None:
        return None
    node_chain = [target_key]
    edge_chain: List[ADEdge] = []
    while node_chain[-1] != start_key:
        prev, edge = parent[node_chain[-1]]
        edge_chain.append(edge)
        node_chain.append(prev)
    node_chain.reverse()
    edge_chain.reverse()
    path_labels = [display.get(k, k) for k in node_chain]
    edge_out = []
    for idx, edge in enumerate(edge_chain):
        edge_out.append({
            "id": edge.id,
            "src": path_labels[idx] if idx < len(path_labels) else _node_label(edge.src, alias),
            "dst": path_labels[idx + 1] if idx + 1 < len(path_labels) else _node_label(edge.dst, alias),
            "relation": edge.relation,
            "metadata": _parse_json(edge.metadata_json, {}),
        })
    return {"path": path_labels, "edges": edge_out, "hops": len(edge_out), "found": True}


def shortest_path_to_da(project: str, start: Optional[str] = None, db=None) -> Dict[str, Any]:
    """BFS over all ADEdge rows to Domain Admins / admin targets."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        objects = _ad_objects(db, proj)
        alias = _build_alias_maps(objects)
        edges = _ad_edges(db, proj)
        if not edges:
            return {"path": [], "edges": [], "hops": 0, "found": False}

        start_label = start
        if start_label is None:
            out_srcs = {str(e.src).strip().lower() for e in edges if str(e.src or "").strip()}
            candidates = [o for o in objects if (o.object_type or "").lower() == "user"]
            chosen = None
            for o in candidates:
                labels = {str(o.name or "").lower(), str(o.samaccountname or "").lower(), str(o.sid or "").lower()}
                if labels & out_srcs:
                    chosen = o.name or o.samaccountname or o.sid
                    break
            if chosen is None:
                # pick a source node that isn't the admin target itself if possible
                for e in edges:
                    src_label = _node_label(e.src, alias)
                    if src_label:
                        chosen = src_label
                        break
            if chosen is None:
                return {"path": [], "edges": [], "hops": 0, "found": False}
            start_label = chosen

        # First prefer explicit Domain Admins/admin named targets, then admin flags.
        res = _bfs_find_path(str(start_label), edges, alias, strong=True)
        if res is None:
            res = _bfs_find_path(str(start_label), edges, alias, strong=False)
        if res is None:
            return {"path": [], "edges": [], "hops": 0, "found": False}
        return res
    finally:
        if close_db:
            db.close()


def acl_abuse_paths(project: str, db=None) -> List[Dict[str, Any]]:
    """Return mutual abuse ACL edges with admin-reachability metadata."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        objects = _ad_objects(db, proj)
        alias = _build_alias_maps(objects)
        edges = _ad_edges(db, proj)
        out: List[Dict[str, Any]] = []
        for e in edges:
            rel = str(e.relation or "").strip()
            if rel.lower() not in ABUSE_RELATIONS:
                continue
            src_disp = _node_label(e.src, alias)
            dst_disp = _node_label(e.dst, alias)
            reaches = False
            admin_path = []
            sp = shortest_path_to_da(proj, start=dst_disp, db=db)
            if sp.get("found"):
                reaches = True
                admin_path = sp.get("path") or []
            out.append({
                "id": e.id,
                "src": src_disp or str(e.src),
                "dst": dst_disp or str(e.dst),
                "relation": rel,
                "reaches_admin": reaches,
                "path_to_admin": admin_path,
                "metadata": _parse_json(e.metadata_json, {}),
            })
        return out
    finally:
        if close_db:
            db.close()


def dcsync_principals(project: str, db=None) -> List[Dict[str, Any]]:
    """Return principals holding DCSync / replication rights."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        objects = _ad_objects(db, proj)
        alias = _build_alias_maps(objects)
        edges = _ad_edges(db, proj)
        found: Dict[str, Dict[str, Any]] = {}
        for e in edges:
            rel_l = str(e.relation or "").lower()
            if rel_l in DCSYNC_RELATIONS:
                principal = _node_label(e.src, alias) or str(e.src)
                entry = found.setdefault(principal.lower(), {
                    "principal": principal,
                    "reasons": [],
                    "relations": [],
                })
                if e.relation not in entry["relations"]:
                    entry["relations"].append(e.relation)
                entry["reasons"].append(f"edge:{e.relation}->{_node_label(e.dst, alias)}")
        for obj in objects:
            flags = _parse_json(obj.flags_json, {})
            if not isinstance(flags, dict):
                continue
            reasons = []
            for k in ("dcsync", "getchanges", "getchangesall", "ds-replication-get-changes", "ds-replication-get-changes-all"):
                present, val = _flag_lookup(flags, k)
                if present and _truthy(val):
                    reasons.append(f"flag:{k}")
            for list_key in ("rights", "extendedrights", "extended_rights"):
                present, val = _flag_lookup(flags, list_key)
                if not present or not val:
                    continue
                vals = val if isinstance(val, (list, tuple, set)) else [val]
                for v in vals:
                    vs = str(v).lower()
                    if any(r in vs for r in ("dcsync", "getchanges", "getchangesall", "replication-get-changes")):
                        reasons.append(f"flag:{list_key}={v}")
            if reasons:
                name = obj.name or obj.samaccountname or obj.sid
                entry = found.setdefault(name.lower(), {
                    "principal": name,
                    "reasons": [],
                    "relations": [],
                })
                entry["sid"] = obj.sid or entry.get("sid", "")
                entry["samaccountname"] = obj.samaccountname or entry.get("samaccountname", "")
                entry["object_type"] = obj.object_type or ""
                for r in reasons:
                    if r not in entry["reasons"]:
                        entry["reasons"].append(r)
        return list(found.values())
    finally:
        if close_db:
            db.close()


def _delegation_items_for_object(obj: ADObject) -> List[Dict[str, Any]]:
    flags = _parse_json(obj.flags_json, {})
    if not isinstance(flags, dict):
        return []
    out: List[Dict[str, Any]] = []
    base = {
        "principal": obj.name or obj.samaccountname or obj.sid,
        "samaccountname": obj.samaccountname or "",
        "sid": obj.sid or "",
        "object_type": obj.object_type or "",
        "source": "flags",
    }
    # Unconstrained
    unconstrained = False
    present, val = _flag_lookup(flags, "trusted_for_delegation", "trustedfordelegation", "unconstraineddelegation", "unconstrained_delegation")
    if present and _truthy(val):
        unconstrained = True
    present, uac_raw = _flag_lookup(flags, "useraccountcontrol", "user_account_control")
    if present:
        try:
            uac = int(uac_raw)
            if uac & 0x80000:  # UF_TRUSTED_FOR_DELEGATION = 524288
                unconstrained = True
        except Exception:
            pass
    if unconstrained:
        out.append({
            **base,
            "type": "unconstrained",
            "kind": "unconstrained",
            "targets": [],
            "detail": "trusted_for_delegation",
        })
    # Constrained
    present, cval = _flag_lookup(
        flags,
        "msds-allowedtodelegateto",
        "msds-allowedtodelegate",
        "msds_allowed_to_delegate_to",
        "allowedtodelegate",
        "allowed_to_delegate_to",
        "allowedtodelegateto",
    )
    if present and _truthy(cval):
        targets = cval if isinstance(cval, list) else [str(cval)]
        out.append({
            **base,
            "type": "constrained",
            "kind": "constrained",
            "targets": [str(t) for t in targets if str(t).strip()],
            "detail": "msDS-AllowedToDelegateTo",
        })
    # RBCD
    present, rval = _flag_lookup(
        flags,
        "allowedtoact",
        "allowed_to_act",
        "allowedtoactonbehalfofotheridentity",
        "msds-allowedtoactonbehalfofotheridentity",
        "msds_allowed_to_act_on_behalf_of_other_identity",
    )
    if present and _truthy(rval):
        targets = rval if isinstance(rval, list) else [str(rval)]
        out.append({
            **base,
            "type": "rbcd",
            "kind": "rbcd",
            "targets": [str(t) for t in targets if str(t).strip()],
            "detail": "AllowedToAct",
        })
    return out


def delegation_findings(project: str, db=None) -> List[Dict[str, Any]]:
    """Return unconstrained/constrained/RBCD delegation exposure items."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        objects = _ad_objects(db, proj)
        alias = _build_alias_maps(objects)
        out: List[Dict[str, Any]] = []
        seen: set = set()
        for obj in objects:
            for item in _delegation_items_for_object(obj):
                key = (item["type"], item["principal"].lower(), tuple(item.get("targets") or []))
                if key in seen:
                    continue
                seen.add(key)
                out.append(item)
        for e in _ad_edges(db, proj):
            rel = str(e.relation or "").strip().lower()
            typ = None
            if rel in ("allowedtodelegate", "allowed_to_delegate", "constraineddelegation"):
                typ = "constrained"
            elif rel in ("allowedtoact", "allowed_to_act", "rbcd", "allowedtoactonbehalfofotheridentity"):
                typ = "rbcd"
            elif rel in ("trustedfordelegation", "unconstraineddelegation"):
                typ = "unconstrained"
            if not typ:
                continue
            principal = _node_label(e.src, alias) or str(e.src)
            target = _node_label(e.dst, alias) or str(e.dst)
            targets = [] if typ == "unconstrained" else [target]
            key = (typ, principal.lower(), tuple(targets))
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "principal": principal,
                "samaccountname": "",
                "sid": "",
                "object_type": "",
                "source": "edge",
                "type": typ,
                "kind": typ,
                "targets": targets,
                "detail": e.relation,
            })
        return out
    finally:
        if close_db:
            db.close()


def adcs_findings(project: str, db=None) -> List[Dict[str, Any]]:
    """Return certificate templates with non-empty ESC flags."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        rows = (
            db.query(ADCertificateTemplate)
            .filter(ADCertificateTemplate.project == proj)
            .order_by(ADCertificateTemplate.id.asc())
            .all()
        )
        out = []
        for row in rows:
            flags = _parse_json(row.esc_flags, [])
            if not isinstance(flags, list):
                flags = [str(flags)] if flags else []
            if not flags:
                continue
            rights = _parse_json(row.enrollment_rights, [])
            if not isinstance(rights, list):
                rights = [str(rights)] if rights else []
            out.append({
                "id": row.id,
                "template": row.name or "",
                "esc_flags": flags,
                "enrollment_rights": rights,
            })
        return out
    finally:
        if close_db:
            db.close()


def trust_findings(project: str, db=None) -> List[Dict[str, Any]]:
    """Flatten ADDomainInfo trust entries."""
    proj = _norm_project(project)
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        rows = (
            db.query(ADDomainInfo)
            .filter(ADDomainInfo.project == proj)
            .order_by(ADDomainInfo.id.asc())
            .all()
        )
        out: List[Dict[str, Any]] = []
        for row in rows:
            trusts = _parse_json(row.trusts_json, [])
            if isinstance(trusts, dict):
                trusts = [trusts]
            if not isinstance(trusts, list):
                trusts = [trusts] if trusts else []
            for t in trusts:
                if isinstance(t, dict):
                    item = dict(t)
                    item.setdefault("source_domain", row.domain)
                    item.setdefault("domain", row.domain)
                    item.setdefault("trust", t)
                    out.append(item)
                elif t not in (None, ""):
                    out.append({
                        "source_domain": row.domain,
                        "domain": row.domain,
                        "trust": t,
                        "target_domain": str(t),
                        "name": str(t),
                    })
        return out
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# Audit / role execution
# ---------------------------------------------------------------------------
def _coerce_fixture(fixture: Any) -> Dict[str, Any]:
    if fixture is None:
        return {}
    if isinstance(fixture, dict):
        fx = dict(fixture)
        nested = fx.get("fixture")
        if isinstance(nested, dict):
            merged = dict(nested)
            merged.update({k: v for k, v in fx.items() if k != "fixture"})
            fx = merged
        return fx
    if isinstance(fixture, str):
        s = fixture.strip()
        if s and os.path.isfile(s):
            try:
                with open(s, "r", encoding="utf-8-sig", errors="replace") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    return data
            except Exception:
                return {}
        try:
            data = json.loads(s)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _pick(fx: Dict[str, Any], *keys: str) -> Tuple[Any, bool]:
    for k in keys:
        if k in fx and fx[k] is not None:
            return fx[k], True
    return None, False


def _ensure_oracles() -> None:
    try:
        import backend.oracles  # noqa: F401
    except Exception:
        try:
            import backend.oracles.ad_oracle  # noqa: F401
        except Exception:
            pass


def _record_and_verify(
    db,
    proj: str,
    *,
    title: str,
    severity: str,
    category: str,
    evidence_id: str,
    evidence_text: str = "",
    description: str = "",
    remediation: str = "",
) -> Optional[Dict[str, Any]]:
    from backend.finding_store import record_finding
    from backend.oracles.registry import verify_finding

    control = std_control("AD", category)
    rec = record_finding(
        proj,
        title=title,
        severity=severity,
        category=category,
        platform="AD",
        evidence_id=evidence_id,
        evidence_text=evidence_text,
        description=description,
        remediation=remediation,
        control_ref=control,
        mitre_attack_id=control,
        db=db,
    )
    if rec.get("status") != "created":
        return None
    f = rec["finding"]
    try:
        res = verify_finding(finding_id=f["id"], project=proj, db=db)
    except Exception as ex:
        res = {"verdict": "INCONCLUSIVE", "oracle_name": "AD_ORACLE_ERROR", "meta": {"error": str(ex)}}
    verdict = str(res.get("verdict") or "INCONCLUSIVE").upper()
    out = dict(f)
    out["evidence_id"] = evidence_id
    out["oracle_verdict"] = verdict
    out["oracle_name"] = res.get("oracle_name") or ""
    out["oracle_meta"] = res.get("meta")
    if verdict in ("VERIFIED", "VERIFIED_BY_ORACLE", "TRUE_POSITIVE", "CONFIRMED"):
        out["verification_status"] = "VERIFIED_BY_ORACLE"
    elif verdict in ("REFUTED", "FALSE_POSITIVE"):
        out["verification_status"] = "FALSE_POSITIVE"
    else:
        out["verification_status"] = "MANUAL_REVIEW_REQUIRED"
    return out


def _store_json_evidence(
    db,
    proj: str,
    campaign_id: str,
    domain: str,
    payload: Dict[str, Any],
    filename: str,
    tool: str,
    summary: Dict[str, Any],
) -> Tuple[str, str]:
    from backend.evidence_store import store_blob

    raw = json.dumps(payload, default=str, sort_keys=True)
    ev = store_blob(
        proj,
        "TOOL_OUTPUT",
        raw,
        filename=filename,
        campaign_id=campaign_id,
        platform="AD",
        target_ref=domain,
        summary=summary,
        raw_excerpt=raw,
        tool=tool,
        tool_version="proxsynth-ad",
        created_by="ad_graph",
        mime="application/json",
        db=db,
    )
    return ev.get("evidence_id", ""), raw


def _signing_weak(value: Any) -> bool:
    if value is None:
        return False
    if value is False:
        return True
    s = str(value).strip().lower()
    return s in ("false", "0", "no", "off", "disabled", "not_required", "notrequired", "none", "optional")


def _apply_fixture_delegation(db, proj: str, campaign_id: str, domain: str, raw: Any) -> None:
    data = _load_json_any(raw) if isinstance(raw, str) and raw.strip() and (os.path.isfile(raw.strip()) or raw.strip().startswith(("[", "{"))) else raw
    if data is None:
        return
    items = data if isinstance(data, list) else [data]
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(
            item.get("principal") or item.get("name") or item.get("samaccountname")
            or item.get("user") or item.get("account") or ""
        ).strip()
        if not name:
            continue
        typ = str(item.get("type") or item.get("kind") or item.get("delegation_type") or "").strip().lower()
        targets = item.get("targets")
        if targets is None:
            targets = item.get("target")
        if targets is None:
            targets = item.get("allowed_to_delegate_to") or item.get("allowedtodelegate")
        if isinstance(targets, str):
            targets = [targets] if targets.strip() else []
        flags: Dict[str, Any] = {}
        if typ:
            if "unconstrained" in typ or "trusted" in typ:
                flags["trusted_for_delegation"] = True
                flags["unconstraineddelegation"] = True
            elif "rbcd" in typ or "resource" in typ or "allowedtoact" in typ:
                flags["allowedtoact"] = targets if targets else True
            elif "constrained" in typ:
                flags["msds-allowedtodelegate"] = targets if targets else True
        else:
            if _truthy(item.get("trusted_for_delegation") or item.get("unconstraineddelegation")):
                flags["trusted_for_delegation"] = True
                flags["unconstraineddelegation"] = True
            if _truthy(item.get("msds-allowedtodelegate") or item.get("allowed_to_delegate_to")):
                flags["msds-allowedtodelegate"] = item.get("msds-allowedtodelegate") or item.get("allowed_to_delegate_to")
            if _truthy(item.get("allowedtoact") or item.get("allowed_to_act")):
                flags["allowedtoact"] = item.get("allowedtoact") or item.get("allowed_to_act")
        if not flags:
            continue
        sam = str(item.get("samaccountname") or name.split("@", 1)[0]).strip()
        _upsert_ad_object_row(db, proj, campaign_id, {
            "domain": _clean_domain(item.get("domain") or domain),
            "object_type": item.get("object_type") or "user",
            "name": name,
            "samaccountname": sam,
            "sid": item.get("sid") or "",
            "description": item.get("description") or "",
            "flags": flags,
        })
    db.flush()


def _has_edges(db, proj: str) -> bool:
    return db.query(ADEdge.id).filter(ADEdge.project == proj).first() is not None


def _create_acl_findings(
    db,
    proj: str,
    campaign_id: str,
    domain: str,
    add_finding,
) -> List[Dict[str, Any]]:
    paths = acl_abuse_paths(proj, db=db)
    sp = shortest_path_to_da(proj, db=db)
    if not paths and not sp.get("found"):
        return []
    target_paths = [p for p in paths if p.get("reaches_admin")] or paths
    created: List[Dict[str, Any]] = []
    if target_paths:
        for p in target_paths:
            payload = {
                "has_abuse_path": True,
                "path": p,
                "abuse_paths": target_paths,
                "shortest_path_to_da": sp,
                "domain": domain,
            }
            summary = {
                "has_abuse_path": True,
                "path": p,
                "src": p.get("src"),
                "dst": p.get("dst"),
                "relation": p.get("relation"),
                "reaches_admin": bool(p.get("reaches_admin")),
                "shortest_path_to_da": sp,
            }
            ev_id, raw = _store_json_evidence(
                db, proj, campaign_id, domain, payload, "ad_acl_abuse_path.json",
                "proxsynth-ad-graph", summary,
            )
            severity = "CRITICAL" if p.get("reaches_admin") else "HIGH"
            desc = (
                f"ACL edge {p.get('src')} -[{p.get('relation')}]-> {p.get('dst')} "
                f"grants an abuse primitive"
                + (f" and reaches admin via {' -> '.join(p.get('path_to_admin') or [])}" if p.get("reaches_admin") else "")
                + "."
            )
            f = add_finding(
                title=f"AD ACL abuse path: {p.get('src')} -[{p.get('relation')}]-> {p.get('dst')}",
                severity=severity,
                category="ACL_ABUSE_PATH",
                evidence_id=ev_id,
                evidence_text=raw,
                description=desc,
                remediation="Remove unnecessary ACL rights and enforce least privilege / tiered admin model for AD objects.",
            )
            if f:
                created.append(f)
    elif sp.get("found"):
        path_nodes = sp.get("path") or []
        edges = sp.get("edges") or []
        fake_path = {
            "src": path_nodes[0] if path_nodes else "",
            "dst": path_nodes[-1] if path_nodes else "",
            "relation": edges[0].get("relation") if edges else "PATH",
            "reaches_admin": True,
            "path_to_admin": path_nodes,
            "path": path_nodes,
        }
        payload = {
            "has_abuse_path": True,
            "path": fake_path,
            "abuse_paths": [],
            "shortest_path_to_da": sp,
            "domain": domain,
        }
        summary = {"has_abuse_path": True, "path": fake_path, "shortest_path_to_da": sp}
        ev_id, raw = _store_json_evidence(
            db, proj, campaign_id, domain, payload, "ad_acl_shortest_path.json",
            "proxsynth-ad-graph", summary,
        )
        f = add_finding(
            title=f"AD shortest abuse path to admin: {' -> '.join(path_nodes)}",
            severity="CRITICAL",
            category="ACL_ABUSE_PATH",
            evidence_id=ev_id,
            evidence_text=raw,
            description=f"Graph path reaches an admin target in {sp.get('hops')} hop(s): {' -> '.join(path_nodes)}.",
            remediation="Review AD rights along the discovered path and remove excessive permissions.",
        )
        if f:
            created.append(f)
    return created


def _run_audit_core(
    project: str,
    campaign_id: str,
    fixture: Any,
    db=None,
    only: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    proj = _norm_project(project)
    fx = _coerce_fixture(fixture)
    only_set = {str(c).strip().upper() for c in only} if only else None

    def want(cat: str) -> bool:
        if only_set is None:
            return True
        return cat.upper() in only_set or "*" in only_set

    di = fx.get("domain_info") if isinstance(fx.get("domain_info"), dict) else {}

    asrep_val, asrep_present = _pick(fx, "asrep_output", "asrep", "asrep_hash")
    asrep_text = _as_text(asrep_val)
    kerb_val, kerb_present = _pick(fx, "kerberoast_output", "kerberoast", "tgs_output", "tgs")
    kerb_text = _as_text(kerb_val)

    domain = _clean_domain(fx.get("domain") or fx.get("target") or fx.get("fqdn") or "")
    if not domain:
        domain = _clean_domain(di.get("domain") or di.get("name") or "")
    if not domain and asrep_text:
        parsed = parse_asrep_output(asrep_text)
        if parsed:
            domain = _clean_domain(parsed[0].get("domain"))
    if not domain and kerb_text:
        parsed = parse_kerberoast_output(kerb_text)
        if parsed:
            domain = _clean_domain(parsed[0].get("domain"))
    if not domain:
        domain = "ad.local"

    scope = scope_check(proj, domain, "ad", domain=domain)
    if not scope.get("allowed"):
        return {
            "status": "OUT_OF_SCOPE",
            "reason": scope.get("reason") or "OUT_OF_SCOPE",
            "domain": domain,
            "findings": [],
            "cells_updated": 0,
        }

    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        _ensure_oracles()
        from backend.evidence_store import store_exchange

        findings_out: List[Dict[str, Any]] = []
        checked: set = set()
        warnings: List[str] = []
        counts: Dict[str, Any] = {}

        def add_finding(**kwargs) -> Optional[Dict[str, Any]]:
            f = _record_and_verify(db, proj, **kwargs)
            if f:
                findings_out.append(f)
            return f

        # --- Domain info upsert -------------------------------------------------
        functional_level = fx.get("functional_level") or di.get("functional_level") or di.get("functionallevel")
        sign_val, sign_present = _pick(fx, "signing", "smb_signing", "signing_required")
        if not sign_present and isinstance(di, dict):
            for k in ("signing", "smb_signing", "signing_required"):
                if k in di and di[k] is not None:
                    sign_val = di[k]
                    sign_present = True
                    break
        trust_val, trust_present = _pick(fx, "trusts", "trusts_json")
        if not trust_present and isinstance(di, dict):
            for k in ("trusts", "trusts_json"):
                if k in di and di[k] is not None:
                    trust_val = di[k]
                    trust_present = True
                    break
        pwd_val, pwd_present = _pick(fx, "password_policy", "password_policy_json")
        if not pwd_present and isinstance(di, dict):
            for k in ("password_policy", "passwordPolicy", "password_policy_json"):
                if k in di and di[k] is not None:
                    pwd_val = di[k]
                    pwd_present = True
                    break
        _upsert_domain_info_db(
            db, proj, campaign_id, domain,
            functional_level=functional_level,
            password_policy=pwd_val if pwd_present else None,
            signing=sign_val if sign_present else None,
            trusts=trust_val if trust_present else None,
        )

        # --- Fixture imports ----------------------------------------------------
        bh_val, bh_present = _pick(fx, "bloodhound_zip", "bloodhound", "bloodhound_path")
        imported_bh = False
        if bh_present and (only_set is None or bool(only_set & BH_CATEGORIES)):
            try:
                counts["bloodhound"] = import_bloodhound_zip(bh_val, proj, campaign_id, db=db)
                imported_bh = True
            except Exception as ex:
                warnings.append(f"bloodhound_import_error: {ex}")

        cert_val, cert_present = _pick(fx, "certipy_json", "certipy")
        imported_cert = False
        if cert_present and (only_set is None or "ADCS_ESC" in only_set):
            try:
                counts["certipy"] = import_certipy_json(cert_val, proj, campaign_id, db=db)
                imported_cert = True
            except Exception as ex:
                warnings.append(f"certipy_import_error: {ex}")

        nxc_val, nxc_present = _pick(fx, "nxc_json", "nxc")
        imported_nxc = False
        if nxc_present and (only_set is None or bool(only_set & {"ANON_LDAP_ENUM", "USERNAME_ENUM"})):
            try:
                counts["nxc"] = import_nxc_json(nxc_val, proj, campaign_id, db=db)
                imported_nxc = True
            except Exception as ex:
                warnings.append(f"nxc_import_error: {ex}")

        deleg_val, deleg_present = _pick(fx, "delegation", "delegation_findings", "delegation_json")
        if deleg_present:
            try:
                _apply_fixture_delegation(db, proj, campaign_id, domain, deleg_val)
            except Exception as ex:
                warnings.append(f"delegation_import_error: {ex}")

        # --- AS-REP roast -------------------------------------------------------
        if want("ASREP_ROASTABLE"):
            asrep_only = only_set is not None and "ASREP_ROASTABLE" in only_set
            if asrep_present or asrep_only:
                checked.add("ASREP_ROASTABLE")
                users = parse_asrep_output(asrep_text) if asrep_text else []
                for u in users:
                    sam = u.get("samaccountname") or ""
                    dom = u.get("domain") or domain
                    raw_line = u.get("line") or u.get("hash") or asrep_text[:2000]
                    try:
                        ex = store_exchange(
                            proj,
                            dst=dom or domain,
                            dst_port=88,
                            src="",
                            protocol="KERBEROS",
                            transport="tcp",
                            request=f"GetNPUsers {dom}\\{sam} -request",
                            response=raw_line,
                            parsed={"asrep": True, "asrep_roastable": True, "user": sam, "domain": dom},
                            status="ROASTED",
                            duration_ms=0,
                            tool="impacket-GetNPUsers",
                            tool_version="0.12",
                            campaign_id=campaign_id,
                            platform="AD",
                            target_ref=domain,
                            db=db,
                        )
                        ev_id = (ex.get("evidence") or {}).get("evidence_id") or ex.get("evidence_id") or ""
                    except Exception as ex:
                        warnings.append(f"asrep_exchange_error: {ex}")
                        continue
                    add_finding(
                        title=f"AS-REP roastable account: {sam}@{dom}",
                        severity="HIGH",
                        category="ASREP_ROASTABLE",
                        evidence_id=ev_id,
                        evidence_text=raw_line[:4000],
                        description=(
                            f"Kerberos AS-REP hash obtained for {sam}@{dom}; the account likely has "
                            "DONT_REQ_PREAUTH set and can be cracked offline."
                        ),
                        remediation="Require Kerberos pre-authentication for all accounts, rotate the affected credential, and monitor AS-REP roasting activity.",
                    )

        # --- Kerberoast ---------------------------------------------------------
        if want("KERBEROASTABLE"):
            kerb_only = only_set is not None and "KERBEROASTABLE" in only_set
            if kerb_present or kerb_only:
                checked.add("KERBEROASTABLE")
                users = parse_kerberoast_output(kerb_text) if kerb_text else []
                for u in users:
                    sam = u.get("samaccountname") or ""
                    dom = u.get("domain") or domain
                    spn = u.get("spn") or ""
                    raw_line = u.get("line") or u.get("hash") or kerb_text[:2000]
                    try:
                        ex = store_exchange(
                            proj,
                            dst=dom or domain,
                            dst_port=88,
                            src="",
                            protocol="KERBEROS",
                            transport="tcp",
                            request=f"GetUserSPNs {dom}/{sam} -request",
                            response=raw_line,
                            parsed={"tgs": True, "kerberoastable": True, "user": sam, "domain": dom, "spn": spn},
                            status="ROASTED",
                            duration_ms=0,
                            tool="impacket-GetUserSPNs",
                            tool_version="0.12",
                            campaign_id=campaign_id,
                            platform="AD",
                            target_ref=domain,
                            db=db,
                        )
                        ev_id = (ex.get("evidence") or {}).get("evidence_id") or ex.get("evidence_id") or ""
                    except Exception as ex:
                        warnings.append(f"kerberoast_exchange_error: {ex}")
                        continue
                    add_finding(
                        title=f"Kerberoastable account: {sam}@{dom}" + (f" (SPN: {spn})" if spn else ""),
                        severity="HIGH",
                        category="KERBEROASTABLE",
                        evidence_id=ev_id,
                        evidence_text=raw_line[:4000],
                        description=(
                            f"Kerberos TGS ticket hash obtained for {sam}@{dom}; service account SPN "
                            "permits offline password cracking."
                        ),
                        remediation="Use managed service accounts (gMSA) with 120-char+ passwords, rotate the service credential, and limit SPN exposure.",
                    )

        # --- Anonymous LDAP / username enumeration ------------------------------
        if want("ANON_LDAP_ENUM"):
            anon_val, anon_present = _pick(fx, "anon_ldap", "anon_enum", "anonymous_bind", "ldap_rootdse")
            anon_only = only_set is not None and "ANON_LDAP_ENUM" in only_set
            if imported_nxc or anon_present or anon_only:
                checked.add("ANON_LDAP_ENUM")
                if anon_present and _truthy(anon_val):
                    summary = {
                        "anon_ldap": True,
                        "anonymous_bind": True,
                        "anon_enum": True,
                        "verified": True,
                        "entries": anon_val if isinstance(anon_val, (list, dict)) else [anon_val],
                    }
                    payload = {"anon_ldap": anon_val, "anonymous_bind": True, "verified": True}
                    ev_id, raw = _store_json_evidence(
                        db, proj, campaign_id, domain, payload, "ad_anon_ldap_enum.json",
                        "proxsynth-ad-ldap", summary,
                    )
                    add_finding(
                        title="Anonymous LDAP enumeration allowed",
                        severity="HIGH",
                        category="ANON_LDAP_ENUM",
                        evidence_id=ev_id,
                        evidence_text=raw,
                        description="Anonymous LDAP bind/rootDSE enumeration returned directory information from the domain controller.",
                        remediation="Disable anonymous LDAP binds and restrict anonymous directory queries.",
                    )

        if want("USERNAME_ENUM"):
            uname_val, uname_present = _pick(fx, "usernames", "username_enum", "users")
            uname_only = only_set is not None and "USERNAME_ENUM" in only_set
            if imported_nxc or uname_present or uname_only:
                checked.add("USERNAME_ENUM")
                usernames: List[str] = []
                if uname_present and _truthy(uname_val):
                    if isinstance(uname_val, (list, tuple, set)):
                        usernames = [str(x) for x in uname_val if str(x).strip()]
                    elif isinstance(uname_val, dict):
                        for k, v in uname_val.items():
                            if isinstance(v, (list, tuple)):
                                usernames.extend(str(x) for x in v if str(x).strip())
                            else:
                                usernames.append(str(k))
                    else:
                        usernames = [str(uname_val)]
                if not usernames and imported_nxc:
                    rows = db.query(ADObject).filter(
                        ADObject.project == proj, func.lower(ADObject.object_type) == "user"
                    ).all()
                    usernames = [r.samaccountname or r.name for r in rows if (r.samaccountname or r.name)]
                if usernames:
                    dedup = sorted({u.lower(): u for u in usernames}.values())
                    summary = {
                        "usernames": dedup[:200],
                        "username_enum": True,
                        "verified": True,
                        "count": len(dedup),
                    }
                    payload = {"usernames": dedup, "username_enum": True, "verified": True}
                    ev_id, raw = _store_json_evidence(
                        db, proj, campaign_id, domain, payload, "ad_username_enum.json",
                        "proxsynth-ad-ldap", summary,
                    )
                    add_finding(
                        title=f"AD username enumeration exposed {len(dedup)} account(s)",
                        severity="MEDIUM",
                        category="USERNAME_ENUM",
                        evidence_id=ev_id,
                        evidence_text=raw,
                        description="Domain account names were enumerated from the target directory services.",
                        remediation="Restrict unauthenticated directory queries and monitor for username enumeration patterns.",
                    )

        # --- ACL abuse paths ----------------------------------------------------
        run_acl = want("ACL_ABUSE_PATH") and (
            imported_bh
            or (only_set is not None and "ACL_ABUSE_PATH" in only_set)
            or (only_set is None and _has_edges(db, proj))
        )
        if run_acl:
            checked.add("ACL_ABUSE_PATH")
            try:
                _create_acl_findings(db, proj, campaign_id, domain, add_finding)
            except Exception as ex:
                warnings.append(f"acl_analysis_error: {ex}")

        # --- ADCS ---------------------------------------------------------------
        run_adcs = want("ADCS_ESC") and (
            imported_cert or (only_set is not None and "ADCS_ESC" in only_set)
        )
        if run_adcs:
            checked.add("ADCS_ESC")
            try:
                for tmpl in adcs_findings(proj, db=db):
                    flags = tmpl.get("esc_flags") or []
                    if not flags:
                        continue
                    tname = tmpl.get("template") or ""
                    rights = tmpl.get("enrollment_rights") or []
                    summary = {
                        "template": tname,
                        "esc_flags": flags,
                        "enrollment_rights": rights,
                        "verified": True,
                    }
                    payload = {
                        "template": tname,
                        "esc_flags": flags,
                        "enrollment_rights": rights,
                        "verified": True,
                    }
                    ev_id, raw = _store_json_evidence(
                        db, proj, campaign_id, domain, payload, "ad_adcs_esc.json",
                        "certipy", summary,
                    )
                    add_finding(
                        title=f"ADCS ESC exposure in certificate template {tname}: {', '.join(flags)}",
                        severity="CRITICAL",
                        category="ADCS_ESC",
                        evidence_id=ev_id,
                        evidence_text=raw,
                        description=(
                            f"Certipy reports template {tname} with ESC flags {', '.join(flags)} "
                            f"(enrollment rights: {', '.join(str(r) for r in rights) if rights else 'n/a'})."
                        ),
                        remediation="Remediate vulnerable ADCS template flags, restrict enrollment rights, and require manager approval for sensitive templates.",
                    )
            except Exception as ex:
                warnings.append(f"adcs_analysis_error: {ex}")

        # --- Delegation ---------------------------------------------------------
        run_deleg = want("DELEGATION") and (
            imported_bh
            or deleg_present
            or (only_set is not None and "DELEGATION" in only_set)
        )
        if run_deleg:
            checked.add("DELEGATION")
            try:
                for item in delegation_findings(proj, db=db):
                    principal = item.get("principal") or ""
                    typ = item.get("type") or item.get("kind") or "delegation"
                    targets = item.get("targets") or []
                    summary = {
                        "delegation": [item],
                        "verified": True,
                        "type": typ,
                        "principal": principal,
                        "targets": targets,
                    }
                    payload = {"delegation": [item], "verified": True}
                    ev_id, raw = _store_json_evidence(
                        db, proj, campaign_id, domain, payload, "ad_delegation.json",
                        "proxsynth-ad-graph", summary,
                    )
                    add_finding(
                        title=f"AD {typ} delegation exposure: {principal}"
                        + (f" -> {', '.join(targets)}" if targets else ""),
                        severity="HIGH",
                        category="DELEGATION",
                        evidence_id=ev_id,
                        evidence_text=raw,
                        description=(
                            f"Account/principal {principal} exposes {typ} Kerberos delegation"
                            + (f" to {', '.join(targets)}" if targets else "")
                            + "."
                        ),
                        remediation="Remove unnecessary delegation rights, disable unconstrained delegation on Tier-0 assets, and protect RBCD ACLs.",
                    )
            except Exception as ex:
                warnings.append(f"delegation_analysis_error: {ex}")

        # --- Trusts -------------------------------------------------------------
        run_trust = want("TRUST_ABUSE") and (
            trust_present or (only_set is not None and "TRUST_ABUSE" in only_set)
        )
        if run_trust:
            checked.add("TRUST_ABUSE")
            try:
                for item in trust_findings(proj, db=db):
                    summary = {"trusts": [item], "trust": item, "verified": True}
                    payload = {"trusts": [item], "verified": True}
                    ev_id, raw = _store_json_evidence(
                        db, proj, campaign_id, domain, payload, "ad_trust.json",
                        "proxsynth-ad-graph", summary,
                    )
                    src_dom = item.get("source_domain") or item.get("domain") or domain
                    tgt_dom = (
                        item.get("target_domain") or item.get("name") or item.get("trust_partner")
                        or item.get("partner") or str(item.get("trust") or item)
                    )
                    add_finding(
                        title=f"AD trust relationship observed: {src_dom} -> {tgt_dom}",
                        severity="MEDIUM",
                        category="TRUST_ABUSE",
                        evidence_id=ev_id,
                        evidence_text=raw,
                        description=f"Domain trust data present for {src_dom}: {json.dumps(item, default=str)[:1500]}",
                        remediation="Review trust direction/authentication levels, enable SID filtering, and apply trust tiering controls.",
                    )
            except Exception as ex:
                warnings.append(f"trust_analysis_error: {ex}")

        # --- Password policy ----------------------------------------------------
        run_pwd = want("PASSWORD_POLICY") and (
            pwd_present or (only_set is not None and "PASSWORD_POLICY" in only_set)
        )
        if run_pwd:
            checked.add("PASSWORD_POLICY")
            if pwd_present and _truthy(pwd_val):
                summary = {"password_policy": pwd_val, "verified": True}
                payload = {"password_policy": pwd_val, "verified": True}
                ev_id, raw = _store_json_evidence(
                    db, proj, campaign_id, domain, payload, "ad_password_policy.json",
                    "proxsynth-ad-graph", summary,
                )
                add_finding(
                    title="AD password policy enumerated",
                    severity="MEDIUM",
                    category="PASSWORD_POLICY",
                    evidence_id=ev_id,
                    evidence_text=raw,
                    description=f"Domain password policy collected: {json.dumps(pwd_val, default=str)[:1500]}",
                    remediation="Enforce strong password policy (length >= 14, lockout threshold, no reversible encryption) and monitor weak policy drift.",
                )

        # --- SMB signing / relay exposure --------------------------------------
        run_sign = want("SMB_SIGNING_RELAY") and (
            sign_present or (only_set is not None and "SMB_SIGNING_RELAY" in only_set)
        )
        if run_sign:
            checked.add("SMB_SIGNING_RELAY")
            if sign_present and _signing_weak(sign_val):
                summary = {
                    "signing": sign_val,
                    "smb_signing": False,
                    "signing_required": False,
                    "smb_signing_relay": True,
                    "verified": True,
                }
                payload = {"signing": sign_val, "smb_signing": False, "verified": True}
                ev_id, raw = _store_json_evidence(
                    db, proj, campaign_id, domain, payload, "ad_smb_signing.json",
                    "proxsynth-ad-graph", summary,
                )
                add_finding(
                    title=f"SMB signing not required on AD domain ({domain})",
                    severity="MEDIUM",
                    category="SMB_SIGNING_RELAY",
                    evidence_id=ev_id,
                    evidence_text=raw,
                    description=f"SMB signing state: {sign_val}. Domain controllers and member hosts may be relayable.",
                    remediation="Require SMB signing on domain controllers and member servers and enforce EPA/signing.",
                )

        # --- BloodHound-derived exposure checks (GPO/LAPS/session/Defender) -----
        exposure_cats = [
            c for c in ("GPO_ABUSE", "LAPS_EXPOSURE", "SESSION_HIJACK_EXPOSURE", "DEFENDER_EXPOSURE")
            if want(c)
        ]
        if exposure_cats and (imported_bh or (only_set is not None and bool(only_set & set(exposure_cats)))):
            try:
                objects = _ad_objects(db, proj)
                edges = _ad_edges(db, proj)
                alias = _build_alias_maps(objects)

                if "GPO_ABUSE" in exposure_cats:
                    checked.add("GPO_ABUSE")
                    gpo_names = {str(o.name).lower() for o in objects if (o.object_type or "").lower() == "gpo"}
                    gpo_hits: List[Dict[str, Any]] = []
                    for o in objects:
                        if (o.object_type or "").lower() == "gpo":
                            flags = _parse_json(o.flags_json, {})
                            if isinstance(flags, dict) and (
                                _truthy(flags.get("vulnerable")) or _truthy(flags.get("gpo_abuse"))
                            ):
                                gpo_hits.append({"gpo": o.name, "reason": "flags"})
                    for e in edges:
                        dst_l = str(e.dst or "").lower()
                        rel_l = str(e.relation or "").lower()
                        if rel_l in ABUSE_RELATIONS and (dst_l in gpo_names or "gpo" in dst_l):
                            gpo_hits.append({
                                "gpo": _node_label(e.dst, alias),
                                "principal": _node_label(e.src, alias),
                                "relation": e.relation,
                                "reason": "acl",
                            })
                        elif rel_l in ("gplink", "linkgpo", "writegplink"):
                            gpo_hits.append({
                                "gpo": _node_label(e.dst, alias),
                                "principal": _node_label(e.src, alias),
                                "relation": e.relation,
                                "reason": "link",
                            })
                    if gpo_hits:
                        summary = {"gpo_abuse": gpo_hits, "gpos": gpo_hits, "verified": True}
                        payload = {"gpo_abuse": gpo_hits, "verified": True}
                        ev_id, raw = _store_json_evidence(
                            db, proj, campaign_id, domain, payload, "ad_gpo_abuse.json",
                            "proxsynth-ad-graph", summary,
                        )
                        add_finding(
                            title=f"AD GPO abuse exposure detected ({len(gpo_hits)} signal(s))",
                            severity="HIGH",
                            category="GPO_ABUSE",
                            evidence_id=ev_id,
                            evidence_text=raw,
                            description="GPO ACL/link abuse capabilities were identified in the BloodHound graph.",
                            remediation="Tighten GPO permissions/links and monitor GPO modification events.",
                        )

                if "LAPS_EXPOSURE" in exposure_cats:
                    checked.add("LAPS_EXPOSURE")
                    laps_hits: List[Dict[str, Any]] = []
                    for o in objects:
                        flags = _parse_json(o.flags_json, {})
                        if not isinstance(flags, dict):
                            continue
                        for k in ("readlapspassword", "laps_exposed", "laps_readable", "laps"):
                            if _truthy(flags.get(k)):
                                laps_hits.append({"principal": _node_label(o.name, alias), "reason": k})
                                break
                    for e in edges:
                        if str(e.relation or "").lower() in ("readlapspassword", "read_laps_password"):
                            laps_hits.append({
                                "principal": _node_label(e.src, alias),
                                "target": _node_label(e.dst, alias),
                                "relation": e.relation,
                            })
                    if laps_hits:
                        summary = {"laps_exposure": laps_hits, "laps_exposed": True, "verified": True}
                        payload = {"laps_exposure": laps_hits, "verified": True}
                        ev_id, raw = _store_json_evidence(
                            db, proj, campaign_id, domain, payload, "ad_laps_exposure.json",
                            "proxsynth-ad-graph", summary,
                        )
                        add_finding(
                            title=f"LAPS password read exposure ({len(laps_hits)} principal/path)",
                            severity="HIGH",
                            category="LAPS_EXPOSURE",
                            evidence_id=ev_id,
                            evidence_text=raw,
                            description="Principals can read LAPS-managed local administrator passwords.",
                            remediation="Restrict ReadLAPSPassword permissions to Tier-0/helpdesk groups and enable LAPS auditing.",
                        )

                if "SESSION_HIJACK_EXPOSURE" in exposure_cats:
                    checked.add("SESSION_HIJACK_EXPOSURE")
                    sess_hits: List[Dict[str, Any]] = []
                    for o in objects:
                        flags = _parse_json(o.flags_json, {})
                        if isinstance(flags, dict) and (
                            _truthy(flags.get("hassession")) or _truthy(flags.get("session_hijack"))
                        ):
                            sess_hits.append({"principal": _node_label(o.name, alias), "reason": "flag"})
                    for e in edges:
                        if str(e.relation or "").lower() in ("hassession", "has_session"):
                            sess_hits.append({
                                "principal": _node_label(e.src, alias),
                                "target": _node_label(e.dst, alias),
                                "relation": e.relation,
                            })
                    if sess_hits:
                        summary = {"session_hijack": sess_hits, "sessions": sess_hits, "verified": True}
                        payload = {"session_hijack": sess_hits, "verified": True}
                        ev_id, raw = _store_json_evidence(
                            db, proj, campaign_id, domain, payload, "ad_session_hijack.json",
                            "proxsynth-ad-graph", summary,
                        )
                        add_finding(
                            title=f"AD privileged session hijack exposure ({len(sess_hits)} signal(s))",
                            severity="HIGH",
                            category="SESSION_HIJACK_EXPOSURE",
                            evidence_id=ev_id,
                            evidence_text=raw,
                            description="Privileged account sessions are reachable from a controllable principal.",
                            remediation="Enable Protected Users / credential guard, restrict admin sessions, and enforce tiered administration.",
                        )

                if "DEFENDER_EXPOSURE" in exposure_cats:
                    checked.add("DEFENDER_EXPOSURE")
                    def_hits: List[Dict[str, Any]] = []
                    for o in objects:
                        flags = _parse_json(o.flags_json, {})
                        if not isinstance(flags, dict):
                            continue
                        for k, v in flags.items():
                            kl = str(k).lower()
                            if kl.startswith("defender") and _truthy(v):
                                def_hits.append({"object": _node_label(o.name, alias), "signal": kl, "value": v})
                    if def_hits:
                        summary = {"defender_exposure": def_hits, "verified": True}
                        payload = {"defender_exposure": def_hits, "verified": True}
                        ev_id, raw = _store_json_evidence(
                            db, proj, campaign_id, domain, payload, "ad_defender_exposure.json",
                            "proxsynth-ad-graph", summary,
                        )
                        add_finding(
                            title=f"Microsoft Defender / AV exposure signals ({len(def_hits)})",
                            severity="MEDIUM",
                            category="DEFENDER_EXPOSURE",
                            evidence_id=ev_id,
                            evidence_text=raw,
                            description="Directory telemetry indicates Defender configuration/exclusion exposure.",
                            remediation="Review Defender exclusions/tamper protection and restrict GPO/ACL paths that alter endpoint defenses.",
                        )
            except Exception as ex:
                warnings.append(f"exposure_analysis_error: {ex}")

        # --- Coverage cells -----------------------------------------------------
        try:
            from backend.domain_coverage import ensure_cells, update_domain_cell

            cells_seeded = ensure_cells(proj, campaign_id, "AD", domain, target_kind="domain", db=db)
        except Exception:
            cells_seeded = 0
            ensure_cells = None
            update_domain_cell = None
        cells_updated = 0
        if update_domain_cell is not None:
            for cat in sorted(checked):
                cat_findings = [f for f in findings_out if str(f.get("category", "")).upper() == cat]
                status = "VULNERABLE" if cat_findings else "TESTED"
                ev_id = cat_findings[0].get("evidence_id", "") if cat_findings else ""
                notes = (
                    f"offline AD audit: {len(cat_findings)} verified finding(s)"
                    if cat_findings else "offline AD audit: checked, no finding"
                )
                try:
                    res = update_domain_cell(
                        project=proj,
                        domain="AD",
                        target_id=domain,
                        category=cat,
                        status=status,
                        evidence_id=ev_id,
                        notes=notes,
                        db=db,
                    )
                    if res.get("updated"):
                        cells_updated += 1
                except Exception:
                    continue
        db.commit()

        return {
            "status": "DONE",
            "domain": domain,
            "findings": findings_out,
            "cells_updated": cells_updated,
            "cells_seeded": cells_seeded,
            "checked_categories": sorted(checked),
            "counts": counts,
            "warnings": warnings,
        }
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db:
            db.close()


def audit_ad_offline(
    project: str,
    campaign_id: str = "",
    fixture: Optional[Dict[str, Any]] = None,
    db=None,
) -> Dict[str, Any]:
    """Offline AD audit from supplied fixtures. Returns status/findings/cells_updated."""
    return _run_audit_core(project, campaign_id, fixture or {}, db=db, only=None)


def _execute_discover(proj: str, campaign_id: str, fixture: Any) -> Dict[str, Any]:
    fx = _coerce_fixture(fixture)
    di = fx.get("domain_info") if isinstance(fx.get("domain_info"), dict) else {}
    domain = _clean_domain(fx.get("domain") or fx.get("target") or fx.get("fqdn") or di.get("domain") or "")
    if not domain:
        return {"status": "SKIPPED_NO_TARGET", "role": "ad:discover", "findings": [], "cells_updated": 0}
    scope = scope_check(proj, domain, "ad", domain=domain)
    if not scope.get("allowed"):
        return {
            "status": "OUT_OF_SCOPE",
            "role": "ad:discover",
            "reason": scope.get("reason") or "OUT_OF_SCOPE",
            "domain": domain,
            "findings": [],
            "cells_updated": 0,
        }
    db = SessionLocal()
    try:
        row = _upsert_domain_info_db(
            db,
            proj,
            campaign_id,
            domain,
            functional_level=fx.get("functional_level") or di.get("functional_level") or di.get("functionallevel"),
            password_policy=fx.get("password_policy") if "password_policy" in fx else di.get("password_policy"),
            signing=fx.get("signing") if "signing" in fx else di.get("signing"),
            trusts=fx.get("trusts") if "trusts" in fx else di.get("trusts"),
        )
        from backend.domain_coverage import ensure_cells

        seeded = ensure_cells(proj, campaign_id, "AD", domain, target_kind="domain", db=db)
        db.commit()
        info = row.to_dict() if row is not None else {"domain": domain}
        return {
            "status": "DONE",
            "role": "ad:discover",
            "domain": domain,
            "domain_info": info,
            "cells_seeded": seeded,
            "findings": [],
            "cells_updated": 0,
            "dns_srv": fx.get("dns_srv") or fx.get("srv") or [],
        }
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


_AD_FIXTURE_DATA_KEYS = {
    "bloodhound_zip", "bloodhound", "bloodhound_path", "certipy_json", "certipy",
    "nxc_json", "nxc", "asrep_output", "kerberoast_output", "kerberoast", "anon_ldap",
    "anon_enum", "anonymous_bind", "ldap_rootdse", "usernames", "username_enum",
    "users", "signing", "smb_signing", "signing_required", "password_policy",
    "password_policy_json", "delegation", "delegation_findings", "delegation_json",
    "trusts", "trusts_json", "functional_level", "domain_info",
}


def _ad_live_enabled() -> bool:
    return os.getenv("PROXSYNTH_LIVE", "0").strip().lower() in ("1", "true", "yes", "on")


def _live_collect_ad(project: str, target: str, inputs: Dict[str, Any]) -> Dict[str, Any]:
    """Collects AD evidence with Kali tools executed in the worker container (or locally).

    Tools: dig (SRV), ldapsearch (anonymous rootDSE + user enum), nxc (signing /
    pass-pol), impacket GetNPUsers/GetUserSPNs, bloodhound-python, certipy.
    Authentication is optional and taken from inputs (username/password).
    """
    from backend import worker_exec
    from backend.tool_provisioner import ensure as ensure_cap
    from backend.evidence_store import EVIDENCE_ROOT

    raw = str(target or inputs.get("domain") or inputs.get("target") or "").strip().lower()
    for scheme in ("ad://", "ldap://", "ldaps://", "smb://", "kerberos://"):
        if raw.startswith(scheme):
            raw = raw[len(scheme):]
            break
    domain = raw.split("/")[0].split(":")[0].strip()
    if not domain:
        return {"_skipped": "SKIPPED_NO_TARGET"}
    user = str(inputs.get("username") or inputs.get("user") or "").strip()
    password = str(inputs.get("password") or inputs.get("pass") or "")
    dc = str(inputs.get("dc_ip") or inputs.get("dc") or "").strip()
    fx: Dict[str, Any] = {"domain": domain}
    warnings: List[str] = []

    # 1. DNS SRV discovery
    cap = ensure_cap("ad.discovery", project=project)
    if cap.get("status") in ("ready", "installed"):
        res = worker_exec.run(["dig", "+short", "SRV", f"_ldap._tcp.dc._msdcs.{domain}"], timeout=15)
        if res.get("ok") and (res.get("stdout") or "").strip():
            hosts = []
            for line in res["stdout"].splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    hosts.append(parts[-1].rstrip("."))
            if hosts:
                fx["dc_hosts"] = hosts
                if not dc:
                    dc = hosts[0]
    if not dc:
        dc = domain

    # 2. Anonymous LDAP rootDSE + user enumeration
    cap = ensure_cap("ad.anon_enum", project=project)
    if cap.get("status") in ("ready", "installed", "fallback"):
        ld = worker_exec.run(
            ["ldapsearch", "-x", "-H", f"ldap://{dc}", "-s", "base", "-LLL", "-o", "nettimeout=3"],
            timeout=20,
        )
        if ld.get("ok") and len((ld.get("stdout") or "").strip()) > 20:
            fx["anon_ldap"] = (ld.get("stdout") or "")[:4000]
            base_dn = ",".join(f"dc={p}" for p in domain.split(".") if p)
            lu = worker_exec.run(
                ["ldapsearch", "-x", "-H", f"ldap://{dc}", "-b", base_dn, "-LLL",
                 "-o", "nettimeout=3", "(objectClass=user)", "sAMAccountName"],
                timeout=25,
            )
            if lu.get("ok") and (lu.get("stdout") or "").strip():
                names = []
                for line in lu["stdout"].splitlines():
                    m = re.match(r"^\s*sAMAccountName:\s*(.+?)\s*$", line)
                    if m and m.group(1) not in names:
                        names.append(m.group(1))
                if names:
                    fx["usernames"] = names[:500]

    # 3. NetExec SMB signing + password policy
    cap = ensure_cap("ad.smb_domain", project=project)
    if cap.get("status") in ("ready", "installed"):
        args = ["nxc", "smb", dc]
        if user and password:
            args += ["-u", user, "-p", password, "--pass-pol"]
        else:
            args += ["-u", "", "-p", ""]
        nx = worker_exec.run(args, timeout=45)
        out = (nx.get("stdout") or "") + "\n" + (nx.get("stderr") or "")
        low = out.lower()
        if "signing:false" in low.replace(" ", "") or "signing: false" in low:
            fx["signing"] = "disabled"
        elif "signing:true" in low.replace(" ", "") or "signing: true" in low:
            fx["signing"] = "enabled"
        elif re.search(r"smb\s+signing.*?(disabled|false|not required)", low):
            fx["signing"] = "disabled"
        pol = {}
        for key, pat in (
            ("min_password_length", r"Minimum password length:\s*(\d+)"),
            ("password_complexity", r"Password complexity:\s*(.+?)\s*$"),
            ("lockout_threshold", r"Lockout threshold:\s*(.+?)\s*$"),
            ("max_password_age", r"Maximum password age:\s*(.+?)\s*$"),
        ):
            m = re.search(pat, out, re.I | re.M)
            if m:
                pol[key] = m.group(1).strip()
        if pol:
            fx["password_policy"] = pol

    # 4. Authenticated collection (impacket, bloodhound, certipy)
    if user and password:
        cap = ensure_cap("ad.asrep_roast", project=project)
        if cap.get("status") in ("ready", "installed"):
            np = worker_exec.run(
                ["impacket-GetNPUsers", f"{domain}/{user}:{password}", "-dc-ip", dc,
                 "-request", "-format", "hashcat"],
                timeout=45,
            )
            if "$krb5asrep$" in (np.get("stdout") or ""):
                fx["asrep_output"] = np.get("stdout")[:20000]
        cap = ensure_cap("ad.kerberoast", project=project)
        if cap.get("status") in ("ready", "installed"):
            out_dir = EVIDENCE_ROOT / "_worker_out" / f"ad_{abs(hash((domain, user))) % 100000}"
            out_dir.mkdir(parents=True, exist_ok=True)
            wdir = worker_exec.to_worker_path(str(out_dir)) or "/work/evidence"
            kpath = f"{wdir}/kerberoast.txt"
            gp = worker_exec.run(
                ["impacket-GetUserSPNs", f"{domain}/{user}:{password}", "-dc-ip", dc,
                 "-request", "-outputfile", kpath],
                timeout=60,
            )
            local_k = out_dir / "kerberoast.txt"
            if local_k.exists():
                txt = local_k.read_text(encoding="utf-8", errors="ignore")
                if "$krb5tgs$" in txt:
                    fx["kerberoast_output"] = txt[:20000]
            elif "$krb5tgs$" in (gp.get("stdout") or ""):
                fx["kerberoast_output"] = gp.get("stdout")[:20000]
        for cap_id, binary_label in (("ad.bloodhound", "bloodhound"), ("ad.certipy", "certipy")):
            cap = ensure_cap(cap_id, project=project)
            if cap.get("status") not in ("ready", "installed"):
                continue
            out_dir = EVIDENCE_ROOT / "_worker_out" / f"ad_{binary_label}_{abs(hash((domain, user))) % 100000}"
            out_dir.mkdir(parents=True, exist_ok=True)
            wdir = worker_exec.to_worker_path(str(out_dir)) or "/work/evidence"
            if binary_label == "bloodhound":
                bh = worker_exec.run(
                    ["bloodhound-python", "-d", domain, "-u", user, "-p", password,
                     "-dc", dc, "-c", "All", "--zip"],
                    timeout=180, cwd=str(out_dir),
                )
                zips = sorted(out_dir.glob("*.zip"), key=lambda p: p.stat().st_mtime)
                if zips:
                    fx["bloodhound_zip"] = str(zips[-1])
            else:
                cp = worker_exec.run(
                    ["certipy", "find", "-u", f"{user}@{domain}", "-p", password,
                     "-dc-ip", dc, "-json", "-output", f"{wdir}/certipy"],
                    timeout=120,
                )
                jsons = sorted(out_dir.glob("*.json"), key=lambda p: p.stat().st_mtime)
                if jsons:
                    fx["certipy_json"] = str(jsons[-1])

    if len(fx) <= 1:
        warnings.append("live collection returned no data")
    if warnings:
        fx["_warnings"] = warnings
    return fx


async def execute_role(
    role: str,
    inputs: Dict[str, Any],
    project: str,
    campaign_id: str = "",
) -> Dict[str, Any]:
    """Execute an AD domain role offline from fixture inputs (no network by default)."""
    role_l = str(role or "").strip().lower()
    proj = _norm_project(project)
    raw_inputs = dict(inputs or {})
    fixture: Dict[str, Any] = {}
    nested = raw_inputs.get("fixture")
    if isinstance(nested, dict):
        fixture.update(nested)
    elif nested is not None:
        fx_nested = _coerce_fixture(nested)
        if fx_nested:
            fixture.update(fx_nested)
    for k, v in raw_inputs.items():
        if k == "fixture" or v is None:
            continue
        fixture[k] = v

    # A fixture is any supplied domain/target/data input; without it we stay offline.
    has_data = any(k in fixture for k in _AD_FIXTURE_DATA_KEYS)
    if not has_data and _ad_live_enabled():
        target = (
            raw_inputs.get("target") or raw_inputs.get("domain") or raw_inputs.get("host")
            or fixture.get("domain") or ""
        )
        if target:
            dom_clean = str(target).lower()
            for scheme in ("ad://", "ldap://", "ldaps://", "smb://", "kerberos://"):
                if dom_clean.startswith(scheme):
                    dom_clean = dom_clean[len(scheme):]
                    break
            dom_clean = dom_clean.split("/")[0].split(":")[0].strip()
            sc = scope_check(proj, str(target), "ad", domain=dom_clean)
            if not sc.get("allowed"):
                return {"status": "OUT_OF_SCOPE", "role": role_l, "reason": sc.get("reason", "OUT_OF_SCOPE"),
                        "findings": [], "cells_updated": 0}
            collected = _live_collect_ad(proj, str(target), raw_inputs)
            if collected.get("_skipped"):
                return {"status": collected["_skipped"], "role": role_l,
                        "reason": collected.get("_detail", "LIVE_COLLECT_SKIPPED"),
                        "findings": [], "cells_updated": 0}
            for k, v in collected.items():
                if k not in ("domain", "_warnings"):
                    fixture[k] = v
            fixture.setdefault("domain", dom_clean)
            if not any(k in fixture for k in _AD_FIXTURE_DATA_KEYS):
                return {"status": "SKIPPED_OFFLINE", "role": role_l, "reason": "LIVE_NO_DATA",
                        "findings": [], "cells_updated": 0}
    if not fixture:
        return {
            "status": "SKIPPED_OFFLINE",
            "role": role_l,
            "reason": "NO_FIXTURE_OFFLINE",
            "findings": [],
            "cells_updated": 0,
        }

    if role_l == "ad:discover":
        return _execute_discover(proj, campaign_id, fixture)

    if role_l in ROLE_ONLY_CATEGORIES:
        res = _run_audit_core(
            proj,
            campaign_id,
            fixture,
            only=ROLE_ONLY_CATEGORIES[role_l],
        )
        res["role"] = role_l
        return res

    return {
        "status": "SKIPPED_UNKNOWN_ROLE",
        "role": role_l,
        "findings": [],
        "cells_updated": 0,
    }


def build_plan(project: str, campaign_id: str, target: str) -> List[Dict[str, Any]]:
    """Build AD domain task specs and seed domain info + AD coverage cells."""
    proj = _norm_project(project)
    raw = str(target or "").strip()
    low = raw.lower()
    for scheme in ("ad://", "ldap://", "ldaps://", "smb://", "kerberos://"):
        if low.startswith(scheme):
            raw = raw[len(scheme):]
            break
    raw = raw.split("/")[0]
    raw = re.sub(r":\d+$", "", raw)
    domain = _clean_domain(raw) or raw.strip().lower() or "ad.local"

    db = SessionLocal()
    try:
        _upsert_domain_info_db(db, proj, campaign_id, domain)
        try:
            from backend.domain_coverage import ensure_cells

            ensure_cells(proj, campaign_id, "AD", domain, target_kind="domain", db=db)
        except Exception:
            pass
        db.commit()
    finally:
        db.close()

    base = {"kind": "ad", "domain": domain, "target": raw or domain}

    def spec(role_id: str, objective: str, priority: int, categories: List[str]) -> Dict[str, Any]:
        return {
            "role": role_id,
            "objective": objective,
            "dedupe_key": f"ad:{domain}:{role_id.split(':', 1)[-1]}",
            "priority": priority,
            "inputs": {**base, "categories": list(categories)},
        }

    return [
        spec(
            "ad:discover",
            f"Discover AD domain controllers, LDAP/Kerberos services and domain metadata for {domain}.",
            10,
            [],
        ),
        spec(
            "ad:anon_enum",
            f"Enumerate AD anonymously/usernames and assess password policy and SMB signing on {domain}.",
            20,
            ["ANON_LDAP_ENUM", "USERNAME_ENUM", "PASSWORD_POLICY", "SMB_SIGNING_RELAY"],
        ),
        spec(
            "ad:roast_audit",
            f"Collect and assess AS-REP roastable and Kerberoastable accounts in {domain}.",
            25,
            ["ASREP_ROASTABLE", "KERBEROASTABLE"],
        ),
        spec(
            "ad:bloodhound",
            f"Import BloodHound collection and analyze GPO, LAPS, session and Defender exposure in {domain}.",
            30,
            ["GPO_ABUSE", "LAPS_EXPOSURE", "SESSION_HIJACK_EXPOSURE", "DEFENDER_EXPOSURE"],
        ),
        spec(
            "ad:acl_pathfind",
            f"Compute ACL abuse paths and shortest path to Domain Admins in {domain}.",
            35,
            ["ACL_ABUSE_PATH"],
        ),
        spec(
            "ad:adcs_audit",
            f"Audit ADCS certificate templates for ESC misconfigurations in {domain}.",
            40,
            ["ADCS_ESC"],
        ),
        spec(
            "ad:delegation_audit",
            f"Find unconstrained, constrained and RBCD delegation exposure in {domain}.",
            45,
            ["DELEGATION"],
        ),
        spec(
            "ad:trust_audit",
            f"Assess AD domain trusts for trust abuse paths in {domain}.",
            50,
            ["TRUST_ABUSE"],
        ),
    ]
