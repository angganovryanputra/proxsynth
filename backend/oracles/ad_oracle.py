"""
Deterministic AD domain oracles.

Registered for every AD coverage category plus the domain default (``*``).
Verification is purely offline/deterministic: it inspects the hash-verified
EvidenceRecord (summary/parsed JSON/raw excerpt) and, for ACL abuse paths,
corroborates the edge against the AD graph persisted in SQLite.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from backend.coverage_taxonomy import DOMAIN_CATEGORIES
from backend.database import ADEdge, SessionLocal
from backend.oracles.base import OracleResult
from backend.oracles.registry import register_oracle

AD_CATEGORIES: List[str] = list(DOMAIN_CATEGORIES.get("AD", []))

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

_ORACLE_NAMES: Dict[str, str] = {
    "ANON_LDAP_ENUM": "AD_ANON_LDAP_ORACLE",
    "USERNAME_ENUM": "AD_USERNAME_ENUM_ORACLE",
    "ASREP_ROASTABLE": "AD_ASREP_ORACLE",
    "KERBEROASTABLE": "AD_KERBEROAST_ORACLE",
    "PASSWORD_POLICY": "AD_PASSWORD_POLICY_ORACLE",
    "SMB_SIGNING_RELAY": "AD_SMB_SIGNING_ORACLE",
    "ACL_ABUSE_PATH": "AD_ACL_ABUSE_PATH_ORACLE",
    "DELEGATION": "AD_DELEGATION_ORACLE",
    "ADCS_ESC": "AD_ADCS_ESC_ORACLE",
    "GPO_ABUSE": "AD_GPO_ABUSE_ORACLE",
    "TRUST_ABUSE": "AD_TRUST_ABUSE_ORACLE",
    "LAPS_EXPOSURE": "AD_LAPS_EXPOSURE_ORACLE",
    "SESSION_HIJACK_EXPOSURE": "AD_SESSION_HIJACK_ORACLE",
    "DEFENDER_EXPOSURE": "AD_DEFENDER_EXPOSURE_ORACLE",
    "*": "AD_DOMAIN_ORACLE",
}


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------
def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return v.strip().lower() not in ("", "false", "0", "no", "none", "null", "[]", "{}")
    if isinstance(v, (list, tuple, set, dict)):
        return len(v) > 0
    return bool(v)


def _is_explicit_false(v: Any) -> bool:
    if v is None or v is False:
        return True
    if isinstance(v, (int, float)):
        return v == 0
    if isinstance(v, str):
        return v.strip().lower() in (
            "false", "0", "no", "none", "null", "clean", "safe", "negative",
            "not_vulnerable", "not vulnerable", "false_positive", "[]", "{}", "",
        )
    if isinstance(v, (list, tuple, set, dict)):
        return len(v) == 0
    return False


def _context(finding: Any, evidence: Any) -> Dict[str, Any]:
    raw_summary = _get(evidence, "summary_json", None)
    if isinstance(raw_summary, dict):
        summary = raw_summary
    elif isinstance(raw_summary, str):
        try:
            parsed = json.loads(raw_summary or "{}")
            summary = parsed if isinstance(parsed, dict) else {"_value": parsed}
        except Exception:
            summary = {}
    else:
        summary = {}
    parsed = summary.get("parsed") if isinstance(summary.get("parsed"), dict) else {}
    maps: List[Dict[str, Any]] = []
    for m in (summary, parsed):
        if isinstance(m, dict):
            maps.append(m)
    for key in ("summary", "details", "result", "data", "evidence"):
        if isinstance(summary.get(key), dict):
            maps.append(summary[key])
    excerpt = str(_get(evidence, "raw_excerpt", "") or "")
    finding_ev = str(_get(finding, "evidence", "") or "")
    finding_desc = str(_get(finding, "description", "") or "")
    try:
        summary_text = json.dumps(summary, default=str)
    except Exception:
        summary_text = str(summary)
    combined = "\n".join([excerpt, finding_ev, finding_desc, summary_text])
    return {
        "summary": summary,
        "parsed": parsed,
        "maps": maps,
        "excerpt": excerpt,
        "combined": combined,
        "evidence_id": str(_get(evidence, "evidence_id", "") or _get(finding, "evidence_id", "") or ""),
        "platform": str(_get(evidence, "platform", "") or "").upper(),
        "proof": str(_get(evidence, "path", "") or ""),
        "project": str(_get(finding, "project", "") or _get(evidence, "project", "") or "default"),
    }


def _iter_kv(maps: List[Dict[str, Any]], keys: List[str]):
    keyset = {str(k).lower() for k in keys}
    for m in maps:
        if not isinstance(m, dict):
            continue
        for k, v in m.items():
            if str(k).lower() in keyset:
                yield str(k), v


def _has_truthy(maps: List[Dict[str, Any]], keys: List[str]) -> bool:
    for _k, v in _iter_kv(maps, keys):
        if _truthy(v):
            return True
    return False


def _has_any_key(maps: List[Dict[str, Any]], keys: List[str]) -> bool:
    for _k, _v in _iter_kv(maps, keys):
        return True
    return False


def _has_explicit_false(maps: List[Dict[str, Any]], keys: List[str]) -> bool:
    for _k, v in _iter_kv(maps, keys):
        if _is_explicit_false(v):
            return True
    return False


def _generic_positive(maps: List[Dict[str, Any]]) -> bool:
    if _has_truthy(maps, ["verified", "vulnerable", "confirmed", "is_vulnerable", "positive", "exploitable"]):
        return True
    for _k, v in _iter_kv(maps, ["status", "verdict"]):
        if str(v or "").strip().upper() in (
            "VERIFIED", "VULNERABLE", "CONFIRMED", "POSITIVE", "VULNERABLE_CONFIRMED",
            "EXPLOITABLE", "ROASTED",
        ):
            return True
    return False


def _generic_negative(maps: List[Dict[str, Any]]) -> bool:
    for _k, v in _iter_kv(maps, ["verified", "vulnerable", "confirmed", "is_vulnerable", "positive", "exploitable"]):
        if _is_explicit_false(v):
            return True
    for _k, v in _iter_kv(maps, ["status", "verdict"]):
        if str(v or "").strip().upper() in (
            "CLEAN", "SAFE", "NOT_VULNERABLE", "NEGATIVE", "REFUTED", "FALSE_POSITIVE",
            "NO_FINDING", "NO_FINDINGS", "NOT_EXPLOITABLE",
        ):
            return True
    return False


def _text_has_negative(text: str, phrases: Tuple[str, ...]) -> bool:
    low = (text or "").lower()
    return any(p in low for p in phrases)


def _result(
    verdict: str,
    oracle_name: str,
    category: str,
    ctx: Dict[str, Any],
    reason: str,
    extra: Optional[Dict[str, Any]] = None,
) -> OracleResult:
    meta: Dict[str, Any] = {
        "reason": reason,
        "category": category,
        "deterministic": True,
    }
    if extra:
        meta.update(extra)
    return OracleResult(
        verdict=verdict,
        oracle_name=oracle_name,
        reproducible=True,
        evidence_id=ctx.get("evidence_id", ""),
        before={"category": category, "platform": "AD"},
        after={"category": category, "summary_keys": sorted((ctx.get("summary") or {}).keys())},
        proof_artifact=ctx.get("proof", ""),
        meta=meta,
    )


# ---------------------------------------------------------------------------
# ACL database corroboration
# ---------------------------------------------------------------------------
def _first_field(mapping: Dict[str, Any], names: Tuple[str, ...]) -> Any:
    if not isinstance(mapping, dict):
        return None
    lower = {str(k).lower(): v for k, v in mapping.items()}
    for n in names:
        if n.lower() in lower and _truthy(lower[n.lower()]):
            return lower[n.lower()]
    return None


def _field_present(mapping: Any, names: Tuple[str, ...]) -> Tuple[Any, bool]:
    if not isinstance(mapping, dict):
        return None, False
    lower = {str(k).lower(): v for k, v in mapping.items()}
    for n in names:
        if n.lower() in lower:
            return lower[n.lower()], True
    return None, False


def _extract_candidate_edges(path: Any, maps: List[Dict[str, Any]]) -> List[Tuple[str, str, str]]:
    candidates: List[Tuple[str, str, str]] = []

    def from_mapping(m: Any) -> None:
        if not isinstance(m, dict):
            return
        src = _first_field(m, ("src", "source", "from", "principal", "user", "attacker"))
        dst = _first_field(m, ("dst", "destination", "to", "target", "object", "victim"))
        rel = _first_field(m, ("relation", "rel", "right", "rightname", "edge", "permission"))
        if src and dst:
            candidates.append((str(src), str(dst), str(rel or "")))

    if isinstance(path, dict):
        from_mapping(path)
        for key in ("edges", "steps", "chain", "path"):
            if isinstance(path.get(key), list):
                _extract_candidate_edges(path.get(key), maps)
    elif isinstance(path, list):
        if path and all(isinstance(x, dict) for x in path):
            for x in path:
                from_mapping(x)
        elif len(path) >= 2:
            top_rel = _first_field(maps[0] if maps else {}, ("relation", "rel", "right", "rightname"))
            rel_s = str(top_rel or "")
            for i in range(len(path) - 1):
                candidates.append((str(path[i]), str(path[i + 1]), rel_s))
    for m in maps:
        from_mapping(m)
    # de-dup
    out: List[Tuple[str, str, str]] = []
    seen = set()
    for s, d, r in candidates:
        key = (s.lower(), d.lower(), r.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append((s, d, r))
    return out


def _acl_edge_in_db(ctx: Dict[str, Any], path: Any, maps: List[Dict[str, Any]], db) -> Tuple[bool, Dict[str, Any]]:
    candidates = _extract_candidate_edges(path, maps)
    if not candidates:
        return False, {"reason": "NO_SRC_DST_CANDIDATE"}
    close_db = db is None
    if db is None:
        db = SessionLocal()
    try:
        proj = str(ctx.get("project") or "default").strip().lower() or "default"
        rows = db.query(ADEdge).filter(ADEdge.project == proj).all()
        for src, dst, rel in candidates:
            rel_l = (rel or "").strip().lower()
            for row in rows:
                if str(row.src or "").strip().lower() != src.strip().lower():
                    continue
                if str(row.dst or "").strip().lower() != dst.strip().lower():
                    continue
                row_rel = str(row.relation or "").strip().lower()
                if rel_l and row_rel != rel_l:
                    continue
                if row_rel not in ABUSE_RELATIONS:
                    continue
                return True, {
                    "db_edge_id": row.id,
                    "db_src": row.src,
                    "db_dst": row.dst,
                    "db_relation": row.relation,
                }
        return False, {"reason": "EDGE_NOT_IN_DB", "candidates": [(s, d, r) for s, d, r in candidates]}
    finally:
        if close_db:
            db.close()


# ---------------------------------------------------------------------------
# Per-category deterministic checks
# ---------------------------------------------------------------------------
def _check_asrep(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    combined = ctx["combined"].lower()
    if "$krb5asrep$" in combined:
        return "VERIFIED", "KRB5ASREP_HASH_PRESENT"
    if _has_truthy(maps, ["asrep", "asrep_roastable", "roastable", "asrep_roasted", "asrep_hash"]):
        return "VERIFIED", "ASREP_POSITIVE_FLAG"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, ["asrep", "asrep_roastable", "roastable", "asrep_roasted"]):
        return "REFUTED", "ASREP_NEGATIVE_FLAG"
    if _generic_negative(maps):
        return "REFUTED", "GENERIC_NEGATIVE"
    if _text_has_negative(ctx["excerpt"] or ctx["combined"], (
        "no asrep", "no krb5asrep", "not vulnerable", "no users found", "0 users found",
    )) and not _has_truthy(maps, ["asrep", "asrep_roastable"]):
        return "REFUTED", "NEGATIVE_TEXT"
    return "INCONCLUSIVE", "NO_ASREP_SIGNAL"


def _check_kerberoast(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    combined = ctx["combined"].lower()
    if "$krb5tgs$" in combined:
        return "VERIFIED", "KRB5TGS_HASH_PRESENT"
    if _has_truthy(maps, ["tgs", "kerberoastable", "kerberoast", "tgs_roasted", "kerberoast_hash"]):
        return "VERIFIED", "TGS_POSITIVE_FLAG"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, ["tgs", "kerberoastable", "kerberoast", "tgs_roasted"]):
        return "REFUTED", "TGS_NEGATIVE_FLAG"
    if _generic_negative(maps):
        return "REFUTED", "GENERIC_NEGATIVE"
    if _text_has_negative(ctx["excerpt"] or ctx["combined"], (
        "no kerberoast", "no tgs", "no users with spn", "not vulnerable", "0 users found",
    )) and not _has_truthy(maps, ["tgs", "kerberoastable"]):
        return "REFUTED", "NEGATIVE_TEXT"
    return "INCONCLUSIVE", "NO_TGS_SIGNAL"


def _check_acl(ctx: Dict[str, Any], finding: Any, evidence: Any, db) -> Tuple[str, str, Dict[str, Any]]:
    maps = ctx["maps"]
    # Controlled live ACL-write verification evidence:
    # {"acl_write_confirmed": True, "before" != "after", "verified": True}
    if _has_truthy(maps, ["acl_write_confirmed"]):
        before_val = None
        after_val = None
        have_before = False
        have_after = False
        for m in maps:
            if not have_before:
                v, ok = _field_present(m, ("before",))
                if ok:
                    before_val, have_before = v, True
            if not have_after:
                v, ok = _field_present(m, ("after",))
                if ok:
                    after_val, have_after = v, True
        if have_before and have_after:
            try:
                b_txt = (
                    json.dumps(before_val, default=str, sort_keys=True)
                    if isinstance(before_val, (dict, list))
                    else str(before_val)
                )
                a_txt = (
                    json.dumps(after_val, default=str, sort_keys=True)
                    if isinstance(after_val, (dict, list))
                    else str(after_val)
                )
            except Exception:
                b_txt, a_txt = str(before_val), str(after_val)
            if b_txt != a_txt and _has_truthy(maps, ["verified"]):
                meta: Dict[str, Any] = {
                    "path_present": True,
                    "acl_write_confirmed": True,
                    "before_after_diff": True,
                }
                for m in maps:
                    edge_val, edge_ok = _field_present(m, ("acl_edge",))
                    if edge_ok and edge_val:
                        meta["acl_edge"] = edge_val
                        break
                return "VERIFIED", "ACL_WRITE_CONFIRMED", meta
    path = None
    path_found = False
    for m in maps:
        if not isinstance(m, dict):
            continue
        lower = {str(k).lower(): v for k, v in m.items()}
        for key in ("path", "abuse_path", "acl_path"):
            if key in lower:
                path_found = True
                if _truthy(lower[key]):
                    path = lower[key]
                    break
        if path is not None:
            break
        for key in ("abuse_paths", "paths", "acl_paths"):
            if key in lower:
                path_found = True
                val = lower[key]
                if isinstance(val, list) and val:
                    path = val[0] if isinstance(val[0], dict) else val
                    break
                if isinstance(val, dict) and val:
                    path = val
                    break
        if path is not None:
            break
    has_abuse = _has_truthy(maps, ["has_abuse_path"])
    if path_found and _truthy(path):
        db_ok, db_meta = _acl_edge_in_db(ctx, path, maps, db)
        if db_ok or has_abuse:
            meta = {"path_present": True, "has_abuse_path": bool(has_abuse), "db_verified": bool(db_ok)}
            meta.update(db_meta or {})
            return "VERIFIED", "ACL_ABUSE_PATH_CONFIRMED", meta
        if _generic_negative(maps) or _has_explicit_false(maps, ["has_abuse_path"]):
            return "REFUTED", "NEGATIVE_EXPLICIT", db_meta or {}
        return "INCONCLUSIVE", "PATH_NOT_CORROBORATED", db_meta or {}
    if _has_explicit_false(maps, ["has_abuse_path"]) or _generic_negative(maps):
        return "REFUTED", "NO_ABUSE_PATH_NEGATIVE", {}
    if path_found and _is_explicit_false(path):
        return "REFUTED", "EMPTY_ABUSE_PATH", {}
    return "INCONCLUSIVE", "NO_ABUSE_PATH_EVIDENCE", {}


def _check_adcs(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = ["esc_flags", "esc", "esc_vulnerabilities"]
    if _has_truthy(maps, keys):
        return "VERIFIED", "ESC_FLAGS_PRESENT"
    if _has_any_key(maps, keys):
        # Key present but empty/None/false -> explicit negative
        return "REFUTED", "ESC_FLAGS_EMPTY"
    if _generic_negative(maps):
        return "REFUTED", "GENERIC_NEGATIVE"
    if _generic_positive(maps) and _has_truthy(maps, ["vulnerabilities", "vulnerable"]):
        return "VERIFIED", "VULNERABILITIES_PRESENT"
    return "INCONCLUSIVE", "NO_ESC_FLAGS"


def _check_delegation(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = [
        "delegation", "delegation_findings", "delegations", "delegation_type",
        "trusted_for_delegation", "trustedfordelegation", "unconstraineddelegation",
        "constrained_delegation", "rbcd", "allowedtodelegate", "allowed_to_delegate_to",
        "msds-allowedtodelegateto", "msds-allowedtodelegate", "msds_allowed_to_delegate_to",
        "allowedtoact",
        "allowed_to_act", "msds-allowedtoactonbehalfofotheridentity",
    ]
    if _has_truthy(maps, keys):
        return "VERIFIED", "DELEGATION_FIELD_PRESENT"
    for _k, v in _iter_kv(maps, ["type", "kind"]):
        if str(v or "").strip().lower() in ("unconstrained", "constrained", "rbcd", "delegation"):
            return "VERIFIED", "DELEGATION_TYPE_PRESENT"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, keys) or _generic_negative(maps):
        return "REFUTED", "DELEGATION_NEGATIVE"
    return "INCONCLUSIVE", "NO_DELEGATION_SIGNAL"


def _check_trust(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = ["trusts", "trust", "trust_abuse", "trust_findings", "trusted_domains"]
    if _has_truthy(maps, keys):
        return "VERIFIED", "TRUST_PRESENT"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, keys) or _generic_negative(maps):
        return "REFUTED", "TRUST_NEGATIVE"
    return "INCONCLUSIVE", "NO_TRUST_SIGNAL"


def _check_password_policy(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = [
        "password_policy", "passwordpolicy", "password_policy_json", "policy",
        "password_policy_result", "weak_password_policy",
    ]
    if _has_truthy(maps, keys):
        return "VERIFIED", "PASSWORD_POLICY_PRESENT"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, keys) or _generic_negative(maps):
        return "REFUTED", "PASSWORD_POLICY_NEGATIVE"
    return "INCONCLUSIVE", "NO_PASSWORD_POLICY_SIGNAL"


def _signing_weak_value(v: Any) -> bool:
    if v is False:
        return True
    if isinstance(v, str):
        return v.strip().lower() in (
            "false", "0", "no", "off", "disabled", "not_required", "notrequired", "none", "optional",
        )
    return False


def _signing_strong_value(v: Any) -> bool:
    if v is True:
        return True
    if isinstance(v, str):
        return v.strip().lower() in ("true", "1", "yes", "on", "required", "enabled", "mandatory")
    return False


def _check_smb_signing(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    positive_keys = [
        "smb_signing_relay", "relayable", "signing_vulnerable", "smb_vulnerable",
        "signing_disabled", "relay_exposure",
    ]
    if _has_truthy(maps, positive_keys):
        return "VERIFIED", "RELAY_EXPOSURE_FLAG"
    for _k, v in _iter_kv(maps, ["smb_signing", "signing", "signing_required"]):
        if _signing_weak_value(v):
            return "VERIFIED", "SIGNING_WEAK_OR_DISABLED"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    for _k, v in _iter_kv(maps, ["smb_signing", "signing", "signing_required"]):
        if _signing_strong_value(v):
            return "REFUTED", "SIGNING_REQUIRED_ENABLED"
    if _has_explicit_false(maps, positive_keys) or _generic_negative(maps):
        return "REFUTED", "SIGNING_NEGATIVE"
    return "INCONCLUSIVE", "NO_SIGNING_SIGNAL"


def _check_gpo(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = ["gpo_abuse", "gpos", "gpo", "gpo_paths", "gpos_abused", "gpo_vulnerable"]
    if _has_truthy(maps, keys):
        return "VERIFIED", "GPO_ABUSE_PRESENT"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, keys) or _generic_negative(maps):
        return "REFUTED", "GPO_ABUSE_NEGATIVE"
    return "INCONCLUSIVE", "NO_GPO_SIGNAL"


def _check_laps(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = ["laps_exposure", "laps_exposed", "laps_readable", "readlapspassword", "laps", "laps_principals"]
    if _has_truthy(maps, keys):
        return "VERIFIED", "LAPS_EXPOSURE_PRESENT"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, keys) or _generic_negative(maps):
        return "REFUTED", "LAPS_NEGATIVE"
    return "INCONCLUSIVE", "NO_LAPS_SIGNAL"


def _check_session(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = [
        "session_hijack", "session_hijack_exposure", "sessions", "has_session",
        "hijackable_sessions", "sessions_found",
    ]
    if _has_truthy(maps, keys):
        return "VERIFIED", "SESSION_HIJACK_PRESENT"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, keys) or _generic_negative(maps):
        return "REFUTED", "SESSION_HIJACK_NEGATIVE"
    return "INCONCLUSIVE", "NO_SESSION_SIGNAL"


def _check_defender(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = [
        "defender_exposure", "defender_exposed", "defender_disabled", "defender_exclusions",
        "defender_signals", "defender",
    ]
    if _has_truthy(maps, keys):
        return "VERIFIED", "DEFENDER_EXPOSURE_PRESENT"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, keys) or _generic_negative(maps):
        return "REFUTED", "DEFENDER_NEGATIVE"
    return "INCONCLUSIVE", "NO_DEFENDER_SIGNAL"


def _check_anon_ldap(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = [
        "anon_ldap", "anonymous_bind", "anon_enum", "anonymous_ldap",
        "anonymous_bind_allowed", "ldap_anon", "anon_ldap_enum",
    ]
    if _has_truthy(maps, keys):
        return "VERIFIED", "ANON_LDAP_POSITIVE"
    if _has_truthy(maps, ["entries", "ldap_entries", "rootdse_entries"]):
        return "VERIFIED", "LDAP_ENTRIES_PRESENT"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, keys) or _generic_negative(maps):
        return "REFUTED", "ANON_LDAP_NEGATIVE"
    return "INCONCLUSIVE", "NO_ANON_LDAP_SIGNAL"


def _check_username_enum(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    keys = [
        "username_enum", "usernames", "usernames_found", "users_enumerated",
        "enum_users", "enumerated_users",
    ]
    if _has_truthy(maps, keys):
        return "VERIFIED", "USERNAME_ENUM_POSITIVE"
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _has_explicit_false(maps, keys) or _generic_negative(maps):
        return "REFUTED", "USERNAME_ENUM_NEGATIVE"
    return "INCONCLUSIVE", "NO_USERNAME_ENUM_SIGNAL"


def _check_generic(ctx: Dict[str, Any]) -> Tuple[str, str]:
    maps = ctx["maps"]
    if _generic_positive(maps):
        return "VERIFIED", "GENERIC_VERIFIED"
    if _generic_negative(maps):
        return "REFUTED", "GENERIC_NEGATIVE"
    if _has_explicit_false(
        maps,
        ["verified", "vulnerable", "confirmed", "positive", "result", "found"],
    ):
        return "REFUTED", "GENERIC_EXPLICIT_FALSE"
    return "INCONCLUSIVE", "NO_DETERMINISTIC_SIGNAL"


_CHECK_FUNCS = {
    "ANON_LDAP_ENUM": _check_anon_ldap,
    "USERNAME_ENUM": _check_username_enum,
    "ASREP_ROASTABLE": _check_asrep,
    "KERBEROASTABLE": _check_kerberoast,
    "PASSWORD_POLICY": _check_password_policy,
    "SMB_SIGNING_RELAY": _check_smb_signing,
    "DELEGATION": _check_delegation,
    "ADCS_ESC": _check_adcs,
    "GPO_ABUSE": _check_gpo,
    "TRUST_ABUSE": _check_trust,
    "LAPS_EXPOSURE": _check_laps,
    "SESSION_HIJACK_EXPOSURE": _check_session,
    "DEFENDER_EXPOSURE": _check_defender,
}


def _verify(
    category: str,
    oracle_name: str,
    finding: Any,
    evidence: Any,
    db=None,
) -> OracleResult:
    ctx = _context(finding, evidence)
    if evidence is None:
        return _result("INCONCLUSIVE", oracle_name, category, ctx, "MISSING_EVIDENCE")
    if ctx.get("platform") != "AD":
        return _result(
            "INCONCLUSIVE", oracle_name, category, ctx,
            f"PLATFORM_MISMATCH:{ctx.get('platform') or 'UNKNOWN'}",
        )
    cat = (category or "*").upper()
    try:
        if cat == "ACL_ABUSE_PATH":
            verdict, reason, extra = _check_acl(ctx, finding, evidence, db)
            return _result(verdict, oracle_name, category, ctx, reason, extra)
        fn = _CHECK_FUNCS.get(cat, _check_generic)
        verdict, reason = fn(ctx)
        return _result(verdict, oracle_name, category, ctx, reason)
    except Exception as ex:
        return _result("INCONCLUSIVE", oracle_name, category, ctx, f"ORACLE_ERROR: {ex}")


def _make_oracle(category: str):
    cat = (category or "*").upper()
    oracle_name = _ORACLE_NAMES.get(cat, f"AD_{cat}_ORACLE")

    def oracle(finding, evidence, db=None):
        return _verify(cat, oracle_name, finding, evidence, db)

    oracle.__name__ = f"ad_{cat.lower().replace('*', 'domain')}_oracle"
    oracle.__doc__ = f"Deterministic AD oracle for {cat}."
    oracle._ad_category = cat
    oracle._ad_oracle_name = oracle_name
    return oracle


for _cat in AD_CATEGORIES:
    register_oracle("AD", _cat, _make_oracle(_cat))
register_oracle("AD", "*", _make_oracle("*"))
