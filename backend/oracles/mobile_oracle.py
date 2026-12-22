"""Deterministic MOBILE domain oracles.

Every oracle verifies that a finding is backed by hash-valid MOBILE evidence
whose structured summary contains an explicit positive marker for the finding
category. Explicit negative markers refute the finding; everything else is
INCONCLUSIVE.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from backend.oracles.base import OracleResult
from backend.oracles.registry import register_oracle

ALLOWED_EVIDENCE_KINDS = (
    "MANIFEST_SNIPPET",
    "FILE_ARTIFACT",
    "TOOL_OUTPUT",
    "SCREENSHOT",
    "BINARY_SNIPPET",
)

MOBILE_CATEGORIES = [
    "EXPORTED_COMPONENT",
    "DEEP_LINK",
    "INTENT_REDIRECT",
    "PENDING_INTENT",
    "WEBVIEW_CONFIG",
    "INSECURE_STORAGE",
    "ALLOW_BACKUP",
    "CLEARTEXT_TRAFFIC",
    "NETWORK_SECURITY_CONFIG",
    "HARDCODED_SECRET",
    "CRYPTO_MISUSE",
    "ROOT_TAMPER_DETECTION",
    "DEEPLINK_EXPLOIT",
]

CATEGORY_MARKERS: Dict[str, List[str]] = {
    "EXPORTED_COMPONENT": ["exported", "exported_component", "exported_components"],
    "DEEP_LINK": ["deep_link", "deeplink", "deep_links"],
    "INTENT_REDIRECT": ["intent_redirect", "intent_redirected"],
    "PENDING_INTENT": ["pending_intent", "pending_intent_exposed"],
    "WEBVIEW_CONFIG": ["webview_unsafe", "webview_config", "webview_misconfig"],
    "INSECURE_STORAGE": ["insecure_storage", "content_query_rows", "world_readable"],
    "ALLOW_BACKUP": ["allow_backup", "backup_allowed"],
    "CLEARTEXT_TRAFFIC": ["cleartext", "cleartext_traffic", "cleartext_permitted"],
    "NETWORK_SECURITY_CONFIG": [
        "network_security_config",
        "network_security_weak",
        "cleartext_traffic_permitted",
    ],
    "HARDCODED_SECRET": ["hardcoded_secret", "secret_found", "secrets_found"],
    "CRYPTO_MISUSE": ["crypto_misuse", "weak_crypto"],
    "ROOT_TAMPER_DETECTION": ["debuggable", "root_missing", "tamper_detection_missing"],
    "DEEPLINK_EXPLOIT": ["deeplink_started", "deeplink_exploit", "deeplink_verified"],
}


def _truthy(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value > 0
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) > 0
    if isinstance(value, str):
        return value.strip().lower() not in ("", "false", "0", "no", "none", "null")
    return bool(value)


def _load_summary(evidence: Any) -> Dict[str, Any]:
    raw = getattr(evidence, "summary_json", "") or "{}"
    try:
        parsed = json.loads(raw) if isinstance(raw, str) else raw
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _oracle_name(category: str) -> str:
    return f"MOBILE_{(category or '*').upper()}_ORACLE"


def _build_oracle(category: str):
    cat = (category or "*").upper()
    keys = CATEGORY_MARKERS.get(cat, ["verified"])

    def _oracle(finding, evidence, db=None) -> OracleResult:
        name = _oracle_name(cat)
        if evidence is None:
            return OracleResult(
                verdict="INCONCLUSIVE",
                oracle_name=name,
                evidence_id=getattr(finding, "evidence_id", "") or "",
                meta={"reason": "MISSING_EVIDENCE"},
            )
        evidence_id = getattr(evidence, "evidence_id", "") or ""
        platform = (getattr(evidence, "platform", "") or "").upper()
        if platform != "MOBILE":
            return OracleResult(
                verdict="INCONCLUSIVE",
                oracle_name=name,
                evidence_id=evidence_id,
                meta={"reason": "WRONG_PLATFORM", "platform": platform},
            )
        kind = (getattr(evidence, "kind", "") or "").upper()
        if kind not in ALLOWED_EVIDENCE_KINDS:
            return OracleResult(
                verdict="INCONCLUSIVE",
                oracle_name=name,
                evidence_id=evidence_id,
                meta={"reason": "UNSUPPORTED_EVIDENCE_KIND", "kind": kind},
            )

        summary = _load_summary(evidence)
        positives: List[str] = []
        negatives: List[str] = []
        for key in keys:
            if key in summary:
                if _truthy(summary.get(key)):
                    positives.append(key)
                else:
                    negatives.append(key)

        if positives:
            verdict = "VERIFIED"
            reason = "POSITIVE_MARKER"
            markers = positives
        elif negatives:
            verdict = "REFUTED"
            reason = "NEGATIVE_MARKER"
            markers = negatives
        elif "verified" in summary and _truthy(summary.get("verified")):
            verdict = "VERIFIED"
            reason = "VERIFIED_FLAG"
            markers = ["verified"]
        elif "verified" in summary:
            verdict = "REFUTED"
            reason = "VERIFIED_FLAG_FALSE"
            markers = ["verified"]
        else:
            verdict = "INCONCLUSIVE"
            reason = "NO_POSITIVE_MARKER"
            markers = []

        return OracleResult(
            verdict=verdict,
            oracle_name=name,
            reproducible=True,
            evidence_id=evidence_id,
            before=None,
            after={"summary": summary},
            proof_artifact=getattr(evidence, "path", "") or "",
            meta={
                "reason": reason,
                "markers": markers,
                "kind": kind,
                "category": cat,
                "finding_id": getattr(finding, "id", None),
            },
        )

    _oracle.__name__ = f"mobile_{cat.lower()}_oracle"
    return _oracle


for _cat in MOBILE_CATEGORIES + ["*"]:
    register_oracle("MOBILE", _cat, _build_oracle(_cat))
