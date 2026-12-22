"""Oracle base types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class OracleResult:
    verdict: str  # VERIFIED | REFUTED | INCONCLUSIVE
    oracle_name: str = ""
    reproducible: bool = True
    evidence_id: str = ""
    before: Optional[Any] = None
    after: Optional[Any] = None
    proof_artifact: str = ""
    meta: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "oracle_name": self.oracle_name,
            "reproducible": bool(self.reproducible),
            "evidence_id": self.evidence_id,
            "before": self.before,
            "after": self.after,
            "proof_artifact": self.proof_artifact,
            "meta": self.meta,
        }


def normalize_oracle_result(res: Any, default_name: str = "") -> Dict[str, Any]:
    if isinstance(res, OracleResult):
        return res.to_dict()
    if isinstance(res, dict):
        out = dict(res)
        out.setdefault("verdict", "INCONCLUSIVE")
        out.setdefault("oracle_name", default_name)
        out.setdefault("reproducible", True)
        out.setdefault("evidence_id", "")
        out.setdefault("before", None)
        out.setdefault("after", None)
        out.setdefault("proof_artifact", "")
        out.setdefault("meta", {})
        return out
    return OracleResult(verdict="INCONCLUSIVE", oracle_name=default_name).to_dict()
