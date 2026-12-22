"""HTTP oracle adapter: wraps the existing verification gate for registry callers."""
from __future__ import annotations

import asyncio
from typing import Any, Dict, Optional

from backend.oracles.base import OracleResult


async def verify_http_finding(finding_id: int, project: Optional[str] = None) -> Dict[str, Any]:
    try:
        from backend.verification_gate import verify_vulnerability_candidate
    except Exception as ex:
        return OracleResult(verdict="INCONCLUSIVE", oracle_name="HTTP_ORACLE", meta={"reason": str(ex)}).to_dict()
    try:
        res = await verify_vulnerability_candidate(finding_id=finding_id, project=project)
        return res if isinstance(res, dict) else OracleResult(verdict="INCONCLUSIVE", oracle_name="HTTP_ORACLE").to_dict()
    except Exception as ex:
        return OracleResult(verdict="INCONCLUSIVE", oracle_name="HTTP_ORACLE", meta={"reason": str(ex)}).to_dict()


def verify_http_finding_sync(finding_id: int, project: Optional[str] = None) -> Dict[str, Any]:
    return asyncio.run(verify_http_finding(finding_id, project=project))
