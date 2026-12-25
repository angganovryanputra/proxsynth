"""
Proxsynth - Scope- and route-reality-guarded HTTP helpers for autonomous probes.

Autonomous probing code constructs URLs dynamically (open-redirect probes, CORS
origin requests, XXE parser probes, exploit-chain hops, ...). Every such request
passes through this module so that:

  1. Project scope guardrails are honored via intercept_manager.async_check_scope
     (anti-self-loopback is always active; explicit allow/deny rules apply when
     the project's ``scope_enabled`` flag is set).
  2. Route-reality filtering via route_reality_filter.is_endpoint_observed_in_graph
     keeps speculative probes from reaching hosts or routes that were never
     observed in the project attack graph.

A ``ScopeBlockedError`` means "probe not applicable for this target", never a
finding. Callers should treat it as an UNTESTED/NOT_APPLICABLE outcome.
"""

import logging
from typing import Any, Dict, Optional, Tuple

import httpx

from backend.database import SessionLocal

logger = logging.getLogger("proxsynth.scoped_http")


class ScopeBlockedError(Exception):
    """Raised when a probe URL is outside scope or not observed in the attack graph."""

    def __init__(self, url: str, reason: str):
        self.url = url
        self.reason = reason or "Probe URL blocked by scope/route guard."
        super().__init__(f"{self.url}: {self.reason}")


async def _evaluate(project: str, url: str, db, require_observed: bool) -> Tuple[bool, Optional[str]]:
    if not url:
        return False, "Probe URL is empty."
    if not url.startswith(("http://", "https://")):
        return False, f"Probe URL is not an HTTP(S) URL: {url!r}"

    clean_project = (project or "default").strip().lower()
    if clean_project in ("", "all", "*", "any", "global"):
        clean_project = "default"

    # EngagementScope domain guard (allowlists only; permissive when no scope row exists).
    try:
        from backend.scope_policy import check as _engagement_scope_check
        _es = _engagement_scope_check(clean_project, url, "web")
        if not _es.get("allowed"):
            return False, _es.get("reason") or "Blocked by EngagementScope policy."
    except Exception as ex:
        return False, f"EngagementScope evaluation error: {ex}"

    try:
        from backend.intercept_manager import async_check_scope
        allowed, reason = await async_check_scope(clean_project, url, db)
        if not allowed:
            return False, reason or "Blocked by project scope guardrails."
    except ScopeBlockedError:
        raise
    except Exception as ex:
        # A broken scope evaluator must fail closed for autonomous probes.
        logger.debug(f"Scope evaluation failed for {url}: {ex}")
        return False, f"Scope evaluation error: {ex}"

    if require_observed:
        try:
            from backend.route_reality_filter import is_endpoint_observed_in_graph
            observed, obs_reason = is_endpoint_observed_in_graph(url, clean_project, db)
            if not observed:
                return False, obs_reason or "Route was not observed in the attack graph."
        except Exception as ex:
            logger.debug(f"Route reality check failed for {url}: {ex}")
            return False, f"Route reality check error: {ex}"

    return True, None


async def ensure_probe_allowed(
    project: str,
    url: str,
    *,
    db=None,
    require_observed: bool = True,
) -> Tuple[bool, Optional[str]]:
    """Returns (allowed, reason). Opens its own DB session when one is not supplied."""
    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True
    try:
        return await _evaluate(project, url, db, require_observed)
    finally:
        if close_db:
            db.close()


async def assert_probe_allowed(
    project: str,
    url: str,
    *,
    db=None,
    require_observed: bool = True,
) -> None:
    """Raises ScopeBlockedError when the probe URL is outside scope or unobserved."""
    allowed, reason = await ensure_probe_allowed(
        project, url, db=db, require_observed=require_observed
    )
    if not allowed:
        raise ScopeBlockedError(url, reason or "Probe blocked by scope/route guard.")


async def scoped_request(
    project: str,
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, Any]] = None,
    content: Optional[Any] = None,
    json_body: Optional[Any] = None,
    data: Optional[Any] = None,
    timeout: float = 8.0,
    follow_redirects: bool = False,
    require_observed: bool = True,
    client: Optional[httpx.AsyncClient] = None,
) -> httpx.Response:
    """Scope-checked HTTP request for autonomous probes.

    Raises ScopeBlockedError before any packet leaves the process when the URL is
    blocked. Every redirect hop is re-validated against scope and route-reality
    rules; network errors propagate as httpx exceptions to the caller.
    """
    await assert_probe_allowed(project, url, require_observed=require_observed)

    try:
        from backend.custom_headers import apply_custom_headers, request_with_safe_redirects
        out_headers = apply_custom_headers(dict(headers or {}), project, url)
    except Exception:
        apply_custom_headers = None  # type: ignore[assignment]
        request_with_safe_redirects = None  # type: ignore[assignment]
        out_headers = headers or {}

    request_kwargs: Dict[str, Any] = {
        "method": (method or "GET").upper(),
        "url": url,
        "headers": out_headers,
    }
    if params:
        request_kwargs["params"] = params
    if content is not None:
        request_kwargs["content"] = content
    if json_body is not None:
        request_kwargs["json"] = json_body
    if data is not None:
        request_kwargs["data"] = data

    async def _hop_scope_checker(proj: str, target_url: str, db: Any):
        return await ensure_probe_allowed(
            proj, target_url, db=db, require_observed=require_observed
        )

    async def _send_with(http_client: httpx.AsyncClient) -> httpx.Response:
        if request_with_safe_redirects is not None:
            return await request_with_safe_redirects(
                http_client,
                request_kwargs["method"],
                request_kwargs["url"],
                headers=request_kwargs["headers"],
                content=request_kwargs.get("content"),
                params=request_kwargs.get("params"),
                json_body=request_kwargs.get("json"),
                data=request_kwargs.get("data"),
                project=project,
                follow_redirects=follow_redirects,
                scope_checker=_hop_scope_checker,
                check_initial_scope=False,
                timeout=timeout,
            )
        # Fail closed if the redirect-safe helper cannot be imported.
        raise ScopeBlockedError(url, "Redirect-safe scope helper unavailable")

    if client is not None:
        return await _send_with(client)
    async with httpx.AsyncClient(
        verify=False,
        follow_redirects=False,
        timeout=timeout,
    ) as local_client:
        return await _send_with(local_client)
