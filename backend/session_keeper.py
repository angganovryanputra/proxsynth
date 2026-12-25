"""
Proxsynth MCP - Session Keep-Alive / Heartbeat Worker
Maintains authenticated sessions and prevents cookie/token expiration during long pentest operations.
"""

import json
import time
import asyncio
from datetime import datetime, timezone
from typing import Optional, Dict, Any
import httpx

from backend.database import SessionLocal, ActiveSession

_keeper_task: Optional[asyncio.Task] = None
_is_running: bool = False
_interval_seconds: int = 120
_last_run_timestamp: Optional[str] = None
_last_summary: Dict[str, Any] = {"pings_sent": 0, "success_count": 0, "fail_count": 0}


def _is_response_alive(resp: httpx.Response) -> bool:
    """Returns True only when the heartbeat response indicates an active, non-expired session."""
    if resp.status_code in (401, 403) or resp.status_code >= 500:
        return False
    if "/login" in str(resp.url).lower():
        return False
    for hist_resp in getattr(resp, "history", []) or []:
        loc = hist_resp.headers.get("location", "")
        if "/login" in loc.lower():
            return False
    return True


def _persist_refreshed_cookies(
    session_record: ActiveSession,
    state_data: Dict[str, Any],
    resp: httpx.Response,
    client: httpx.AsyncClient,
) -> None:
    """Persists any refreshed Set-Cookie values back into ActiveSession encrypted state."""
    responses = list(getattr(resp, "history", []) or []) + [resp]
    has_set_cookie = any(r.headers.get_list("set-cookie") for r in responses)
    if not has_set_cookie or not client.cookies:
        return

    cookie_map: Dict[str, Dict[str, Any]] = {}
    for c in state_data.get("cookies", []) or []:
        if isinstance(c, dict) and c.get("name"):
            cookie_map[c["name"]] = dict(c)

    for cookie in client.cookies.jar:
        cookie_map[cookie.name] = {
            "name": cookie.name,
            "value": cookie.value,
            "domain": cookie.domain or session_record.domain,
            "path": cookie.path or "/",
        }

    updated_state = dict(state_data)
    updated_state["cookies"] = list(cookie_map.values())
    updated_state["updated_at"] = datetime.now().isoformat()
    session_record.set_encrypted_state(updated_state)


async def _send_heartbeat(
    session_record: ActiveSession,
    state_data: Dict[str, Any],
    url: str,
    headers: Dict[str, str],
) -> bool:
    async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=4.0, proxy=None, trust_env=False) as client:
        resp = await client.head(url, headers=headers)
        if resp.status_code == 405:
            resp = await client.get(url, headers=headers)
        if not _is_response_alive(resp):
            return False
        _persist_refreshed_cookies(session_record, state_data, resp, client)
        return True


async def _ping_session(session_record: ActiveSession) -> bool:
    """Sends a lightweight HEAD probe using active cookies/tokens to keep the session alive."""
    domain = session_record.domain
    if not domain:
        return False

    url = f"https://{domain}/" if not domain.startswith("http") else domain
    data: Dict[str, Any] = {}
    cookies: Dict[str, str] = {}
    auth_headers: Dict[str, str] = {}
    bearer_token = ""
    try:
        data = session_record.get_decrypted_state() or {}
        for c in data.get("cookies", []):
            name = c.get("name")
            val = c.get("value")
            if name and val:
                cookies[name] = val
        if isinstance(data.get("auth_headers"), dict):
            auth_headers = dict(data["auth_headers"])
        bearer_token = (data.get("bearer_token") or "").strip()
    except Exception:
        pass

    from backend.user_agents import get_random_user_agent

    headers: Dict[str, str] = {"User-Agent": get_random_user_agent()}
    if cookies:
        headers["Cookie"] = "; ".join([f"{k}={v}" for k, v in cookies.items()])
    for k, v in auth_headers.items():
        headers[k] = v
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"

    # Never downgrade to http:// on failure: that would leak session cookies/Authorization
    # in cleartext and mask a TLS interception/expiry failure. Fail the heartbeat instead.
    try:
        return await _send_heartbeat(session_record, data, url, headers)
    except Exception:
        return False


async def _keepalive_loop():
    """Background polling loop executing periodic heartbeats."""
    global _is_running, _last_run_timestamp, _last_summary
    _is_running = True

    try:
        while _is_running:
            db = SessionLocal()
            try:
                sessions = db.query(ActiveSession).filter(ActiveSession.is_active == True).all()
                if sessions:
                    ping_tasks = [_ping_session(s) for s in sessions]
                    results = await asyncio.gather(*ping_tasks, return_exceptions=True)
                    success = 0
                    failed = 0
                    for s, res in zip(sessions, results):
                        if res is True:
                            success += 1
                            s.updated_at = datetime.now()
                        else:
                            failed += 1
                    if success > 0:
                        db.commit()
                else:
                    success = 0
                    failed = 0
                _last_run_timestamp = datetime.now().isoformat()
                _last_summary = {
                    "pings_sent": len(sessions),
                    "success_count": success,
                    "fail_count": failed
                }
            except Exception:
                db.rollback()
            finally:
                db.close()

            # Sleep interval with interruptible check
            for _ in range(_interval_seconds):
                if not _is_running:
                    break
                await asyncio.sleep(1)
    except asyncio.CancelledError:
        pass


def start_session_keeper(interval: int = 120):
    """Starts the background session keeper worker task."""
    global _keeper_task, _is_running, _interval_seconds
    _interval_seconds = max(30, interval)
    if _keeper_task and not _keeper_task.done():
        return
    _is_running = True
    _keeper_task = asyncio.create_task(_keepalive_loop())


def stop_session_keeper():
    """Stops the background session keeper worker task."""
    global _keeper_task, _is_running
    _is_running = False
    if _keeper_task and not _keeper_task.done():
        _keeper_task.cancel()
    _keeper_task = None


def get_session_keeper_status() -> Dict[str, Any]:
    """Returns the operational status of the session keepalive service."""
    return {
        "running": _is_running and (_keeper_task is not None and not _keeper_task.done()),
        "interval_seconds": _interval_seconds,
        "last_run": _last_run_timestamp,
        "last_summary": _last_summary
    }
