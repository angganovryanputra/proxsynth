"""
Per-project custom HTTP headers (bug bounty / program headers).

Values are encrypted at rest via backend.security_utils.encrypt_secret and never
returned in plaintext by default when marked secret. Headers are injected into
outbound traffic (proxy, repeater, MCP, scanners, browser) only when the caller
did not already supply a header with the same name (case-insensitive).
"""

from __future__ import annotations

import fnmatch
import json
import re
import urllib.parse
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Union

from sqlalchemy import func

from backend.database import SessionLocal, ProjectHeader
from backend.security_utils import encrypt_secret, decrypt_secret

# RFC 7230 token: 1*tchar
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_MAX_HEADER_NAME_LEN = 128
_MAX_HEADER_VALUE_LEN = 8192


def normalize_project(project: Optional[str]) -> str:
    return (project or "default").strip().lower() or "default"


def normalize_header_name(name: Any) -> str:
    """Validates an RFC token header name and returns the stripped original casing."""
    if name is None:
        raise ValueError("Header name is required")
    raw = str(name)
    if "\r" in raw or "\n" in raw:
        raise ValueError("Header name must not contain CR/LF")
    text = raw.strip()
    if not text:
        raise ValueError("Header name cannot be empty")
    if len(text) > _MAX_HEADER_NAME_LEN:
        raise ValueError(f"Header name exceeds {_MAX_HEADER_NAME_LEN} characters")
    if not _HEADER_NAME_RE.match(text):
        raise ValueError("Header name contains invalid characters (must be an RFC 7230 token)")
    return text


def normalize_header_value(value: Any) -> str:
    """Validates a header value (no CR/LF, bounded length) and returns it trimmed."""
    if value is None:
        raise ValueError("Header value is required")
    text = str(value)
    if "\r" in text or "\n" in text:
        raise ValueError("Header value must not contain CR/LF")
    if len(text) > _MAX_HEADER_VALUE_LEN:
        raise ValueError(f"Header value exceeds {_MAX_HEADER_VALUE_LEN} characters")
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Header value cannot be empty")
    return cleaned


def normalize_patterns(patterns: Any) -> List[str]:
    """Normalizes host patterns from a list or comma/newline separated string."""
    if patterns is None:
        return []
    items: Iterable[Any]
    if isinstance(patterns, str):
        items = re.split(r"[,\n\r]+", patterns)
    elif isinstance(patterns, (list, tuple, set)):
        items = patterns
    else:
        raise ValueError("host_patterns must be a list or comma-separated string")
    out: List[str] = []
    seen = set()
    for item in items:
        if item is None:
            continue
        pat = str(item).strip().lower()
        if not pat or pat in seen:
            continue
        seen.add(pat)
        out.append(pat)
    return out


def _extract_host(url_or_host: Optional[str]) -> str:
    raw = str(url_or_host or "").strip()
    if not raw:
        return ""
    try:
        if "://" in raw:
            host = urllib.parse.urlsplit(raw).hostname or ""
        else:
            candidate = raw
            if "/" in candidate:
                candidate = candidate.split("/", 1)[0]
            if "?" in candidate:
                candidate = candidate.split("?", 1)[0]
            if "#" in candidate:
                candidate = candidate.split("#", 1)[0]
            if "@" in candidate:
                candidate = candidate.rsplit("@", 1)[-1]
            host = urllib.parse.urlsplit("//" + candidate).hostname or ""
    except Exception:
        host = ""
    return host.strip().strip(".").lower()


def _pattern_matches(host: str, pattern: str) -> bool:
    if not pattern or not host:
        return False
    if pattern == "*":
        return True
    if pattern.startswith("*."):
        base = pattern[2:]
        return bool(base) and host.endswith("." + base) and host != base
    if pattern.startswith("."):
        base = pattern[1:]
        return bool(base) and (host == base or host.endswith("." + base))
    if any(ch in pattern for ch in "*?["):
        return fnmatch.fnmatchcase(host, pattern)
    return host == pattern


def _row_to_header(row: ProjectHeader, include_value: bool = False) -> Dict[str, Any]:
    return row.to_dict(include_value=include_value)


def upsert_project_header(
    project: str,
    name: str,
    value: Optional[str],
    *,
    match_patterns: Any = None,
    is_secret: Optional[bool] = None,
    enabled: Optional[bool] = None,
    priority: Optional[int] = None,
) -> Dict[str, Any]:
    proj = normalize_project(project)
    clean_name = normalize_header_name(name)
    clean_value = normalize_header_value(value) if value is not None else None
    patterns = normalize_patterns(match_patterns) if match_patterns is not None else None
    try:
        priority_int = int(priority) if priority is not None else None
    except Exception:
        raise ValueError("priority must be an integer")

    db = SessionLocal()
    try:
        row = (
            db.query(ProjectHeader)
            .filter(
                ProjectHeader.project == proj,
                func.lower(ProjectHeader.name) == clean_name.lower(),
            )
            .first()
        )
        now = datetime.now()
        if row is not None:
            if clean_value is not None:
                row.value_enc = encrypt_secret(clean_value)
            if patterns is not None:
                row.match_patterns_json = json.dumps(patterns)
            if is_secret is not None:
                row.is_secret = bool(is_secret)
            if enabled is not None:
                row.enabled = bool(enabled)
            if priority_int is not None:
                row.priority = priority_int
            row.updated_at = now
        else:
            if clean_value is None:
                raise ValueError("Header value is required when creating a header")
            row = ProjectHeader(
                project=proj,
                name=clean_name,
                value_enc=encrypt_secret(clean_value),
                match_patterns_json=json.dumps(patterns or []),
                is_secret=bool(is_secret) if is_secret is not None else False,
                enabled=bool(enabled) if enabled is not None else True,
                priority=priority_int if priority_int is not None else 50,
                created_at=now,
                updated_at=now,
            )
            db.add(row)
        db.commit()
        db.refresh(row)
        return row.to_dict(include_value=False)
    except ValueError:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def list_project_headers(project: str, include_values: bool = False) -> List[Dict[str, Any]]:
    proj = normalize_project(project)
    db = SessionLocal()
    try:
        rows = (
            db.query(ProjectHeader)
            .filter(ProjectHeader.project == proj)
            .order_by(ProjectHeader.priority.desc(), ProjectHeader.name.asc())
            .all()
        )
        return [r.to_dict(include_value=bool(include_values)) for r in rows]
    finally:
        db.close()


def update_project_header(project: str, header_id: int, **fields: Any) -> Optional[Dict[str, Any]]:
    proj = normalize_project(project)
    db = SessionLocal()
    try:
        row = (
            db.query(ProjectHeader)
            .filter(ProjectHeader.project == proj, ProjectHeader.id == int(header_id))
            .first()
        )
        if row is None:
            return None
        if "name" in fields and fields.get("name") is not None:
            clean_name = normalize_header_name(fields["name"])
            dup = (
                db.query(ProjectHeader)
                .filter(
                    ProjectHeader.project == proj,
                    func.lower(ProjectHeader.name) == clean_name.lower(),
                    ProjectHeader.id != row.id,
                )
                .first()
            )
            if dup is not None:
                raise ValueError("A header with that name already exists for this project")
            row.name = clean_name
        if "value" in fields and fields.get("value") is not None:
            row.value_enc = encrypt_secret(normalize_header_value(fields["value"]))
        if "host_patterns" in fields and fields.get("host_patterns") is not None:
            row.match_patterns_json = json.dumps(normalize_patterns(fields["host_patterns"]))
        if "match_patterns" in fields and fields.get("match_patterns") is not None:
            row.match_patterns_json = json.dumps(normalize_patterns(fields["match_patterns"]))
        if "is_secret" in fields and fields.get("is_secret") is not None:
            row.is_secret = bool(fields["is_secret"])
        if "enabled" in fields and fields.get("enabled") is not None:
            row.enabled = bool(fields["enabled"])
        if "priority" in fields and fields.get("priority") is not None:
            try:
                row.priority = int(fields["priority"])
            except Exception:
                raise ValueError("priority must be an integer")
        row.updated_at = datetime.now()
        db.commit()
        db.refresh(row)
        return row.to_dict(include_value=False)
    except ValueError:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def delete_project_header(project: str, header_id: int) -> bool:
    proj = normalize_project(project)
    db = SessionLocal()
    try:
        row = (
            db.query(ProjectHeader)
            .filter(ProjectHeader.project == proj, ProjectHeader.id == int(header_id))
            .first()
        )
        if row is None:
            return False
        db.delete(row)
        db.commit()
        return True
    except Exception:
        db.rollback()
        return False
    finally:
        db.close()


def header_names_for_project(
    project: str,
    only_secret: bool = True,
    include_disabled: bool = False,
) -> List[str]:
    """Returns lowercased header names for a project (internal helper)."""
    proj = normalize_project(project)
    db = SessionLocal()
    try:
        q = db.query(ProjectHeader.name).filter(ProjectHeader.project == proj)
        if not include_disabled:
            q = q.filter(ProjectHeader.enabled == True)  # noqa: E712
        if only_secret:
            q = q.filter(ProjectHeader.is_secret == True)  # noqa: E712
        return sorted({str(r[0]).lower() for r in q.all() if r and r[0]})
    except Exception:
        return []
    finally:
        db.close()


def _all_project_header_names(project: str) -> set:
    return set(header_names_for_project(project, only_secret=False, include_disabled=True))


def redact_header_names(project: str, only_secret: bool = True) -> set:
    return set(header_names_for_project(project, only_secret=only_secret, include_disabled=True))


def _secret_values_for_project(project: str) -> List[str]:
    proj = normalize_project(project)
    db = SessionLocal()
    try:
        rows = (
            db.query(ProjectHeader)
            .filter(
                ProjectHeader.project == proj,
                ProjectHeader.is_secret == True,  # noqa: E712
            )
            .all()
        )
        vals = []
        for row in rows:
            try:
                value = decrypt_secret(row.value_enc or "")
            except Exception:
                value = ""
            if value and value != "***" and len(value) >= 6:
                vals.append(value)
        return sorted(set(vals), key=len, reverse=True)
    except Exception:
        return []
    finally:
        db.close()


def redact_secret_values(project: str, text: Any) -> Any:
    """Scrubs known secret header values (length >= 6) from a persisted text field."""
    if not isinstance(text, str) or not text:
        return text
    try:
        for value in _secret_values_for_project(project):
            if value in text:
                text = text.replace(value, "***")
    except Exception:
        pass
    return text


def _matching_rows(project: str, url_or_host: Optional[str], include_global: bool = True) -> List[Dict[str, Any]]:
    proj = normalize_project(project)
    host = _extract_host(url_or_host)
    db = SessionLocal()
    try:
        rows = (
            db.query(ProjectHeader)
            .filter(
                ProjectHeader.project == proj,
                ProjectHeader.enabled == True,  # noqa: E712
            )
            .order_by(ProjectHeader.priority.desc(), ProjectHeader.name.asc())
            .all()
        )
        matched: List[Dict[str, Any]] = []
        for row in rows:
            try:
                patterns = json.loads(row.match_patterns_json or "[]")
            except Exception:
                patterns = []
            if not isinstance(patterns, list):
                patterns = []
            patterns = [str(p).strip().lower() for p in patterns if str(p).strip()]
            if patterns:
                if not host or not any(_pattern_matches(host, p) for p in patterns):
                    continue
            elif not include_global:
                # Cross-origin redirects must only re-apply project headers explicitly scoped
                # to the destination host; unscoped (global) project headers stay dropped.
                continue
            try:
                value = decrypt_secret(row.value_enc or "")
            except Exception:
                continue
            if not value:
                # Decryption failure (or empty legacy value): never send an empty header.
                continue
            matched.append({
                "name": str(row.name),
                "value": value,
                "is_secret": bool(row.is_secret),
            })
        return matched
    except Exception:
        return []
    finally:
        db.close()


def match_headers_for_url(project: str, url_or_host: Optional[str]) -> Dict[str, str]:
    """Returns enabled custom headers matching the URL/host, ordered priority desc."""
    return {row["name"]: row["value"] for row in _matching_rows(project, url_or_host)}


def _filter_sentinels(
    incoming: Dict[str, Any],
    rows: List[Dict[str, Any]],
    *,
    rehydrate: bool,
) -> Dict[str, Any]:
    by_lower = {row["name"].lower(): row for row in rows}
    out: Dict[str, Any] = {}
    for key, val in incoming.items():
        if isinstance(val, str) and val == "***":
            if rehydrate:
                row = by_lower.get(str(key).lower())
                if row and row.get("is_secret"):
                    out[key] = row["value"]
            # Never forward a literal redaction sentinel.
            continue
        out[key] = val
    return out


def sanitize_headers(
    headers: Dict[str, Any],
    project: Optional[str] = None,
    url_or_host: Optional[str] = None,
    *,
    rehydrate: bool = False,
) -> Dict[str, Any]:
    """Drops redacted ``***`` sentinels; with rehydrate=True replaces matching
    enabled secret project headers (applicable to the URL) with current values.

    Never adds missing project headers.
    """
    incoming = dict(headers or {})
    rows: List[Dict[str, Any]] = []
    if rehydrate and project:
        try:
            rows = _matching_rows(project, url_or_host)
        except Exception:
            rows = []
    return _filter_sentinels(incoming, rows, rehydrate=bool(rehydrate))


def rehydrate_headers(headers: Dict[str, Any], project: str, url_or_host: Optional[str]) -> Dict[str, Any]:
    """Rehydrates redacted ``***`` headers from current project secrets (no header injection)."""
    return sanitize_headers(headers, project, url_or_host, rehydrate=True)


def apply_custom_headers(
    headers: Dict[str, Any],
    project: str,
    url_or_host: Optional[str],
    *,
    include_global: bool = True,
) -> Dict[str, Any]:
    """Returns a copy of headers with matching custom headers added when absent (case-insensitive).

    Redaction sentinel values ("***") are never sent literally: if the header name
    matches an enabled secret project header applicable to this URL it is rehydrated
    from the current decrypted value; otherwise the header is dropped.

    ``include_global=False`` restricts injection to project headers with explicit
    host patterns matching ``url_or_host`` (used for cross-origin redirect targets).
    """
    incoming = dict(headers or {})
    try:
        rows = _matching_rows(project, url_or_host, include_global=include_global)
    except Exception:
        rows = []
    out = _filter_sentinels(incoming, rows, rehydrate=True)
    existing = {str(k).lower() for k in out.keys()}
    for row in rows:
        low = row["name"].lower()
        if low not in existing:
            out[row["name"]] = row["value"]
            existing.add(low)
    return out


def extra_http_headers(project: str, url_or_host: Optional[str]) -> Dict[str, str]:
    """Returns extra HTTP headers suitable for Playwright context creation."""
    return match_headers_for_url(project, url_or_host)


def redact_headers(
    project: str,
    headers: Optional[Dict[str, Any]],
    url_or_host: Optional[str] = None,
) -> Dict[str, Any]:
    """Masks secret project header values present in a copy of headers (even if disabled).

    Also scrubs any configured secret header *value* that appears inside another
    header's value (e.g. an echoed/propagated credential) so persisted or streamed
    headers never leak known secrets.
    """
    out: Dict[str, Any] = dict(headers or {})
    try:
        secret_names = set(header_names_for_project(project, only_secret=True, include_disabled=True))
        secret_values = _secret_values_for_project(project) if out else []
        if not secret_names and not secret_values:
            return out
        for key in list(out.keys()):
            if str(key).lower() in secret_names:
                out[key] = "***"
                continue
            if secret_values and isinstance(out.get(key), str):
                val = out[key]
                for secret_value in secret_values:
                    if secret_value in val:
                        val = val.replace(secret_value, "***")
                out[key] = val
    except Exception:
        pass
    return out


class ScopeBlockedRedirectError(PermissionError):
    """Raised when a redirect target is blocked by project scope policy."""

    def __init__(self, url: str, reason: str = ""):
        self.url = url
        self.reason = reason or "Redirect target blocked by scope policy"
        super().__init__(f"Redirect blocked by scope: {self.reason} ({url})")


_SENSITIVE_REDIRECT_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "session-id",
    "x-csrf-token",
    "host",
}


def _origin(url: str) -> tuple:
    try:
        parsed = urllib.parse.urlsplit(url or "")
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port
        if port is None:
            port = 443 if scheme == "https" else (80 if scheme == "http" else None)
        return (scheme, host, port)
    except Exception:
        return ("", str(url or ""), None)


def _drop_header_case_insensitive(headers: Dict[str, Any], name: str) -> None:
    for key in list(headers.keys()):
        if str(key).lower() == name:
            headers.pop(key, None)


async def request_with_safe_redirects(
    client: Any,
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, Any]] = None,
    content: Any = None,
    project: Optional[str] = None,
    params: Any = None,
    json_body: Any = None,
    data: Any = None,
    follow_redirects: bool = True,
    max_redirects: int = 5,
    scope_checker: Optional[Callable] = None,
    check_initial_scope: bool = False,
    timeout: Any = None,
):
    """Sends an HTTP request following redirects manually with origin-safe headers.

    - Redirect targets are scope-checked (using ``scope_checker`` or intercept_manager).
    - Sensitive and project custom headers are dropped on origin change and project
      custom headers are re-applied only when matched to the new redirect URL.
    - 303 (and 301/302 for POST) switch to GET and drop the request body.
    """
    current_method = (method or "GET").upper()
    current_url = url
    current_headers = apply_custom_headers(dict(headers or {}), project or "default", current_url)
    current_content = content
    current_params = params
    current_json = json_body
    current_data = data
    current_origin = _origin(current_url)
    redirects = 0

    async def _scope_check(target_url: str) -> None:
        if not project:
            return
        checker = scope_checker
        if checker is None:
            try:
                from backend.intercept_manager import async_check_scope as checker  # type: ignore
            except Exception:
                checker = None
        if checker is None:
            return
        db = SessionLocal()
        try:
            allowed, reason = await checker(project, target_url, db)
        finally:
            try:
                db.close()
            except Exception:
                pass
        if not allowed:
            raise ScopeBlockedRedirectError(target_url, reason or "Out of scope redirect target")

    if check_initial_scope and project:
        await _scope_check(current_url)

    while True:
        req_kwargs: Dict[str, Any] = {
            "method": current_method,
            "url": current_url,
            "headers": current_headers,
            "follow_redirects": False,
        }
        if current_params is not None:
            req_kwargs["params"] = current_params
        if current_content is not None:
            req_kwargs["content"] = current_content
        if current_json is not None:
            req_kwargs["json"] = current_json
        if current_data is not None:
            req_kwargs["data"] = current_data
        if timeout is not None:
            req_kwargs["timeout"] = timeout
        resp = await client.request(**req_kwargs)
        status = int(getattr(resp, "status_code", 0) or 0)
        if not follow_redirects or status not in (301, 302, 303, 307, 308):
            return resp
        resp_headers = getattr(resp, "headers", {}) or {}
        try:
            location = resp_headers.get("location") or resp_headers.get("Location")
        except Exception:
            location = None
        if not location:
            return resp
        if redirects >= max(0, int(max_redirects)):
            return resp

        next_url = urllib.parse.urljoin(current_url, str(location))
        if project:
            await _scope_check(next_url)

        next_method = current_method
        next_content, next_params, next_json, next_data = current_content, current_params, current_json, current_data
        body_dropped = False
        if status == 303 and current_method != "HEAD":
            next_method = "GET"
            body_dropped = True
        elif status in (301, 302) and current_method == "POST":
            next_method = "GET"
            body_dropped = True
        if body_dropped:
            next_content = None
            next_params = None
            next_json = None
            next_data = None

        # Whenever the body is dropped (POST->GET on 301/302/303), stale entity headers
        # must be removed on BOTH same-origin and cross-origin redirects.
        base_headers = dict(current_headers)
        if body_dropped:
            _drop_header_case_insensitive(base_headers, "content-length")
            _drop_header_case_insensitive(base_headers, "content-type")

        next_origin = _origin(next_url)
        if next_origin != current_origin:
            drop_names = set(_SENSITIVE_REDIRECT_HEADERS)
            if project:
                drop_names.update(_all_project_header_names(project))
            base_headers = {
                k: v for k, v in base_headers.items()
                if str(k).lower() not in drop_names
            }
            current_headers = apply_custom_headers(
                base_headers, project or "default", next_url, include_global=False
            )
        else:
            current_headers = apply_custom_headers(base_headers, project or "default", next_url)

        current_url = next_url
        current_method = next_method
        current_content, current_params, current_json, current_data = next_content, next_params, next_json, next_data
        current_origin = next_origin
        redirects += 1
