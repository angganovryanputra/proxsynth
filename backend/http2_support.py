"""HTTP/2 capability flags, outbound httpx kwargs and response helpers.

Outbound HTTP/2 is enabled by default when the optional ``h2`` package is
installed (disable with ``PROXSYNTH_HTTP2=0``).  Inbound HTTP/2 proxy MITM
(TLS ALPN ``h2`` and plaintext prior-knowledge H2C) is strictly opt-in via
``PROXSYNTH_HTTP2_MITM=1`` and defaults to off so existing HTTP/1.1 proxy
behavior is preserved.
"""

from __future__ import annotations

import importlib.util
import os
from typing import Any, Dict, List, Optional

_TRUTHY = {"1", "true", "yes", "on", "enabled", "enable"}
_FALSY = {"0", "false", "no", "off", "disabled", "disable", ""}
_TRAILER_EXTENSION_KEYS = (
    "httpcore.trailers",
    "http2.trailers",
    "httpx.trailers",
    "trailers",
)


def h2_available() -> bool:
    """Returns True when the optional ``h2`` (hyper-h2) package can be imported."""
    try:
        return importlib.util.find_spec("h2") is not None
    except Exception:
        return False


def http2_outbound_enabled() -> bool:
    """Outbound HTTP/2 for httpx clients. Enabled by default when h2 is available.

    ``PROXSYNTH_HTTP2`` set to 0/false/no/off disables it.
    """
    if not h2_available():
        return False
    raw = os.getenv("PROXSYNTH_HTTP2")
    if raw is None:
        return True
    return raw.strip().lower() not in _FALSY


def proxy_http2_enabled() -> bool:
    """Inbound proxy HTTP/2 MITM lane. Opt-in via PROXSYNTH_HTTP2_MITM=1."""
    if not h2_available():
        return False
    raw = os.getenv("PROXSYNTH_HTTP2_MITM", "")
    return str(raw).strip().lower() in _TRUTHY


def httpx_client_kwargs(extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Returns httpx.AsyncClient kwargs with ``http2`` set from the env flag."""
    kwargs: Dict[str, Any] = {"http2": bool(http2_outbound_enabled())}
    if extra:
        kwargs.update(extra)
    return kwargs


def alpn_protocols() -> List[str]:
    """ALPN protocol list advertised on proxy-generated TLS certificates."""
    if proxy_http2_enabled():
        return ["h2", "http/1.1"]
    return ["http/1.1"]


def _normalize_http_version(value: Any) -> str:
    if isinstance(value, bytes):
        value = value.decode("ascii", "replace")
    text = str(value or "").strip().lower()
    if text in ("http/2", "http/2.0", "http2", "h2") or text.startswith("http/2"):
        return "HTTP/2"
    return "HTTP/1.1"


def response_http_version(response: Any) -> str:
    """Best-effort HTTP version of an httpx response (defaults to HTTP/1.1)."""
    try:
        hv = getattr(response, "http_version", None)
        if isinstance(hv, bytes):
            hv = hv.decode("ascii", "replace")
        if hv:
            return _normalize_http_version(hv)
    except Exception:
        pass
    try:
        extensions = getattr(response, "extensions", None) or {}
        if isinstance(extensions, dict):
            for key in ("http_version", "http.response_version"):
                if key in extensions and extensions[key]:
                    return _normalize_http_version(extensions[key])
    except Exception:
        pass
    return "HTTP/1.1"


def _decode_text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _parse_trailer_value(value: Any) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if value is None:
        return out
    try:
        if isinstance(value, dict):
            for k, v in value.items():
                out[_decode_text(k)] = _decode_text(v)
            return out
        if hasattr(value, "items") and not isinstance(value, (bytes, bytearray, str, list, tuple)):
            for k, v in value.items():
                out[_decode_text(k)] = _decode_text(v)
            return out
        if isinstance(value, (bytes, bytearray, str)):
            text = _decode_text(value)
            for line in text.replace("\r\n", "\n").split("\n"):
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip():
                        out[k.strip()] = v.strip()
            return out
        if isinstance(value, (list, tuple)):
            for entry in value:
                if isinstance(entry, (list, tuple)) and len(entry) == 2:
                    out[_decode_text(entry[0])] = _decode_text(entry[1])
                elif isinstance(entry, (bytes, bytearray, str)):
                    text = _decode_text(entry)
                    if ":" in text:
                        k, v = text.split(":", 1)
                        if k.strip():
                            out[k.strip()] = v.strip()
            return out
    except Exception:
        return {}
    return out


def get_response_trailers(response: Any) -> Dict[str, str]:
    """Best-effort extraction of HTTP/2 response trailers from httpx extensions.

    Never raises; returns an empty dict when the client stack does not expose
    trailers.
    """
    try:
        extensions = getattr(response, "extensions", None) or {}
        if not isinstance(extensions, dict):
            return {}
        for key in _TRAILER_EXTENSION_KEYS:
            if key in extensions and extensions[key]:
                parsed = _parse_trailer_value(extensions[key])
                if parsed:
                    return parsed
    except Exception:
        return {}
    return {}
