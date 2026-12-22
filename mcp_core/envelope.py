"""
Proxsynth MCP - Centralized Tool Registration Envelope & Structured Formatter
Applies standardized MCP annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint),
registers tools according to the active surface mode (hexagon | power | ultra/compact | full),
keeps descriptions/outputSchemas compact, and guarantees truncation never corrupts JSON.
"""

import os
import re
import json
import functools
import inspect
import contextvars
from typing import Optional, Callable, Any, Dict

from mcp.types import CallToolResult, TextContent, ToolAnnotations
from mcp_core import diag
from mcp_core.tool_meta import (
    meta,
    STRUCTURED_READ_ONLY_TOOLS,
    STRUCTURED_OUTPUT_SCHEMAS,
    TOOL_PERMS,
    POWER_MODE_TOOLS,
    HEXAGON_MODE_TOOLS,
    ULTRA_MODE_TOOLS,
    RETIRED_DUPLICATE_TOOLS,
)

# Per-call structured payload. A ContextVar is isolated per asyncio task, so concurrent
# tool invocations never read each other's data.
_structured_ctx: "contextvars.ContextVar[Optional[dict]]" = contextvars.ContextVar(
    "proxsynth_structured_payload", default=None
)

# Every decorated tool callable, regardless of which surface mode is active. The ultra
# dispatcher resolves tools through this map so it can invoke any tool in-process.
_TOOL_FUNCTIONS: Dict[str, Callable] = {}

MAX_DESCRIPTION_CHARS = 480
DEFAULT_MAX_OUTPUT_CHARS = 6000


def set_structured(data: Optional[dict]) -> None:
    """Tools call this to attach an explicit structuredContent payload for the current call."""
    _structured_ctx.set(data)


def get_tool_functions() -> Dict[str, Callable]:
    """Return a copy of the tool-name -> callable registry (all modes)."""
    return dict(_TOOL_FUNCTIONS)


def get_registered_mode() -> str:
    return os.getenv("PROXSYNTH_TOOL_MODE", "hexagon").strip().lower()


def list_mode_tools(mode: Optional[str] = None) -> set:
    """Return the tool-name set exposed for a given surface mode."""
    m = (mode or get_registered_mode()).strip().lower()
    if m in ("ultra", "compact"):
        return set(ULTRA_MODE_TOOLS)
    if m == "power":
        return set(POWER_MODE_TOOLS)
    if m in ("hexagon", "compact_hexagon"):
        return set(HEXAGON_MODE_TOOLS)
    return set(TOOL_PERMS.keys()) - set(RETIRED_DUPLICATE_TOOLS)


def _slim_description(text: Optional[str], fallback: str) -> str:
    """Collapse whitespace and cap tool descriptions to keep tools/list small."""
    raw = (text or fallback or "").strip()
    if not raw:
        return fallback
    lines = [ln.strip() for ln in raw.splitlines()]
    # Drop decorative separator/section lines and keep the substantive prose.
    cleaned = " ".join(ln for ln in lines if ln and not set(ln) <= set("=-_*#~"))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > MAX_DESCRIPTION_CHARS:
        cleaned = cleaned[: MAX_DESCRIPTION_CHARS - 3].rstrip() + "..."
    return cleaned


def _coerce_to_dict(raw_res: Any) -> dict:
    """structuredContent must be a JSON object. Coerce whatever a tool returned into one."""
    if isinstance(raw_res, dict):
        return raw_res
    if isinstance(raw_res, list):
        return {"items": raw_res}
    if isinstance(raw_res, str):
        try:
            parsed = json.loads(raw_res)
        except Exception:
            return {"result": raw_res}
        if isinstance(parsed, dict):
            return parsed
        if isinstance(parsed, list):
            return {"items": parsed}
        return {"result": parsed}
    return {"result": raw_res}


def _shrink_json_value(value: Any, preview_items: int, preview_str: int, depth: int = 0) -> Any:
    """Recursively produce a bounded preview of a parsed JSON value."""
    if isinstance(value, str):
        if len(value) > preview_str:
            return value[:preview_str] + f"...<{len(value)} chars>"
        return value
    if isinstance(value, list):
        total = len(value)
        head = [_shrink_json_value(v, preview_items, preview_str, depth + 1) for v in value[:preview_items]]
        if total > preview_items:
            return {"_items_preview": head, "_total_items": total, "_cursor": preview_items}
        return head
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in list(value.items())[: max(preview_items * 8, 20)]:
            out[str(k)] = _shrink_json_value(v, preview_items, preview_str, depth + 1)
        if len(value) > max(preview_items * 8, 20):
            out["_total_keys"] = len(value)
        return out
    return value


def _json_preview(raw: str, max_chars: int) -> str:
    """Return valid JSON wrap-around when no structured preview fits."""
    hint = "Output truncated safely; use pagination/offset or a narrower query."
    keep = max(0, max_chars - len(hint) - 128)
    while True:
        payload = {
            "_truncated": True,
            "_original_chars": len(raw),
            "_hint": hint,
            "_preview": raw[:keep],
        }
        compact = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        if len(compact) <= max_chars or keep == 0:
            return compact
        keep = max(0, keep - max(128, (len(compact) - max_chars) // 2))


def safe_truncate_output(raw: Any, max_chars: Optional[int] = None) -> Any:
    """
    Bound tool output without corrupting JSON. Large JSON objects/lists are replaced
    with a valid compact JSON summary carrying a cursor/preview, never a mid-token cut.
    Plain text is truncated with an explicit marker.
    """
    if not isinstance(raw, str):
        return raw
    limit = max_chars or int(os.getenv("PROXSYNTH_MAX_OUTPUT_CHARS", str(DEFAULT_MAX_OUTPUT_CHARS)))
    if limit <= 0 or len(raw) <= limit:
        return raw
    try:
        parsed = json.loads(raw)
    except Exception:
        marker = f"\n...[truncated {len(raw)} chars total; narrow your query]"
        keep = max(0, limit - len(marker))
        return raw[:keep] + marker

    if isinstance(parsed, dict):
        for preview_items, preview_str in ((3, 400), (2, 180), (1, 80)):
            summary: Dict[str, Any] = {}
            for k, v in list(parsed.items())[:40]:
                summary[str(k)] = _shrink_json_value(v, preview_items, preview_str)
            summary["_truncated"] = True
            summary["_original_chars"] = len(raw)
            summary["_cursor_hint"] = "Use pagination/offset or a narrower query for remaining data."
            compact = json.dumps(summary, separators=(",", ":"), ensure_ascii=False)
            if len(compact) <= limit:
                return compact
        return _json_preview(raw, limit)

    if isinstance(parsed, list):
        for preview_items, preview_str in ((3, 300), (1, 120)):
            summary = {
                "items": [_shrink_json_value(v, preview_items, preview_str) for v in parsed[:preview_items]],
                "_truncated": True,
                "_total_items": len(parsed),
                "_cursor": preview_items,
                "_original_chars": len(raw),
            }
            compact = json.dumps(summary, separators=(",", ":"), ensure_ascii=False)
            if len(compact) <= limit:
                return compact
        return _json_preview(raw, limit)

    return _json_preview(raw, limit)


def _mode_excludes(tool_name: str, tool_mode: str) -> bool:
    """True when a tool must not be exposed through MCP in the active mode."""
    if tool_name in RETIRED_DUPLICATE_TOOLS:
        return True
    if tool_name in ULTRA_MODE_TOOLS and tool_mode not in ("ultra", "compact"):
        return True
    if tool_mode in ("ultra", "compact"):
        return tool_name not in ULTRA_MODE_TOOLS
    if tool_mode == "power":
        return tool_name not in POWER_MODE_TOOLS
    if tool_mode in ("hexagon", "compact_hexagon"):
        return tool_name not in HEXAGON_MODE_TOOLS
    return False


def register_tool(server, name: Optional[str] = None, description: Optional[str] = None):
    """
    Decorator factory registering a tool onto FastMCP MCPServer with standard annotations.
    Direct Python imports always receive the original function; MCP exposure depends on
    PROXSYNTH_TOOL_MODE (hexagon | power | ultra/compact | full).
    """
    def decorator(fn: Callable) -> Callable:
        tool_name = name or fn.__name__
        _TOOL_FUNCTIONS[tool_name] = fn

        tool_mode = get_registered_mode()
        if _mode_excludes(tool_name, tool_mode):
            return fn

        ann = meta(tool_name)
        tool_desc = _slim_description(description or fn.__doc__, f"Proxsynth tool: {tool_name}")

        is_structured = tool_name in STRUCTURED_READ_ONLY_TOOLS

        if is_structured:
            @functools.wraps(fn)
            async def structured_wrapper(*args, **kwargs) -> CallToolResult:
                token = _structured_ctx.set(None)
                try:
                    if inspect.iscoroutinefunction(fn):
                        raw_res = await fn(*args, **kwargs)
                    else:
                        raw_res = fn(*args, **kwargs)

                    if isinstance(raw_res, CallToolResult):
                        return raw_res

                    structured_data = _structured_ctx.get()
                    if structured_data is None:
                        structured_data = _coerce_to_dict(raw_res)
                finally:
                    _structured_ctx.reset(token)

                # Do not duplicate the payload across channels: structuredContent carries
                # the data, text content is only a tiny transport marker for legacy clients.
                size = len(json.dumps(structured_data, separators=(",", ":"), ensure_ascii=False, default=str))
                return CallToolResult(
                    content=[TextContent(type="text", text=f"structured result ({size} chars)")],
                    structured_content=structured_data,
                )

            server.tool(
                name=tool_name,
                description=tool_desc,
                annotations=ann,
            )(structured_wrapper)

            try:
                for t in server._tool_manager.list_tools():
                    if t.name == tool_name:
                        t.output_schema = STRUCTURED_OUTPUT_SCHEMAS.get(tool_name, {"type": "object"})
                        if hasattr(t, "fn_metadata"):
                            t.fn_metadata.output_model = None
                        break
            except Exception:
                diag.exc(f"attach output_schema for {tool_name}")

            return fn
        else:
            @functools.wraps(fn)
            async def truncated_tool_wrapper(*args, **kwargs):
                if inspect.iscoroutinefunction(fn):
                    raw_res = await fn(*args, **kwargs)
                else:
                    raw_res = fn(*args, **kwargs)
                if isinstance(raw_res, CallToolResult):
                    return raw_res
                return safe_truncate_output(raw_res)

            server.tool(
                name=tool_name,
                description=tool_desc,
                annotations=ann,
            )(truncated_tool_wrapper)
            return fn

    return decorator
