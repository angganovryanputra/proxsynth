"""
Proxsynth MCP - Ultra/Compact Single-Dispatcher Surface
Exposes one tool, proxsynth_dispatch, with actions: call | list | schema.
"""

import json
import inspect
import types
import typing
from typing import Optional, Dict, Any, Literal

from mcp_core.server import proxsynth_tool
from mcp_core.envelope import get_tool_functions, get_registered_mode, _slim_description
from mcp_core.tool_meta import TOOL_PERMS, RETIRED_DUPLICATE_TOOLS


def _emit(res: Any) -> str:
    return json.dumps(res, separators=(",", ":"), ensure_ascii=False)


def _type_to_schema(ann: Any) -> Dict[str, Any]:
    if ann is inspect._empty or ann is Any:
        return {}
    if ann is str:
        return {"type": "string"}
    if ann is int:
        return {"type": "integer"}
    if ann is float:
        return {"type": "number"}
    if ann is bool:
        return {"type": "boolean"}
    if ann is dict or ann is Dict:
        return {"type": "object"}
    if ann is list or ann is typing.List:
        return {"type": "array"}
    origin = typing.get_origin(ann)
    args = typing.get_args(ann)
    if origin is typing.Literal:
        values = [a for a in args]
        if all(isinstance(v, str) for v in values):
            return {"type": "string", "enum": values}
        return {"enum": values}
    union_types = (typing.Union,)
    try:
        union_types = (typing.Union, types.UnionType)
    except AttributeError:
        pass
    if origin in union_types:
        non_none = [a for a in args if a is not type(None)]
        base = _type_to_schema(non_none[0]) if non_none else {}
        return base
    if origin in (list, typing.List):
        item = _type_to_schema(args[0]) if args else {}
        return {"type": "array", "items": item}
    if origin in (dict, typing.Dict):
        return {"type": "object"}
    return {"type": "string"}


def _build_schema(fn) -> Dict[str, Any]:
    sig = inspect.signature(fn)
    props: Dict[str, Any] = {}
    required = []
    for pname, param in sig.parameters.items():
        if pname in ("self", "cls"):
            continue
        prop = _type_to_schema(param.annotation)
        if param.default is inspect._empty:
            required.append(pname)
        else:
            try:
                json.dumps(param.default)
                if param.default is not None:
                    prop["default"] = param.default
            except Exception:
                pass
        props[pname] = prop
    return {
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": False,
    }


@proxsynth_tool(name="proxsynth_dispatch")
async def proxsynth_dispatch(
    action: Literal["call", "list", "schema"] = "list",
    tool: Optional[str] = None,
    arguments: Optional[Dict[str, Any]] = None,
    arguments_json: Optional[str] = None,
    category: Optional[str] = None
) -> str:
    """Ultra dispatcher: action=call invokes a tool by name with arguments; action=list shows tools; action=schema returns a tool input schema."""
    fn_map = get_tool_functions()
    clean_action = (action or "list").strip().lower()

    if clean_action == "list":
        tools = []
        for name in sorted(fn_map.keys()):
            if name in RETIRED_DUPLICATE_TOOLS:
                continue
            meta = TOOL_PERMS.get(name, {"read_only": False, "destructive": False, "category": "misc"})
            if category and meta.get("category") != category:
                continue
            tools.append({
                "name": name,
                "category": meta.get("category", "misc"),
                "read_only": bool(meta.get("read_only")),
                "destructive": bool(meta.get("destructive")),
            })
        return _emit({
            "status": "success",
            "mode": get_registered_mode(),
            "total_tools": len(tools),
            "tools": tools,
        })

    if clean_action == "schema":
        if not tool:
            return _emit({"status": "error", "message": "schema action requires 'tool'."})
        fn = fn_map.get(tool)
        if not fn:
            return _emit({"status": "error", "message": f"Unknown tool '{tool}'.", "tool": tool})
        return _emit({
            "status": "success",
            "tool": tool,
            "description": _slim_description(getattr(fn, "__doc__", None), f"Proxsynth tool: {tool}"),
            "input_schema": _build_schema(fn),
        })

    if clean_action == "call":
        if not tool:
            return _emit({"status": "error", "message": "call action requires 'tool'."})
        fn = fn_map.get(tool)
        if not fn:
            return _emit({"status": "error", "message": f"Unknown tool '{tool}'.", "tool": tool})
        kwargs: Dict[str, Any] = {}
        if arguments:
            kwargs = dict(arguments) if isinstance(arguments, dict) else json.loads(str(arguments))
        if arguments_json:
            parsed = json.loads(arguments_json)
            if isinstance(parsed, dict):
                kwargs.update(parsed)
        try:
            if inspect.iscoroutinefunction(fn):
                raw = await fn(**kwargs)
            else:
                raw = fn(**kwargs)
        except Exception as ex:
            return _emit({"status": "error", "tool": tool, "message": str(ex)})
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
                return json.dumps(parsed, separators=(",", ":"), ensure_ascii=False)
            except Exception:
                return _emit({"status": "success", "tool": tool, "result": raw})
        if isinstance(raw, (dict, list)):
            return json.dumps(raw, separators=(",", ":"), ensure_ascii=False)
        return _emit({"status": "success", "tool": tool, "result": str(raw)})

    return _emit({
        "status": "error",
        "message": f"Unknown action '{action}'.",
        "valid_actions": ["call", "list", "schema"],
    })
