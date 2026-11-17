"""
PROXSYNTH AI HARNESS: CONTEXT COMPRESSION & TOKEN ECONOMY TOOL
Reduces intercepted HTTP response payloads, HTML pages, and JSON structures
into minimal, high-density security representations within a strict token budget.
Saves 85-97% context tokens for LLM agents during autonomous pentests.
"""

import json
from typing import Optional, Dict, Any
from mcp_core.envelope import proxsynth_tool
from backend.body_distiller import compress_for_agent, distill_response_body


def _emit(res: Any) -> str:
    return json.dumps(res, separators=(",", ":"), ensure_ascii=False)


@proxsynth_tool(name="proxsynth_compress_context")
async def proxsynth_compress_context(
    body: str,
    content_type: str = "text/html",
    token_budget: int = 500,
    highlight_reflection: Optional[str] = None
) -> str:
    """
    [HARNESS: READ_ONLY - TOKEN OPTIMIZER]
    Distills raw HTML/JSON response bodies to fit within a strict token budget (default 500 tokens).
    Strips CSS, SVG, layout noise, and repetitive structures while extracting:
    - Interactive forms (<form>, inputs, methods, actions)
    - Hidden inputs and CSRF tokens
    - Discovered API endpoints and fetch routes
    - Input reflections for immediate XSS/injection feedback
    - High-value JSON keys (JWT, secrets, IDs, permissions)
    """
    try:
        compressed = compress_for_agent(
            body=body,
            content_type=content_type,
            token_budget=token_budget,
            highlight_reflection=highlight_reflection
        )
        return _emit({
            "status": "success",
            "content_type": compressed.get("content_type", "html"),
            "token_reduction_percent": compressed.get("token_reduction_percent", 0.0),
            "estimated_tokens": compressed.get("estimated_tokens", 50),
            "original_bytes": compressed.get("original_size", 0),
            "distilled_bytes": compressed.get("distilled_size", 0),
            "forms": compressed.get("forms", []),
            "api_endpoints": compressed.get("api_endpoints", []),
            "reflections": compressed.get("reflections", []),
            "compact_summary": compressed.get("compact_summary", "")
        })
    except Exception as ex:
        return _emit({
            "status": "error",
            "message": f"Context compression error: {str(ex)}"
        })
