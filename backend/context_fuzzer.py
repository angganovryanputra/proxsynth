"""
ProxSynth Context-Aware Parameter Fuzzer Engine
Performs intelligent, semantic parameter analysis and context-driven fuzzing:
1. Infers parameter semantics (NUMERIC, PATH_FILE, URL_REDIRECT, CODE_TEMPLATE, JSON_OBJECT, STRING).
2. Matches parameter context with fingerprinted target tech stack (PHP, Node, Python, Java, etc.).
3. Retrieves tailored, high-yield payloads from the SQLite database vault (PayloadsAllTheThings, SecLists, FuzzDB).
4. Executes automated baseline differential fuzzing with dynamic noise reduction and rate-limiting.
"""

import re
import json
import logging
import urllib.parse
from typing import Dict, Any, List, Optional
from backend.fuzzer import run_fuzz_attack
from backend.payload_database import query_context_payloads
from backend.tech_fingerprinter import fingerprint_tech_stack

logger = logging.getLogger("proxsynth.context_fuzzer")

# Fuzzer marker delimiter (kept literal in URLs; other characters are percent-encoded).
_MARKER_CHAR = "\u00a7"


def _encode_query_component(value: Any) -> str:
    """Percent-encode a query key/value while preserving fuzzer §...§ marker delimiters."""
    return _MARKER_CHAR.join(
        urllib.parse.quote_plus(part, safe="")
        for part in str(value).split(_MARKER_CHAR)
    )

# ==============================================================================
# PARAMETER SEMANTIC CLASSIFICATION RULES
# ==============================================================================

PARAM_CONTEXT_PATTERNS = [
    # PATH_FILE (Local File Inclusion / Directory Traversal)
    (
        r"(?i)^(?:file|filename|path|filepath|doc|document|page|view|template_file|dir|folder|include|image|img|resource|download|read)$",
        "PATH_FILE",
        ["LFI", "SSRF"]
    ),
    # URL_REDIRECT (SSRF / Open Redirect)
    (
        r"(?i)^(?:url|redirect|redirect_url|return_to|dest|destination|next|link|callback|webhook|source_url|target|feed|fetch|proxy_url)$",
        "URL_REDIRECT",
        ["SSRF", "OPEN_REDIRECT"]
    ),
    # CODE_TEMPLATE (SSTI / Remote Code Execution)
    (
        r"(?i)^(?:template|expr|expression|formula|eval|calc|format|macro|render|content_template)$",
        "CODE_TEMPLATE",
        ["SSTI", "RCE"]
    ),
    # NUMERIC (SQLi numeric tautologies / IDOR)
    (
        r"(?i)^(?:id|user_id|account_id|item_id|order_id|page_no|limit|offset|amount|price|qty|status_code|num|no)$",
        "NUMERIC",
        ["SQLI", "BOLA_IDOR"]
    ),
    # AUTH_HEADER / TOKEN
    (
        r"(?i)^(?:token|auth|authorization|jwt|key|api_key|secret|hash|signature|session)$",
        "AUTH_HEADER",
        ["AUTH_BYPASS", "SQLI"]
    ),
    # JSON_OBJECT (Prototype pollution / mass assignment)
    (
        r"(?i)^(?:json|body|payload|metadata|config|attributes|properties|data)$",
        "JSON_OBJECT",
        ["PROTOTYPE_POLLUTION", "SQLI"]
    )
]


def infer_parameter_context(param_name: str, sample_value: Any = None) -> Dict[str, Any]:
    """
    Infers the semantic context and prioritized vulnerability testing families
    based on parameter name and observed sample value.
    """
    clean_name = (param_name or "").strip()
    val_str = str(sample_value) if sample_value is not None else ""

    # Check observed sample value heuristics
    if val_str.startswith("http://") or val_str.startswith("https://") or val_str.startswith("//"):
        return {
            "param_name": clean_name,
            "param_context": "URL_REDIRECT",
            "priority_vulns": ["SSRF", "OPEN_REDIRECT"],
            "reason": "Value contains absolute or protocol-relative URL scheme"
        }

    if "/" in val_str or "\\" in val_str or any(val_str.lower().endswith(ext) for ext in (".php", ".txt", ".json", ".xml", ".html", ".pdf")):
        return {
            "param_name": clean_name,
            "param_context": "PATH_FILE",
            "priority_vulns": ["LFI", "SSRF"],
            "reason": "Value contains file path separators or file extension"
        }

    if val_str.isdigit() or (val_str.startswith("-") and val_str[1:].isdigit()):
        return {
            "param_name": clean_name,
            "param_context": "NUMERIC",
            "priority_vulns": ["SQLI", "BOLA_IDOR"],
            "reason": "Value is strictly numeric integer"
        }

    if "{{" in val_str or "${" in val_str or "<%" in val_str:
        return {
            "param_name": clean_name,
            "param_context": "CODE_TEMPLATE",
            "priority_vulns": ["SSTI", "RCE"],
            "reason": "Value contains template expression delimiters"
        }

    val_trimmed = val_str.strip()
    if val_trimmed.startswith("{") and val_trimmed.endswith("}") and not val_trimmed.startswith("{{"):
        try:
            json.loads(val_trimmed)
            return {
                "param_name": clean_name,
                "param_context": "JSON_OBJECT",
                "priority_vulns": ["PROTOTYPE_POLLUTION", "SQLI"],
                "reason": "Value is valid JSON object string"
            }
        except Exception:
            pass

    # Match parameter name against regex patterns
    for pat, ctx, priority_vulns in PARAM_CONTEXT_PATTERNS:
        if re.search(pat, clean_name):
            return {
                "param_name": clean_name,
                "param_context": ctx,
                "priority_vulns": list(priority_vulns),
                "reason": f"Parameter name '{clean_name}' matches {ctx} naming convention"
            }

    # Default fallback: STRING context
    return {
        "param_name": clean_name,
        "param_context": "STRING",
        "priority_vulns": ["SQLI", "XSS", "RCE"],
        "reason": "Standard alphanumeric string parameter"
    }


async def fuzz_endpoint_contextual(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = "",
    parameters: Optional[Dict[str, Any]] = None,
    tech_stack: Optional[str] = None,
    project: str = "default",
    max_payloads_per_param: int = 5,
    concurrency: int = 4
) -> Dict[str, Any]:
    """
    Executes context-aware parameter fuzzing:
    1. Detects or accepts target tech stack.
    2. Identifies all injectable parameters (URL query string, JSON body, or form data).
    3. Infers each parameter's semantic context.
    4. Selects optimal payloads from the SQLite vault matching the parameter context and tech stack.
    5. Injects fuzz markers §...§ and runs differential fuzzing.
    """
    clean_url = (url or "").strip()
    clean_method = (method or "GET").upper().strip()
    clean_proj = (project or "default").strip().lower()
    req_headers = dict(headers or {})

    # Fail-closed unified scope gate BEFORE fingerprinting / custom-header injection / fuzzing.
    try:
        from backend.scope_policy import check_outbound_scope
        _scope_ok, _scope_reason = await check_outbound_scope(clean_proj, clean_url)
    except Exception as _scope_ex:
        _scope_ok, _scope_reason = False, f"OUT_OF_SCOPE: scope evaluation error: {_scope_ex}"
    if not _scope_ok:
        _blocked_msg = f"Blocked by Proxynth Scope Guard: {_scope_reason}"
        return {
            "status": "OUT_OF_SCOPE",
            "blocked": True,
            "code": "OUT_OF_SCOPE",
            "reason": _scope_reason,
            "error": _scope_reason,
            "message": _blocked_msg,
            "url": clean_url,
            "method": clean_method,
            "project": clean_proj,
            "tech_stack": tech_stack or "AUTO",
            "total_parameters_audited": 0,
            "total_anomalies_confirmed": 0,
            "parameter_audits": [],
            "summary": _blocked_msg,
        }

    # Step 1: Detect Tech Stack if not explicitly provided
    detected_profile = None
    stack = tech_stack
    if not stack or stack.upper() == "AUTO" or stack.upper() == "ALL":
        detected_profile = fingerprint_tech_stack(
            url=clean_url,
            headers=req_headers,
            body=body
        )
        stack = detected_profile.get("primary_stack", "GENERIC")

    # Step 2: Extract Parameters to Fuzz
    parsed = urllib.parse.urlparse(clean_url)
    query_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    
    # Flatten single value query params
    target_params: Dict[str, Any] = {}
    for k, v in query_params.items():
        target_params[k] = v[0] if len(v) == 1 else v

    # Merge explicitly passed parameters
    if parameters:
        target_params.update(parameters)

    # Check if request body is JSON
    body_is_json = False
    json_data = {}
    if body and body.strip().startswith("{") and body.strip().endswith("}"):
        try:
            json_data = json.loads(body)
            body_is_json = True
            for jk, jv in json_data.items():
                if isinstance(jv, (str, int, float, bool)):
                    target_params[f"body.{jk}"] = jv
        except Exception:
            pass

    if not target_params:
        # If no explicit parameters found, add default marker probe
        target_params["q"] = "test"

    # Step 3: Iterate through parameters and execute contextual fuzzing
    audit_results: List[Dict[str, Any]] = []
    total_anomalies_detected = 0

    for param_name, param_val in target_params.items():
        # Infer parameter context (copy list: callers append stack-specific categories)
        ctx_info = infer_parameter_context(param_name, param_val)
        param_ctx = ctx_info["param_context"]
        priority_vulns = list(ctx_info["priority_vulns"])

        # If stack is known (e.g. NODE), add stack-specific categories
        if stack == "NODE" and "PROTOTYPE_POLLUTION" not in priority_vulns and param_ctx in ("JSON_OBJECT", "STRING"):
            priority_vulns.append("PROTOTYPE_POLLUTION")
        elif stack == "PHP" and "LFI" not in priority_vulns and param_ctx in ("PATH_FILE", "STRING"):
            priority_vulns.append("LFI")
        elif stack == "JAVA" and "SSTI" not in priority_vulns and param_ctx in ("CODE_TEMPLATE", "STRING"):
            priority_vulns.append("SSTI")

        # Retrieve matching payloads from SQLite database vault
        selected_payloads: List[str] = []
        for vuln_cat in priority_vulns[:2]:  # Test top 2 priority categories per param to preserve rate-limits
            vault_items = query_context_payloads(
                tech_stack=stack,
                vuln_category=vuln_cat,
                param_context=param_ctx,
                limit=max_payloads_per_param
            )
            for item in vault_items:
                p_text = item.get("payload", "").strip()
                if p_text and p_text not in selected_payloads:
                    selected_payloads.append(p_text)

        # Fallback if no matching payloads
        if not selected_payloads:
            fallback_items = query_context_payloads(
                tech_stack="ALL",
                vuln_category="SQLI",
                limit=3
            )
            selected_payloads = [x["payload"] for x in fallback_items if x.get("payload")]

        # Construct Marked URL / Body with §...§ delimiters
        marked_url = clean_url
        marked_body = body

        if param_name.startswith("body.") and body_is_json:
            # Inject marker into JSON body
            body_field = param_name.split(".", 1)[1]
            marked_dict = dict(json_data)
            orig_val = marked_dict.get(body_field, "")
            marked_dict[body_field] = f"§{orig_val}§"
            marked_body = json.dumps(marked_dict)
        elif param_name in query_params or "?" in clean_url:
            # Inject marker into URL query string
            parts = list(parsed)
            qs_dict = urllib.parse.parse_qs(parts[4], keep_blank_values=True)
            orig_val = qs_dict.get(param_name, [""])[0]
            qs_dict[param_name] = [f"§{orig_val}§"]
            # Rebuild query string without double encoding the § marker
            query_items = []
            for qk, qvs in qs_dict.items():
                for qv in qvs:
                    query_items.append(
                        f"{_encode_query_component(qk)}={_encode_query_component(qv)}"
                    )
            parts[4] = "&".join(query_items)
            marked_url = urllib.parse.urlunparse(parts)
        else:
            # Append as query param
            sep = "&" if "?" in marked_url else "?"
            marked_url = f"{marked_url}{sep}{param_name}=§test§"

        # Scope-check the parameter-mutated URL before dispatching the fuzzer (fail-closed).
        try:
            _marked_ok, _ = await check_outbound_scope(clean_proj, marked_url)
        except Exception:
            _marked_ok = False
        if not _marked_ok:
            continue

        # Execute parameter fuzzing using run_fuzz_attack
        fuzz_res = await run_fuzz_attack(
            base_url=marked_url,
            method=clean_method,
            headers=req_headers,
            body=marked_body,
            payloads=selected_payloads,
            concurrency=concurrency,
            project=clean_proj,
            auto_evade_waf=True,
            payload_type=priority_vulns[0] if priority_vulns else "CONTEXTUAL"
        )

        anomalies_count = fuzz_res.get("vulnerabilities_confirmed", 0)
        total_anomalies_detected += anomalies_count

        audit_results.append({
            "target_param": param_name,
            "inferred_context": param_ctx,
            "tech_stack_applied": stack,
            "tested_vulnerabilities": priority_vulns,
            "payloads_tested_count": len(selected_payloads),
            "anomalies_confirmed": anomalies_count,
            "fuzz_summary": fuzz_res.get("summary", ""),
            "anomalies": fuzz_res.get("anomalies", [])
        })

    return {
        "status": "success",
        "url": clean_url,
        "method": clean_method,
        "tech_stack": stack,
        "total_parameters_audited": len(target_params),
        "total_anomalies_confirmed": total_anomalies_detected,
        "parameter_audits": audit_results,
        "summary": f"Contextual fuzzing completed across {len(target_params)} parameter(s) targeting '{stack}'. Confirmed {total_anomalies_detected} security anomaly(ies)."
    }
