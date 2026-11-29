"""
Proxsynth MCP - Autonomous Workflow & Entity Dependency Tracker
Passively discovers application dataflow, active auth tokens, user identities,
and entity parameters (basket_id, product_id, user_id) from live HTTP traffic.
Enables intelligent parameter resolution, BOLA target mapping, and automated Bearer token propagation.
"""

import re
import json
from typing import Dict, Any, List, Optional, Set, Union
from datetime import datetime

from backend.database import SessionLocal, ActiveSession

# In-memory fast cache: (project, host) -> bearer_token string
_SNIFFED_TOKENS_CACHE: Dict[tuple, str] = {}

# In-memory workflow state: project -> host -> state dict
_WORKFLOW_REGISTRY: Dict[str, Dict[str, Any]] = {}

JWT_PATTERN = re.compile(r"ey[A-Za-z0-9_-]{10,}\.ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+")

ENTITY_KEYWORDS = {
    "user_id": ["userid", "user_id", "uid", "sub", "accountid", "account_id"],
    "basket_id": ["basketid", "basket_id", "bid", "cartid", "cart_id"],
    "product_id": ["productid", "product_id", "itemid", "item_id"],
    "order_id": ["orderid", "order_id"],
    "email": ["email", "umail", "username", "user_email"],
    "role": ["role", "roleid", "is_admin", "isadmin"],
}


def _normalize_host(url_or_host: str) -> str:
    """Normalizes host string by stripping protocol, path, and port."""
    if not url_or_host:
        return ""
    h = url_or_host.strip().lower()
    if "://" in h:
        h = h.split("://", 1)[1]
    if "/" in h:
        h = h.split("/", 1)[0]
    if ":" in h:
        h = h.split(":", 1)[0]
    return h


def passive_sniff_auth_tokens(
    host: str,
    project: str,
    status_code: int,
    res_headers: Dict[str, str],
    res_body: str,
    req_url: Optional[str] = None
) -> Optional[str]:
    """
    Passively extracts auth tokens (JWT Bearer, session tokens) from 200/201 responses.
    Automatically upserts the target host's ActiveSession in the database and in-memory cache.
    Returns the discovered token if found, or None.
    """
    if status_code not in (200, 201) or not res_body:
        return None

    norm_host = _normalize_host(host)
    if not norm_host:
        return None

    clean_proj = (project or "default").strip().lower()
    discovered_token: Optional[str] = None
    user_info: Dict[str, Any] = {}

    # 1. Inspect JSON response body
    trimmed_body = res_body.strip()
    if trimmed_body.startswith("{") and trimmed_body.endswith("}"):
        try:
            data = json.loads(trimmed_body)
            if isinstance(data, dict):
                # Check top-level token fields
                for k in ["token", "access_token", "id_token", "jwt", "authToken", "bearer"]:
                    if k in data and isinstance(data[k], str) and len(data[k]) > 15:
                        discovered_token = data[k]
                        break

                # Check nested token structures (e.g. Juice Shop: {"authentication": {"token": "...", "bid": 2, "umail": "..."}})
                if not discovered_token:
                    for nest_key in ["authentication", "auth", "data", "user", "result", "session"]:
                        sub = data.get(nest_key)
                        if isinstance(sub, dict):
                            for k in ["token", "access_token", "id_token", "jwt"]:
                                if k in sub and isinstance(sub[k], str) and len(sub[k]) > 15:
                                    discovered_token = sub[k]
                                    user_info = {k: v for k, v in sub.items() if k != "token" and isinstance(v, (str, int, float, bool))}
                                    break
                            if discovered_token:
                                break

                # Regex fallback for embedded JWT
                if not discovered_token:
                    m = JWT_PATTERN.search(trimmed_body)
                    if m:
                        discovered_token = m.group(0)
        except Exception:
            pass

    # 2. Inspect Response Headers
    if not discovered_token and res_headers:
        for hk, hv in res_headers.items():
            h_lower = hk.lower()
            if h_lower in ["authorization", "x-auth-token", "x-access-token"] and hv:
                if hv.lower().startswith("bearer "):
                    discovered_token = hv.split(" ", 1)[1].strip()
                elif len(hv) > 15:
                    discovered_token = hv.strip()
                break

    if not discovered_token:
        return None

    # Update in-memory fast cache
    _SNIFFED_TOKENS_CACHE[(clean_proj, norm_host)] = discovered_token

    # Upsert ActiveSession record in database
    db = SessionLocal()
    try:
        sess = db.query(ActiveSession).filter(
            ActiveSession.project == clean_proj,
            ActiveSession.identity_role == "primary",
            (ActiveSession.domain == norm_host) | (ActiveSession.domain.ilike(f"{norm_host}:%"))
        ).first()

        state_data: Dict[str, Any] = {}
        if sess:
            state_data = sess.get_decrypted_state()
        else:
            sess = ActiveSession(
                project=clean_proj,
                domain=norm_host,
                identity_role="primary",
                is_active=True
            )
            db.add(sess)

        # Update state data
        state_data["bearer_token"] = discovered_token
        auth_hdrs = state_data.get("auth_headers", {})
        auth_hdrs["Authorization"] = f"Bearer {discovered_token}"
        state_data["auth_headers"] = auth_hdrs
        state_data["user_info"] = user_info
        state_data["source"] = "PASSIVE_AUTH_SNIFFER"
        state_data["last_sniffed_at"] = datetime.now().isoformat()

        sess.set_encrypted_state(state_data)
        sess.is_active = True
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()

    return discovered_token


def get_sniffed_token_for_host(host: str, project: str = "default") -> Optional[str]:
    """Retrieves passively captured Bearer token from in-memory cache or ActiveSession database."""
    norm_host = _normalize_host(host)
    clean_proj = (project or "default").strip().lower()

    # Fast in-memory check
    cached = _SNIFFED_TOKENS_CACHE.get((clean_proj, norm_host))
    if cached:
        return cached

    db = SessionLocal()
    try:
        sess = db.query(ActiveSession).filter(
            ActiveSession.project == clean_proj,
            ActiveSession.identity_role == "primary",
            (ActiveSession.domain == norm_host) | (ActiveSession.domain.ilike(f"{norm_host}:%")),
            ActiveSession.is_active == True
        ).first()
        if sess:
            st = sess.get_decrypted_state()
            tok = st.get("bearer_token")
            if tok:
                _SNIFFED_TOKENS_CACHE[(clean_proj, norm_host)] = tok
                return tok
    except Exception:
        pass
    finally:
        db.close()
    return None


def track_response_entities(
    host: str,
    project: str,
    endpoint: str,
    method: str,
    status_code: int,
    res_body: str
) -> Dict[str, Any]:
    """
    Passively parses JSON response bodies to extract application entity identifiers
    (e.g., user_id, basket_id, product_id, order_id) and maintains the workflow state graph.
    """
    if status_code not in (200, 201) or not res_body:
        return {}

    norm_host = _normalize_host(host)
    clean_proj = (project or "default").strip().lower()

    if clean_proj not in _WORKFLOW_REGISTRY:
        _WORKFLOW_REGISTRY[clean_proj] = {}
    if norm_host not in _WORKFLOW_REGISTRY[clean_proj]:
        _WORKFLOW_REGISTRY[clean_proj][norm_host] = {
            "entities": {},
            "endpoints": {},
            "transitions": []
        }

    host_state = _WORKFLOW_REGISTRY[clean_proj][norm_host]
    extracted_entities: Dict[str, Any] = {}

    trimmed = res_body.strip()
    if trimmed.startswith("{") or trimmed.startswith("["):
        try:
            data = json.loads(trimmed)

            def _inspect_node(node: Any, depth: int = 0):
                if depth > 4:
                    return
                if isinstance(node, dict):
                    for k, v in node.items():
                        clean_k = k.lower().replace("-", "_").replace(" ", "")
                        # Check match against known entity keywords
                        for std_entity, aliases in ENTITY_KEYWORDS.items():
                            if any(
                                clean_k == alias
                                or clean_k.endswith("_" + alias)
                                or clean_k.startswith(alias + "_")
                                for alias in aliases
                            ):
                                if isinstance(v, (int, str)) and v != "":
                                    curr = host_state["entities"].setdefault(std_entity, [])
                                    if v not in curr:
                                        curr.append(v)
                                        if len(curr) > 50:
                                            curr.pop(0)
                                    extracted_entities[std_entity] = v

                        # Recurse
                        if isinstance(v, (dict, list)):
                            _inspect_node(v, depth + 1)
                elif isinstance(node, list):
                    for item in node[:20]:
                        _inspect_node(item, depth + 1)

            _inspect_node(data)
        except Exception:
            pass

    # Record endpoint visit
    clean_ep = endpoint.split("?")[0]
    host_state["endpoints"][clean_ep] = {
        "method": method.upper(),
        "status_code": status_code,
        "last_seen": datetime.now().isoformat()
    }

    return extracted_entities


def get_workflow_state(project: str = "default", host: Optional[str] = None) -> Dict[str, Any]:
    """Retrieves the discovered workflow entities, active tokens, and transitions for a project."""
    clean_proj = (project or "default").strip().lower()
    proj_state = _WORKFLOW_REGISTRY.get(clean_proj, {})

    if host:
        norm_host = _normalize_host(host)
        return proj_state.get(norm_host, {"entities": {}, "endpoints": {}, "transitions": []})

    # Return aggregated across hosts
    aggregated_entities: Dict[str, List[Any]] = {}
    total_endpoints = 0
    for h, state in proj_state.items():
        total_endpoints += len(state.get("endpoints", {}))
        for ent_name, val_list in state.get("entities", {}).items():
            curr = aggregated_entities.setdefault(ent_name, [])
            for val in val_list:
                if val not in curr:
                    curr.append(val)

    return {
        "project": clean_proj,
        "hosts": list(proj_state.keys()),
        "total_endpoints_tracked": total_endpoints,
        "entities": aggregated_entities,
        "details_by_host": proj_state
    }


def get_entity_values(entity_name: str, project: str = "default") -> List[Any]:
    """Retrieves captured values for a specific entity type (e.g. 'basket_id', 'product_id')."""
    state = get_workflow_state(project=project)
    return state.get("entities", {}).get(entity_name, [])


def substitute_workflow_variables(text: str, project: str = "default") -> str:
    """
    Replaces template placeholder variables (e.g. {{basket_id}}, {bid}, {{user_id}})
    with actual captured entity values from the live workflow graph.
    """
    if not text:
        return text

    state = get_workflow_state(project=project)
    entities = state.get("entities", {})

    result = text
    for entity_name, values in entities.items():
        if values:
            primary_val = str(values[-1])  # Use most recently captured value
            # Replace {{entity_name}} and {entity_name}
            result = re.sub(r"\{\{\s*" + re.escape(entity_name) + r"\s*\}\}", primary_val, result, flags=re.IGNORECASE)
            result = re.sub(r"\{\s*" + re.escape(entity_name) + r"\s*\}", primary_val, result, flags=re.IGNORECASE)
            # Replace common aliases
            for alias in ENTITY_KEYWORDS.get(entity_name, []):
                result = re.sub(r"\{\{\s*" + re.escape(alias) + r"\s*\}\}", primary_val, result, flags=re.IGNORECASE)

    return result


def clear_workflow_state(project: str = "default") -> None:
    """Clears in-memory workflow and token caches for the given project."""
    clean_proj = (project or "default").strip().lower()
    _WORKFLOW_REGISTRY.pop(clean_proj, None)
    for (p, h) in list(_SNIFFED_TOKENS_CACHE.keys()):
        if p == clean_proj:
            _SNIFFED_TOKENS_CACHE.pop((p, h), None)
