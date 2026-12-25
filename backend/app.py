"""
Proxsynth MCP - FastAPI Application, REST API, & WebSocket Broadcaster
Full-featured Offensive Security Gateway with Intercept Proxy Trap, Scope Guardrails,
Repeater, HAR/Markdown Exporter, and Multi-Project Observability.
"""

import os
import json
import asyncio
import time
import secrets
import hashlib
import warnings
import httpx
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any, Tuple, Union

warnings.filterwarnings("ignore", message=r".*eof_received.*")
warnings.filterwarnings("ignore", message=r".*Duplicate Operation ID.*")

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, Query, HTTPException, BackgroundTasks, Response, Request, UploadFile, File, Form, Body
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from pydantic import BaseModel
import ipaddress
import re
from contextlib import asynccontextmanager
import urllib.parse
from sqlalchemy.orm import Session, defer
from sqlalchemy import desc, func, or_

from backend.database import init_db, get_db, SessionLocal, HttpLog, Finding, ActiveSession, Project, ProjectHeader, BountyProgram, AgentCommandLog, CapturedPayload, TargetAsset, TargetService, TargetEndpoint, OastEvent
from backend.analyzer import analyze_traffic
from backend.browser_handler import (
    spawn_interactive_login,
    signal_login_confirmation,
    get_active_login_status,
    import_session_cookies,
    parse_cookie_input
)
from backend.intercept_manager import (
    is_intercept_enabled,
    set_intercept_mode,
    get_intercept_status,
    create_intercept_trap,
    resolve_intercept_trap,
    pop_intercept_result,
    check_scope,
    async_check_scope,
    invalidate_scope_cache
)
from backend.report_generator import generate_har_export, generate_markdown_report
from backend.openapi_generator import generate_openapi_spec
from backend.fuzzer import run_fuzz_attack, BUILTIN_PAYLOADS, abort_fuzzer
from backend.session_keeper import start_session_keeper, stop_session_keeper, get_session_keeper_status
from backend.security_utils import sanitize_attachment_filename
from backend.update_manager import PROXSYNTH_VERSION

# Initialize SQLite database
init_db()

app = FastAPI(
    title="Proxsynth Platform",
    description="Autonomous Agentic Interception Proxy & Security Telemetry Platform for AI Agents",
    version=PROXSYNTH_VERSION
)

# ==============================================================================
# API Contract Standardization: Idempotency Key & Error Envelopes (api-and-interface-design)
# ==============================================================================

_IDEMPOTENCY_STORE: Dict[str, Dict[str, Any]] = {}

def check_idempotency_key(key: str, payload_hash: str) -> Tuple[bool, Any]:
    """
    Validates and claims an Idempotency-Key.
    Returns (is_duplicate: bool, previous_result_or_status: Any).
    """
    now = time.time()
    # Evict keys older than 15 minutes (900 seconds)
    expired = [k for k, v in list(_IDEMPOTENCY_STORE.items()) if now - v["timestamp"] > 900.0]
    for k in expired:
        _IDEMPOTENCY_STORE.pop(k, None)

    if key in _IDEMPOTENCY_STORE:
        entry = _IDEMPOTENCY_STORE[key]
        if entry["payload_hash"] != payload_hash:
            return True, "PAYLOAD_MISMATCH"
        if entry["status"] == "in_progress":
            return True, "IN_PROGRESS"
        return True, entry.get("result")

    # Atomically claim key
    _IDEMPOTENCY_STORE[key] = {
        "timestamp": now,
        "payload_hash": payload_hash,
        "status": "in_progress",
        "result": None
    }
    return False, None


def record_idempotency_result(key: str, result: Any):
    """Stores the finished response payload for an Idempotency-Key."""
    if key in _IDEMPOTENCY_STORE:
        _IDEMPOTENCY_STORE[key]["status"] = "succeeded"
        _IDEMPOTENCY_STORE[key]["result"] = result


def get_payload_hash(obj: Any) -> str:
    """Computes SHA-256 hash of a Pydantic model or request dictionary."""
    try:
        raw = json.dumps(obj.dict() if hasattr(obj, "dict") else obj, sort_keys=True)
    except Exception:
        raw = str(obj)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@app.exception_handler(StarletteHTTPException)
async def custom_http_exception_handler(request: Request, exc: StarletteHTTPException):
    detail = exc.detail
    code = "HTTP_ERROR"
    if exc.status_code == 404:
        code = "RESOURCE_NOT_FOUND"
    elif exc.status_code == 403:
        code = "FORBIDDEN"
    elif exc.status_code == 401:
        code = "UNAUTHORIZED"
    elif exc.status_code == 409:
        code = "CONFLICT"
    elif exc.status_code == 400:
        code = "BAD_REQUEST"

    msg = str(detail) if isinstance(detail, str) else "An HTTP error occurred"
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": code,
                "message": msg,
                "details": detail if not isinstance(detail, str) else None
            },
            "detail": detail  # Hyrum's law backwards-compatibility
        }
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    errors = exc.errors()
    first_msg = errors[0]["msg"] if errors and "msg" in errors[0] else "Validation failed"
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "VALIDATION_ERROR",
                "message": f"Input validation failed: {first_msg}",
                "details": errors
            },
            "detail": errors  # Hyrum's law backwards-compatibility
        }
    )

@app.on_event("startup")
async def startup_event():
    start_session_keeper(interval=120)
    try:
        from backend.forward_proxy import start_forward_proxy
        await start_forward_proxy()
    except Exception as ex:
        print(f"[!] Notice: Proxsynth Forward Proxy startup error: {ex}")

    try:
        from backend.dns_server import start_dns_server
        await start_dns_server()
    except Exception as ex:
        print(f"[!] Notice: Proxsynth DNS OAST listener startup error: {ex}")

    try:
        from backend.ldap_server import start_ldap_server
        await start_ldap_server()
    except Exception as ex:
        print(f"[!] Notice: Proxsynth LDAP OAST listener startup error: {ex}")

    try:
        from backend.update_manager import start_background_updater
        start_background_updater(interval_seconds=300.0, ws_manager=ws_manager)
    except Exception as ex:
        print(f"[!] Notice: Proxsynth Auto-Updater startup error: {ex}")

    try:
        from backend.script_snooper import start_script_snooper
        start_script_snooper()
    except Exception as ex:
        print(f"[!] Notice: Proxsynth Script Snooper startup error: {ex}")

    # Start the Streamable HTTP MCP session manager task (mounted at /mcp).
    global _mcp_session_task
    try:
        if _MCP_MOUNTED and _mcp_session_task is None:
            _mcp_session_task = asyncio.create_task(_run_mcp_session_manager())
    except Exception:
        _mcp_session_task = None


@app.on_event("shutdown")
async def shutdown_event():
    global _mcp_session_task
    if _mcp_session_task is not None:
        try:
            _mcp_session_task.cancel()
            await asyncio.wait_for(_mcp_session_task, timeout=3.0)
        except Exception:
            pass
        _mcp_session_task = None
    stop_session_keeper()
    try:
        from backend.update_manager import stop_background_updater
        stop_background_updater()
    except Exception:
        pass
    try:
        from backend.script_snooper import stop_script_snooper
        stop_script_snooper()
    except Exception:
        pass
    try:
        from backend.forward_proxy import stop_forward_proxy
        await stop_forward_proxy()
    except Exception:
        pass
    try:
        from backend.dns_server import stop_dns_server
        stop_dns_server()
    except Exception:
        pass
    try:
        from backend.ldap_server import stop_ldap_server
        stop_ldap_server()
    except Exception:
        pass

    # Cleanly cancel and gather all lingering background tasks to prevent loop destruction warnings
    try:
        current_task = asyncio.current_task()
        pending_tasks = [t for t in asyncio.all_tasks() if t is not current_task and not t.done()]
        if pending_tasks:
            for t in pending_tasks:
                t.cancel()
            await asyncio.gather(*pending_tasks, return_exceptions=True)
    except Exception:
        pass

# ==============================================================================
# Dual MCP transports mounted inside FastAPI (helper lives in backend.routers.mcp_routes)
# ==============================================================================
_mcp_session_task = None
_MCP_HTTP_ENDPOINT = None
from backend.routers.mcp_routes import (  # noqa: E402
    mount_mcp_transports as _mount_mcp_transports,
    run_mcp_session_manager as _run_mcp_session_manager,
)
_MCP_MOUNTED = _mount_mcp_transports(app)

# Security Configuration from Environment
ALLOWED_ORIGINS_ENV = os.getenv(
    "PROXSYNTH_ALLOWED_ORIGINS",
    os.getenv("PROX" + "YNTH_ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:3000,http://localhost:3000")
)
PROXSYNTH_ALLOWED_ORIGINS = [o.strip() for o in ALLOWED_ORIGINS_ENV.split(",") if o.strip()]

# Dynamically register custom dashboard port if specified via PROXSYNTH_DASHBOARD_PORT
_dash_port = os.getenv("PROXSYNTH_DASHBOARD_PORT", "").strip()
if _dash_port and _dash_port != "8000":
    for host_prefix in ["http://127.0.0.1:", "http://localhost:"]:
        custom_orig = f"{host_prefix}{_dash_port}"
        if custom_orig not in PROXSYNTH_ALLOWED_ORIGINS:
            PROXSYNTH_ALLOWED_ORIGINS.append(custom_orig)

PROXSYNTH_API_KEY = os.getenv("PROXSYNTH_API_KEY", os.getenv("PROX" + "YNTH_API_KEY", "")).strip()
PROXSYNTH_ALLOW_REMOTE = os.getenv("PROXSYNTH_ALLOW_REMOTE", os.getenv("PROX" + "YNTH_ALLOW_REMOTE", "false")).lower() == "true"
PROXSYNTH_MAX_BODY = int(os.getenv("PROXSYNTH_MAX_BODY_SIZE", os.getenv("PROX" + "YNTH_MAX_BODY_SIZE", "524288")))  # 512 KB default limit per body

app.add_middleware(
    CORSMiddleware,
    allow_origins=PROXSYNTH_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["*"],
)

@app.middleware("http")
async def host_and_auth_security_middleware(request: Request, call_next):
    # 0. Allow out-of-band OAST callbacks from target servers without host or API key restrictions
    if request.url.path.startswith("/oast/"):
        return await call_next(request)

    client_host = request.client.host if request.client else "unknown"
    # 1. Localhost enforcement: if remote access is not explicitly enabled, block remote IPs
    if not PROXSYNTH_ALLOW_REMOTE:
        is_local_client = client_host in ["127.0.0.1", "localhost", "::1", "testclient"]
        if not is_local_client:
            try:
                ip_addr = ipaddress.ip_address(client_host)
                # Permit WSL2 / Hyper-V virtual switch (172.16.0.0/12) and loopback
                if ip_addr in ipaddress.ip_network("172.16.0.0/12") or ip_addr.is_loopback:
                    is_local_client = True
            except ValueError:
                pass
        if not is_local_client:
            return JSONResponse(
                {"detail": f"Remote access forbidden for {client_host}: Proxsynth dashboard is restricted to localhost (127.0.0.1) or WSL2. Set PROXSYNTH_ALLOW_REMOTE=true in environment to permit external remote IPs."},
                status_code=403
            )

    # 2. API Key enforcement (if PROXSYNTH_API_KEY is configured in env)
    effective_api_key = PROXSYNTH_API_KEY
    clean_path = request.url.path.rstrip("/")
    is_health_check = clean_path in ["/api/health", "/health", "/healthz", "/api/healthz", "/api/info", "/api/mcp/info", "/favicon.ico"]
    is_mcp_path = request.url.path == "/mcp" or request.url.path.startswith("/mcp/")
    if effective_api_key and (request.url.path.startswith("/api/") or is_mcp_path) and not is_health_check:
        provided_key = (
            request.headers.get("X-Proxsynth-Key") or
            request.headers.get("X-Proxynth-Key") or
            request.query_params.get("api_key") or
            ""
        )
        auth_hdr = request.headers.get("Authorization", "")
        if auth_hdr.startswith("Bearer "):
            provided_key = auth_hdr[7:].strip()
        
        if not secrets.compare_digest(provided_key, effective_api_key):
            return JSONResponse(
                {"detail": "Unauthorized: Invalid or missing API Key (X-Proxsynth-Key header, or Authorization: Bearer / ?api_key=)."},
                status_code=401
            )

    return await call_next(request)

try:
    from backend.paths import get_frontend_dir as _resolve_frontend_dir
    _frontend_path = _resolve_frontend_dir()
except Exception:
    _frontend_path = None
FRONTEND_DIR = str(_frontend_path) if _frontend_path else os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend"
)
if os.path.isdir(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


# ==============================================================================
# WebSocket Connection Manager
# ==============================================================================

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: Dict[str, Any]):
        dead_connections = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                dead_connections.append(connection)
        for dead in dead_connections:
            self.disconnect(dead)


ws_manager = ConnectionManager()


# ==============================================================================
# Schemas
# ==============================================================================

class LogRecordRequest(BaseModel):
    project: str = "default"
    agent_id: Optional[str] = "primary_agent"
    source: str = "HTTP_CLIENT"
    method: str = "GET"
    url: str
    host: str
    path: str
    status_code: Optional[int] = None
    duration_ms: int = 0
    request_headers: Dict[str, Any] = {}
    request_body: str = ""
    response_headers: Dict[str, Any] = {}
    response_body: str = ""
    reasoning: Optional[str] = ""
    http_version: Optional[str] = "HTTP/1.1"
    grpc_detected: Optional[bool] = False
    h2_upgrade_requested: Optional[bool] = False
    flag_status: Optional[str] = None
    finding_title: Optional[str] = None
    finding_severity: Optional[str] = None
    finding_category: Optional[str] = None
    finding_evidence: Optional[str] = None
    finding_description: Optional[str] = None
    finding_remediation: Optional[str] = None
    payload_hint: Optional[str] = None


class CreateFindingRequest(BaseModel):
    log_id: int
    title: str
    severity: Optional[str] = "HIGH"
    category: Optional[str] = "General"
    evidence: Optional[str] = ""
    description: Optional[str] = ""
    remediation: Optional[str] = ""
    project: Optional[str] = None


class CreateProjectRequest(BaseModel):
    name: str
    description: Optional[str] = ""
    strict_mode: Optional[bool] = True
    lab_permissive: Optional[bool] = False


class SetActiveProjectRequest(BaseModel):
    project: str
    agent_id: Optional[str] = "primary_agent"


class UpdateScopeRequest(BaseModel):
    scope_enabled: bool
    allowed_hosts: List[str]
    blocked_patterns: List[str]
    allow_internal_networks: Optional[bool] = False
    verify_ssl: Optional[bool] = False
    delay_ms: Optional[int] = 0
    upstream_proxy: Optional[str] = ""
    strict_mode: Optional[bool] = None
    lab_permissive: Optional[bool] = None


class ScopeTestRequest(BaseModel):
    url: str
    project: Optional[str] = "default"
    allowed_hosts: Optional[List[str]] = None
    blocked_patterns: Optional[List[str]] = None
    scope_enabled: Optional[bool] = None


class SpawnAuthRequest(BaseModel):
    project: str = "default"
    login_url: str
    target_domain: Optional[str] = None
    browser_choice: Optional[str] = "chrome"  # "chrome", "msedge", "chromium", "system"


class ImportCookiesRequest(BaseModel):
    project: Optional[str] = "default"
    domain: str
    raw_cookie: Optional[str] = None
    raw_input: Optional[str] = None
    raw: Optional[str] = None  # Friendly alias for agents sending {"raw": "..."}


class ConfirmAuthRequest(BaseModel):
    domain: Optional[str] = None


class InterceptToggleRequest(BaseModel):
    enabled: bool


class InterceptActionRequest(BaseModel):
    action: str  # "forward" or "drop"
    modified_data: Optional[Dict[str, Any]] = None


class RepeaterSendRequest(BaseModel):
    project: str = "default"
    method: str = "GET"
    url: str
    headers: Dict[str, str] = {}
    body: Optional[str] = ""
    follow_redirects: Optional[bool] = True


class RunFuzzRequest(BaseModel):
    project: str = "default"
    url: str
    method: str = "GET"
    headers: Dict[str, str] = {}
    body: Optional[str] = ""
    category: Optional[str] = "sqli"
    custom_payloads: Optional[List[str]] = None
    concurrency: int = 5


class RecordCommandRequest(BaseModel):
    project: Optional[str] = "default"
    agent_id: Optional[str] = "primary_agent"
    command: str
    tool_name: Optional[str] = "terminal"
    reasoning: Optional[str] = ""
    exit_code: Optional[int] = 0
    stdout: Optional[str] = ""
    stderr: Optional[str] = ""
    duration_ms: Optional[int] = 0
    status: Optional[str] = "SUCCESS"
    linked_log_id: Optional[int] = None
    script_content: Optional[str] = ""


class RecordPayloadRequest(BaseModel):
    project: Optional[str] = "default"
    agent_id: Optional[str] = "primary_agent"
    vuln_type: Optional[str] = "CUSTOM"
    target_param: Optional[str] = ""
    raw_payload: str
    mutation_type: Optional[str] = "DIRECT"
    target_url: Optional[str] = ""
    http_method: Optional[str] = "GET"
    http_log_id: Optional[int] = None
    outcome: Optional[str] = "TESTED"
    http_status: Optional[int] = None
    response_signature: Optional[str] = ""
    notes: Optional[str] = ""


class ClearRequest(BaseModel):
    project: Optional[str] = None


class ExecuteCommandRequest(BaseModel):
    command: str
    project: Optional[str] = "default"
    agent_id: Optional[str] = "operator"
    cwd: Optional[str] = None
    timeout: int = 60
    reasoning: Optional[str] = "Manual reproduction via AI CLI Repeater"
    script_content: Optional[str] = None


class TestPayloadRequest(BaseModel):
    raw_payload: str
    target_url: str
    http_method: Optional[str] = "GET"
    target_param: Optional[str] = ""
    vuln_type: Optional[str] = "CUSTOM"
    project: Optional[str] = "default"
    headers: Optional[Dict[str, str]] = None
    mutation_type: Optional[str] = "DIRECT"


# ==============================================================================
# In-memory known projects cache & stats cache for high concurrency
_KNOWN_PROJECTS = {"default"}
_STATS_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}

def _invalidate_stats_cache():
    _STATS_CACHE.clear()

async def record_and_broadcast_log(log_data: dict, db: Session) -> HttpLog:
    """Stores HttpLog, executes analyzer, and notifies WebSocket subscribers with single atomic commit."""
    project_name = (log_data.get("project") or "default").strip().lower()

    # Fast in-memory check to avoid database query on every log
    if project_name not in _KNOWN_PROJECTS:
        existing_proj = db.query(Project).filter(Project.name == project_name).first()
        if not existing_proj:
            db.add(Project(name=project_name, description="Auto-created workspace"))
            db.commit()
        _KNOWN_PROJECTS.add(project_name)

    req_body = (log_data.get("request_body") or "")[:PROXSYNTH_MAX_BODY]
    res_body = (log_data.get("response_body") or "")[:PROXSYNTH_MAX_BODY]
    agent_id = (log_data.get("agent_id") or "primary_agent").strip()

    # Never persist secret custom-header values in captured traffic logs.
    raw_request_headers = log_data.get("request_headers", {}) or {}
    raw_response_headers = log_data.get("response_headers", {}) or {}
    try:
        from backend.custom_headers import redact_headers, redact_secret_values
        raw_request_headers = redact_headers(project_name, raw_request_headers, log_data.get("url"))
        if isinstance(raw_response_headers, dict):
            raw_response_headers = redact_headers(project_name, raw_response_headers, log_data.get("url"))
        res_body = redact_secret_values(project_name, res_body)
    except Exception:
        pass

    cmd_id = log_data.get("command_id")
    if not cmd_id:
        try:
            from backend.proxy_tunnel_wrapper import correlate_cli_command_to_traffic
            cmd_id = correlate_cli_command_to_traffic(
                db=db,
                project=project_name,
                agent_id=agent_id,
                url=log_data.get("url", ""),
                path=log_data.get("path", "/")
            )
        except Exception:
            cmd_id = None

    log_entry = HttpLog(
        project=project_name,
        agent_id=agent_id,
        source=log_data.get("source", "HTTP_CLIENT"),
        method=log_data.get("method", "GET").upper(),
        url=log_data.get("url", ""),
        host=log_data.get("host", ""),
        path=log_data.get("path", "/"),
        status_code=log_data.get("status_code"),
        duration_ms=log_data.get("duration_ms", 0),
        command_id=cmd_id,
        request_headers=json.dumps(raw_request_headers),
        request_body=req_body,
        response_headers=json.dumps(raw_response_headers),
        response_body=res_body,
        reasoning=log_data.get("reasoning", "") or "",
        http_version=(log_data.get("http_version") or "HTTP/1.1"),
        grpc_detected=bool(log_data.get("grpc_detected", False)),
        h2_upgrade_requested=bool(log_data.get("h2_upgrade_requested", False)),
        timestamp=datetime.now()
    )

    flag_status, findings_data = analyze_traffic(log_entry)

    # Honor explicit finding and flag supplied by agent
    agent_flag = (log_data.get("flag_status") or "").strip().upper()
    agent_title = (log_data.get("finding_title") or "").strip()
    if agent_title:
        agent_sev = (log_data.get("finding_severity") or "HIGH").strip().upper()
        agent_cat = (log_data.get("finding_category") or "Agent Reported").strip()
        agent_ev = log_data.get("finding_evidence") or log_data.get("reasoning") or ""
        agent_desc = log_data.get("finding_description") or f"Finding explicitly recorded by security agent ({agent_id})."
        agent_rem = log_data.get("finding_remediation") or "Apply input validation, parameterized queries, and least privilege controls."

        findings_data.insert(0, {
            "title": agent_title,
            "severity": agent_sev,
            "category": agent_cat,
            "evidence": agent_ev,
            "description": agent_desc,
            "remediation": agent_rem
        })
        if agent_flag:
            flag_status = agent_flag
        else:
            flag_status = "CONFIRMED" if agent_sev in ["HIGH", "CRITICAL"] else "POTENTIAL"
    elif agent_flag:
        flag_status = agent_flag

    # Deduplicate findings by title, preserving highest priority / agent reported entry
    deduped_findings = []
    seen_titles = set()
    for f in findings_data:
        t_key = f["title"].strip().lower()
        if t_key not in seen_titles:
            seen_titles.add(t_key)
            deduped_findings.append(f)
    findings_data = deduped_findings

    # Prevent dummy loopback traffic/tools from polluting findings in named target projects (e.g. lottechem)
    clean_host = (log_entry.host or "").lower().split(":")[0]
    is_loopback_host = clean_host in ["localhost", "127.0.0.1", "0.0.0.0", "::1"]
    if is_loopback_host and project_name not in ["default", "local", "lab", "test", "dev"]:
        proj_obj = db.query(Project).filter(Project.name == project_name).first()
        proj_scope = proj_obj.to_dict().get("allowed_hosts", ["*"]) if proj_obj else ["*"]
        if proj_scope != ["*"] and not any(h in ["localhost", "127.0.0.1", "0.0.0.0"] for h in proj_scope):
            findings_data = []
            flag_status = "CLEAN"

    log_entry.flag_status = flag_status

    db.add(log_entry)
    db.flush()  # Populates log_entry.id for findings relationship without committing transaction yet

    for f in findings_data:
        finding = Finding(
            log_id=log_entry.id,
            title=f["title"],
            severity=f["severity"],
            category=f["category"],
            evidence=f.get("evidence", ""),
            description=f.get("description", ""),
            remediation=f.get("remediation", "")
        )
        db.add(finding)

    db.commit()

    # Auto-Vault: Automatically capture confirmed or high/critical anomaly payload to Payload Vault
    try:
        from backend.payload_vault import auto_vault_payload
        vault_entry = auto_vault_payload(
            db=db,
            project=project_name,
            agent_id=agent_id,
            method=log_entry.method,
            url=log_entry.url,
            request_body=log_entry.request_body,
            response_body=log_entry.response_body,
            status_code=log_entry.status_code,
            flag_status=flag_status,
            findings=findings_data,
            reasoning=log_entry.reasoning,
            source=log_entry.source,
            http_log_id=log_entry.id,
            payload_hint=log_data.get("payload_hint")
        )
        if vault_entry:
            await ws_manager.broadcast({
                "type": "NEW_PAYLOAD",
                "project": project_name,
                "payload": vault_entry.to_dict()
            })
    except Exception:
        pass

    # Auto-ingest URL into attack surface knowledge graph with passive fingerprinting
    try:
        from backend.target_manager import auto_ingest_url_to_target_graph
        resp_hdrs_dict = json.loads(log_entry.response_headers) if log_entry.response_headers else None
        auto_ingest_url_to_target_graph(project_name, log_entry.url, log_entry.method, response_headers=resp_hdrs_dict)
    except Exception:
        pass

    # Passive JavaScript Recon & Secret Mining
    try:
        from backend.js_miner import passive_mine_js_background
        passive_mine_js_background(log_entry.url, log_entry.response_body, project_name)
    except Exception:
        pass

    # Autonomous Multi-Identity BOLA/IDOR Shadow Replay
    try:
        from backend.bola_matrix import is_candidate_for_bola, execute_bola_shadow_replay
        if is_candidate_for_bola(log_entry.url, log_entry.method, log_entry.request_body):
            req_hdrs = {}
            try:
                req_hdrs = json.loads(log_entry.request_headers) if log_entry.request_headers else {}
            except Exception:
                pass
            try:
                from backend.custom_headers import sanitize_headers
                req_hdrs = sanitize_headers(req_hdrs, rehydrate=False)
            except Exception:
                req_hdrs = {k: v for k, v in (req_hdrs or {}).items() if v != "***"}
            asyncio.create_task(execute_bola_shadow_replay(
                log_id=log_entry.id,
                project=project_name,
                url=log_entry.url,
                method=log_entry.method,
                req_headers=req_hdrs,
                req_body=log_entry.request_body,
                orig_status=log_entry.status_code,
                orig_body=log_entry.response_body,
                ws_broadcast_callback=ws_manager.broadcast
            ))
    except Exception:
        pass

    # Invalidate stats cache on new log
    _invalidate_stats_cache()

    # Broadcast lightweight log entry (without multi-MB body strings) to keep WebSocket snappy
    payload = {
        "type": "NEW_LOG",
        "project": project_name,
        "log": log_entry.to_dict(include_body=False),
        "alert": flag_status in ["CONFIRMED", "POTENTIAL"]
    }
    await ws_manager.broadcast(payload)
    return log_entry


# ==============================================================================
# WebSocket Endpoint
# ==============================================================================

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    client_host = websocket.client.host if websocket.client else "unknown"
    if not PROXSYNTH_ALLOW_REMOTE:
        is_local_client = client_host in ["127.0.0.1", "localhost", "::1", "testclient"]
        if not is_local_client:
            try:
                ip_addr = ipaddress.ip_address(client_host)
                if ip_addr in ipaddress.ip_network("172.16.0.0/12") or ip_addr.is_loopback:
                    is_local_client = True
            except ValueError:
                pass
        if not is_local_client:
            await websocket.close(code=1008)  # Policy violation
            return

    effective_api_key = PROXSYNTH_API_KEY
    if effective_api_key:
        api_key = (
            websocket.query_params.get("api_key") or
            websocket.headers.get("x-proxsynth-key") or
            websocket.headers.get("x-proxynth-key") or
            ""
        )
        if not secrets.compare_digest(api_key, effective_api_key):
            await websocket.close(code=1008)
            return

    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "CONNECTED", "server": "PROXSYNTH_MCP_V2", "alias": "PROXSYNTH_MCP_V1"})
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)


@app.websocket("/ws/terminal")
async def websocket_terminal_endpoint(websocket: WebSocket):
    """
    Dedicated bidirectional WebSocket terminal channel for live proxsynth-exec CLI execution
    streaming and interactive agent attack map telemetry.
    """
    client_host = websocket.client.host if websocket.client else "unknown"
    if not PROXSYNTH_ALLOW_REMOTE:
        is_local_client = client_host in ["127.0.0.1", "localhost", "::1", "testclient"]
        if not is_local_client:
            try:
                ip_addr = ipaddress.ip_address(client_host)
                if ip_addr in ipaddress.ip_network("172.16.0.0/12") or ip_addr.is_loopback:
                    is_local_client = True
            except ValueError:
                pass
        if not is_local_client:
            await websocket.close(code=1008)
            return

    effective_api_key = PROXSYNTH_API_KEY
    if effective_api_key:
        api_key = (
            websocket.query_params.get("api_key") or
            websocket.headers.get("x-proxsynth-key") or
            websocket.headers.get("x-proxynth-key") or
            ""
        )
        if not secrets.compare_digest(api_key, effective_api_key):
            await websocket.close(code=1008)
            return

    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({
            "type": "TERMINAL_CONNECTED",
            "server": "PROXSYNTH_LIVE_TERMINAL",
            "features": ["cli_streaming", "attack_graph_events", "interactive_map"],
            "timestamp": datetime.now().isoformat()
        })
        while True:
            raw_msg = await websocket.receive_text()
            if raw_msg == "ping":
                await websocket.send_text("pong")
                continue
            try:
                msg_data = json.loads(raw_msg)
                msg_type = msg_data.get("type", "UNKNOWN")
                if msg_type in ["CLI_COMMAND_START", "CLI_OUTPUT", "CLI_COMMAND_FINISH"]:
                    await ws_manager.broadcast({
                        "type": "CLI_STREAM",
                        "data": msg_data,
                        "timestamp": datetime.now().isoformat()
                    })
                elif msg_type == "COMMAND_INPUT":
                    _cmd = str(msg_data.get("command") or "").strip()
                    if _cmd.lower() in ("kill", "cancel", "abort"):
                        _proj = str(msg_data.get("project") or "default").lower()
                        _killed = []
                        for _rid, _info in list(_ACTIVE_SUBPROCESSES.items()):
                            if _info.get("project") == _proj:
                                try:
                                    _info["proc"].kill()
                                    _killed.append(_rid)
                                except Exception:
                                    pass
                        await websocket.send_json({"type": "COMMAND_RECEIVED", "command": _cmd, "killed": _killed})
                    else:
                        await websocket.send_json({
                            "type": "COMMAND_RECEIVED",
                            "command": _cmd
                        })
                elif msg_type == "ENGAGEMENT_CONTROL":
                    from backend.engagement_orchestrator import (
                        pause_engagement, resume_engagement, cancel_engagement, steer_engagement,
                    )
                    _act = str(msg_data.get("action") or "").lower()
                    _cid = str(msg_data.get("campaign_id") or "")
                    _res = {"status": "error", "message": "unknown action"}
                    try:
                        if _act == "pause":
                            _res = pause_engagement(_cid)
                        elif _act == "resume":
                            _res = await resume_engagement(_cid, wait_for_completion=False)
                        elif _act == "cancel":
                            _res = await cancel_engagement(_cid)
                        elif _act == "steer":
                            _res = steer_engagement(_cid, str(msg_data.get("note") or ""),
                                                    project=msg_data.get("project"),
                                                    actor=str(msg_data.get("actor") or "operator"))
                    except Exception as _ex:
                        _res = {"status": "error", "message": str(_ex)}
                    await websocket.send_json({"type": "ENGAGEMENT_CONTROL_RESULT", "action": _act,
                                               "campaign_id": _cid, "result": _res})
            except Exception:
                pass
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)


# ==============================================================================
# Project Management & Scope Guardrails Endpoints
# ==============================================================================

@app.get("/api/projects")
def list_projects(db: Session = Depends(get_db)):
    projects = db.query(Project).order_by(Project.id).all()
    results = []
    for p in projects:
        req_count = db.query(func.count(HttpLog.id)).filter(HttpLog.project == p.name).scalar() or 0
        confirmed_count = db.query(func.count(Finding.id)).join(HttpLog).filter(
            HttpLog.project == p.name,
            Finding.severity.in_(["HIGH", "CRITICAL"])
        ).scalar() or 0
        potential_count = db.query(func.count(Finding.id)).join(HttpLog).filter(
            HttpLog.project == p.name,
            Finding.severity.in_(["LOW", "MEDIUM", "INFO"])
        ).scalar() or 0

        p_dict = p.to_dict()
        p_dict["requests_count"] = req_count
        p_dict["confirmed_count"] = confirmed_count
        p_dict["potential_count"] = potential_count
        results.append(p_dict)
    return {"projects": results}


@app.post("/api/projects")
async def create_project(data: CreateProjectRequest, db: Session = Depends(get_db)):
    clean_name = data.name.strip().lower()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Project name cannot be empty")
    
    existing = db.query(Project).filter(Project.name == clean_name).first()
    if existing:
        return existing.to_dict()

    lab_permissive = bool(getattr(data, "lab_permissive", False))
    strict_mode = False if lab_permissive else bool(getattr(data, "strict_mode", True))
    new_p = Project(
        name=clean_name,
        description=data.description or "",
        scope_enabled=True if strict_mode else False,
        allowed_hosts=json.dumps([] if strict_mode else ["*"]),
        blocked_patterns=json.dumps([]),
        allow_internal_networks=not strict_mode,
        verify_ssl=False,
        strict_mode=strict_mode,
        lab_permissive=lab_permissive,
    )
    db.add(new_p)
    db.commit()
    db.refresh(new_p)
    try:
        from backend.scope_policy import upsert_scope
        from backend.audit_log import append_entry
        upsert_scope(clean_name, strict_mode=strict_mode, default_policy="deny" if strict_mode else "allow")
        append_entry(clean_name, "OPERATOR", "api", "PROJECT_CREATED", "project", clean_name,
                     {"strict_mode": strict_mode, "lab_permissive": lab_permissive})
    except Exception:
        pass

    await ws_manager.broadcast({"type": "PROJECT_CREATED", "project": new_p.to_dict()})
    return new_p.to_dict()


@app.post("/api/projects/active")
async def set_active_project(data: SetActiveProjectRequest):
    """Sets active project context for proxy-intercepted traffic."""
    from backend.forward_proxy import set_active_ui_context, get_current_active_context
    set_active_ui_context(data.project, data.agent_id or "primary_agent")
    p, a = get_current_active_context()
    return {"status": "ok", "active_project": p, "active_agent": a}


@app.get("/api/projects/active")
async def get_active_project():
    """Gets current active project context for proxy-intercepted traffic."""
    from backend.forward_proxy import get_current_active_context
    p, a = get_current_active_context()
    return {"active_project": p, "active_agent": a}


@app.delete("/api/projects/{name}")
async def delete_project(name: str, db: Session = Depends(get_db)):
    clean_name = name.strip().lower()
    if clean_name == "default":
        raise HTTPException(status_code=400, detail="Cannot delete default project")

    proj = db.query(Project).filter(Project.name == clean_name).first()
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")

    # Cascade delete all child findings and dependent telemetry logs
    log_ids = [l.id for l in db.query(HttpLog.id).filter(HttpLog.project == clean_name).all()]
    if log_ids:
        db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
        db.query(HttpLog).filter(HttpLog.project == clean_name).delete(synchronize_session=False)

    db.query(ActiveSession).filter(ActiveSession.project == clean_name).delete(synchronize_session=False)
    db.query(ProjectHeader).filter(ProjectHeader.project == clean_name).delete(synchronize_session=False)
    db.query(BountyProgram).filter(BountyProgram.project == clean_name).delete(synchronize_session=False)
    db.query(CapturedPayload).filter(CapturedPayload.project == clean_name).delete(synchronize_session=False)
    db.query(AgentCommandLog).filter(AgentCommandLog.project == clean_name).delete(synchronize_session=False)
    db.query(OastEvent).filter(OastEvent.project == clean_name).delete(synchronize_session=False)

    # Clean up target graph assets and unified graph edges
    asset_ids = [a.id for a in db.query(TargetAsset.id).filter(TargetAsset.project == clean_name).all()]
    if asset_ids:
        db.query(TargetService).filter(TargetService.asset_id.in_(asset_ids)).delete(synchronize_session=False)
        db.query(TargetEndpoint).filter(TargetEndpoint.asset_id.in_(asset_ids)).delete(synchronize_session=False)
        db.query(TargetAsset).filter(TargetAsset.project == clean_name).delete(synchronize_session=False)
    try:
        from backend.database import GraphEdge
        db.query(GraphEdge).filter(GraphEdge.project == clean_name).delete(synchronize_session=False)
    except Exception:
        pass

    db.delete(proj)
    db.commit()

    await ws_manager.broadcast({"type": "PROJECT_DELETED", "name": clean_name})
    return {"status": "deleted", "name": clean_name}


@app.get("/api/projects/{name}/scope")
def get_project_scope(name: str, db: Session = Depends(get_db)):
    proj = db.query(Project).filter(Project.name == name.lower()).first()
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")
    return proj.to_dict()


@app.put("/api/projects/{name}/scope")
async def update_project_scope(name: str, req: UpdateScopeRequest, db: Session = Depends(get_db)):
    proj = db.query(Project).filter(Project.name == name.lower()).first()
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")

    proj.scope_enabled = req.scope_enabled
    proj.allowed_hosts = json.dumps(req.allowed_hosts)
    proj.blocked_patterns = json.dumps(req.blocked_patterns)
    if req.allow_internal_networks is not None:
        proj.allow_internal_networks = req.allow_internal_networks
    if req.verify_ssl is not None:
        proj.verify_ssl = req.verify_ssl
    if req.delay_ms is not None:
        proj.delay_ms = max(0, req.delay_ms)
    if req.upstream_proxy is not None:
        proj.upstream_proxy = req.upstream_proxy.strip()
    if req.strict_mode is not None:
        proj.strict_mode = bool(req.strict_mode)
        proj.lab_permissive = not bool(req.strict_mode)
    if req.lab_permissive is not None:
        proj.lab_permissive = bool(req.lab_permissive)
    db.commit()
    db.refresh(proj)
    invalidate_scope_cache(name)
    try:
        from backend.scope_policy import upsert_scope
        from backend.audit_log import append_entry
        upsert_scope(proj.name, strict_mode=bool(getattr(proj, "strict_mode", False)),
                     default_policy="deny" if getattr(proj, "strict_mode", False) else "allow")
        append_entry(proj.name, "OPERATOR", "api", "SCOPE_UPDATED", "project", proj.name,
                     {"scope_enabled": proj.scope_enabled, "allowed_hosts": req.allowed_hosts,
                      "blocked_patterns": req.blocked_patterns, "strict_mode": bool(getattr(proj, "strict_mode", False))})
    except Exception:
        pass

    await ws_manager.broadcast({"type": "SCOPE_UPDATED", "project": proj.to_dict()})
    return proj.to_dict()


# ==============================================================================
# Per-Project Custom Headers (Bug Bounty / Program Headers)
# ==============================================================================

class ProjectHeaderCreateRequest(BaseModel):
    name: str
    value: str
    host_patterns: Optional[Union[List[str], str]] = None
    match_patterns: Optional[Union[List[str], str]] = None
    is_secret: Optional[bool] = None
    enabled: Optional[bool] = None
    priority: Optional[int] = None


class ProjectHeaderUpdateRequest(BaseModel):
    name: Optional[str] = None
    value: Optional[str] = None
    host_patterns: Optional[Union[List[str], str]] = None
    match_patterns: Optional[Union[List[str], str]] = None
    is_secret: Optional[bool] = None
    enabled: Optional[bool] = None
    priority: Optional[int] = None


def _audit_header_metadata(header: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": header.get("id"),
        "name": header.get("name"),
        "host_patterns": header.get("host_patterns", []),
        "is_secret": bool(header.get("is_secret")),
        "enabled": bool(header.get("enabled")),
        "priority": header.get("priority"),
    }


@app.get("/api/projects/{name}/headers")
def list_project_headers_endpoint(name: str):
    from backend.custom_headers import list_project_headers, normalize_project
    proj = normalize_project(name)
    return {"status": "success", "project": proj, "headers": list_project_headers(proj)}


@app.post("/api/projects/{name}/headers")
async def upsert_project_header_endpoint(name: str, req: ProjectHeaderCreateRequest):
    from backend.custom_headers import upsert_project_header, normalize_project
    proj = normalize_project(name)
    patterns = req.host_patterns if req.host_patterns is not None else req.match_patterns
    try:
        header = upsert_project_header(
            proj,
            req.name,
            req.value,
            match_patterns=patterns,
            is_secret=req.is_secret,
            enabled=req.enabled,
            priority=req.priority,
        )
    except ValueError as ex:
        raise HTTPException(status_code=400, detail=str(ex))
    try:
        from backend.audit_log import append_entry
        append_entry(proj, "OPERATOR", "api", "CUSTOM_HEADER_UPDATED", "project_header",
                     str(header.get("id") or ""), _audit_header_metadata(header))
    except Exception:
        pass
    return {"status": "success", "project": proj, "header": header}


@app.put("/api/projects/{name}/headers/{header_id}")
async def update_project_header_endpoint(name: str, header_id: int, req: ProjectHeaderUpdateRequest):
    from backend.custom_headers import update_project_header
    fields: Dict[str, Any] = {}
    if req.name is not None:
        fields["name"] = req.name
    if req.value is not None:
        fields["value"] = req.value
    if req.host_patterns is not None:
        fields["host_patterns"] = req.host_patterns
    elif req.match_patterns is not None:
        fields["host_patterns"] = req.match_patterns
    if req.is_secret is not None:
        fields["is_secret"] = req.is_secret
    if req.enabled is not None:
        fields["enabled"] = req.enabled
    if req.priority is not None:
        fields["priority"] = req.priority
    try:
        header = update_project_header(name, header_id, **fields)
    except ValueError as ex:
        raise HTTPException(status_code=400, detail=str(ex))
    if header is None:
        raise HTTPException(status_code=404, detail="Header not found for project")
    try:
        from backend.audit_log import append_entry
        append_entry(header["project"], "OPERATOR", "api", "CUSTOM_HEADER_UPDATED", "project_header",
                     str(header.get("id") or ""), _audit_header_metadata(header))
    except Exception:
        pass
    return {"status": "success", "project": header["project"], "header": header}


@app.delete("/api/projects/{name}/headers/{header_id}")
async def delete_project_header_endpoint(name: str, header_id: int):
    from backend.custom_headers import delete_project_header, list_project_headers, normalize_project
    proj = normalize_project(name)
    existing = next((h for h in list_project_headers(proj) if h.get("id") == header_id), None)
    deleted = delete_project_header(proj, header_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Header not found for project")
    try:
        from backend.audit_log import append_entry
        meta = _audit_header_metadata(existing or {"id": header_id})
        append_entry(proj, "OPERATOR", "api", "CUSTOM_HEADER_DELETED", "project_header",
                     str(header_id), meta)
    except Exception:
        pass
    return {"status": "deleted", "id": header_id, "project": proj}


@app.post("/api/scope/test")
def test_scope_endpoint(req: ScopeTestRequest, db: Session = Depends(get_db)):
    """Tests a target URL against active or draft scope guardrail rules and dangerous route blacklist in real-time."""
    from backend.intercept_manager import evaluate_scope_url, is_dangerous_route, _get_project_scope_data

    # 1. Check dangerous routes
    is_dang, dang_reason = is_dangerous_route(req.url)

    # 2. Determine scope data to test
    if req.allowed_hosts is not None or req.blocked_patterns is not None or req.scope_enabled is not None:
        scope_data = {
            "scope_enabled": req.scope_enabled if req.scope_enabled is not None else True,
            "allowed_hosts": req.allowed_hosts or ["*"],
            "blocked_patterns": req.blocked_patterns or []
        }
        in_scope, reason = evaluate_scope_url(req.url, scope_data)
    else:
        clean_proj = (req.project or "default").strip().lower()
        if clean_proj in ("", "all", "*", "any", "global"):
            clean_proj = "default"
        try:
            from backend.scope_policy import check as _engagement_scope_check
            _es = _engagement_scope_check(clean_proj, req.url, "web")
            if not _es.get("allowed"):
                in_scope, reason = False, _es.get("reason") or "Blocked by EngagementScope policy."
            else:
                scope_data = _get_project_scope_data(clean_proj, db)
                in_scope, reason = evaluate_scope_url(req.url, scope_data)
        except Exception as ex:
            in_scope, reason = False, f"EngagementScope evaluation error: {ex}"

    return {
        "url": req.url,
        "in_scope": in_scope,
        "reason": reason,
        "is_dangerous": is_dang,
        "dangerous_reason": dang_reason
    }


@app.get("/api/proxy/status")
def get_forward_proxy_status():
    """Returns the running status and port of the Proxsynth Forward Proxy."""
    from backend.forward_proxy import is_proxy_running, get_proxy_port, get_proxy_url
    return {
        "running": is_proxy_running(),
        "port": get_proxy_port(),
        "url": get_proxy_url()
    }


# ==============================================================================
# Proxy Trap (Interactive Breakpoint / Intercept) Endpoints
# ==============================================================================

@app.get("/api/intercept/status")
def get_intercept_info():
    """Returns current intercept mode and any requests waiting in the trap."""
    return get_intercept_status()


@app.post("/api/intercept/toggle")
async def toggle_intercept(req: InterceptToggleRequest):
    """Enable or disable interactive intercept proxy trap."""
    new_state = set_intercept_mode(req.enabled)
    await ws_manager.broadcast({"type": "INTERCEPT_TOGGLED", "enabled": new_state})
    return {"enabled": new_state}


@app.post("/api/intercept/broadcast-trap")
async def broadcast_intercept_trap_endpoint(data: Dict[str, Any]):
    """Broadcasts a newly trapped proxy request to active frontend WebSocket listeners."""
    await ws_manager.broadcast({
        "type": "INTERCEPT_TRAPPED",
        "intercept_id": data.get("id")
    })
    return {"status": "broadcasted"}


@app.post("/api/intercept/{intercept_id}/action")
async def handle_intercept_decision(intercept_id: str, req: InterceptActionRequest):
    """Releases a trapped request by either forwarding (original/modified) or dropping."""
    success = resolve_intercept_trap(intercept_id, req.action, req.modified_data)
    if not success:
        raise HTTPException(status_code=404, detail="Intercept ID not found or already released")
    
    await ws_manager.broadcast({"type": "INTERCEPT_RESOLVED", "intercept_id": intercept_id, "action": req.action})
    return {"status": "resolved", "intercept_id": intercept_id, "action": req.action}


_repeater_clients: Dict[str, Any] = {}

async def _get_repeater_client(proxy_cfg: str = "", verify_ssl: bool = False, follow_redirects: bool = True):
    import httpx
    verify_env = os.getenv("PROXSYNTH_VERIFY_SSL", "false").lower() == "true"
    final_verify = verify_ssl or verify_env
    try:
        from backend.http2_support import http2_outbound_enabled
        _http2_out = bool(http2_outbound_enabled())
    except Exception:
        _http2_out = False
    key = f"{proxy_cfg.strip() if proxy_cfg else 'direct'}_{final_verify}_{follow_redirects}_{int(_http2_out)}"
    if key not in _repeater_clients or _repeater_clients[key].is_closed:
        kwargs = {
            "verify": final_verify,
            "follow_redirects": follow_redirects,
            "timeout": 30.0,
            "http2": _http2_out,
            "limits": httpx.Limits(max_keepalive_connections=20, max_connections=50, keepalive_expiry=60.0)
        }
        if proxy_cfg and proxy_cfg.strip():
            kwargs["proxy"] = proxy_cfg.strip()
        else:
            kwargs["proxy"] = None
            kwargs["trust_env"] = False
        _repeater_clients[key] = httpx.AsyncClient(**kwargs)
    return _repeater_clients[key]

# ==============================================================================
# Repeater Replay Endpoint
# ==============================================================================

@app.post("/api/repeater/send")
async def repeater_send_request(req: RepeaterSendRequest, db: Session = Depends(get_db)):
    """Executes a request manually via Repeater, saves to DB, triages, and returns full response."""
    import urllib.parse

    # 1. Scope check (Non-blocking async DNS resolution with TTL cache)
    is_allowed, block_reason = await async_check_scope(req.project, req.url, db)
    if not is_allowed:
        raise HTTPException(status_code=403, detail=block_reason)

    # 2. Upstream proxy & TLS verification lookup
    proj = db.query(Project).filter(Project.name == req.project.lower()).first()
    proxy_cfg = proj.upstream_proxy if proj and proj.upstream_proxy else os.getenv("PROXSYNTH_UPSTREAM_PROXY")
    verify_ssl = bool(proj.verify_ssl) if proj else False

    parsed = urllib.parse.urlparse(req.url)
    host = parsed.netloc
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"

    start_time = time.time()
    status_code = 502
    res_headers = {}
    res_body = ""
    res_http_version = "HTTP/1.1"
    grpc_detected = False

    # Ensure valid headers dict and legitimate rotating browser User-Agent
    from backend.user_agents import apply_rotating_user_agent
    req_headers = {str(k): str(v) for k, v in (req.headers or {}).items()}
    try:
        from backend.custom_headers import apply_custom_headers
        req_headers = apply_custom_headers(req_headers, req.project, req.url)
    except Exception:
        pass
    apply_rotating_user_agent(req_headers)

    try:
        follow_redir = req.follow_redirects is not False
        client = await _get_repeater_client(proxy_cfg or "", verify_ssl=verify_ssl, follow_redirects=False)
        content_bytes = req.body.encode("utf-8") if req.body else None
        from backend.custom_headers import request_with_safe_redirects
        response = await request_with_safe_redirects(
            client,
            req.method.upper(),
            req.url,
            headers=req_headers,
            content=content_bytes,
            project=req.project,
            follow_redirects=follow_redir,
            scope_checker=async_check_scope,
        )
        status_code = response.status_code
        res_headers = dict(response.headers)
        try:
            res_body = response.text[:5242880]
        except Exception:
            try:
                res_body = response.content[:5242880].decode("utf-8", errors="replace")
            except Exception:
                res_body = f"<Binary data: {len(getattr(response, 'content', b'') or b'')} bytes>"
        try:
            from backend.http2_support import response_http_version, get_response_trailers
            from backend.grpc_codec import is_grpc_content_type, summarize_grpc, format_grpc_log_summary
            res_http_version = response_http_version(response)
            req_ct = ""
            for _hk, _hv in req_headers.items():
                if str(_hk).lower() == "content-type":
                    req_ct = str(_hv)
                    break
            res_ct = ""
            for _hk, _hv in res_headers.items():
                if str(_hk).lower() == "content-type":
                    res_ct = str(_hv)
                    break
            grpc_detected = bool(is_grpc_content_type(req_ct) or is_grpc_content_type(res_ct))
            if grpc_detected:
                _raw_content = getattr(response, "content", None)
                if isinstance(_raw_content, str):
                    _raw_content = _raw_content.encode("utf-8", "replace")
                if _raw_content is None:
                    _raw_content = (res_body or "").encode("utf-8", "replace")
                res_body = format_grpc_log_summary(
                    summarize_grpc(res_headers, _raw_content, get_response_trailers(response), res_ct)
                )[:5242880]
        except Exception:
            pass
    except Exception as ex:
        status_code = 502
        res_body = f"Transport Error: {str(ex)}"

    duration_ms = int((time.time() - start_time) * 1000)

    log_payload = {
        "project": req.project,
        "agent_id": "operator_repeater",
        "source": "REPEATER",
        "method": req.method.upper(),
        "url": req.url,
        "host": host,
        "path": path,
        "status_code": status_code,
        "duration_ms": duration_ms,
        "request_headers": req_headers,
        "request_body": req.body or "",
        "response_headers": res_headers,
        "response_body": res_body,
        "reasoning": "Manual operator Repeater replay",
        "http_version": res_http_version,
        "grpc_detected": bool(grpc_detected),
        "h2_upgrade_requested": False,
    }

    log_entry = await record_and_broadcast_log(log_payload, db)
    return log_entry.to_dict(include_body=True)


# ==============================================================================
# Reporting & OpenAPI / HAR 1.2 Export Endpoints
# ==============================================================================

@app.get("/api/projects/{name}/export/har")
def export_har(name: str, db: Session = Depends(get_db)):
    """Exports project traffic into standard HTTP Archive (HAR 1.2) for Burp/ZAP."""
    har_data = generate_har_export(name, db)
    safe_filename = sanitize_attachment_filename(f"proxynth_{name}_traffic", "har")
    return JSONResponse(
        content=har_data,
        headers={"Content-Disposition": f"attachment; filename={safe_filename}"}
    )


@app.get("/api/projects/{name}/export/report")
def export_markdown_report(name: str, db: Session = Depends(get_db)):
    """Exports vulnerability findings into an executive Markdown report."""
    md_content = generate_markdown_report(name, db)
    safe_filename = sanitize_attachment_filename(f"proxynth_{name}_report", "md")
    return PlainTextResponse(
        content=md_content,
        headers={"Content-Disposition": f"attachment; filename={safe_filename}"}
    )


@app.get("/api/projects/{name}/export/openapi")
def export_openapi(name: str, db: Session = Depends(get_db)):
    """Generates and exports an OpenAPI 3.0.3 specification from observed project traffic."""
    spec_data = generate_openapi_spec(name, db)
    safe_filename = sanitize_attachment_filename(f"proxynth_{name}_openapi", "json")
    return JSONResponse(
        content=spec_data,
        headers={"Content-Disposition": f"attachment; filename={safe_filename}"}
    )


# ==============================================================================
# Parameter Fuzzer / Mini-Intruder Endpoints
# ==============================================================================

@app.get("/api/fuzzer/payloads")
def list_fuzzer_payloads():
    """Returns built-in attack dictionaries."""
    return {"categories": BUILTIN_PAYLOADS}


@app.post("/api/fuzzer/run")
async def run_fuzzer_attack_endpoint(req: RunFuzzRequest, request: Request, db: Session = Depends(get_db)):
    """Executes multi-threaded parameter fuzzing with automated baseline differential analysis."""
    idempotency_key = request.headers.get("idempotency-key")
    if idempotency_key:
        payload_hash = get_payload_hash(req)
        is_dup, prev_result = check_idempotency_key(idempotency_key, payload_hash)
        if is_dup:
            if prev_result == "IN_PROGRESS":
                raise HTTPException(status_code=409, detail="A request with this Idempotency-Key is currently in progress")
            elif prev_result == "PAYLOAD_MISMATCH":
                raise HTTPException(status_code=422, detail="Idempotency-Key reuse with conflicting request payload")
            else:
                return prev_result

    import re
    clean_url = re.sub(r"§[^§]*§", "", req.url)
    is_allowed, block_reason = await async_check_scope(req.project, clean_url, db)
    if not is_allowed:
        raise HTTPException(status_code=403, detail=f"Target URL is out of authorized scope: {block_reason}")

    payloads = req.custom_payloads
    if not payloads or len(payloads) == 0:
        cat = (req.category or "sqli").lower()
        payloads = BUILTIN_PAYLOADS.get(cat, BUILTIN_PAYLOADS["sqli"])

    proj = db.query(Project).filter(Project.name == req.project.lower()).first()
    proxy = proj.upstream_proxy if proj and proj.upstream_proxy else os.getenv("PROXSYNTH_UPSTREAM_PROXY")

    req_concurrency = min(max(req.concurrency, 1), 10)
    if req.custom_payloads and len(req.custom_payloads) > 1000:
        raise HTTPException(status_code=400, detail="Custom payloads list exceeds security threshold of 1,000 entries.")

    results = await run_fuzz_attack(
        base_url=req.url,
        method=req.method,
        headers=req.headers,
        body=req.body,
        payloads=payloads,
        concurrency=req_concurrency,
        upstream_proxy=proxy,
        project=req.project,
        payload_type=(req.category if not req.custom_payloads else None)
    )

    await ws_manager.broadcast({
        "type": "FUZZER_COMPLETED",
        "project": req.project,
        "total": results.get("total_payloads", 0),
        "anomalies": results.get("anomalies_detected", 0)
    })
    if idempotency_key:
        record_idempotency_result(idempotency_key, results)
    return results


@app.post("/api/fuzzer/abort")
async def abort_fuzzer_endpoint(project: str = Query("default")):
    """Aborts active running fuzzing attacks for the project."""
    success = abort_fuzzer(project)
    await ws_manager.broadcast({"type": "FUZZER_ABORTED", "project": project})
    return {"status": "aborted", "project": project, "success": success}


@app.get("/api/fuzzer/vault")
def get_fuzzer_vault_endpoint(
    tech_stack: Optional[str] = Query(None),
    vuln_category: Optional[str] = Query(None),
    param_context: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200)
):
    """Retrieves curated payloads from SQLite database vault tailored to tech stack and parameter context."""
    from backend.payload_database import query_context_payloads, get_payload_vault_stats
    payloads = query_context_payloads(
        tech_stack=tech_stack,
        vuln_category=vuln_category,
        param_context=param_context,
        limit=limit
    )
    stats = get_payload_vault_stats()
    return {
        "status": "success",
        "filter": {
            "tech_stack": tech_stack or "ALL",
            "vuln_category": vuln_category or "ALL",
            "param_context": param_context or "ALL"
        },
        "count": len(payloads),
        "payloads": payloads,
        "vault_stats": stats
    }


@app.post("/api/fuzzer/vault/seed")
def seed_fuzzer_vault_endpoint(force: bool = Query(False)):
    """Triggers seeding of curated GitHub security audit payloads (SecLists, PayloadsAllTheThings, FuzzDB)."""
    from backend.payload_database import seed_github_payload_vault
    res = seed_github_payload_vault(force=force)
    return res


@app.post("/api/fuzzer/vault/import")
def import_fuzzer_vault_endpoint(req: Dict[str, Any]):
    """Imports a custom verified security test vector into the persistent SQLite database vault."""
    from backend.payload_database import import_custom_payload
    res = import_custom_payload(
        payload=req.get("payload", ""),
        vuln_category=req.get("vuln_category", "CUSTOM"),
        tech_stack=req.get("tech_stack", "ALL"),
        param_context=req.get("param_context", "ALL"),
        description=req.get("description", ""),
        risk_level=req.get("risk_level", "HIGH"),
        source=req.get("source", "Custom")
    )
    return res


@app.post("/api/tech-stack/fingerprint")
def fingerprint_tech_stack_endpoint(req: Dict[str, Any]):
    """Executes multi-tier tech stack fingerprinting on target URL and HTTP signals."""
    from backend.tech_fingerprinter import fingerprint_tech_stack
    return fingerprint_tech_stack(
        url=req.get("url", ""),
        headers=req.get("headers"),
        body=req.get("body"),
        response_headers=req.get("response_headers"),
        response_body=req.get("response_body"),
        status_code=req.get("status_code")
    )


@app.post("/api/fuzzer/run-contextual")
async def run_contextual_fuzz_endpoint(req: Dict[str, Any]):
    """Runs context-aware semantic fuzzing tailored to parameter semantics and target tech stack."""
    from backend.context_fuzzer import fuzz_endpoint_contextual
    return await fuzz_endpoint_contextual(
        url=req.get("url", ""),
        method=req.get("method", "GET"),
        headers=req.get("headers"),
        body=req.get("body"),
        parameters=req.get("parameters"),
        tech_stack=req.get("tech_stack"),
        project=req.get("project", "default"),
        max_payloads_per_param=req.get("max_payloads_per_param", 5),
        concurrency=min(req.get("concurrency", 4), 10)
    )


# ==============================================================================
# Session Keep-Alive / Heartbeat Endpoints
# ==============================================================================

@app.get("/api/auth/keepalive/status")
def keepalive_status_endpoint():
    """Returns operational status of the background session keeper service."""
    return get_session_keeper_status()


@app.post("/api/auth/keepalive/toggle")
async def keepalive_toggle_endpoint(enabled: bool = Query(...)):
    """Starts or stops the background session heartbeat service."""
    if enabled:
        start_session_keeper(interval=120)
    else:
        stop_session_keeper()
    return get_session_keeper_status()



# ==============================================================================
# Core Traffic & Stats Endpoints
# ==============================================================================

@app.get("/api/stats")
def get_stats(project: Optional[str] = None, db: Session = Depends(get_db)):
    cache_key = (project or "ALL").upper()
    now = time.time()
    if cache_key in _STATS_CACHE:
        cache_time, cached_data = _STATS_CACHE[cache_key]
        if now - cache_time < 1.0:  # 1-second TTL to avoid 5 SQL count queries on rapid polling
            return cached_data

    from backend.database import EvidenceRecord
    log_query = db.query(HttpLog)
    finding_query = db.query(Finding).outerjoin(HttpLog, HttpLog.id == Finding.log_id)

    ev_q = db.query(EvidenceRecord.evidence_id)
    if project and project.upper() != "ALL":
        log_query = log_query.filter(HttpLog.project == project.lower())
        finding_query = finding_query.filter(HttpLog.project == project.lower())
        ev_ids = [r[0] for r in ev_q.filter(EvidenceRecord.project == project.lower()).all()]
    else:
        ev_ids = [r[0] for r in ev_q.all()]

    total_requests = log_query.with_entities(func.count(HttpLog.id)).scalar() or 0
    confirmed_findings = finding_query.filter(Finding.severity.in_(["HIGH", "CRITICAL"])).with_entities(func.count(Finding.id)).scalar() or 0
    potential_findings = finding_query.filter(Finding.severity.in_(["LOW", "MEDIUM", "INFO"])).with_entities(func.count(Finding.id)).scalar() or 0
    # Domain findings (evidence-backed, no HttpLog) are counted as well.
    domain_confirmed = domain_potential = 0
    if ev_ids:
        dq = db.query(Finding).filter(Finding.evidence_id.in_(ev_ids), Finding.log_id.is_(None))
        domain_confirmed = dq.filter(Finding.severity.in_(["HIGH", "CRITICAL"])).count()
        domain_potential = dq.filter(Finding.severity.in_(["LOW", "MEDIUM", "INFO"])).count()
        confirmed_findings += domain_confirmed
        potential_findings += domain_potential
    clean_logs = log_query.filter(HttpLog.flag_status == "CLEAN").with_entities(func.count(HttpLog.id)).scalar() or 0
    
    sess_query = db.query(ActiveSession)
    cmd_query = db.query(AgentCommandLog)
    payload_query = db.query(CapturedPayload)
    if project and project.upper() != "ALL":
        sess_query = sess_query.filter(ActiveSession.project == project.lower())
        cmd_query = cmd_query.filter(AgentCommandLog.project == project.lower())
        payload_query = payload_query.filter(CapturedPayload.project == project.lower())
    active_sessions = sess_query.with_entities(func.count(ActiveSession.id)).scalar() or 0
    total_commands = cmd_query.with_entities(func.count(AgentCommandLog.id)).scalar() or 0
    total_payloads = payload_query.with_entities(func.count(CapturedPayload.id)).scalar() or 0

    res = {
        "project": project or "ALL",
        "total_requests": total_requests,
        "confirmed_findings": confirmed_findings,
        "potential_findings": potential_findings,
        "domain_findings": domain_confirmed + domain_potential,
        "clean_logs": clean_logs,
        "active_sessions": active_sessions,
        "total_commands": total_commands,
        "total_payloads": total_payloads,
        "intercept_enabled": is_intercept_enabled(),
        "interactive_login_active": get_active_login_status()
    }
    _STATS_CACHE[cache_key] = (now, res)
    return res


@app.get("/api/logs")
@app.get("/api/history")
def list_logs(
    project: Optional[str] = None,
    agent: Optional[str] = None,
    limit: Optional[int] = Query(None, ge=1, le=2000),
    page_size: Optional[int] = Query(None, ge=1, le=2000),
    offset: Optional[int] = Query(None, ge=0),
    page: Optional[int] = Query(None, ge=1),
    search: Optional[str] = None,
    flag: Optional[str] = None,
    method: Optional[str] = None,
    db: Session = Depends(get_db)
):
    eff_limit = limit or page_size or 100
    if offset is not None:
        eff_offset = offset
    elif page is not None and page > 0:
        eff_offset = (page - 1) * eff_limit
    else:
        eff_offset = 0

    # Defer heavy body text columns so paginated listings don't load multi-megabytes into memory
    query = db.query(HttpLog).options(defer(HttpLog.request_body), defer(HttpLog.response_body))

    if project and project.upper() != "ALL":
        query = query.filter(HttpLog.project == project.lower())
    if agent and agent.upper() != "ALL":
        query = query.filter(HttpLog.agent_id == agent)
    if flag and flag.upper() != "ALL":
        query = query.filter(HttpLog.flag_status == flag.upper())
    if method and method.upper() != "ALL":
        query = query.filter(HttpLog.method == method.upper())
    else:
        query = query.filter(HttpLog.method != "CONNECT")
    if search:
        search_pattern = f"%{search}%"
        query = query.filter(
            (HttpLog.url.ilike(search_pattern)) |
            (HttpLog.host.ilike(search_pattern)) |
            (HttpLog.path.ilike(search_pattern))
        )

    total = query.count()
    logs = query.order_by(desc(HttpLog.id)).offset(eff_offset).limit(eff_limit).all()

    return {
        "total": total,
        "project": project or "ALL",
        "agent": agent or "ALL",
        "limit": eff_limit,
        "offset": eff_offset,
        "logs": [log.to_dict(include_body=False) for log in logs]
    }


@app.get("/api/agents")
def list_agents(project: Optional[str] = None, db: Session = Depends(get_db)):
    """Returns list of unique agent IDs active in logged operations."""
    query = db.query(HttpLog.agent_id).distinct()
    if project and project.upper() != "ALL":
        query = query.filter(HttpLog.project == project.lower())
    agents = [r[0] for r in query.all() if r[0]]
    if "primary_agent" not in agents:
        agents.insert(0, "primary_agent")
    return {"agents": agents}



@app.get("/api/logs/{log_id}")
def get_log_detail(log_id: int, db: Session = Depends(get_db)):
    log_entry = db.query(HttpLog).filter(HttpLog.id == log_id).first()
    if not log_entry:
        raise HTTPException(status_code=404, detail="Log entry not found")
    return log_entry.to_dict(include_body=True)


@app.get("/api/findings/export/sarif")
def export_findings_sarif_endpoint(project: str = "default", db: Session = Depends(get_db)):
    """Exports vulnerability findings to OASIS SARIF v2.1.0 compliance format."""
    from backend.report_generator import generate_sarif_export
    return generate_sarif_export(project_name=project, db=db)


@app.get("/api/findings")
def list_findings(project: Optional[str] = None, db: Session = Depends(get_db)):
    from backend.database import EvidenceRecord
    query = db.query(Finding).outerjoin(HttpLog, HttpLog.id == Finding.log_id)
    if project and project.upper() != "ALL":
        proj = project.lower()
        ev_ids = [r[0] for r in db.query(EvidenceRecord.evidence_id).filter(EvidenceRecord.project == proj).all()]
        conds = [HttpLog.project == proj, Finding.project == proj]
        if ev_ids:
            conds.append(Finding.evidence_id.in_(ev_ids))
        query = query.filter(or_(*conds))

    findings = query.order_by(desc(Finding.id)).all()
    ev_cache = {}
    results = []
    for f in findings:
        item = f.to_dict()
        if f.log:
            item["project"] = f.log.project
            item["log"] = {
                "method": f.log.method,
                "url": f.log.url,
                "status_code": f.log.status_code,
                "timestamp": f.log.timestamp.isoformat() if f.log.timestamp else ""
            }
        elif f.evidence_id:
            if f.evidence_id not in ev_cache:
                ev_cache[f.evidence_id] = db.query(EvidenceRecord).filter(
                    EvidenceRecord.evidence_id == f.evidence_id).first()
            ev = ev_cache[f.evidence_id]
            if ev is not None:
                item["project"] = ev.project
                item["evidence_kind"] = ev.kind
                item["evidence_tool"] = ev.tool
                item["evidence_id"] = ev.evidence_id
        # Optional XSS screenshot preview URL when browser oracle produced a proof image.
        try:
            import re as _re
            _blob = " ".join(str(x or "") for x in (item.get("evidence"), item.get("description"), item.get("oracle_meta")))
            _m = _re.search(r"xss_proof_[A-Za-z0-9_]+\.png", _blob)
            if _m:
                from pathlib import Path as _P
                _cand = [_P(os.getcwd()) / "evidence" / _m.group(0), _P(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) / "evidence" / _m.group(0)]
                if any(c.exists() for c in _cand):
                    item["screenshot_url"] = f"/api/evidence/screenshot/{_m.group(0)}"
        except Exception:
            pass
        results.append(item)
    return {"findings": results}


@app.post("/api/findings")
async def create_finding_api(data: CreateFindingRequest, db: Session = Depends(get_db)):
    """Allows security agent to explicitly attach a verified finding to any HTTP log."""
    log_entry = db.query(HttpLog).filter(HttpLog.id == data.log_id).first()
    if not log_entry:
        raise HTTPException(status_code=404, detail=f"Log ID #{data.log_id} was not found")

    sev = (data.severity or "HIGH").strip().upper()
    title_clean = data.title.strip()

    # Deduplicate: update existing finding if same title already exists on this log
    existing_finding = db.query(Finding).filter(
        Finding.log_id == log_entry.id,
        func.lower(Finding.title) == title_clean.lower()
    ).first()

    if existing_finding:
        existing_finding.severity = sev
        existing_finding.category = (data.category or existing_finding.category).strip()
        if data.evidence:
            existing_finding.evidence = data.evidence
        if data.description:
            existing_finding.description = data.description
        if data.remediation:
            existing_finding.remediation = data.remediation
        finding = existing_finding
    else:
        finding = Finding(
            log_id=log_entry.id,
            title=title_clean,
            severity=sev,
            category=(data.category or "General").strip(),
            evidence=data.evidence or "",
            description=data.description or f"Finding explicitly recorded by security agent for Log #{log_entry.id}.",
            remediation=data.remediation or "Apply input validation, parameterized queries, and least privilege controls."
        )
        db.add(finding)

    # Upgrade log flag status
    if sev in ["HIGH", "CRITICAL"]:
        log_entry.flag_status = "CONFIRMED"
    elif sev in ["MEDIUM", "LOW", "INFO"] and log_entry.flag_status != "CONFIRMED":
        log_entry.flag_status = "POTENTIAL"

    db.commit()
    db.refresh(finding)
    _invalidate_stats_cache()

    finding_dict = finding.to_dict()
    finding_dict["project"] = log_entry.project
    finding_dict["log"] = {
        "method": log_entry.method,
        "url": log_entry.url,
        "status_code": log_entry.status_code,
        "timestamp": log_entry.timestamp.isoformat() if log_entry.timestamp else ""
    }

    await ws_manager.broadcast({
        "type": "NEW_FINDING",
        "project": log_entry.project,
        "finding": finding_dict
    })
    await ws_manager.broadcast({
        "type": "LOG_UPDATED",
        "project": log_entry.project,
        "log": log_entry.to_dict(include_body=False)
    })

    # Auto-sync to testing hypothesis working memory
    try:
        from backend.hypothesis_manager import sync_finding_to_hypothesis
        sync_finding_to_hypothesis(
            project=log_entry.project,
            finding_id=finding.id,
            log_id=log_entry.id,
            title=title_clean,
            severity=sev,
            category=(data.category or "General").strip(),
            evidence=data.evidence or "",
            agent_id=log_entry.agent_id
        )
    except Exception:
        pass

    # Closed-Loop Reactive Autonomous Trigger:
    # High/Critical findings immediately trigger background synthesis of multi-hop exploit chains
    if sev in ["HIGH", "CRITICAL"]:
        try:
            from backend.exploit_chainer import synthesize_exploit_chains
            asyncio.create_task(
                asyncio.to_thread(synthesize_exploit_chains, project=log_entry.project)
            )
        except Exception:
            pass

    return {
        "status": "created",
        "id": finding.id,
        "log_id": log_entry.id,
        "flag_status": log_entry.flag_status,
        "finding": finding_dict
    }


@app.post("/api/logs")
async def record_log_api(data: LogRecordRequest, db: Session = Depends(get_db)):
    log_entry = await record_and_broadcast_log(data.model_dump(), db)
    findings = [
        {
            "title": f.title,
            "severity": f.severity,
            "category": f.category,
            "evidence": f.evidence,
            "description": f.description,
            "remediation": f.remediation
        }
        for f in log_entry.findings
    ]
    return {
        "status": "recorded",
        "id": log_entry.id,
        "project": log_entry.project,
        "flag_status": log_entry.flag_status,
        "findings": findings
    }


@app.post("/api/logs/clear")
async def clear_logs(
    project: Optional[str] = None,
    req: Optional[ClearRequest] = None,
    db: Session = Depends(get_db)
):
    target_raw = project or (req.project if req else None)
    if target_raw and target_raw.upper() != "ALL":
        target_proj = target_raw.lower()
        log_ids = [l.id for l in db.query(HttpLog.id).filter(HttpLog.project == target_proj).all()]
        if log_ids:
            db.query(Finding).filter(Finding.log_id.in_(log_ids)).delete(synchronize_session=False)
            db.query(HttpLog).filter(HttpLog.project == target_proj).delete(synchronize_session=False)
        db.query(CapturedPayload).filter(CapturedPayload.project == target_proj).delete(synchronize_session=False)
        db.query(AgentCommandLog).filter(AgentCommandLog.project == target_proj).delete(synchronize_session=False)
        db.commit()
        try:
            from backend.audit_log import append_entry
            append_entry(target_proj, "OPERATOR", "api", "LOGS_CLEARED", "project", target_proj, {})
        except Exception:
            pass
        _invalidate_stats_cache()
        await ws_manager.broadcast({"type": "LOGS_CLEARED", "project": target_proj})
        await ws_manager.broadcast({"type": "COMMANDS_CLEARED", "project": target_proj})
        await ws_manager.broadcast({"type": "PAYLOADS_CLEARED", "project": target_proj})
        return {"status": "cleared", "project": target_proj}
    else:
        db.query(Finding).delete()
        db.query(CapturedPayload).delete()
        db.query(AgentCommandLog).delete()
        db.query(HttpLog).delete()
        db.commit()
        _invalidate_stats_cache()
        await ws_manager.broadcast({"type": "LOGS_CLEARED", "project": "ALL"})
        await ws_manager.broadcast({"type": "COMMANDS_CLEARED", "project": "ALL"})
        await ws_manager.broadcast({"type": "PAYLOADS_CLEARED", "project": "ALL"})
        return {"status": "cleared", "project": "ALL"}


# ==============================================================================
# AI Command & Terminal Audit Trail Endpoints
# ==============================================================================

@app.get("/api/commands")
def list_commands(
    project: Optional[str] = None,
    agent: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(250, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    query = db.query(AgentCommandLog).options(defer(AgentCommandLog.stdout), defer(AgentCommandLog.stderr))
    if project and project.upper() != "ALL":
        query = query.filter(AgentCommandLog.project == project.lower())
    if agent and agent.upper() != "ALL":
        query = query.filter(AgentCommandLog.agent_id == agent)
    if status and status.upper() != "ALL":
        query = query.filter(AgentCommandLog.status == status.upper())
    if search:
        search_pattern = f"%{search}%"
        query = query.filter(
            (AgentCommandLog.command.ilike(search_pattern)) |
            (AgentCommandLog.reasoning.ilike(search_pattern))
        )
    total = query.count()
    commands = query.order_by(desc(AgentCommandLog.id)).offset(offset).limit(limit).all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "commands": [c.to_dict(include_output=False) for c in commands]
    }


@app.get("/api/commands/{cmd_id}")
def get_command_detail(cmd_id: int, db: Session = Depends(get_db)):
    """Fetch complete stdout and stderr for a selected command execution."""
    entry = db.query(AgentCommandLog).filter(AgentCommandLog.id == cmd_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Command log entry not found")
    return entry.to_dict(include_output=True)


@app.post("/api/commands")
async def record_command_api(data: RecordCommandRequest, db: Session = Depends(get_db)):
    proj = (data.project or "default").strip().lower()
    entry = AgentCommandLog(
        project=proj,
        agent_id=data.agent_id or "primary_agent",
        command=data.command,
        tool_name=data.tool_name or "terminal",
        reasoning=data.reasoning or "",
        exit_code=data.exit_code,
        stdout=(data.stdout or "")[:5242880],
        stderr=(data.stderr or "")[:5242880],
        duration_ms=data.duration_ms or 0,
        status=data.status or "SUCCESS",
        linked_log_id=data.linked_log_id,
        script_content=(data.script_content or "")[:5242880]
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    cmd_dict = entry.to_dict()
    await ws_manager.broadcast({
        "type": "NEW_COMMAND",
        "project": proj,
        "command": cmd_dict
    })

    if data.script_content or data.command:
        try:
            from backend.payload_vault import auto_vault_script_payloads
            vault_items = auto_vault_script_payloads(
                db=db,
                project=proj,
                agent_id=data.agent_id or "primary_agent",
                script_content=data.script_content or "",
                command=data.command,
                cmd_log_id=entry.id
            )
            for v_item in vault_items:
                await ws_manager.broadcast({
                    "type": "NEW_PAYLOAD",
                    "project": proj,
                    "payload": v_item.to_dict()
                })
        except Exception:
            pass

    return cmd_dict


_ACTIVE_SUBPROCESSES = {}


@app.post("/api/commands/execute")
async def execute_command_api(data: ExecuteCommandRequest, db: Session = Depends(get_db)):
    """
    Executes a terminal/CLI command on-demand via the AI Activity CLI Repeater.
    Runs in safe subprocess environment, binds to Proxsynth Forward Proxy (127.0.0.1:8088),
    captures full stdout/stderr, execution duration, and correlates generated HTTP traffic.
    """
    import re
    from backend.script_runner import resolve_execution_command, cleanup_temp

    proj = (data.project or "default").strip().lower()

    current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    work_dir = current_dir
    if data.cwd and os.path.isdir(data.cwd):
        work_dir = os.path.abspath(data.cwd)

    # Re-run support: when a script body is supplied and `command` is empty or just a
    # marker (e.g. a snooped "# SNOOPED: x.py"), materialize the script to a temp file
    # and execute that instead of the placeholder string.
    cmd_clean, _rerun_tmp = resolve_execution_command(data.command, data.script_content, work_dir)
    if not cmd_clean.strip():
        raise HTTPException(status_code=400, detail="Command and script are both empty")

    # Safety Guardrail Check
    DANGEROUS_PATTERNS = [
        r"rm\s+(-[rfRF]+\s+|--recursive\s+|--force\s+)*\/",
        r"rm\s+(-[rfRF]+\s+|--recursive\s+|--force\s+)*\*",
        r"mkfs",
        r"dd\s+if=",
        r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
        r"format\s+[a-zA-Z]:",
        r"DROP\s+DATABASE",
        r"DROP\s+TABLE",
        r"shutdown(\.exe)?\s+",
        r"reboot(\.exe)?"
    ]
    for pat in DANGEROUS_PATTERNS:
        if re.search(pat, cmd_clean, re.IGNORECASE):
            raise HTTPException(status_code=403, detail=f"Command blocked by Proxsynth Safe-Mode guardrail: matches dangerous pattern '{pat}'")

    # EngagementScope guard (allows opt-out via PROXSYNTH_CLI_SCOPE_ENFORCE=0)
    try:
        from mcp_core.tools.report import _cli_scope_block as _cli_scope_block_fn
        _scope_block = _cli_scope_block_fn(proj, cmd_clean)
    except Exception:
        _scope_block = None
    if _scope_block:
        raise HTTPException(
            status_code=403,
            detail=f"Command blocked by Proxsynth Engagement Scope: OUT_OF_SCOPE "
                   f"({_scope_block.get('reason')}; target={_scope_block.get('target')})",
        )

    proxy_port = int(os.getenv("PROXSYNTH_PROXY_PORT", "8088"))
    try:
        from backend.forward_proxy import ensure_forward_proxy_running
        await ensure_forward_proxy_running(port=proxy_port)
    except Exception:
        pass

    sub_env = os.environ.copy()
    sub_env["HTTP_PROXY"] = f"http://127.0.0.1:{proxy_port}"
    sub_env["HTTPS_PROXY"] = f"http://127.0.0.1:{proxy_port}"
    sub_env["ALL_PROXY"] = f"http://127.0.0.1:{proxy_port}"
    sub_env["PROXSYNTH_PROJECT"] = proj
    sub_env["PYTHONPATH"] = f"{current_dir}{os.pathsep}{sub_env.get('PYTHONPATH', '')}".rstrip(os.pathsep)

    latest_log_before = db.query(func.max(HttpLog.id)).filter(HttpLog.project == proj).scalar() or 0

    t_start = time.time()
    stdout_text = ""
    stderr_text = ""
    exit_code = 0
    status = "SUCCESS"

    import uuid as _uuid
    run_id = f"run_{_uuid.uuid4().hex[:12]}"
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd_clean,
            cwd=work_dir,
            env=sub_env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        _ACTIVE_SUBPROCESSES[run_id] = {"proc": proc, "project": proj, "command": cmd_clean}
        try:
            out_bytes, err_bytes = await asyncio.wait_for(proc.communicate(), timeout=float(data.timeout or 60))
            stdout_text = out_bytes.decode("utf-8", errors="replace")
            stderr_text = err_bytes.decode("utf-8", errors="replace")
            exit_code = proc.returncode
            status = "SUCCESS" if exit_code == 0 else "FAILED"
            if exit_code is not None and exit_code < 0:
                status = "KILLED"
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            status = "TIMEOUT"
            stderr_text = f"[!] Command execution timed out after {data.timeout} seconds."
            exit_code = -1
    except Exception as ex:
        status = "FAILED"
        stderr_text = f"Execution error: {str(ex)}"
        exit_code = -1
    finally:
        _ACTIVE_SUBPROCESSES.pop(run_id, None)

    duration_ms = int((time.time() - t_start) * 1000)
    cleanup_temp(_rerun_tmp)

    linked_log_id = None
    latest_log_after = db.query(func.max(HttpLog.id)).filter(HttpLog.project == proj).scalar() or 0
    if latest_log_after > latest_log_before:
        linked_log_id = latest_log_after

    entry = AgentCommandLog(
        project=proj,
        agent_id=data.agent_id or "operator",
        command=cmd_clean,
        tool_name="cli_repeater",
        reasoning=data.reasoning or "Manual reproduction via AI CLI Repeater",
        exit_code=exit_code,
        stdout=stdout_text[:5242880],
        stderr=stderr_text[:5242880],
        duration_ms=duration_ms,
        status=status,
        linked_log_id=linked_log_id,
        script_content=(data.script_content or "")[:5242880]
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    cmd_dict = entry.to_dict()
    await ws_manager.broadcast({
        "type": "NEW_COMMAND",
        "project": proj,
        "command": cmd_dict
    })

    try:
        from backend.payload_vault import auto_vault_script_payloads
        vault_items = auto_vault_script_payloads(
            db=db,
            project=proj,
            agent_id=data.agent_id or "operator",
            script_content=data.script_content or "",
            command=cmd_clean,
            cmd_log_id=entry.id
        )
        for v_item in vault_items:
            await ws_manager.broadcast({
                "type": "NEW_PAYLOAD",
                "project": proj,
                "payload": v_item.to_dict()
            })
    except Exception:
        pass

    return {
        "success": status == "SUCCESS",
        "id": entry.id,
        "run_id": run_id,
        "command": cmd_clean,
        "project": proj,
        "exit_code": exit_code,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "duration_ms": duration_ms,
        "status": status,
        "linked_log_id": linked_log_id,
        "timestamp": entry.timestamp.isoformat() if entry.timestamp else ""
    }


@app.post("/api/commands/{cmd_id}/rerun")
async def rerun_command_api(cmd_id: int, db: Session = Depends(get_db)):
    """Re-run a previously logged AI Activity entry from the web UI. Replays the stored
    script body (preferred — robust even if the original file is gone) or the command
    through the same proxied CLI Repeater path, returning fresh stdout/stderr + linked log."""
    src = db.query(AgentCommandLog).filter(AgentCommandLog.id == cmd_id).first()
    if not src:
        raise HTTPException(status_code=404, detail=f"Command #{cmd_id} not found")

    has_script = bool((src.script_content or "").strip())
    replay = ExecuteCommandRequest(
        command="" if has_script else (src.command or ""),
        project=src.project or "default",
        agent_id=src.agent_id or "operator",
        reasoning=f"Re-run of AI Activity command #{cmd_id}",
        script_content=src.script_content or None,
        timeout=60,
    )
    return await execute_command_api(replay, db)


@app.post("/api/commands/clear")
async def clear_commands(
    project: Optional[str] = None,
    req: Optional[ClearRequest] = None,
    db: Session = Depends(get_db)
):
    target_raw = project or (req.project if req else None)
    if target_raw and target_raw.upper() != "ALL":
        target = target_raw.lower()
        db.query(AgentCommandLog).filter(AgentCommandLog.project == target).delete(synchronize_session=False)
    else:
        target = "ALL"
        db.query(AgentCommandLog).delete(synchronize_session=False)
    db.commit()
    _invalidate_stats_cache()
    await ws_manager.broadcast({"type": "COMMANDS_CLEARED", "project": target})
    return {"status": "cleared", "project": target}


# ==============================================================================
# Captured Security Payload Vault Endpoints
# ==============================================================================

@app.get("/api/payloads")
def list_payloads(
    project: Optional[str] = None,
    agent: Optional[str] = None,
    vuln_type: Optional[str] = None,
    outcome: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(250, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    query = db.query(CapturedPayload)
    if project and project.upper() != "ALL":
        query = query.filter(CapturedPayload.project == project.lower())
    if agent and agent.upper() != "ALL":
        query = query.filter(CapturedPayload.agent_id == agent)
    if vuln_type and vuln_type.upper() != "ALL":
        query = query.filter(CapturedPayload.vuln_type == vuln_type.upper())
    if outcome and outcome.upper() != "ALL":
        query = query.filter(CapturedPayload.outcome == outcome.upper())
    if search:
        search_pattern = f"%{search}%"
        query = query.filter(
            (CapturedPayload.raw_payload.ilike(search_pattern)) |
            (CapturedPayload.target_param.ilike(search_pattern)) |
            (CapturedPayload.target_url.ilike(search_pattern)) |
            (CapturedPayload.notes.ilike(search_pattern))
        )
    total = query.count()
    payloads = query.order_by(desc(CapturedPayload.id)).offset(offset).limit(limit).all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "payloads": [p.to_dict() for p in payloads]
    }


@app.post("/api/payloads")
async def record_payload_api(data: RecordPayloadRequest, db: Session = Depends(get_db)):
    proj = (data.project or "default").strip().lower()
    entry = CapturedPayload(
        project=proj,
        agent_id=data.agent_id or "primary_agent",
        vuln_type=(data.vuln_type or "CUSTOM").upper(),
        target_param=data.target_param or "",
        raw_payload=data.raw_payload,
        mutation_type=data.mutation_type or "DIRECT",
        target_url=data.target_url or "",
        http_method=(data.http_method or "GET").upper(),
        http_log_id=data.http_log_id,
        outcome=data.outcome or "TESTED",
        http_status=data.http_status,
        response_signature=data.response_signature or "",
        notes=data.notes or ""
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    p_dict = entry.to_dict()
    await ws_manager.broadcast({
        "type": "NEW_PAYLOAD",
        "project": proj,
        "payload": p_dict
    })
    return p_dict


@app.post("/api/payloads/test")
async def test_payload_api(data: TestPayloadRequest, db: Session = Depends(get_db)):
    """
    Directly fires a payload from the Payload Vault against a target URL through Proxsynth Proxy.
    Analyzes reflection, response time, status code, and flags potential vulnerabilities.
    """
    import httpx
    import urllib.parse
    target_url = data.target_url.strip()
    if not target_url:
        raise HTTPException(status_code=400, detail="Target URL cannot be empty")

    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    proj = (data.project or "default").strip().lower()
    proxy_port = int(os.getenv("PROXSYNTH_PROXY_PORT", "8088"))

    method = (data.http_method or "GET").upper()
    req_headers = data.headers or {}
    req_headers["User-Agent"] = req_headers.get("User-Agent", f"Proxsynth-Payload-Tester/{PROXSYNTH_VERSION}")

    final_url = target_url
    req_body = None

    if data.target_param:
        parsed = urllib.parse.urlparse(target_url)
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        params[data.target_param] = [data.raw_payload]
        new_query = urllib.parse.urlencode(params, doseq=True)
        final_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
        if method in ("POST", "PUT", "PATCH"):
            req_body = {data.target_param: data.raw_payload}
    elif method in ("POST", "PUT", "PATCH"):
        req_body = data.raw_payload

    t0 = time.time()
    def _is_proxy_open() -> bool:
        from backend.forward_proxy import is_proxy_running
        if not is_proxy_running():
            return False
        import socket
        try:
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.15):
                return True
        except Exception:
            return False

    async def _send_request(use_proxy: bool):
        client_kwargs = {"verify": False, "timeout": 15.0, "trust_env": False}
        if use_proxy:
            proxy_url = f"http://127.0.0.1:{proxy_port}"
            try:
                cl = httpx.AsyncClient(proxy=proxy_url, **client_kwargs)
            except (TypeError, ValueError):
                cl = httpx.AsyncClient(proxies={"http://": proxy_url, "https://": proxy_url}, **client_kwargs)
        else:
            cl = httpx.AsyncClient(proxy=None, **client_kwargs)

        async with cl:
            if method == "GET":
                return await cl.get(final_url, headers=req_headers)
            elif method == "POST":
                if isinstance(req_body, dict):
                    return await cl.post(final_url, data=req_body, headers=req_headers)
                else:
                    return await cl.post(final_url, content=(req_body or "").encode(), headers=req_headers)
            elif method == "PUT":
                return await cl.put(final_url, content=(req_body or "").encode() if req_body else None, headers=req_headers)
            else:
                return await cl.request(method, final_url, headers=req_headers)

    try:
        if _is_proxy_open():
            try:
                resp = await _send_request(use_proxy=True)
                if resp.status_code == 502 and "Gateway Connection Error" in resp.text:
                    resp = await _send_request(use_proxy=False)
            except (httpx.HTTPError, Exception):
                # Fallback to direct request if forward proxy fails during transmission
                resp = await _send_request(use_proxy=False)
        else:
            # Proxy not running, execute direct request
            resp = await _send_request(use_proxy=False)

        duration_ms = int((time.time() - t0) * 1000)
        resp_text = resp.text
        is_reflected = bool(
            data.raw_payload and (
                data.raw_payload in resp_text
                or data.raw_payload.replace(" ", "+") in resp_text
                or urllib.parse.quote(data.raw_payload) in resp_text
                or urllib.parse.quote_plus(data.raw_payload) in resp_text
            )
        )

        signatures = []
        lower_body = resp_text.lower()
        if any(err in lower_body for err in ["sql syntax", "mysql_fetch", "ora-01756", "sqlite3.operationalerror", "postgresql"]):
            signatures.append("SQL_ERROR_LEAK")
        if is_reflected:
            signatures.append("PAYLOAD_REFLECTED")
        if resp.status_code in (403, 406) and any(w in lower_body for w in ["cloudflare", "akamai", "waf", "blocked", "forbidden"]):
            signatures.append("WAF_BLOCKED")

        outcome = "REFLECTED" if is_reflected else ("WAF_BLOCKED" if "WAF_BLOCKED" in signatures else ("EXECUTED" if resp.status_code < 400 else "FILTERED"))

        # Save to database if record wanted
        test_entry = CapturedPayload(
            project=proj,
            agent_id="operator",
            vuln_type=(data.vuln_type or "CUSTOM").upper(),
            target_param=data.target_param or "",
            raw_payload=data.raw_payload,
            mutation_type=data.mutation_type or "REPRODUCE",
            target_url=final_url,
            http_method=method,
            outcome=outcome,
            http_status=resp.status_code,
            response_signature=",".join(signatures) if signatures else "",
            notes=f"Tested via AI Activity Payload Sandbox in {duration_ms}ms"
        )
        db.add(test_entry)
        db.commit()

        return {
            "success": True,
            "url": final_url,
            "method": method,
            "status_code": resp.status_code,
            "duration_ms": duration_ms,
            "is_reflected": is_reflected,
            "outcome": outcome,
            "signatures": signatures,
            "response_preview": resp_text[:2000],
            "headers": dict(resp.headers)
        }
    except Exception as ex:
        duration_ms = int((time.time() - t0) * 1000)
        return {
            "success": False,
            "url": final_url,
            "method": method,
            "error": str(ex),
            "duration_ms": duration_ms,
            "is_reflected": False,
            "outcome": "ERROR",
            "signatures": ["NETWORK_ERROR"],
            "response_preview": f"Connection failed: {str(ex)}",
            "headers": {}
        }



@app.post("/api/payloads/clear")
async def clear_payloads(
    project: Optional[str] = None,
    req: Optional[ClearRequest] = None,
    db: Session = Depends(get_db)
):
    target_raw = project or (req.project if req else None)
    if target_raw and target_raw.upper() != "ALL":
        target = target_raw.lower()
        db.query(CapturedPayload).filter(CapturedPayload.project == target).delete(synchronize_session=False)
    else:
        target = "ALL"
        db.query(CapturedPayload).delete(synchronize_session=False)
    db.commit()
    _invalidate_stats_cache()
    await ws_manager.broadcast({"type": "PAYLOADS_CLEARED", "project": target})
    return {"status": "cleared", "project": target}


# ==============================================================================
# Authentication & HITL Endpoints
# ==============================================================================

@app.post("/api/auth/spawn")
async def trigger_spawn_login(req: SpawnAuthRequest, background_tasks: BackgroundTasks):
    async def cookie_callback(domain: str, count: int):
        await ws_manager.broadcast({
            "type": "AUTH_COOKIES_UPDATED",
            "project": req.project,
            "domain": domain,
            "cookie_count": count
        })

    async def run_worker():
        try:
            await ws_manager.broadcast({
                "type": "AUTH_SPAWNED",
                "project": req.project,
                "login_url": req.login_url,
                "domain": req.target_domain
            })
            result = await spawn_interactive_login(
                login_url=req.login_url,
                target_domain=req.target_domain,
                project=req.project,
                browser_choice=req.browser_choice or "chrome",
                on_cookie_update=cookie_callback
            )
            await ws_manager.broadcast({
                "type": "AUTH_COMPLETED",
                "project": req.project,
                "result": result
            })
        except Exception as ex:
            await ws_manager.broadcast({
                "type": "AUTH_ERROR",
                "project": req.project,
                "error": str(ex)
            })

    background_tasks.add_task(run_worker)
    return {
        "status": "spawning",
        "project": req.project,
        "message": "Headed Chromium browser launched. Complete login on screen."
    }


@app.post("/api/auth/cookies/import")
async def import_cookies_endpoint(req: ImportCookiesRequest):
    """
    Directly imports session cookies from:
    - document.cookie string (from DevTools or JS Bookmarklet)
    - Full cURL request (-H 'Cookie: ...')
    - HTTP Request Header block (Cookie: ...)
    - JSON cookies array (from Cookie-Editor extension or Playwright)
    """
    target_input = (req.raw_cookie or req.raw_input or req.raw or "").strip()
    if not target_input:
        raise HTTPException(status_code=400, detail="Empty cookie input provided. Use 'raw_cookie', 'raw_input', or 'raw'.")

    target_domain = (req.domain or "").strip()
    if not target_domain:
        # Fallback domain inference if possible
        target_domain = "target.local"

    proj = (req.project or "default").strip().lower()
    res = import_session_cookies(
        project=proj,
        domain=target_domain,
        raw_input=target_input
    )

    await ws_manager.broadcast({
        "type": "AUTH_COMPLETED",
        "project": proj,
        "result": res
    })

    return res


@app.post("/api/auth/confirm")
async def confirm_auth_session(req: ConfirmAuthRequest):
    signaled = signal_login_confirmation(req.domain)
    return {
        "status": "signaled" if signaled else "no_active_login",
        "message": "Session capture triggered." if signaled else "No pending login session found."
    }


@app.get("/api/auth/session")
def inspect_session(project: Optional[str] = None, show_tokens: bool = False, db: Session = Depends(get_db)):
    query = db.query(ActiveSession)
    if project and project.upper() != "ALL":
        query = query.filter(ActiveSession.project == project.lower())
    sessions = query.order_by(desc(ActiveSession.updated_at)).all()
    return {"sessions": [s.to_dict(include_secrets=show_tokens) for s in sessions]}


@app.delete("/api/auth/session/id/{session_id}")
def remove_session_by_id(session_id: int, db: Session = Depends(get_db)):
    """Revokes and deletes an active session by its unique database ID."""
    deleted = db.query(ActiveSession).filter(ActiveSession.id == session_id).delete(synchronize_session=False)
    db.commit()
    if deleted == 0:
        raise HTTPException(status_code=404, detail=f"Session with ID {session_id} not found.")
    return {"status": "deleted", "id": session_id, "count": deleted}


@app.delete("/api/auth/session/{session_id:int}/cookie/{cookie_name}")
def remove_single_cookie(session_id: int, cookie_name: str, db: Session = Depends(get_db)):
    """Revokes a specific cookie key from an active session."""
    session_obj = db.query(ActiveSession).filter(ActiveSession.id == session_id).first()
    if not session_obj:
        raise HTTPException(status_code=404, detail=f"Session ID {session_id} not found.")
    
    state = session_obj.get_decrypted_state()
    cookies = state.get("cookies", [])
    initial_len = len(cookies)
    cookies = [c for c in cookies if c.get("name") != cookie_name]
    state["cookies"] = cookies
    session_obj.set_encrypted_state(state)
    session_obj.updated_at = datetime.now()
    db.commit()
    return {"status": "updated", "id": session_id, "removed_cookie": cookie_name, "remaining_cookies": len(cookies)}


@app.delete("/api/auth/session/{domain:path}")
def remove_session_by_domain(domain: str, db: Session = Depends(get_db)):
    """Revokes and deletes active sessions matching a target domain."""
    raw_domain = urllib.parse.unquote(domain).strip().lower()
    clean_domain = raw_domain.lstrip(".")
    deleted = db.query(ActiveSession).filter(
        or_(
            ActiveSession.domain == raw_domain,
            ActiveSession.domain == clean_domain,
            ActiveSession.domain == f".{clean_domain}",
            ActiveSession.domain.ilike(f"%{clean_domain}%")
        )
    ).delete(synchronize_session=False)
    db.commit()
    return {"status": "deleted", "domain": raw_domain, "count": deleted}


@app.post("/api/auth/session/clear")
def clear_all_sessions(project: Optional[str] = None, db: Session = Depends(get_db)):
    """Clears all stored active sessions."""
    query = db.query(ActiveSession)
    if project and project.upper() != "ALL":
        query = query.filter(ActiveSession.project == project.lower())
    count = query.delete(synchronize_session=False)
    db.commit()
    return {"status": "cleared", "count": count, "project": project or "ALL"}


# ==============================================================================
# Target Knowledge Graph & Attack Surface Endpoints
# ==============================================================================

class CreateTargetAssetRequest(BaseModel):
    project: str = "default"
    host: str
    ip: Optional[str] = ""
    os_info: Optional[str] = ""
    tags: Optional[List[str]] = []
    notes: Optional[str] = ""


class CreateTargetServiceRequest(BaseModel):
    project: str = "default"
    host: str
    port: int
    protocol: Optional[str] = "tcp"
    service_name: Optional[str] = "unknown"
    banner: Optional[str] = ""
    state: Optional[str] = "open"


class CreateTargetEndpointRequest(BaseModel):
    project: str = "default"
    host: str
    url: str
    method: Optional[str] = "GET"
    parameters: Optional[List[str]] = []
    auth_required: Optional[bool] = False
    tested_status: Optional[str] = "UNTESTED"
    notes: Optional[str] = ""


class UpdateEndpointStatusRequest(BaseModel):
    tested_status: str
    notes: Optional[str] = None


@app.get("/api/targets/graph")
def get_targets_graph_endpoint(
    project: str = "default",
    host: Optional[str] = None,
    include_graph: bool = True,
):
    """Returns the attack surface graph topology for a project (assets + unified graph edges)."""
    from backend.target_manager import get_attack_surface_graph
    data = get_attack_surface_graph(project=project, host=host)
    if include_graph:
        try:
            from backend.graph_builder import get_topology
            topo = get_topology(project=project, host=host)
            data["edges"] = topo.get("edges", [])
            data["nodes"] = topo.get("nodes", [])
            data["graph_summary"] = topo.get("summary", {})
            data["node_count"] = topo.get("node_count", 0)
            data["edge_count"] = topo.get("edge_count", 0)
        except Exception as ex:
            data.setdefault("edges", [])
            data["graph_error"] = str(ex)
    return data


@app.get("/api/graph/topology")
def graph_topology_endpoint(
    project: str = "default",
    relation: Optional[str] = None,
    asset_id: Optional[int] = None,
    node_key: Optional[str] = None,
    depth: int = 1,
    min_confidence: float = 0.0,
    host: Optional[str] = None,
    node_types: Optional[str] = None,
):
    """Returns the unified multi-target topology graph (nodes + edges with provenance)."""
    from backend.graph_builder import get_topology
    return get_topology(
        project=project,
        relation=relation,
        asset_id=asset_id,
        node_key=node_key,
        depth=depth,
        min_confidence=min_confidence,
        host=host,
        node_types=node_types,
    )


@app.get("/api/graph/neighbors")
def graph_neighbors_endpoint(project: str = "default", node_key: str = "", depth: int = 1):
    """Returns the neighborhood subgraph around a node key (e.g. host:10.0.0.5)."""
    from backend.graph_builder import neighbors
    if not (node_key or "").strip():
        raise HTTPException(status_code=400, detail="node_key is required")
    return neighbors(project=project, node_key=node_key.strip(), depth=depth)


@app.get("/api/graph/export")
def graph_export_endpoint(project: str = "default", format: str = "json"):
    """Exports the unified topology graph as JSON, GraphML or DOT."""
    from backend.graph_builder import export_graph
    fmt = (format or "json").strip().lower()
    res = export_graph(project=project, fmt=fmt)
    if fmt in ("graphml", "xml"):
        return PlainTextResponse(str(res), media_type="application/graphml+xml")
    if fmt in ("dot", "gv"):
        return PlainTextResponse(str(res), media_type="text/vnd.graphviz")
    return res


@app.post("/api/targets/assets")
def create_target_asset_endpoint(req: CreateTargetAssetRequest):
    """Upserts a target asset in the attack surface graph."""
    from backend.target_manager import upsert_target_asset
    return upsert_target_asset(
        project=req.project,
        host=req.host,
        ip=req.ip or "",
        os_info=req.os_info or "",
        tags=req.tags,
        notes=req.notes or ""
    )


@app.post("/api/targets/services")
def create_target_service_endpoint(req: CreateTargetServiceRequest):
    """Records an open port or network service under a target asset."""
    from backend.target_manager import add_or_update_service
    return add_or_update_service(
        project=req.project,
        host=req.host,
        port=req.port,
        protocol=req.protocol or "tcp",
        service_name=req.service_name or "unknown",
        banner=req.banner or "",
        state=req.state or "open"
    )


@app.post("/api/targets/endpoints")
def create_target_endpoint_endpoint(req: CreateTargetEndpointRequest):
    """Records a web API route/endpoint under a target asset."""
    from backend.target_manager import add_or_update_endpoint
    return add_or_update_endpoint(
        project=req.project,
        host=req.host,
        url=req.url,
        method=req.method or "GET",
        parameters=req.parameters,
        auth_required=bool(req.auth_required),
        tested_status=req.tested_status or "UNTESTED",
        notes=req.notes or ""
    )


@app.delete("/api/targets/assets/{asset_id}")
def delete_target_asset_endpoint(asset_id: int, project: Optional[str] = None):
    """Deletes an asset and all its cascading services/endpoints."""
    from backend.target_manager import delete_target_asset
    success = delete_target_asset(asset_id, project)
    if not success:
        raise HTTPException(status_code=404, detail=f"Asset ID #{asset_id} not found.")
    return {"status": "deleted", "id": asset_id}


@app.patch("/api/targets/endpoints/{endpoint_id}")
def update_target_endpoint_status(endpoint_id: int, req: UpdateEndpointStatusRequest, db: Session = Depends(get_db)):
    """Updates testing progress status for a specific endpoint."""
    ep = db.query(TargetEndpoint).filter(TargetEndpoint.id == endpoint_id).first()
    if not ep:
        raise HTTPException(status_code=404, detail=f"Endpoint ID #{endpoint_id} not found.")
    ep.tested_status = req.tested_status.upper()
    if req.notes is not None:
        ep.notes = req.notes
    db.commit()
    db.refresh(ep)
    return ep.to_dict()


@app.delete("/api/targets/endpoints/{endpoint_id}")
def delete_target_endpoint_route(endpoint_id: int, project: Optional[str] = None):
    """Deletes a specific endpoint from the attack surface."""
    from backend.target_manager import delete_target_endpoint
    success = delete_target_endpoint(endpoint_id, project)
    if not success:
        raise HTTPException(status_code=404, detail=f"Endpoint ID #{endpoint_id} not found.")
    return {"status": "deleted", "id": endpoint_id}


@app.delete("/api/targets/services/{service_id}")
def delete_target_service_route(service_id: int, project: Optional[str] = None):
    """Deletes a specific service/port from the attack surface."""
    from backend.target_manager import delete_target_service
    success = delete_target_service(service_id, project)
    if not success:
        raise HTTPException(status_code=404, detail=f"Service ID #{service_id} not found.")
    return {"status": "deleted", "id": service_id}


@app.delete("/api/targets/graph")
def clear_target_graph_endpoint(project: str = "default", db: Session = Depends(get_db)):
    """Clears target assets, services, endpoints, and graph edges for a project."""
    from backend.target_manager import clear_target_graph
    count = clear_target_graph(project)
    return {"status": "cleared", "deleted_assets": count}


@app.post("/api/targets/quick-init")
async def target_quick_init_endpoint(req: Dict[str, Any]):
    """1-Click Target Onboarding: Sets scope, seeds project, clears previous logs, fingerprints stack."""
    from mcp_core.tools.autonomous import proxsynth_init_target
    target_url = req.get("target_url", "")
    project = req.get("project", "default")
    clear_previous = req.get("clear_previous", True)
    res_str = await proxsynth_init_target(target_url=target_url, project=project, clear_previous=clear_previous)
    try:
        return json.loads(res_str)
    except Exception:
        return {"status": "success", "result": res_str}


@app.get("/api/workflow/state")
def get_workflow_state_endpoint(project: str = Query("default"), host: Optional[str] = Query(None)):
    """Retrieves passively captured workflow entities and active authentication tokens."""
    from backend.workflow_tracker import get_workflow_state, get_sniffed_token_for_host
    st = get_workflow_state(project=project, host=host)
    sniffed_token = None
    if host:
        sniffed_token = get_sniffed_token_for_host(host, project=project)
    return {
        "status": "success",
        "state": st,
        "active_bearer_token": sniffed_token
    }


# ==============================================================================
# OAST (Out-of-Band Application Security Testing) Endpoints
# ==============================================================================

class GenerateOastRequest(BaseModel):
    project: str = "default"
    description: Optional[str] = ""
    vuln_type: Optional[str] = "BLIND_CALLBACK"
    provider: Optional[str] = "auto"


@app.api_route("/oast/{token}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"], operation_id="handle_oast_callback_root", include_in_schema=False)
@app.api_route("/oast/{token}/{subpath:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"], operation_id="handle_oast_callback_subpath", include_in_schema=False)
async def handle_oast_callback(token: str, request: Request, subpath: str = ""):
    """Catches out-of-band HTTP/S callbacks from target servers triggered by blind exploits."""
    from backend.oast_engine import record_oast_hit
    client_ip = request.client.host if request.client else "unknown"
    headers = dict(request.headers)
    query_params = dict(request.query_params)
    try:
        body_bytes = await request.body()
        body_text = body_bytes.decode("utf-8", errors="replace")
    except Exception:
        body_text = ""

    path = f"/oast/{token}" + (f"/{subpath}" if subpath else "")
    hit_event = record_oast_hit(
        token=token,
        client_ip=client_ip,
        method=request.method,
        path=path,
        headers=headers,
        query_params=query_params,
        body=body_text,
        protocol="HTTP",
        project="default",
        description=f"Out-of-band {request.method} callback captured"
    )

    if hit_event:
        await ws_manager.broadcast({
            "type": "OAST_HIT",
            "event": hit_event,
            "alert": True
        })
        if hit_event.get("finding"):
            await ws_manager.broadcast({
                "type": "NEW_FINDING",
                "project": hit_event.get("project", "default"),
                "finding": hit_event["finding"]
            })

    return JSONResponse({
        "status": "captured",
        "token": token,
        "method": request.method,
        "client_ip": client_ip,
        "timestamp": datetime.now().isoformat()
    })


@app.get("/api/oast/events")
def get_oast_events_endpoint(project: str = "default", limit: int = 50):
    """Returns recent out-of-band interactions captured by the OAST engine."""
    from backend.oast_engine import list_recent_oast_events
    return {"events": list_recent_oast_events(project=project, limit=limit)}


@app.post("/api/oast/generate")
def generate_oast_token_endpoint(req: GenerateOastRequest):
    """Generates a new OAST token and callback payload URLs for the agent."""
    from backend.oast_engine import generate_oast_token
    return generate_oast_token(
        project=req.project,
        description=req.description or "",
        vuln_type=req.vuln_type or "BLIND_CALLBACK",
        provider=req.provider or "auto"
    )


@app.delete("/api/oast/events")
def clear_oast_events_endpoint(project: Optional[str] = None, db: Session = Depends(get_db)):
    """Clears captured OAST interaction logs."""
    q = db.query(OastEvent)
    if project and project.upper() != "ALL":
        q = q.filter(OastEvent.project == project.lower())
    deleted = q.delete(synchronize_session=False)
    db.commit()
    return {"status": "cleared", "deleted_count": deleted}


class OastConfigRequest(BaseModel):
    callback_url: str


@app.get("/api/oast/config")
def get_oast_config_endpoint():
    """Returns the current base URL used for generating OAST callback URLs."""
    from backend.oast_engine import get_base_callback_url
    return {"callback_url": get_base_callback_url()}


@app.post("/api/oast/config")
def update_oast_config_endpoint(req: OastConfigRequest):
    """Dynamically updates the base URL for OAST callbacks (e.g. ngrok tunnel or external VPS IP)."""
    from backend.oast_engine import set_base_callback_url, get_base_callback_url
    set_base_callback_url(req.callback_url)
    return {"status": "updated", "callback_url": get_base_callback_url()}


class OastWebhookConfigRequest(BaseModel):
    webhook_url: str
    secret: Optional[str] = None
    forward_all: bool = True


class OastSimulateRequest(BaseModel):
    token: str
    client_ip: str = "127.0.0.1"
    method: str = "GET"
    body: str = ""
    project: str = "default"


@app.get("/api/oast/webhook/status")
def get_oast_webhook_status_endpoint():
    """Returns current status and URL of the OAST event webhook forwarder."""
    from backend.oast_listener import get_oast_webhook_config
    return get_oast_webhook_config()


@app.post("/api/oast/webhook/config")
def update_oast_webhook_config_endpoint(req: OastWebhookConfigRequest):
    """Configures the external webhook URL for real-time OAST event dispatching."""
    from backend.oast_listener import set_oast_webhook_url
    return set_oast_webhook_url(url=req.webhook_url, secret=req.secret, forward_all=req.forward_all)


@app.post("/api/oast/simulate")
def simulate_oast_hit_endpoint(req: OastSimulateRequest):
    """Simulates an incoming OAST hit and forwards it to webhook and listeners."""
    from backend.oast_listener import simulate_local_oast_hit
    hit = simulate_local_oast_hit(
        token=req.token,
        client_ip=req.client_ip,
        method=req.method,
        body=req.body,
        project=req.project
    )
    return {"status": "success", "event": hit}



# ==============================================================================
# Advanced Offensive Capabilities Endpoints (BOLA, OAST, WAF, Attack Path, PoC, WS)
# ==============================================================================

class SetIdentityRequest(BaseModel):
    project: str = "default"
    domain: str
    identity_role: str = "attacker"
    cookies: Optional[List[Dict[str, Any]]] = None
    raw_cookie_str: Optional[str] = None


@app.get("/api/identities")
def get_identities_endpoint(project: str = "default", domain: Optional[str] = None):
    """Retrieves all registered multi-identity sessions for a project."""
    from backend.bola_matrix import get_identities_for_project
    return {"identities": get_identities_for_project(project=project, domain=domain)}


@app.post("/api/identities")
def set_identity_endpoint(req: SetIdentityRequest):
    """Stores a secondary or role-based identity session (e.g. Attacker, Victim, Admin)."""
    from backend.bola_matrix import set_identity_session
    return set_identity_session(
        project=req.project,
        domain=req.domain,
        identity_role=req.identity_role,
        cookies=req.cookies,
        raw_cookie_str=req.raw_cookie_str
    )


@app.post("/api/bola/test/{log_id}")
async def trigger_bola_test_endpoint(log_id: int):
    """Manually executes BOLA shadow replay on a specific logged endpoint."""
    from backend.database import SessionLocal, HttpLog
    from backend.bola_matrix import execute_bola_shadow_replay
    db = SessionLocal()
    try:
        log = db.query(HttpLog).filter(HttpLog.id == log_id).first()
        if not log:
            raise HTTPException(status_code=404, detail="Log entry not found")
        req_hdrs = json.loads(log.request_headers) if log.request_headers else {}
        try:
            from backend.custom_headers import sanitize_headers
            req_hdrs = sanitize_headers(req_hdrs, rehydrate=False)
        except Exception:
            req_hdrs = {k: v for k, v in (req_hdrs or {}).items() if v != "***"}
        finding = await execute_bola_shadow_replay(
            log_id=log.id,
            project=log.project,
            url=log.url,
            method=log.method,
            req_headers=req_hdrs,
            req_body=log.request_body,
            orig_status=log.status_code,
            orig_body=log.response_body,
            ws_broadcast_callback=ws_manager.broadcast
        )
        return {"status": "tested", "finding": finding}
    finally:
        db.close()


class WafAnalyzeRequest(BaseModel):
    status_code: int
    headers: Dict[str, Any] = {}
    body: str = ""


@app.post("/api/waf/analyze")
def analyze_waf_endpoint(req: WafAnalyzeRequest):
    """Fingerprints active WAF vendor signatures and returns evasion recommendations."""
    from backend.waf_mutator import analyze_waf_response
    return analyze_waf_response(status_code=req.status_code, headers=req.headers, body=req.body)


class WafMutateRequest(BaseModel):
    raw_payload: str
    vuln_type: str = "SQLI"
    strategy: str = "ALL"


@app.post("/api/waf/mutate")
def mutate_payload_endpoint(req: WafMutateRequest):
    """Generates evasive, obfuscated variations of an exploit payload."""
    from backend.waf_mutator import mutate_payload
    return mutate_payload(raw_payload=req.raw_payload, vuln_type=req.vuln_type, strategy=req.strategy)


@app.get("/api/waf/profile/{host}")
def get_waf_profile_endpoint(host: str, project: str = "default"):
    """Returns persisted adaptive WAF profile (vendor, bandit stats, recommendations) for a host."""
    from backend.waf_mutator import get_waf_profile, select_bypass_strategy
    profile = get_waf_profile(project=project, host=host)
    return {
        "status": "success",
        "project": project,
        "host": host,
        "profile": profile,
        "recommended_strategies": {
            "SQLI": select_bypass_strategy(profile, "SQLI"),
            "XSS": select_bypass_strategy(profile, "XSS"),
            "TRAVERSAL": select_bypass_strategy(profile, "TRAVERSAL"),
        }
    }


class WafFeedbackRequest(BaseModel):
    host: str
    vendor: str = "UNKNOWN"
    vuln_type: str = "SQLI"
    strategy: str = "CASE_ALTERNATE"
    success: bool = True
    project: str = "default"


@app.post("/api/waf/feedback")
def record_waf_feedback_endpoint(req: WafFeedbackRequest):
    """Records a bandit strategy outcome into the persistent WAF profile."""
    from backend.waf_mutator import record_bypass_outcome
    return record_bypass_outcome(
        project=req.project, host=req.host, vendor=req.vendor,
        vuln_type=req.vuln_type, strategy=req.strategy, success=req.success
    )


@app.get("/api/feature-graph")
def get_feature_graph_endpoint(project: str = "default", host: Optional[str] = None, rebuild: bool = False):
    """Returns the normalized application feature graph (features + typed relationships)."""
    from backend.feature_graph_builder import build_feature_graph, get_feature_graph
    if rebuild:
        return build_feature_graph(project=project)
    return get_feature_graph(project=project, host=host)


class FeatureNeighborsRequest(BaseModel):
    project: str = "default"
    feature_key: str


@app.post("/api/feature-graph/neighbors")
def feature_neighbors_endpoint(req: FeatureNeighborsRequest):
    """Returns incoming/outgoing feature neighbors for a feature key."""
    from backend.feature_graph_builder import feature_neighbors
    return feature_neighbors(project=req.project, feature_key=req.feature_key)


class ChainPlanRequest(BaseModel):
    project: str = "default"
    min_confidence: float = 0.5


@app.post("/api/chains/plan")
def chain_plan_endpoint(req: ChainPlanRequest):
    """Forward-chaining capability rule engine: synthesizes exploit chains from findings."""
    from backend.chain_engine import synthesize_chains_from_rules
    return synthesize_chains_from_rules(project=req.project, min_confidence=req.min_confidence)


class WorkflowInferRequest(BaseModel):
    project: str = "default"


@app.post("/api/workflows/infer")
def workflow_infer_endpoint(req: WorkflowInferRequest):
    """Infers multi-step business workflows, persists WorkflowRecord rows, and returns logic-flaw test candidates."""
    proj = (req.project or "default").strip().lower() or "default"
    try:
        from backend.workflow_inferer import sync_workflows
        res = sync_workflows(project=proj) or {}
        workflows = res.get("workflows") or []
        test_candidates = []
        for wf in workflows:
            if not isinstance(wf, dict):
                continue
            for cand in wf.get("candidates") or []:
                if isinstance(cand, dict):
                    test_candidates.append(cand)
        status = res.get("status") or "success"
        out = {
            "status": status,
            "project": res.get("project", proj),
            "workflow_count": int(res.get("workflow_count") or len(workflows)),
            "workflows": workflows,
            "test_candidates": test_candidates,
            "persisted": status == "success",
        }
        if status != "success" and res.get("error"):
            out["error"] = res.get("error")
        return out
    except Exception as ex:
        return {
            "status": "error",
            "project": proj,
            "error": str(ex),
            "workflow_count": 0,
            "workflows": [],
            "test_candidates": [],
            "persisted": False,
        }


@app.get("/api/workflows")
def workflow_list_endpoint(project: str = "default", rebuild: bool = False):
    """Lists business workflows as persisted records, or read-only inferred workflows if none exist.

    ``rebuild=true`` persists via ``sync_workflows``; the default read path never mutates the DB.
    """
    proj = (project or "default").strip().lower() or "default"
    try:
        from backend.workflow_inferer import sync_workflows, list_workflows
        from backend.business_logic_context import load_workflows_read_only
        if rebuild:
            sync_res = sync_workflows(project=proj) or {}
            if isinstance(sync_res, dict) and str(sync_res.get("status") or "").lower() == "error":
                return {
                    "status": "error",
                    "project": proj,
                    "error": str(sync_res.get("error") or "WORKFLOW_SYNC_FAILED"),
                    "persisted": False,
                    "source": "error",
                    "workflow_count": 0,
                    "workflows": [],
                }
            workflows = list_workflows(project=proj)
            if workflows:
                persisted = True
                source = "persisted"
            else:
                workflows = load_workflows_read_only(proj)
                persisted = False
                source = "inferred_read_only" if workflows else "none"
        else:
            workflows = list_workflows(project=proj)
            if workflows:
                persisted = True
                source = "persisted"
            else:
                workflows = load_workflows_read_only(proj)
                persisted = False
                source = "inferred_read_only" if workflows else "none"
        return {
            "status": "success",
            "project": proj,
            "persisted": persisted,
            "source": source,
            "workflow_count": len(workflows),
            "workflows": workflows,
        }
    except Exception as ex:
        return {
            "status": "error",
            "project": proj,
            "error": str(ex),
            "persisted": False,
            "source": "error",
            "workflow_count": 0,
            "workflows": [],
        }


@app.get("/api/workflows/{workflow_id}")
def workflow_detail_endpoint(workflow_id: str, project: str = "default"):
    """Returns a single business workflow by workflow_id (persisted or read-only inferred)."""
    proj = (project or "default").strip().lower() or "default"
    from backend.business_logic_context import get_workflow_read_only
    wf = get_workflow_read_only(proj, workflow_id)
    if not wf:
        raise HTTPException(status_code=404, detail=f"Workflow '{workflow_id}' not found")
    return {"status": "success", **wf}


@app.get("/api/business-logic/context")
def business_logic_context_endpoint(
    project: str = "default",
    workflow_id: Optional[str] = None,
    feature_key: Optional[str] = None,
    url: Optional[str] = None,
    budget_tokens: int = 1500,
):
    """Returns compact budget-aware business-logic testing context for a project."""
    from backend.business_logic_context import build_business_logic_context
    return build_business_logic_context(
        project=project,
        workflow_id=workflow_id,
        feature_key=feature_key,
        url=url,
        budget_tokens=budget_tokens,
    )


class BusinessLogicRunRequest(BaseModel):
    project: str = "default"
    target: str = ""
    concurrency: int = 2


@app.post("/api/business-logic/run")
async def business_logic_run_endpoint(req: BusinessLogicRunRequest):
    """Runs the specialized BusinessLogicWorker swarm over project traffic/logs."""
    from backend.worker_swarm import run_specialized_swarm
    targets = [req.target] if req.target else [req.project]
    return await run_specialized_swarm(
        worker_type="business_logic",
        targets=targets,
        project=req.project,
        concurrency=req.concurrency
    )


class ResumeCampaignRequest(BaseModel):
    wait_for_completion: bool = False


@app.post("/api/campaigns/{campaign_id}/resume")
async def resume_campaign_endpoint(campaign_id: str, req: ResumeCampaignRequest = None):
    """Resumes a paused/failed campaign from its persisted checkpoint."""
    from backend.campaign_orchestrator import resume_campaign
    wait = req.wait_for_completion if req else False
    return await resume_campaign(campaign_id=campaign_id, wait_for_completion=wait)


@app.get("/api/attack-path")
def get_attack_path_endpoint(project: str = "default"):
    """Returns synthesized exploit kill chains and Mermaid diagram."""
    from backend.attack_path import build_attack_path_graph
    return build_attack_path_graph(project=project)


class InferEndpointsRequest(BaseModel):
    host: str
    project: str = "default"
    auto_register: bool = True


@app.post("/api/attack-surface/infer")
def infer_endpoints_endpoint(req: InferEndpointsRequest):
    """Predicts hidden, untested endpoints from observed REST architectural patterns."""
    from backend.api_spec_inferrer import infer_endpoints_from_observed
    return infer_endpoints_from_observed(
        host=req.host,
        project=req.project,
        auto_register_to_graph=req.auto_register
    )


@app.get("/api/findings/{finding_id}/dossier")
def get_finding_dossier_endpoint(finding_id: int, format: str = "json"):
    """Generates standalone Python exploit script, curl command, and CVSS/CWE remediation dossier."""
    if format.lower() in ["markdown", "hackerone", "md"]:
        from backend.poc_generator import generate_hackerone_markdown_report
        rep = generate_hackerone_markdown_report(finding_id=finding_id)
        if not rep:
            raise HTTPException(status_code=404, detail="Finding not found")
        return Response(content=rep, media_type="text/markdown")
    from backend.poc_generator import generate_finding_dossier
    dossier = generate_finding_dossier(finding_id=finding_id)
    if not dossier:
        raise HTTPException(status_code=404, detail="Finding not found")
    return dossier


@app.get("/api/findings/{finding_id}/report")
def get_finding_report_endpoint(finding_id: int, format: str = "markdown"):
    """Generates a complete HackerOne / Bug Bounty formatted markdown vulnerability report."""
    from backend.poc_generator import generate_hackerone_markdown_report
    rep = generate_hackerone_markdown_report(finding_id=finding_id)
    if not rep:
        raise HTTPException(status_code=404, detail="Finding not found")
    if format.lower() == "json":
        return {"finding_id": finding_id, "markdown": rep}
    return Response(content=rep, media_type="text/markdown")


# ==============================================================================
# STRATEGIC PILLARS REST ENDPOINTS (INTERACTIVE ATTACK MAP, RECON, FUZZER, TELEMETRY)
# ==============================================================================

@app.get("/api/attack-graph/interactive")
def get_interactive_attack_graph_endpoint(
    project: str = "default",
    min_severity: Optional[str] = None,
    cluster_by: str = "asset"
):
    """
    Returns Cytoscape.js & D3.js compatible interactive attack graph topology:
    rich node coordinates, cluster assignments, severity weights, and animated exploit edges.
    """
    from backend.attack_path import build_attack_path_graph
    base_graph = build_attack_path_graph(project=project)
    raw_nodes = base_graph.get("nodes", [])
    raw_edges = base_graph.get("edges", [])
    chains = base_graph.get("chains", [])

    SEV_WEIGHTS = {"CRITICAL": 100, "HIGH": 75, "MEDIUM": 50, "LOW": 25, "INFO": 10}
    TYPE_COLORS = {
        "ENTRY_POINT": "#38bdf8",
        "ASSET": "#818cf8",
        "SERVICE": "#60a5fa",
        "ENDPOINT": "#34d399",
        "SESSION_CREDENTIAL": "#fbbf24",
        "VULNERABILITY": "#f87171",
        "EXPLOIT_CHAIN": "#e11d48",
        "FEATURE": "#22d3ee",
        "WORKFLOW": "#f59e0b",
        "CROWN_JEWEL": "#c084fc",
        "HYPOTHESIS": "#a78bfa"
    }
    TYPE_SHAPES = {
        "ENTRY_POINT": "ellipse",
        "ASSET": "roundrectangle",
        "SERVICE": "rectangle",
        "ENDPOINT": "roundrectangle",
        "SESSION_CREDENTIAL": "rhombus",
        "VULNERABILITY": "diamond",
        "EXPLOIT_CHAIN": "hexagon",
        "CROWN_JEWEL": "star",
        "HYPOTHESIS": "vee"
    }
    TYPE_X = {
        "ENTRY_POINT": 50,
        "ASSET": 250,
        "SERVICE": 450,
        "ENDPOINT": 650,
        "SESSION_CREDENTIAL": 750,
        "VULNERABILITY": 900,
        "EXPLOIT_CHAIN": 950,
        "HYPOTHESIS": 1000,
        "CROWN_JEWEL": 1200
    }

    min_weight = SEV_WEIGHTS.get((min_severity or "").upper(), 0)

    asset_clusters: Dict[str, str] = {}
    for n in raw_nodes:
        if n["type"] == "ASSET":
            asset_clusters[n["id"]] = f"cluster_{n['id']}"

    for e in raw_edges:
        src = e["from"]
        dst = e["to"]
        if src in asset_clusters and dst not in asset_clusters:
            asset_clusters[dst] = asset_clusters[src]

    interactive_nodes = []
    y_counters: Dict[str, int] = {}
    crown_jewels_count = 0
    total_risk_points = 0.0

    for n in raw_nodes:
        sev = (n.get("severity") or "INFO").upper()
        if SEV_WEIGHTS.get(sev, 10) < min_weight:
            continue

        ntype = n.get("type", "ASSET")
        if ntype == "CROWN_JEWEL":
            crown_jewels_count += 1
        total_risk_points += SEV_WEIGHTS.get(sev, 10)

        x_pos = TYPE_X.get(ntype, 300)
        curr_y_idx = y_counters.get(ntype, 0)
        y_counters[ntype] = curr_y_idx + 1
        y_pos = 100 + (curr_y_idx * 90)

        cluster_id = asset_clusters.get(n["id"], "cluster_general")
        color = TYPE_COLORS.get(ntype, "#94a3b8")
        shape = TYPE_SHAPES.get(ntype, "roundrectangle")

        interactive_nodes.append({
            "id": n["id"],
            "label": n["label"],
            "type": ntype,
            "severity": sev,
            "cluster": cluster_id,
            "position": {"x": x_pos, "y": y_pos},
            "data": {
                "label": n["label"],
                "type": ntype,
                "severity": sev,
                "weight": SEV_WEIGHTS.get(sev, 10),
                "details": n.get("details", "")
            },
            "style": {
                "backgroundColor": color,
                "color": "#ffffff",
                "shape": shape,
                "borderWidth": 2,
                "borderColor": "#ffffff" if sev in ["CRITICAL", "HIGH"] else "rgba(255,255,255,0.3)"
            }
        })

    interactive_edges = []
    node_id_set = {n["id"] for n in interactive_nodes}
    for idx, e in enumerate(raw_edges):
        if e["from"] in node_id_set and e["to"] in node_id_set:
            rel = e.get("relationship", "CONNECTED")
            is_animated = rel in [
                "ROUTES_TO", "EXPLOITS", "AUTHENTICATED_ACCESS", "POST_AUTH_EXPLOIT",
                "ACHIEVES_IMPACT", "SYNTHESIZED_CHAIN", "HARVESTS_SESSION"
            ]
            edge_color = "#f43f5e" if is_animated else "#64748b"
            interactive_edges.append({
                "id": f"edge_{idx+1}",
                "source": e["from"],
                "target": e["to"],
                "relationship": rel,
                "animated": is_animated,
                "data": {"relationship": rel, "animated": is_animated},
                "style": {
                    "lineColor": edge_color,
                    "targetArrowColor": edge_color,
                    "targetArrowShape": "triangle",
                    "curveStyle": "bezier",
                    "width": 3 if is_animated else 1.5
                }
            })

    crit_high_count = sum(1 for n in interactive_nodes if n["severity"] in ["CRITICAL", "HIGH"])
    overall_risk = min(100.0, round((crit_high_count * 20.0) + (crown_jewels_count * 25.0) + (len(chains) * 10.0), 1))

    return {
        "status": "success",
        "project": project,
        "metrics": {
            "total_nodes": len(interactive_nodes),
            "total_edges": len(interactive_edges),
            "crown_jewels_at_risk": crown_jewels_count,
            "critical_chains_count": len([c for c in chains if c.get("severity") in ["CRITICAL", "HIGH"]]),
            "overall_risk_score": overall_risk
        },
        "nodes": interactive_nodes,
        "edges": interactive_edges,
        "chains": chains,
        "clusters": [
            {"id": cid, "label": cid.replace("cluster_", "")}
            for cid in set(asset_clusters.values())
        ]
    }


class SynthesizeChainsRequest(BaseModel):
    project: str = "default"
    min_confidence: float = 0.5


@app.post("/api/exploit-chains/synthesize")
def synthesize_exploit_chains_endpoint(req: SynthesizeChainsRequest):
    """Synthesizes autonomous multi-step exploit chains from confirmed findings."""
    from backend.exploit_chainer import synthesize_exploit_chains
    return synthesize_exploit_chains(project=req.project, min_confidence=req.min_confidence)


class ExecuteChainRequest(BaseModel):
    chain_id: str
    live_execution: bool = False
    project: str = "default"


@app.post("/api/exploit-chains/execute")
def execute_exploit_chain_endpoint(req: ExecuteChainRequest):
    """Executes or simulates a synthesized multi-hop exploit chain."""
    from backend.exploit_chainer import execute_exploit_chain
    return execute_exploit_chain(chain_id=req.chain_id, live_execution=req.live_execution, project=req.project)


class ScopeReconRequest(BaseModel):
    domain: str
    project: str = "default"
    auto_probe_takeover: bool = True
    custom_subdomains: Optional[List[str]] = None


@app.post("/api/recon/scope")
def scope_recon_endpoint(req: ScopeReconRequest):
    """Runs passive Certificate Transparency and DNS reconnaissance with takeover checks."""
    from backend.scope_recon import auto_ingest_scope_targets
    return auto_ingest_scope_targets(
        domain=req.domain,
        project=req.project,
        auto_probe_takeover=req.auto_probe_takeover,
        custom_subdomains=req.custom_subdomains
    )


class SemanticFuzzRequest(BaseModel):
    url: str
    method: str = "GET"
    params: Optional[Dict[str, Any]] = None
    headers: Optional[Dict[str, str]] = None
    body: Optional[str] = None
    project: str = "default"


@app.post("/api/fuzzer/semantic")
async def semantic_fuzzer_endpoint(req: SemanticFuzzRequest):
    """Executes intelligent semantic fuzzing with dynamic noise stripping and timing oracle."""
    from backend.semantic_fuzzer import fuzz_endpoint_semantic
    return await fuzz_endpoint_semantic(
        url=req.url,
        method=req.method,
        params=req.params,
        headers=req.headers,
        body=req.body,
        project=req.project
    )


class CliTelemetryEvent(BaseModel):
    command: str
    project: str = "default"
    tool: str = "cli"
    event_type: str = "OUTPUT"
    output_chunk: Optional[str] = None
    exit_code: Optional[int] = None
    timestamp: Optional[str] = None


@app.post("/api/telemetry/cli-event")
async def cli_telemetry_endpoint(req: CliTelemetryEvent, db: Session = Depends(get_db)):
    """Receives real-time execution logs from proxsynth-exec wrappers and streams to WebSockets."""
    payload = {
        "type": "CLI_TELEMETRY",
        "command": req.command,
        "project": req.project,
        "tool": req.tool,
        "event_type": req.event_type,
        "output_chunk": req.output_chunk,
        "exit_code": req.exit_code,
        "timestamp": req.timestamp or datetime.now().isoformat()
    }
    await ws_manager.broadcast(payload)
    return {"status": "success", "event_type": req.event_type}


class SendWsRequest(BaseModel):
    url: str
    message: str
    headers: Optional[Dict[str, str]] = None
    timeout: float = 5.0
    project: str = "default"


@app.post("/api/ws-send")
async def send_ws_message_endpoint(req: SendWsRequest):
    """Sends a WebSocket message frame to a target socket endpoint."""
    from backend.ws_manager import send_ws_message
    return await send_ws_message(
        url=req.url,
        message=req.message,
        headers=req.headers,
        timeout=req.timeout,
        project=req.project
    )


@app.get("/api/oast/protocols/status")
def get_oast_protocols_status_endpoint():
    """Returns operational status of all OAST protocol listeners (HTTP, DNS, LDAP)."""
    from backend.dns_server import get_dns_server_status
    from backend.ldap_server import get_ldap_server_status
    from backend.oast_engine import get_base_callback_url
    return {
        "http_callback_url": get_base_callback_url(),
        "dns": get_dns_server_status(),
        "ldap": get_ldap_server_status()
    }


# ==============================================================================
# Advanced Manual-Grade Offensive Testing API Endpoints
# ==============================================================================

class WorkflowRunRequest(BaseModel):
    sequence: List[Dict[str, Any]]
    initial_context: Optional[Dict[str, Any]] = None
    test_step_skipping: bool = False
    project: str = "default"
    agent_id: str = "primary_agent"


@app.post("/api/workflow/run")
async def run_workflow_endpoint(req: WorkflowRunRequest, db: Session = Depends(get_db)):
    """Executes stateful multi-step workflow sequence with dynamic token chaining."""
    from backend.workflow_engine import execute_workflow
    proj = req.project.strip().lower()
    proj_obj = db.query(Project).filter(Project.name == proj).first()
    upstream_proxy = proj_obj.upstream_proxy if proj_obj else None
    return await execute_workflow(
        sequence=req.sequence,
        initial_context=req.initial_context or {},
        project=proj,
        agent_id=req.agent_id,
        test_step_skipping=req.test_step_skipping,
        upstream_proxy=upstream_proxy
    )


class RaceRunRequest(BaseModel):
    url: str
    method: str = "POST"
    headers: Optional[Dict[str, str]] = None
    body: Optional[str] = ""
    concurrency: int = 20
    project: str = "default"


@app.post("/api/race/run")
async def run_race_endpoint(req: RaceRunRequest, db: Session = Depends(get_db)):
    """Executes microsecond-synchronized concurrent burst testing."""
    from backend.race_engine import run_race_attack
    proj = req.project.strip().lower()
    is_allowed, block_reason = await async_check_scope(proj, req.url, db)
    if not is_allowed:
        raise HTTPException(status_code=403, detail=f"Target URL is outside authorized scope: {block_reason}")
    proj_obj = db.query(Project).filter(Project.name == proj).first()
    upstream_proxy = proj_obj.upstream_proxy if proj_obj else None
    return await run_race_attack(
        url=req.url,
        method=req.method,
        headers=req.headers,
        body=req.body,
        concurrency=req.concurrency,
        upstream_proxy=upstream_proxy,
        project=proj
    )


class JsMinerRequest(BaseModel):
    content_or_url: str
    base_url: Optional[str] = None
    auto_register: bool = True
    project: str = "default"


@app.post("/api/js-miner/mine")
async def mine_js_endpoint(req: JsMinerRequest, db: Session = Depends(get_db)):
    """Extracts endpoints, parameters, source maps, and credentials from JavaScript."""
    from backend.js_miner import mine_javascript
    proj = req.project.strip().lower()
    proj_obj = db.query(Project).filter(Project.name == proj).first()
    upstream_proxy = proj_obj.upstream_proxy if proj_obj else None
    return await mine_javascript(
        content_or_url=req.content_or_url,
        base_url=req.base_url,
        auto_register=req.auto_register,
        project=proj,
        upstream_proxy=upstream_proxy
    )


class DiffCompareRequest(BaseModel):
    response_a: Any
    response_b: Any
    max_diff_lines: int = 50


@app.post("/api/diff/compare")
def compare_diff_endpoint(req: DiffCompareRequest, db: Session = Depends(get_db)):
    """Computes semantic structural diff with dynamic token stripping and soft-403/404 heuristics."""
    from backend.diff_engine import compute_semantic_diff

    def _resolve(resp_input: Any) -> Dict[str, Any]:
        if isinstance(resp_input, (int, str)) and str(resp_input).isdigit():
            log_id = int(resp_input)
            log_entry = db.query(HttpLog).filter(HttpLog.id == log_id).first()
            if log_entry:
                hdrs = {}
                try:
                    hdrs = json.loads(log_entry.response_headers) if log_entry.response_headers else {}
                except Exception:
                    pass
                return {
                    "status_code": log_entry.status_code or 0,
                    "body": log_entry.response_body or "",
                    "headers": hdrs
                }
            return {"status_code": 0, "body": f"[Log #{log_id} not found]", "headers": {}}
        elif isinstance(resp_input, dict):
            return resp_input
        return {"status_code": 200, "body": str(resp_input), "headers": {}}

    res_a = _resolve(req.response_a)
    res_b = _resolve(req.response_b)
    return compute_semantic_diff(res_a, res_b, max_diff_lines=req.max_diff_lines)


class JwtAuditRequest(BaseModel):
    token: str
    test_url: Optional[str] = None
    method: str = "GET"
    headers: Optional[Dict[str, str]] = None
    claims_override: Optional[Dict[str, Any]] = None
    project: str = "default"


@app.post("/api/jwt/audit")
async def audit_jwt_endpoint(req: JwtAuditRequest, db: Session = Depends(get_db)):
    """Audits JWT for alg: none, weak secret cracking, claim tampering, and live replay bypasses."""
    from backend.jwt_tester import audit_jwt_security as run_jwt_audit
    proj = req.project.strip().lower()
    if req.test_url:
        is_allowed, block_reason = await async_check_scope(proj, req.test_url, db)
        if not is_allowed:
            raise HTTPException(status_code=403, detail=f"Target URL is outside authorized scope: {block_reason}")
    proj_obj = db.query(Project).filter(Project.name == proj).first()
    upstream_proxy = proj_obj.upstream_proxy if proj_obj else None
    return await run_jwt_audit(
        token=req.token,
        test_url=req.test_url,
        method=req.method,
        headers=req.headers,
        claims_override=req.claims_override,
        upstream_proxy=upstream_proxy,
        project=proj
    )


# ==============================================================================
# P1-P4: Advanced AI Agent Capabilities (Distiller, OAST Sprayer, Hypotheses, DOM Oracle)
# ==============================================================================

class DistillBodyRequest(BaseModel):
    body: str
    content_type: Optional[str] = "text/html"
    max_length: Optional[int] = 4000
    reflected_query: Optional[str] = None


@app.post("/api/distiller/distill")
def distill_body_endpoint(req: DistillBodyRequest):
    """P1: Distills large HTML/JSON into concise security summary saving LLM tokens."""
    from backend.body_distiller import distill_response_body
    return distill_response_body(
        body=req.body,
        content_type=req.content_type or "text/html",
        max_length=req.max_length or 4000,
        reflected_query=req.reflected_query
    )


class OastSprayRequest(BaseModel):
    target_url: str
    method: Optional[str] = "GET"
    headers: Optional[Dict[str, str]] = None
    body: Optional[str] = ""
    target_params: Optional[List[str]] = None
    vuln_types: Optional[List[str]] = None
    project: Optional[str] = "default"
    agent_id: Optional[str] = "primary_agent"


@app.post("/api/oast/spray")
async def oast_spray_endpoint(req: OastSprayRequest, db: Session = Depends(get_db)):
    """P2: Sprays multi-protocol OAST canaries across target parameters."""
    from backend.oast_sprayer import spray_oast_canaries
    proj = (req.project or "default").strip().lower()
    is_allowed, block_reason = await async_check_scope(proj, req.target_url, db)
    if not is_allowed:
        raise HTTPException(status_code=403, detail=f"Target URL is outside authorized scope: {block_reason}")
    proj_obj = db.query(Project).filter(Project.name == proj).first()
    upstream_proxy = proj_obj.upstream_proxy if proj_obj else None
    return await spray_oast_canaries(
        target_url=req.target_url,
        method=req.method or "GET",
        headers=req.headers,
        body=req.body or "",
        target_params=req.target_params,
        vuln_types=req.vuln_types,
        project=proj,
        agent_id=req.agent_id or "primary_agent",
        upstream_proxy=upstream_proxy
    )


class CreateHypothesisRequest(BaseModel):
    project: Optional[str] = "default"
    target: str
    vuln_type: Optional[str] = "GENERAL"
    hypothesis: str
    status: Optional[str] = "PLANNED"
    evidence_notes: Optional[str] = ""
    agent_id: Optional[str] = "primary_agent"
    linked_log_id: Optional[int] = None


class UpdateHypothesisRequest(BaseModel):
    status: Optional[str] = None
    evidence_notes: Optional[str] = None


@app.get("/api/hypotheses")
def list_hypotheses_endpoint(project: str = "default", status: Optional[str] = None, target: Optional[str] = None):
    """P3: Lists registered attack hypotheses."""
    from backend.hypothesis_manager import list_hypotheses
    return {"hypotheses": list_hypotheses(project=project, status=status, target=target)}


@app.get("/api/hypotheses/agenda")
def get_hypothesis_agenda_endpoint(project: str = "default"):
    """P3: Returns active testing agenda of unverified hypotheses."""
    from backend.hypothesis_manager import get_testing_agenda
    return get_testing_agenda(project=project)


@app.post("/api/hypotheses")
async def create_hypothesis_endpoint(req: CreateHypothesisRequest):
    """P3: Records an attack hypothesis into agent working memory."""
    from backend.hypothesis_manager import create_hypothesis
    res = create_hypothesis(
        project=req.project or "default",
        target=req.target,
        vuln_type=req.vuln_type or "GENERAL",
        hypothesis=req.hypothesis,
        status=req.status or "PLANNED",
        evidence_notes=req.evidence_notes or "",
        agent_id=req.agent_id or "primary_agent",
        linked_log_id=req.linked_log_id
    )
    await ws_manager.broadcast({
        "type": "HYPOTHESIS_CREATED",
        "hypothesis": res,
        "project": req.project or "default"
    })
    return res


@app.patch("/api/hypotheses/{hypothesis_id}")
async def update_hypothesis_endpoint(hypothesis_id: int, req: UpdateHypothesisRequest, project: Optional[str] = None):
    """P3: Updates status or notes on a hypothesis."""
    from backend.hypothesis_manager import update_hypothesis
    res = update_hypothesis(hypothesis_id, status=req.status, evidence_notes=req.evidence_notes, project=project)
    if not res:
        raise HTTPException(status_code=404, detail="Hypothesis not found")
    await ws_manager.broadcast({
        "type": "HYPOTHESIS_UPDATED",
        "hypothesis": res,
        "project": res.get("project") or project or "default"
    })
    return res


@app.delete("/api/hypotheses/{hypothesis_id}")
async def delete_hypothesis_endpoint(hypothesis_id: int, project: Optional[str] = None):
    """P3: Deletes a hypothesis."""
    from backend.hypothesis_manager import delete_hypothesis
    ok = delete_hypothesis(hypothesis_id, project=project)
    if not ok:
        raise HTTPException(status_code=404, detail="Hypothesis not found")
    await ws_manager.broadcast({
        "type": "HYPOTHESIS_DELETED",
        "id": hypothesis_id,
        "project": project or "default"
    })
    return {"status": "deleted", "id": hypothesis_id}


@app.post("/api/hypotheses/broadcast-event")
async def broadcast_hypothesis_event(data: Dict[str, Any]):
    """Relays hypothesis lifecycle events from FastMCP subprocess to connected dashboard WebSockets."""
    await ws_manager.broadcast(data)
    return {"status": "broadcasted"}


class VerifyDomRequest(BaseModel):
    url: str
    payload: Optional[str] = None
    param_name: Optional[str] = None
    trigger_event: Optional[str] = "load"
    wait_timeout_ms: Optional[int] = 4000
    project: Optional[str] = "default"


@app.post("/api/oracle/verify-dom")
async def verify_dom_endpoint(req: VerifyDomRequest, db: Session = Depends(get_db)):
    """P4: Validates DOM execution in a sandboxed Chromium instance."""
    from backend.browser_oracle import verify_dom_execution
    proj = (req.project or "default").strip().lower()
    is_allowed, block_reason = await async_check_scope(proj, req.url, db)
    if not is_allowed:
        raise HTTPException(status_code=403, detail=f"Target URL is outside authorized scope: {block_reason}")
    return await verify_dom_execution(
        url=req.url,
        payload=req.payload,
        param_name=req.param_name,
        trigger_event=req.trigger_event or "load",
        wait_timeout_ms=req.wait_timeout_ms or 4000
    )


# ==============================================================================
# Static Dashboard Hosting
# ==============================================================================

# ==============================================================================
# Proxsynth System Version & Auto-Update Endpoints
# ==============================================================================

@app.get("/api/system/version")
def get_system_version_endpoint():
    """Returns detailed Proxsynth system version, active commit, and platform metadata."""
    from backend.update_manager import get_system_version
    return get_system_version()


@app.get("/api/system/update-check")
async def check_system_update_endpoint(force: bool = False):
    """Checks remote repository for Proxsynth & MCP Server updates."""
    from backend.update_manager import async_check_for_updates
    return await async_check_for_updates(force=force)


@app.post("/api/system/update")
async def perform_system_update_endpoint():
    """Executes automated one-click system & MCP server update with live WebSocket telemetry."""
    from backend.update_manager import async_perform_system_update
    return await async_perform_system_update(ws_manager=ws_manager)


@app.post("/api/system/webhook-update")
async def github_webhook_update_endpoint(request: Request):
    """
    Automated webhook receiver for GitHub push events.
    Enables instant auto-update whenever a commit is pushed to the repository.
    Optionally verifies GITHUB_WEBHOOK_SECRET via HMAC-SHA256 signature.
    """
    import hmac
    import hashlib
    from backend.update_manager import async_perform_system_update

    secret = os.getenv("GITHUB_WEBHOOK_SECRET", "").strip()
    body_bytes = await request.body()

    if secret:
        signature = request.headers.get("X-Hub-Signature-256", "")
        if not signature or not signature.startswith("sha256="):
            raise HTTPException(status_code=401, detail="Missing or malformed X-Hub-Signature-256 header")
        expected_sig = "sha256=" + hmac.new(secret.encode(), body_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected_sig):
            raise HTTPException(status_code=403, detail="Invalid webhook signature")

    event = request.headers.get("X-GitHub-Event", "push")
    if event in ("ping",):
        return {"status": "ok", "message": "Proxsynth GitHub Webhook Pong"}

    return await async_perform_system_update(ws_manager=ws_manager)


# ==============================================================================
# Public Ingress Tunnel Endpoints
# ==============================================================================

class TunnelStartRequest(BaseModel):
    provider: str = "auto"
    local_port: int = 8000
    project: str = "default"
    custom_domain: Optional[str] = None


@app.post("/api/tunnel/start")
async def start_tunnel_endpoint(req: TunnelStartRequest):
    """Starts a public Cloudflare or ngrok tunnel and binds to OAST listener."""
    from backend.tunnel_manager import start_public_tunnel
    return await start_public_tunnel(
        provider=req.provider,
        local_port=req.local_port,
        project=req.project,
        custom_domain=req.custom_domain
    )


@app.get("/api/tunnel/status")
def get_tunnel_status_endpoint():
    """Returns current active status of public ingress tunnels."""
    from backend.tunnel_manager import get_tunnel_status
    return get_tunnel_status()


@app.post("/api/tunnel/stop")
async def stop_tunnel_endpoint():
    """Gracefully terminates active public tunnel."""
    from backend.tunnel_manager import stop_public_tunnel
    return await stop_public_tunnel()


# ==============================================================================
# Autonomous Interception & Match/Replace Rules Endpoints
# ==============================================================================

class InterceptionRuleCreateRequest(BaseModel):
    name: str
    rule_type: str = "REQUEST"
    match_url: str = "*"
    match_method: str = "*"
    match_header: str = ""
    match_body: str = ""
    action_type: str = "REPLACE_HEADER"
    action_target: str = ""
    action_value: str = ""
    action_extra: Optional[Dict[str, Any]] = None
    project: str = "default"
    priority: int = 10
    enabled: bool = True


@app.get("/api/rules")
def list_rules_endpoint(project: Optional[str] = None):
    """Lists configured interception and match/replace rules."""
    from backend.interception_engine import list_interception_rules
    return list_interception_rules(project=project)


@app.post("/api/rules")
def add_rule_endpoint(req: InterceptionRuleCreateRequest):
    """Creates a new headless match/replace or response mocking rule."""
    from backend.interception_engine import add_interception_rule
    return add_interception_rule(
        name=req.name,
        rule_type=req.rule_type,
        match_url=req.match_url,
        match_method=req.match_method,
        match_header=req.match_header,
        match_body=req.match_body,
        action_type=req.action_type,
        action_target=req.action_target,
        action_value=req.action_value,
        action_extra=req.action_extra,
        project=req.project,
        priority=req.priority,
        enabled=req.enabled
    )


@app.delete("/api/rules/{rule_id}")
def delete_rule_endpoint(rule_id: int):
    """Deletes an interception rule."""
    from backend.interception_engine import delete_interception_rule
    ok = delete_interception_rule(rule_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"status": "success", "deleted_rule_id": rule_id}


@app.post("/api/rules/{rule_id}/toggle")
def toggle_rule_endpoint(rule_id: int):
    """Toggles enabled state of an interception rule."""
    from backend.interception_engine import toggle_interception_rule
    res = toggle_interception_rule(rule_id)
    if not res:
        raise HTTPException(status_code=404, detail="Rule not found")
    return res


# ==============================================================================
# Dynamic Session & Anti-CSRF Token Endpoints
# ==============================================================================

class ManualCsrfTokenRequest(BaseModel):
    domain: str
    token_name: str = "csrf_token"
    token_value: str
    project: str = "default"


@app.get("/api/session/csrf-tokens")
def get_csrf_tokens_endpoint(domain: Optional[str] = None, project: Optional[str] = None):
    """Retrieves all tracked anti-CSRF tokens extracted from responses."""
    from backend.session_tracker import get_tracked_csrf_tokens
    return get_tracked_csrf_tokens(domain=domain, project=project)


@app.post("/api/session/csrf-token")
def set_csrf_token_endpoint(req: ManualCsrfTokenRequest):
    """Manually registers an anti-CSRF token for target domain."""
    from backend.session_tracker import set_manual_csrf_token
    return set_manual_csrf_token(
        domain=req.domain,
        token_name=req.token_name,
        token_value=req.token_value,
        project=req.project
    )


@app.delete("/api/session/csrf-tokens")
def clear_csrf_tokens_endpoint(domain: Optional[str] = None, project: Optional[str] = None):
    """Clears cached anti-CSRF tokens."""
    from backend.session_tracker import clear_tracked_csrf_tokens
    cleared = clear_tracked_csrf_tokens(domain=domain, project=project)
    return {"status": "success", "cleared_count": cleared}


# ==============================================================================
# Advanced Traffic Search & Pattern Analysis Endpoints
# ==============================================================================

@app.get("/api/traffic/advanced-search")
def search_traffic_endpoint(
    query: str = "",
    domain: Optional[str] = None,
    method: Optional[str] = None,
    status_min: Optional[int] = None,
    status_max: Optional[int] = None,
    path_pattern: Optional[str] = None,
    has_findings: bool = False,
    min_duration_ms: Optional[int] = None,
    project: Optional[str] = None,
    limit: int = 50,
    offset: int = 0
):
    """Performs multi-dimensional search over stored HTTP proxy traffic."""
    from backend.traffic_search import search_traffic_advanced
    return search_traffic_advanced(
        query=query,
        domain=domain,
        method=method,
        status_min=status_min,
        status_max=status_max,
        path_pattern=path_pattern,
        has_findings=has_findings,
        min_duration_ms=min_duration_ms,
        project=project,
        limit=limit,
        offset=offset
    )


@app.get("/api/traffic/patterns")
def traffic_patterns_endpoint(project: Optional[str] = None):
    """Analyzes traffic patterns and returns aggregated endpoint & parameter inventories."""
    from backend.traffic_search import analyze_traffic_patterns
    return analyze_traffic_patterns(project=project)


# ==============================================================================
# Modern Protocol Security Inspectors (GraphQL & WebSocket)
# ==============================================================================

class GraphqlInspectRequest(BaseModel):
    url: str
    headers: Optional[Dict[str, str]] = None
    project: str = "default"


class WebSocketAuditRequest(BaseModel):
    url: str
    headers: Optional[Dict[str, str]] = None
    project: str = "default"


@app.post("/api/protocol/graphql-inspect")
async def inspect_graphql_endpoint_api(req: GraphqlInspectRequest):
    """Audits GraphQL endpoint for introspection, field suggestion leaks, and query batching."""
    from backend.protocol_inspector import inspect_graphql_endpoint
    return await inspect_graphql_endpoint(url=req.url, headers=req.headers, project=req.project)


@app.post("/api/protocol/websocket-audit")
async def audit_websocket_endpoint_api(req: WebSocketAuditRequest):
    """Audits WebSocket upgrade handshake for CSWSH, plaintext transport, and query token leaks."""
    from backend.protocol_inspector import audit_websocket_security
    return await audit_websocket_security(url=req.url, headers=req.headers, project=req.project)


# ==============================================================================
# Automated CI/CD & API Security Audit Suite
# ==============================================================================

@app.get("/api/audit/ci-suite")
def run_ci_audit_endpoint(project: Optional[str] = None, min_severity: str = "LOW"):
    """Runs automated OWASP API security audit across proxy traffic and computes score."""
    from backend.ci_auditor import run_security_audit_suite
    return run_security_audit_suite(project=project, min_severity=min_severity)


@app.get("/api/audit/report")
def get_ci_audit_report_endpoint(project: Optional[str] = None, format: str = "markdown"):
    """Generates a publication-grade Markdown, JSON, or SARIF v2.1.0 security audit report for CI/CD."""
    from backend.ci_auditor import generate_audit_ci_report
    fmt = (format or "markdown").lower().strip()
    rep = generate_audit_ci_report(project=project, output_format=fmt)
    if fmt == "markdown":
        return Response(content=rep, media_type="text/markdown")
    elif fmt == "sarif":
        safe_proj = (project or "all").replace("/", "_").replace("\\", "_")
        return JSONResponse(
            content=json.loads(rep),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="proxsynth_audit_{safe_proj}.sarif"'}
        )
    return JSONResponse(content=json.loads(rep))


# ==============================================================================
# Nuclei v3 Exploit Template Generator Endpoints
# ==============================================================================

@app.get("/api/findings/{id}/nuclei")
def get_finding_nuclei_template(id: int, db: Session = Depends(get_db)):
    """Generates standardized Nuclei v3 YAML exploit/regression template from a finding."""
    from backend.nuclei_generator import generate_nuclei_yaml_from_finding
    finding = db.query(Finding).filter(Finding.id == id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    log = db.query(HttpLog).filter(HttpLog.id == finding.log_id).first() if finding.log_id else None
    if log is None:
        raise HTTPException(
            status_code=400,
            detail="Nuclei HTTP template generation requires an HTTP finding with a valid log_id; "
                   "domain findings are exported via /api/domains/sarif and domain evidence reports.",
        )
    return generate_nuclei_yaml_from_finding(finding, log)


class NucleiCustomRequest(BaseModel):
    log_id: int
    title: Optional[str] = None
    severity: Optional[str] = "medium"
    match_words: Optional[List[str]] = None


@app.post("/api/nuclei/generate")
def generate_custom_nuclei_template_api(req: NucleiCustomRequest, db: Session = Depends(get_db)):
    """Generates custom Nuclei v3 template from an observed HTTP log."""
    from backend.nuclei_generator import generate_nuclei_yaml_from_log
    log = db.query(HttpLog).filter(HttpLog.id == req.log_id).first()
    if not log:
        raise HTTPException(status_code=404, detail="Log not found")
    return generate_nuclei_yaml_from_log(log, title=req.title, severity=req.severity or "medium", match_words=req.match_words)


# ==============================================================================
# BOLA / IDOR Interactive Access Matrix Endpoints
# ==============================================================================

@app.get("/api/bola/matrix")
def get_bola_matrix_endpoint(project: str = "default"):
    """Returns candidate object-level endpoints cross-tabulated against all active identity roles."""
    from backend.bola_matrix import get_bola_matrix_data
    return get_bola_matrix_data(project=project)


class BolaScanRequest(BaseModel):
    project: Optional[str] = "default"


@app.post("/api/bola/scan-matrix")
async def run_bola_matrix_scan_endpoint(req: BolaScanRequest):
    """Executes autonomous multi-identity shadow replay scan across candidate endpoints."""
    from backend.bola_matrix import run_full_bola_matrix_scan
    return await run_full_bola_matrix_scan(project=req.project or "default", ws_broadcast_callback=ws_manager.broadcast)


# ==============================================================================
# CA Certificate & OS Trust Store Endpoints
# ==============================================================================

@app.get("/api/ca/download")
def download_ca_certificate():
    """Downloads the generated Root CA certificate for local OS / device installation."""
    from backend.ca_manager import get_ca_pem_bytes
    pem_data = get_ca_pem_bytes()
    if not pem_data:
        raise HTTPException(status_code=404, detail="CA certificate not generated yet")
    return Response(
        content=pem_data,
        media_type="application/x-x509-ca-cert",
        headers={"Content-Disposition": 'attachment; filename="proxsynth-ca.crt"'}
    )


@app.get("/api/ca/info")
def get_ca_certificate_info():
    """Returns CA metadata, fingerprints, and OS-specific trust store installation commands."""
    from backend.ca_manager import get_ca_metadata, get_os_trust_scripts
    return {
        "metadata": get_ca_metadata(),
        "scripts": get_os_trust_scripts("proxsynth-ca.crt")
    }


# ==============================================================================
# OpenAPI Interactive Sandbox Explorer Endpoints
# ==============================================================================

@app.get("/api/projects/{name}/openapi")
def get_project_openapi_spec(name: str, db: Session = Depends(get_db)):
    """Returns reverse-engineered OpenAPI 3.0.3 specification for interactive UI exploration."""
    spec = generate_openapi_spec(name, db)
    return {"spec": spec, "endpoints_count": len(spec.get("paths", {}))}


class OpenApiSandboxRequest(BaseModel):
    method: str = "GET"
    url: str
    headers: Optional[Dict[str, str]] = None
    body: Optional[str] = None
    project: Optional[str] = "default"


@app.post("/api/openapi/sandbox-execute")
async def execute_openapi_sandbox_request(req: OpenApiSandboxRequest):
    """Executes live API request in sandbox explorer with timing and headers."""
    import httpx
    from backend.forward_proxy import _get_upstream_proxy
    from backend.custom_headers import request_with_safe_redirects, ScopeBlockedRedirectError
    start_time = time.time()
    project = (req.project or "default").strip().lower() or "default"

    # Fail-closed unified scope gate BEFORE custom-header injection / any outbound request.
    try:
        from backend.scope_policy import check_outbound_scope
        is_allowed, block_reason = await check_outbound_scope(project, req.url)
    except Exception as _scope_ex:
        is_allowed, block_reason = False, f"OUT_OF_SCOPE: scope evaluation error: {_scope_ex}"
    if not is_allowed:
        norm_reason = str(block_reason or "OUT_OF_SCOPE").strip()
        if not norm_reason.upper().startswith("OUT_OF_SCOPE"):
            norm_reason = f"OUT_OF_SCOPE: {norm_reason}"
        raise HTTPException(status_code=403, detail=norm_reason)

    upstream_p = _get_upstream_proxy(project)
    proxy_kwargs = {"proxy": upstream_p} if upstream_p else {"proxy": None, "trust_env": False}
    try:
        async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=15.0, **proxy_kwargs) as client:
            res = await request_with_safe_redirects(
                client,
                req.method.upper(),
                req.url,
                headers=dict(req.headers or {}),
                content=req.body.encode("utf-8") if req.body else None,
                project=project,
                follow_redirects=True,
                scope_checker=async_check_scope,
            )
            duration_ms = int((time.time() - start_time) * 1000)
            return {
                "status_code": res.status_code,
                "duration_ms": duration_ms,
                "headers": dict(res.headers),
                "body": res.text,
                "url": req.url,
                "method": req.method.upper()
            }
    except ScopeBlockedRedirectError as ex:
        raise HTTPException(status_code=403, detail=str(ex))
    except HTTPException:
        raise
    except Exception as ex:
        duration_ms = int((time.time() - start_time) * 1000)
        return {
            "status_code": 502,
            "duration_ms": duration_ms,
            "headers": {},
            "body": f"Sandbox Request Execution Failed: {str(ex)}",
            "url": req.url,
            "method": req.method.upper()
        }


# ==============================================================================
# Advanced Security Audit Engines (BFLA, Mass Assignment, Logic Fuzzer, Differential Oracle)
# ==============================================================================

class BflaAuditRequest(BaseModel):
    url: str
    method: Optional[str] = "GET"
    headers: Optional[Dict[str, Any]] = None
    body: Optional[str] = None
    project: Optional[str] = "default"
    log_id: Optional[int] = None


@app.post("/api/audit/bfla")
async def run_bfla_audit_api(req: BflaAuditRequest):
    """Audits endpoint for Broken Function Level Authorization and Method Tampering."""
    from backend.bfla_engine import audit_bfla_endpoint
    return await audit_bfla_endpoint(
        url=req.url, method=req.method or "GET", req_headers=req.headers,
        req_body=req.body, project=req.project or "default",
        log_id=req.log_id, ws_broadcast_callback=ws_manager.broadcast
    )


class MassAssignmentRequest(BaseModel):
    log_id: int
    custom_attributes: Optional[Dict[str, Any]] = None
    project: Optional[str] = "default"


@app.post("/api/audit/mass-assignment")
async def run_mass_assignment_audit_api(req: MassAssignmentRequest):
    """Scans mutation request for Mass Assignment / Over-Posting vulnerabilities."""
    from backend.mass_assignment_engine import audit_mass_assignment
    return await audit_mass_assignment(
        log_id=req.log_id, custom_attributes=req.custom_attributes,
        project=req.project or "default", ws_broadcast_callback=ws_manager.broadcast
    )


class LogicFuzzRequest(BaseModel):
    log_id: int
    target_param: Optional[str] = None
    project: Optional[str] = "default"


@app.post("/api/audit/business-logic")
async def run_business_logic_audit_api(req: LogicFuzzRequest):
    """Audits numeric, currency, quantity parameters for Business Logic & Boundary Flaws."""
    from backend.logic_fuzzer import audit_numeric_business_logic
    return await audit_numeric_business_logic(
        log_id=req.log_id, target_param=req.target_param,
        project=req.project or "default", ws_broadcast_callback=ws_manager.broadcast
    )


class DiffInjectionRequest(BaseModel):
    url: str
    param_name: str
    method: Optional[str] = "GET"
    param_type: Optional[str] = "query"
    headers: Optional[Dict[str, str]] = None
    body: Optional[str] = None
    project: Optional[str] = "default"
    log_id: Optional[int] = None


@app.post("/api/audit/differential-injection")
async def run_diff_injection_audit_api(req: DiffInjectionRequest):
    """Executes 3-point boolean differential comparison and statistical Z-score timing verification."""
    from backend.differential_oracle import audit_differential_injection
    return await audit_differential_injection(
        url=req.url, param_name=req.param_name, method=req.method or "GET",
        param_type=req.param_type or "query", base_headers=req.headers,
        base_body=req.body, project=req.project or "default",
        log_id=req.log_id, ws_broadcast_callback=ws_manager.broadcast
    )


class SemanticDiffRequest(BaseModel):
    log_id_a: int
    log_id_b: int


@app.post("/api/audit/semantic-diff")
def run_semantic_diff_api(req: SemanticDiffRequest, db: Session = Depends(get_db)):
    """Computes noise-filtered structural semantic diff between two logged HTTP responses."""
    from backend.diff_engine import compute_semantic_diff
    l_a = db.query(HttpLog).filter(HttpLog.id == req.log_id_a).first()
    l_b = db.query(HttpLog).filter(HttpLog.id == req.log_id_b).first()
    if not l_a or not l_b:
        raise HTTPException(status_code=404, detail="One or both logs not found")
    headers_a = {}
    headers_b = {}
    if l_a.response_headers:
        try:
            headers_a = json.loads(l_a.response_headers)
        except Exception:
            pass
    if l_b.response_headers:
        try:
            headers_b = json.loads(l_b.response_headers)
        except Exception:
            pass
    resp_a = {"status_code": l_a.status_code, "body": l_a.response_body or "", "headers": headers_a}
    resp_b = {"status_code": l_b.status_code, "body": l_b.response_body or "", "headers": headers_b}
    return compute_semantic_diff(resp_a, resp_b)


class SpiderCrawlRequest(BaseModel):
    root_url: str
    max_depth: int = 2
    max_pages: int = 25
    project: str = "default"
    headers: Optional[Dict[str, str]] = None


@app.post("/api/spider/crawl")
async def spider_crawl_endpoint(req: SpiderCrawlRequest, db: Session = Depends(get_db)):
    """Autonomously crawls a web target, extracts forms and endpoints, and populates Target Graph."""
    from backend.spider_engine import crawl_and_map_target
    proj = req.project.strip().lower()
    return await crawl_and_map_target(
        root_url=req.root_url,
        max_depth=req.max_depth,
        max_pages=req.max_pages,
        project=proj,
        headers=req.headers
    )


class AuthRecipeRequest(BaseModel):
    project: str = "default"
    login_url: str
    method: str = "POST"
    payload: Optional[Dict[str, Any]] = None
    headers: Optional[Dict[str, str]] = None
    token_json_path: str = "token"
    auth_header_format: str = "Bearer {token}"
    cookie_names: Optional[List[str]] = None


@app.post("/api/auth/recipe")
def save_auth_recipe_endpoint(req: AuthRecipeRequest):
    """Registers automated login macro recipe for zero-human session maintenance."""
    from backend.auth_macro import register_auth_recipe
    return register_auth_recipe(
        project=req.project.strip().lower(),
        login_url=req.login_url,
        method=req.method,
        payload=req.payload,
        headers=req.headers,
        token_json_path=req.token_json_path,
        auth_header_format=req.auth_header_format,
        cookie_names=req.cookie_names
    )


@app.get("/api/auth/recipe")
def get_auth_recipe_endpoint(project: str = "default"):
    """Retrieves current auth recipe and active credentials status."""
    from backend.auth_macro import get_auth_recipe, get_active_credentials
    proj = project.strip().lower()
    return {
        "recipe": get_auth_recipe(proj),
        "active_credentials": get_active_credentials(proj)
    }


@app.post("/api/auth/execute")
async def execute_auth_endpoint(project: str = "default"):
    """Manually or autonomously executes re-authentication macro for project."""
    from backend.auth_macro import execute_reauth
    return await execute_reauth(project.strip().lower())


class VerifyCandidateRequest(BaseModel):
    finding_id: Optional[int] = None
    log_id: Optional[int] = None
    vuln_type: Optional[str] = None
    project: str = "default"


@app.post("/api/verification/verify")
async def verify_candidate_endpoint(req: VerifyCandidateRequest):
    """Deterministically verifies suspected vulnerability via specialized oracles."""
    from backend.verification_gate import verify_vulnerability_candidate
    return await verify_vulnerability_candidate(
        finding_id=req.finding_id,
        log_id=req.log_id,
        vuln_type=req.vuln_type,
        project=req.project.strip().lower()
    )


class CampaignRunRequest(BaseModel):
    target_url: str
    modes: Optional[List[str]] = None
    project: str = "default"
    max_pages: int = 15
    deep_verify: bool = True
    ports_profile: str = "top_100"
    enable_spa: bool = True
    engine: Optional[str] = "classic"  # "classic" or "hexagon"
    max_steps: Optional[int] = 5


@app.post("/api/campaign/run")
async def run_campaign_endpoint(req: CampaignRunRequest, request: Request, db: Session = Depends(get_db)):
    """Executes full autonomous unified security campaign pipeline (Classic Pipeline or Cognitive Hexagon)."""
    idempotency_key = request.headers.get("idempotency-key")
    if idempotency_key:
        payload_hash = get_payload_hash(req)
        is_dup, prev_result = check_idempotency_key(idempotency_key, payload_hash)
        if is_dup:
            if prev_result == "IN_PROGRESS":
                raise HTTPException(status_code=409, detail="A request with this Idempotency-Key is currently in progress")
            elif prev_result == "PAYLOAD_MISMATCH":
                raise HTTPException(status_code=422, detail="Idempotency-Key reuse with conflicting request payload")
            else:
                return prev_result

    proj = req.project.strip().lower()

    if req.engine == "hexagon":
        from backend.cognitive_hexagon import run_cognitive_hexagon_campaign
        res = await run_cognitive_hexagon_campaign(
            target_url=req.target_url,
            project=proj,
            max_steps=req.max_steps or 5
        )
    else:
        from backend.campaign_orchestrator import run_autonomous_security_campaign
        res = await run_autonomous_security_campaign(
            target_url=req.target_url,
            modes=req.modes,
            project=proj,
            max_pages=req.max_pages,
            deep_verify=req.deep_verify,
            ports_profile=req.ports_profile,
            enable_spa=req.enable_spa
        )

    if idempotency_key:
        record_idempotency_result(idempotency_key, res)
    return res


class NetworkScanRequest(BaseModel):
    target: str
    ports_profile: str = "top_100"
    ports_custom: Optional[str] = None
    concurrency: int = 80
    project: str = "default"
    audit_misconfigs: bool = True


@app.post("/api/network/scan")
async def network_scan_endpoint(req: NetworkScanRequest):
    """Autonomously scans target for open ports, grabs banners, and audits exposed services."""
    from backend.network_scanner import scan_target_ports
    return await scan_target_ports(
        target=req.target,
        ports_profile=req.ports_profile,
        ports_custom=req.ports_custom,
        concurrency=req.concurrency,
        project=req.project.strip().lower(),
        audit_misconfigs=req.audit_misconfigs
    )


class ApiSpecImportRequest(BaseModel):
    spec_source: str
    target_base_url: Optional[str] = None
    project: str = "default"


@app.post("/api/api-spec/import")
@app.post("/api/openapi/import")
async def api_spec_import_endpoint(req: ApiSpecImportRequest):
    """Imports OpenAPI / Swagger specification into Target Knowledge Graph."""
    from backend.api_importer import import_api_schema
    return await import_api_schema(
        spec_source=req.spec_source,
        target_base_url=req.target_base_url,
        project=req.project.strip().lower()
    )


class ApiGatewayAuditRequest(BaseModel):
    target_url: str
    project: str = "default"


@app.post("/api/api-gateway/audit")
async def api_gateway_audit_endpoint(req: ApiGatewayAuditRequest):
    """Audits protected endpoint against API gateway 401/403 authorization bypass techniques."""
    from backend.api_importer import audit_api_gateway_bypass
    return await audit_api_gateway_bypass(
        target_url=req.target_url,
        project=req.project.strip().lower()
    )


class CliMineRequest(BaseModel):
    command: str
    raw_output: str
    target: str = ""
    project: str = "default"


@app.post("/api/cli/mine")
def cli_mine_endpoint(req: CliMineRequest):
    """Mines CLI stdout/stderr (Nmap, Nuclei, FFUF) and ingests findings and services into Target Graph."""
    from backend.cli_miner import mine_and_ingest_cli_output
    return mine_and_ingest_cli_output(
        command=req.command,
        raw_output=req.raw_output,
        target=req.target,
        project=req.project.strip().lower()
    )


@app.get("/api/guidance/suggest")
def get_attack_guidance_endpoint(
    project: str = "default",
    log_id: Optional[int] = None,
    target_url: Optional[str] = None
):
    """Returns cognitive attack recommendations and tool triggers for AI agents."""
    from backend.attack_advisor import get_project_attack_guidance, suggest_attack_actions
    if log_id:
        db = SessionLocal()
        try:
            entry = db.query(HttpLog).filter(HttpLog.id == int(log_id)).first()
            if entry:
                hdrs = {}
                try:
                    hdrs = json.loads(entry.request_headers) if isinstance(entry.request_headers, str) else entry.request_headers
                except Exception:
                    pass
                actions = suggest_attack_actions(
                    url=entry.url,
                    method=entry.method,
                    headers=hdrs,
                    body=entry.request_body,
                    response_status=entry.status_code,
                    response_body=entry.response_body,
                    log_id=entry.id
                )
                return {"status": "success", "log_id": log_id, "recommended_actions": actions}
        finally:
            db.close()

    if target_url:
        actions = suggest_attack_actions(url=target_url)
        return {"status": "success", "target_url": target_url, "recommended_actions": actions}

    return get_project_attack_guidance(project=project)


@app.get("/api/campaigns")
def get_campaigns_list_api(project: Optional[str] = None):
    """Lists all active and completed autonomous security testing campaigns."""
    from backend.campaign_orchestrator import list_campaigns
    return {"status": "success", "campaigns": list_campaigns(project=project)}


@app.get("/api/campaigns/{campaign_id}")
def get_campaign_detail_api(campaign_id: str):
    """Retrieves real-time status, phase progress, and findings for a campaign."""
    from backend.campaign_orchestrator import get_campaign_status
    status = get_campaign_status(campaign_id)
    if status.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail=f"Campaign '{campaign_id}' not found")
    return status



class AutopilotStartRequest(BaseModel):
    target: str
    project: str = "default"
    goal: str = "high_risk_vulnerabilities"
    max_depth: int = 3
    auto_exploit: bool = True

@app.post("/api/autopilot/start")
async def start_autopilot_endpoint(req: AutopilotStartRequest):
    """Spawns an end-to-end 7-phase self-driving Auto-Pilot pentest campaign."""
    from backend.autopilot_engine import AutonomousAutoPilot
    pilot = AutonomousAutoPilot(
        target=req.target,
        project=req.project,
        goal=req.goal,
        max_depth=req.max_depth,
        auto_exploit=req.auto_exploit
    )
    # Run in background task to avoid HTTP timeout
    asyncio.create_task(pilot.run())
    return {
        "status": "LAUNCHED",
        "autopilot_id": pilot.autopilot_id,
        "target": req.target,
        "project": req.project,
        "goal": req.goal,
        "message": f"Auto-Pilot #{pilot.autopilot_id} initiated. Real-time telemetry streaming to /ws/terminal."
    }


class AutopilotSwarmRequest(BaseModel):
    targets: List[str]
    project: str = "default"
    concurrency: int = 3
    goal: str = "high_risk_vulnerabilities"
    max_depth: int = 2


@app.post("/api/autopilot/swarm")
async def start_autopilot_swarm_endpoint(req: AutopilotSwarmRequest):
    """Spawns a distributed multi-agent swarm worker pool to audit multiple targets/subdomains."""
    from backend.worker_swarm import WorkerSwarm
    swarm = WorkerSwarm(
        targets=req.targets,
        project=req.project,
        concurrency=req.concurrency,
        goal=req.goal,
        max_depth=req.max_depth
    )
    asyncio.create_task(swarm.run())
    return {
        "status": "LAUNCHED",
        "swarm_id": swarm.swarm_id,
        "targets_count": len(req.targets),
        "concurrency": req.concurrency,
        "project": req.project,
        "message": f"Swarm #{swarm.swarm_id} initiated with {req.concurrency} concurrent workers. Telemetry streaming to /ws/terminal."
    }



class NucleiExportRequest(BaseModel):
    finding_id: Optional[int] = None
    payload_id: Optional[int] = None
    template_id: Optional[str] = None
    name: Optional[str] = None
    severity: str = "high"


@app.post("/api/nuclei/export")
def export_nuclei_template_endpoint(req: NucleiExportRequest):
    """Exports a Finding or CapturedPayload to standard Nuclei YAML format."""
    from backend.nuclei_exporter import export_finding_to_nuclei, export_payload_to_nuclei
    if req.finding_id:
        yaml_str = export_finding_to_nuclei(
            finding_id=req.finding_id,
            template_id=req.template_id,
            name=req.name,
            severity=req.severity
        )
        return {"status": "success", "finding_id": req.finding_id, "template_yaml": yaml_str}
    elif req.payload_id:
        yaml_str = export_payload_to_nuclei(payload_id=req.payload_id)
        return {"status": "success", "payload_id": req.payload_id, "template_yaml": yaml_str}
    raise HTTPException(status_code=400, detail="Either finding_id or payload_id must be provided.")


@app.get("/api/nuclei/templates/{finding_id}")
def get_finding_nuclei_template_endpoint(finding_id: int):
    """Retrieves standard Nuclei YAML for a specific finding."""
    from backend.nuclei_exporter import export_finding_to_nuclei
    try:
        yaml_str = export_finding_to_nuclei(finding_id=finding_id)
        return Response(content=yaml_str, media_type="text/yaml")
    except Exception as ex:
        raise HTTPException(status_code=404, detail=str(ex))


class SessionRefresherConfigRequest(BaseModel):
    domain: str
    login_url: str
    login_method: str = "POST"
    login_headers: Optional[Dict[str, str]] = None
    login_payload: Optional[str] = None
    token_extractor: str = "access_token"
    extractor_type: str = "json"
    target_auth_header: str = "Authorization: Bearer {token}"
    target_cookie_name: Optional[str] = None
    expiry_indicators: Optional[List[str]] = None
    project: str = "default"


class SessionRefresherTestRequest(BaseModel):
    domain: str
    project: str = "default"


@app.post("/api/session/refresher/config")
def configure_session_refresher_endpoint(req: SessionRefresherConfigRequest):
    """Registers automated login re-auth recipe for auto-healing expired sessions."""
    from backend.session_refresher import configure_session_refresher
    cfg = configure_session_refresher(
        domain=req.domain,
        login_url=req.login_url,
        login_method=req.login_method,
        login_headers=req.login_headers,
        login_payload=req.login_payload,
        token_extractor=req.token_extractor,
        extractor_type=req.extractor_type,
        target_auth_header=req.target_auth_header,
        target_cookie_name=req.target_cookie_name,
        expiry_indicators=req.expiry_indicators,
        project=req.project
    )
    return {"status": "success", "config": cfg}


@app.get("/api/session/refresher/status")
def get_session_refresher_status_endpoint(domain: Optional[str] = None, project: str = "default"):
    """Returns active session refresher configuration for domain/project."""
    from backend.session_refresher import get_session_refresher_config, list_session_refreshers
    if domain:
        cfg = get_session_refresher_config(domain=domain, project=project)
        return {"configured": cfg is not None, "config": cfg}
    return {"configured_count": len(list_session_refreshers()), "refreshers": list_session_refreshers()}


@app.post("/api/session/refresher/test")
async def test_session_refresher_endpoint(req: SessionRefresherTestRequest):
    """Executes a test re-authentication workflow to verify login recipe."""
    from backend.session_refresher import execute_session_refresh
    res = await execute_session_refresh(domain=req.domain, project=req.project)
    return res


@app.api_route("/api/health", methods=["GET", "HEAD", "POST", "OPTIONS"])
@app.api_route("/api/health/", methods=["GET", "HEAD", "POST", "OPTIONS"])
@app.api_route("/health", methods=["GET", "HEAD", "POST", "OPTIONS"])
@app.api_route("/health/", methods=["GET", "HEAD", "POST", "OPTIONS"])
@app.api_route("/healthz", methods=["GET", "HEAD", "POST", "OPTIONS"])
@app.api_route("/api/healthz", methods=["GET", "HEAD", "POST", "OPTIONS"])
def health_check():
    proxy_up = False
    proxy_p = 8088
    try:
        from backend.forward_proxy import is_proxy_running, get_proxy_port
        proxy_up = is_proxy_running()
        proxy_p = get_proxy_port()
    except Exception:
        pass

    return {
        "status": "ok",
        "platform": "Proxsynth",
        "version": PROXSYNTH_VERSION,
        "mode": "autonomous",
        "intercept_active": is_intercept_enabled(),
        "proxy_running": proxy_up,
        "proxy_port": proxy_p
    }

@app.get("/api/cache/stats")
def get_cache_stats():
    """Returns in-memory HTTP response cache metrics and hit ratio."""
    from backend.cache_manager import http_cache
    return http_cache.stats()

@app.post("/api/cache/clear")
def clear_cache():
    """Clears in-memory HTTP response cache."""
    from backend.cache_manager import http_cache
    http_cache.clear()
    return {"status": "success", "message": "In-memory request cache cleared."}

@app.get("/api/info")
def platform_info():
    return {
        "status": "online",
        "platform": "Proxsynth",
        "version": PROXSYNTH_VERSION,
        "mode": "autonomous",
        "intercept_active": is_intercept_enabled()
    }

@app.get("/favicon.ico")
def serve_favicon():
    svg_icon = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#06b6d4" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>"""
    return Response(content=svg_icon, media_type="image/svg+xml")

@app.get("/")
def serve_index():
    index_file = os.path.join(FRONTEND_DIR, "index.html")
    if os.path.exists(index_file):
        response = FileResponse(index_file, media_type="text/html")
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return response
    return JSONResponse({"status": "Frontend not yet generated. Please create frontend/index.html"}, status_code=404)


# ==============================================================================
# Remediation P0/P1/P2 endpoints: API-key-ready domains, HITL, Findings Hub,
# Payload Vault, Audit Log, Project Bundle, mTLS, CA exports, engagement controls
# ==============================================================================

class EngagementScopeUpdateRequest(BaseModel):
    allowed_cidrs: Optional[List[str]] = None
    denied_cidrs: Optional[List[str]] = None
    allowed_ports: Optional[List[int]] = None
    allowed_domains: Optional[List[str]] = None
    denied_domains: Optional[List[str]] = None
    allowed_sid_prefixes: Optional[List[str]] = None
    allowed_packages: Optional[List[str]] = None
    allowed_package_cert_hashes: Optional[List[str]] = None
    allowed_firmware_hashes: Optional[List[str]] = None
    allowed_ot_endpoints: Optional[List[str]] = None
    ot_write_policy: Optional[str] = None
    ot_register_ranges: Optional[List[Any]] = None
    device_serials: Optional[List[str]] = None
    strict_mode: Optional[bool] = None
    default_policy: Optional[str] = None


@app.get("/api/projects/{name}/engagement-scope")
def get_engagement_scope_endpoint(name: str):
    from backend.scope_policy import load_scope
    return {"status": "success", "project": name.strip().lower(), "scope": load_scope(name)}


@app.put("/api/projects/{name}/engagement-scope")
async def put_engagement_scope_endpoint(name: str, req: EngagementScopeUpdateRequest, db: Session = Depends(get_db)):
    from backend.scope_policy import upsert_scope, load_scope
    fields = {k: v for k, v in req.dict().items() if v is not None}
    scope = upsert_scope(name, **fields)
    # Mirror strict/default policy on Project when provided
    proj = db.query(Project).filter(Project.name == name.strip().lower()).first()
    if proj is not None and ("strict_mode" in fields or "default_policy" in fields):
        strict = bool(scope.get("strict_mode"))
        proj.strict_mode = strict
        proj.lab_permissive = not strict
        db.commit()
    try:
        from backend.audit_log import append_entry
        append_entry(name, "OPERATOR", "api", "ENGAGEMENT_SCOPE_UPDATED", "engagement_scope", name, fields)
    except Exception:
        pass
    await ws_manager.broadcast({"type": "ENGAGEMENT_SCOPE_UPDATED", "project": name.strip().lower(), "scope": scope})
    return {"status": "success", "project": name.strip().lower(), "scope": scope}


# ==============================================================================
# Bug Bounty Program Scope Importer, Duplicate Detection & Program Reports
# ==============================================================================

def _bounty_project_name(name: Optional[str]) -> str:
    p = (name or "default").strip().lower()
    if not p or p in ("all", "*", "any", "global"):
        return "default"
    return p


def _parse_bounty_threshold(raw: Any, default: float = 0.62) -> float:
    import math
    if raw is None:
        return default
    if isinstance(raw, bool):
        raise HTTPException(status_code=400, detail="Invalid threshold")
    if isinstance(raw, (int, float)):
        val = float(raw)
    elif isinstance(raw, str):
        s = raw.strip().lower()
        if not s or s in ("true", "false", "yes", "no"):
            raise HTTPException(status_code=400, detail="Invalid threshold")
        try:
            val = float(s)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid threshold")
    else:
        raise HTTPException(status_code=400, detail="Invalid threshold")
    if not math.isfinite(val) or val <= 0 or val > 1:
        raise HTTPException(status_code=400, detail="threshold must be finite and 0 < threshold <= 1")
    return val


class BountyProgramImportRequest(BaseModel):
    data: Any = None
    platform: str = "auto"
    program_name: str = ""
    program_url: str = ""
    filename: str = ""
    merge: bool = False
    strict_mode: bool = True


@app.get("/api/projects/{name}/program")
def get_bounty_program_endpoint(name: str):
    from backend.bounty_program import get_program
    proj = _bounty_project_name(name)
    return {"status": "success", "project": proj, "program": get_program(proj)}


@app.post("/api/projects/{name}/program/import")
def import_bounty_program_endpoint(name: str, req: BountyProgramImportRequest):
    from backend.bounty_program import import_program_scope
    proj = _bounty_project_name(name)
    try:
        result = import_program_scope(
            proj,
            req.data,
            platform=req.platform or "auto",
            program_name=req.program_name or "",
            program_url=req.program_url or "",
            filename=req.filename or "",
            merge=bool(req.merge),
            strict_mode=bool(req.strict_mode),
        )
    except ValueError as ex:
        raise HTTPException(status_code=400, detail=str(ex))
    return result


@app.get("/api/projects/{name}/program/report")
def get_bounty_program_report_endpoint(
    name: str,
    finding_ids: Optional[str] = None,
    format: str = "markdown",
):
    from backend.bounty_program import build_program_report
    proj = _bounty_project_name(name)
    ids: Optional[List[int]] = None
    if finding_ids is not None and str(finding_ids).strip():
        ids = []
        for token in str(finding_ids).split(","):
            tok = token.strip()
            if not tok:
                continue
            try:
                ids.append(int(tok))
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid finding_id: {tok}")
    result = build_program_report(proj, finding_ids=ids, fmt=format)
    fmt_norm = (format or "markdown").strip().lower()
    if fmt_norm in ("markdown", "text"):
        media = "text/markdown" if fmt_norm == "markdown" else "text/plain"
        return PlainTextResponse(result["markdown"], media_type=media)
    return result


@app.get("/api/findings/{finding_id}/duplicates")
def get_finding_duplicates_endpoint(
    finding_id: int,
    project: Optional[str] = None,
    threshold: str = Query(default="0.62"),
    db: Session = Depends(get_db),
):
    from backend.bounty_program import find_duplicate_findings, _finding_belongs_to_project
    threshold_val = _parse_bounty_threshold(threshold)
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    proj = _bounty_project_name(project) if project else _bounty_project_name(_finding_project(db, finding))
    if project and not _finding_belongs_to_project(db, finding, proj):
        raise HTTPException(status_code=404, detail="Finding not found for project")
    duplicates = find_duplicate_findings(proj, finding_id, threshold=threshold_val)
    return {
        "status": "success",
        "project": proj,
        "finding_id": finding_id,
        "threshold": threshold_val,
        "duplicates": duplicates,
    }


@app.post("/api/projects/{name}/program/duplicates")
def analyze_bounty_program_duplicates_endpoint(
    name: str,
    threshold: Optional[str] = Query(default=None),
    body: Optional[Dict[str, Any]] = Body(default=None),
):
    from backend.bounty_program import analyze_project_duplicates
    proj = _bounty_project_name(name)
    raw_threshold: Any = threshold
    if raw_threshold is None and isinstance(body, dict):
        raw_threshold = body.get("threshold")
    effective = _parse_bounty_threshold(raw_threshold)
    return analyze_project_duplicates(proj, threshold=effective)


class ManualFindingRequest(BaseModel):
    project: str = "default"
    log_id: Optional[int] = None
    title: str
    severity: str = "MEDIUM"
    category: str = "MANUAL"
    platform: str = "WEB"
    description: str = ""
    remediation: str = ""
    evidence_text: str = ""
    control_ref: str = ""
    mitre_attack_id: str = ""
    iec62443_ref: str = ""


class FindingUpdateRequest(BaseModel):
    title: Optional[str] = None
    severity: Optional[str] = None
    category: Optional[str] = None
    description: Optional[str] = None
    remediation: Optional[str] = None
    verification_status: Optional[str] = None
    reason: Optional[str] = None


def _finding_project(db, f: Finding) -> str:
    if getattr(f, "project", ""):
        return f.project
    if f.log_id:
        log = db.query(HttpLog).filter(HttpLog.id == f.log_id).first()
        if log:
            return log.project
    if f.evidence_id:
        from backend.database import EvidenceRecord
        ev = db.query(EvidenceRecord).filter(EvidenceRecord.evidence_id == f.evidence_id).first()
        if ev:
            return ev.project
    return "default"


@app.post("/api/findings/manual")
async def create_manual_finding(req: ManualFindingRequest, db: Session = Depends(get_db)):
    proj = (req.project or "default").strip().lower() or "default"
    linked_log_id = None
    if req.log_id:
        log_row = db.query(HttpLog).filter(HttpLog.id == req.log_id).first()
        log_project = ((log_row.project or "default").strip().lower() if log_row is not None else "")
        if log_row is None or log_project != proj:
            raise HTTPException(status_code=400, detail="log_id does not belong to target project")
        linked_log_id = log_row.id
    f = Finding(
        log_id=linked_log_id, evidence_id=None, platform=(req.platform or "WEB").upper(),
        project=proj,
        title=(req.title or "Manual finding")[:255], severity=(req.severity or "MEDIUM").upper()[:32],
        category=(req.category or "MANUAL")[:255],
        evidence=(f"[MANUAL_OPERATOR] {req.evidence_text or ''}").strip(),
        description=req.description or "", remediation=req.remediation or "",
        control_ref=req.control_ref or "", mitre_attack_id=req.mitre_attack_id or "",
        iec62443_ref=req.iec62443_ref or "", verification_status="MANUAL_OPERATOR",
        oracle_name="MANUAL_OPERATOR",
    )
    db.add(f)
    db.commit()
    db.refresh(f)
    try:
        from backend.audit_log import append_entry
        append_entry(proj, "OPERATOR", "api", "MANUAL_FINDING_CREATED", "finding", f.id,
                     {"title": f.title, "severity": f.severity, "platform": f.platform})
    except Exception:
        pass
    await ws_manager.broadcast({"type": "FINDING_CREATED", "project": proj, "finding": f.to_dict()})
    return {"status": "success", "finding": f.to_dict()}


@app.patch("/api/findings/{finding_id}")
async def update_finding_api(finding_id: int, req: FindingUpdateRequest, db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    proj = _finding_project(db, f)
    before = f.verification_status
    if req.title is not None:
        f.title = req.title[:255]
    if req.severity is not None:
        f.severity = req.severity.upper()[:32]
    if req.category is not None:
        f.category = req.category[:255]
    if req.description is not None:
        f.description = req.description
    if req.remediation is not None:
        f.remediation = req.remediation
    if req.verification_status is not None:
        status_u = req.verification_status.upper()
        if status_u in ("VERIFIED_BY_ORACLE", "CONFIRMED", "UNVERIFIED", "FALSE_POSITIVE", "MANUAL_REVIEW_REQUIRED", "MANUAL_OPERATOR"):
            f.verification_status = status_u
            if status_u in ("VERIFIED_BY_ORACLE", "CONFIRMED"):
                f.verified_at = datetime.now()
            if status_u == "FALSE_POSITIVE" and req.reason:
                f.oracle_verdict = f"FALSE_POSITIVE: {req.reason}"[:64]
    db.commit()
    db.refresh(f)
    try:
        from backend.audit_log import append_entry
        append_entry(proj, "OPERATOR", "api", "FINDING_TRIAGED", "finding", f.id,
                     {"before": before, "after": f.verification_status, "reason": req.reason or ""})
    except Exception:
        pass
    await ws_manager.broadcast({"type": "FINDING_UPDATED", "project": proj, "finding": f.to_dict()})
    return {"status": "success", "finding": f.to_dict()}


@app.delete("/api/findings/{finding_id}")
async def delete_finding_api(finding_id: int, db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    proj = _finding_project(db, f)
    db.delete(f)
    db.commit()
    try:
        from backend.audit_log import append_entry
        append_entry(proj, "OPERATOR", "api", "FINDING_DELETED", "finding", finding_id, {})
    except Exception:
        pass
    await ws_manager.broadcast({"type": "FINDING_DELETED", "project": proj, "finding_id": finding_id})
    return {"status": "success", "deleted": finding_id}


@app.get("/api/findings/export")
def export_findings_bulk(project: str = "all", format: str = "sarif"):
    fmt = (format or "sarif").lower()
    proj = (project or "all").strip().lower()
    from backend.domain_report import build_sarif_multidomain, build_markdown_multidomain
    if fmt == "sarif":
        return JSONResponse(build_sarif_multidomain(proj))
    if fmt in ("markdown", "md", "report"):
        return Response(content=build_markdown_multidomain(proj), media_type="text/markdown")
    if fmt in ("nuclei", "yaml", "yml"):
        db = SessionLocal()
        try:
            logs = db.query(HttpLog).filter(HttpLog.project == proj).all() if proj != "all" else db.query(HttpLog).all()
            log_map = {l.id: l for l in logs}
            from backend.nuclei_generator import generate_nuclei_yaml_from_finding
            docs = []
            for f in db.query(Finding).order_by(Finding.id.desc()).limit(200).all():
                log = log_map.get(f.log_id) if f.log_id else None
                if not log:
                    continue
                try:
                    out = generate_nuclei_yaml_from_finding(f, log)
                    y = out.get("yaml", "") if isinstance(out, dict) else str(out or "")
                    if y.strip():
                        docs.append(y.strip())
                except Exception:
                    continue
            return Response(content="\n---\n".join(docs) + ("\n" if docs else ""), media_type="application/x-yaml")
        finally:
            db.close()
    raise HTTPException(status_code=400, detail="format must be sarif|markdown|nuclei")


@app.get("/api/vault/payloads")
def get_payload_vault_filtered(
    search: Optional[str] = None,
    category: Optional[str] = None,
    stack: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
):
    from backend.database import FuzzerPayloadEntry
    db = SessionLocal()
    try:
        q = db.query(FuzzerPayloadEntry).filter(FuzzerPayloadEntry.is_active == True)  # noqa: E712
        if category and category.upper() != "ALL":
            q = q.filter(FuzzerPayloadEntry.vuln_category == category.upper())
        if stack and stack.upper() != "ALL":
            q = q.filter(FuzzerPayloadEntry.tech_stack == stack.upper())
        if search:
            pat = f"%{search}%"
            q = q.filter(or_(FuzzerPayloadEntry.payload.ilike(pat), FuzzerPayloadEntry.description.ilike(pat),
                             FuzzerPayloadEntry.tags.ilike(pat)))
        total = q.count()
        rows = q.order_by(FuzzerPayloadEntry.id.desc()).offset(max(0, offset)).limit(max(1, min(limit, 500))).all()
        all_cats = sorted({r[0] for r in db.query(FuzzerPayloadEntry.vuln_category).distinct().all() if r[0]})
        all_stacks = sorted({r[0] for r in db.query(FuzzerPayloadEntry.tech_stack).distinct().all() if r[0]})
        return {"status": "success", "total": total, "count": len(rows),
                "categories": all_cats, "stacks": all_stacks,
                "payloads": [r.to_dict() for r in rows]}
    finally:
        db.close()


class MtlsConfigRequest(BaseModel):
    client_cert_pem: str = ""
    client_key_pem: str = ""


@app.get("/api/projects/{name}/mtls")
def get_mtls_config_endpoint(name: str, db: Session = Depends(get_db)):
    p = db.query(Project).filter(Project.name == name.strip().lower()).first()
    if not p:
        raise HTTPException(status_code=404, detail="Project not found")
    return {"status": "success", "project": p.name,
            "configured": bool(getattr(p, "client_cert_enc", "") and getattr(p, "client_key_enc", "")),
            "client_cert_pem": "", "client_key_pem": ""}


@app.put("/api/projects/{name}/mtls")
async def put_mtls_config_endpoint(name: str, req: MtlsConfigRequest, db: Session = Depends(get_db)):
    from backend.security_utils import encrypt_secret
    p = db.query(Project).filter(Project.name == name.strip().lower()).first()
    if not p:
        raise HTTPException(status_code=404, detail="Project not found")
    p.client_cert_enc = encrypt_secret((req.client_cert_pem or "").strip()) if req.client_cert_pem else ""
    p.client_key_enc = encrypt_secret((req.client_key_pem or "").strip()) if req.client_key_pem else ""
    db.commit()
    try:
        from backend.audit_log import append_entry
        append_entry(p.name, "OPERATOR", "api", "MTLS_CONFIGURED", "project", p.name,
                     {"configured": bool(p.client_cert_enc and p.client_key_enc)})
    except Exception:
        pass
    return {"status": "success", "project": p.name,
            "configured": bool(p.client_cert_enc and p.client_key_enc)}


@app.get("/api/ca/export")
def export_ca_formats(format: str = "pem"):
    from backend.ca_manager import get_ca_pem_bytes
    fmt = (format or "pem").lower()
    pem = get_ca_pem_bytes()
    if not pem:
        raise HTTPException(status_code=404, detail="CA certificate not generated yet")
    if fmt in ("pem", "crt"):
        return Response(content=pem, media_type="application/x-x509-ca-cert",
                        headers={"Content-Disposition": 'attachment; filename="proxsynth-ca.crt"'})
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        cert = x509.load_pem_x509_certificate(pem)
    except Exception as ex:
        raise HTTPException(status_code=500, detail=f"CA parse failed: {ex}")
    if fmt in ("der", "cer"):
        der = cert.public_bytes(serialization.Encoding.DER)
        return Response(content=der, media_type="application/x-x509-ca-cert",
                        headers={"Content-Disposition": 'attachment; filename="proxsynth-ca.cer"'})
    if fmt in ("android", "hash", "android-hash"):
        import hashlib
        subject_der = cert.subject.public_bytes()
        digest = hashlib.md5(subject_der).digest()
        # OpenSSL subject_hash_old: first 4 bytes of MD5(subject DER) little-endian hex
        legacy = digest[:4][::-1].hex()
        fname = f"{legacy}.0"
        return Response(content=pem, media_type="application/x-x509-ca-cert",
                        headers={"Content-Disposition": f'attachment; filename="{fname}"',
                                 "X-Android-CA-Filename": fname})
    raise HTTPException(status_code=400, detail="format must be pem|der|android")


@app.get("/api/ca/frida-snippet")
def get_frida_ssl_bypass_snippet(host: str = "127.0.0.1", port: int = 8088):
    code = (
        "// Proxsynth Frida SSL-pinning bypass (attach/launch with adb server or -U)\n"
        "Java.perform(function () {\n"
        "  try {\n"
        "    var TM = Java.use('com.android.org.conscrypt.TrustManagerImpl');\n"
        "    TM.checkTrustedRecursive.implementation = function () { return Java.use('java.util.ArrayList').$new(); };\n"
        "  } catch (e) {}\n"
        "  try {\n"
        "    var X509 = Java.use('javax.net.ssl.X509TrustManager');\n"
        "    var SSLContext = Java.use('javax.net.ssl.SSLContext');\n"
        "    var TrustAll = Java.registerClass({ name: 'TrustAll', implements: [X509], methods: {\n"
        "      checkClientTrusted: function(){}, checkServerTrusted: function(){}, getAcceptedIssuers: function(){ return []; }\n"
        "    }});\n"
        "    var init = SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');\n"
        "    init.implementation = function(km, tm, sr) { init.call(this, km, [TrustAll.$new()], sr); };\n"
        "  } catch (e) {}\n"
        "});\n"
    )
    return {
        "status": "success",
        "proxy": f"http://{host}:{port}",
        "proxy_host": host, "proxy_port": int(port),
        "launch_snippet": (
            f"adb shell settings put global http_proxy {host}:{port}\n"
            f"frida -U -f <package> -l proxsynth-unpin.js --no-pause\n"
        ),
        "frida_script": code,
    }


@app.post("/api/engagements/{campaign_id}/pause")
async def pause_engagement_endpoint(campaign_id: str):
    from backend.engagement_orchestrator import pause_engagement
    res = pause_engagement(campaign_id)
    await ws_manager.broadcast({"type": "ENGAGEMENT_CONTROL", "action": "pause", "campaign_id": campaign_id, "result": res})
    return res


@app.post("/api/engagements/{campaign_id}/resume")
async def resume_engagement_control_endpoint(campaign_id: str):
    from backend.engagement_orchestrator import resume_engagement
    res = await resume_engagement(campaign_id, wait_for_completion=False)
    await ws_manager.broadcast({"type": "ENGAGEMENT_CONTROL", "action": "resume", "campaign_id": campaign_id, "result": res})
    return res


@app.post("/api/engagements/{campaign_id}/steer")
async def steer_engagement_endpoint(campaign_id: str, data: Dict[str, Any]):
    from backend.engagement_orchestrator import steer_engagement
    res = steer_engagement(campaign_id, str(data.get("note") or ""), project=data.get("project"),
                           actor=str(data.get("actor") or "operator"))
    await ws_manager.broadcast({"type": "ENGAGEMENT_STEERING_NOTE", "campaign_id": campaign_id, "note": data.get("note")})
    return res


@app.post("/api/engagements/{campaign_id}/cancel")
async def cancel_engagement_control_endpoint(campaign_id: str):
    from backend.engagement_orchestrator import cancel_engagement
    res = await cancel_engagement(campaign_id)
    await ws_manager.broadcast({"type": "ENGAGEMENT_CONTROL", "action": "cancel", "campaign_id": campaign_id, "result": res})
    return res


@app.post("/api/engagements/start")
async def start_domain_engagement_endpoint(data: Dict[str, Any], background_tasks: BackgroundTasks):
    from backend.engagement_orchestrator import run_engagement
    target = str(data.get("target") or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="target is required")
    res = await run_engagement(
        target=target, project=data.get("project") or "default",
        goal=data.get("goal") or "full_coverage",
        platform=data.get("platform") or "auto",
        wait_for_completion=bool(data.get("run_to_completion", False)),
        concurrency=int(data.get("concurrency", 4)),
        budget_tasks=int(data.get("budget_tasks", 80)),
    )
    return res


@app.post("/api/commands/kill")
async def kill_active_command_endpoint(project: Optional[str] = None, run_id: Optional[str] = None):
    killed = []
    for rid, info in list(_ACTIVE_SUBPROCESSES.items()):
        if run_id and rid != run_id:
            continue
        if project and info.get("project") != project.strip().lower():
            continue
        try:
            info["proc"].kill()
            killed.append(rid)
        except Exception:
            pass
    return {"status": "success", "killed": killed, "active": len(_ACTIVE_SUBPROCESSES)}


@app.post("/api/commands/{cmd_id}/kill")
async def kill_command_by_id_endpoint(cmd_id: str, project: Optional[str] = None):
    if cmd_id in _ACTIVE_SUBPROCESSES:
        try:
            _ACTIVE_SUBPROCESSES[cmd_id]["proc"].kill()
            return {"status": "success", "killed": [cmd_id]}
        except Exception as ex:
            raise HTTPException(status_code=500, detail=str(ex))
    return await kill_active_command_endpoint(project=project)



# Moved route contract notes (implemented in backend.routers):
#   /api/ws-frames: search: Optional[str] = None, direction: Optional[str] = None
# Register modular FastAPI routers (idempotent route paths, identical schemas)
from backend.routers import include_routers as _include_routers  # noqa: E402
_include_routers(app)
