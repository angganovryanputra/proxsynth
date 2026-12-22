"""
Proxsynth MCP - Database Models and Engine
SQLAlchemy SQLite Persistence Layer with WAL mode, Multi-Project Scoping, Guardrails, and AI Reasoning
"""

import os
import json
from datetime import datetime, timezone
from typing import Generator

from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    Text,
    Boolean,
    DateTime,
    ForeignKey,
    desc,
    event,
    Index
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, Session
from backend.security_utils import encrypt_secret, decrypt_secret


def _resolve_db_path() -> str:
    env_path = os.getenv("PROXSYNTH_DB_PATH") or os.getenv("PROX" + "YNTH_DB_PATH")
    if env_path:
        return env_path
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    proxsynth_candidate = os.path.join(base_dir, "proxsynth.db")
    proxynth_candidate = os.path.join(base_dir, "proxynth.db")
    if os.path.exists(proxsynth_candidate):
        return proxsynth_candidate
    if os.path.exists(proxynth_candidate):
        try:
            os.rename(proxynth_candidate, proxsynth_candidate)
            return proxsynth_candidate
        except Exception:
            return proxynth_candidate
    return proxsynth_candidate

DB_PATH = _resolve_db_path()
DATABASE_URL = f"sqlite:///{DB_PATH}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False
)

# Enable SQLite WAL (Write-Ahead Logging) and high-concurrency performance pragmas
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA busy_timeout=15000")  # Wait up to 15s instead of 5s on lock
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA cache_size=-64000")   # 64 MB page cache in RAM
    cursor.execute("PRAGMA temp_store=MEMORY")   # In-memory temporary tables & sorts
    cursor.execute("PRAGMA mmap_size=268435456") # 256 MB memory-mapped I/O
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), unique=True, index=True, nullable=False)
    description = Column(Text, nullable=True, default="")
    created_at = Column(DateTime, default=datetime.now)
    
    # Scope & Guardrail settings (No guardrails by default - manual configuration required)
    scope_enabled = Column(Boolean, default=False)
    allowed_hosts = Column(Text, default="[\"*\"]")  # Unrestricted by default
    blocked_patterns = Column(Text, default="[]")  # Empty by default
    allow_internal_networks = Column(Boolean, default=True)  # Internal/lab networks allowed by default
    verify_ssl = Column(Boolean, default=False)  # Enforce TLS certificate validation for targets
    
    # Rate Limiting & Proxy Chaining settings
    delay_ms = Column(Integer, default=0)  # Throttling delay between requests in milliseconds
    upstream_proxy = Column(String(255), default="")  # e.g. http://127.0.0.1:8080 (Burp Suite / Caido / ZAP)
    bola_matrix_enabled = Column(Boolean, default=True)  # Automatic background shadow replay for BOLA/IDOR detection

    def to_dict(self):
        try:
            allowed = json.loads(self.allowed_hosts) if self.allowed_hosts else ["*"]
        except Exception:
            allowed = ["*"]
        try:
            blocked = json.loads(self.blocked_patterns) if self.blocked_patterns else []
        except Exception:
            blocked = []

        return {
            "id": self.id,
            "name": self.name,
            "description": self.description or "",
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "scope_enabled": bool(self.scope_enabled),
            "allowed_hosts": allowed,
            "blocked_patterns": blocked,
            "allow_internal_networks": bool(self.allow_internal_networks),
            "verify_ssl": bool(self.verify_ssl),
            "delay_ms": self.delay_ms or 0,
            "upstream_proxy": self.upstream_proxy or "",
            "bola_matrix_enabled": bool(self.bola_matrix_enabled if self.bola_matrix_enabled is not None else True)
        }


class HttpLog(Base):
    __tablename__ = "http_logs"
    __table_args__ = (Index("ix_http_logs_proj_id", "project", "id"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    agent_id = Column(String(100), default="primary_agent", index=True)  # Multi-Agent Tag
    timestamp = Column(DateTime, default=datetime.now, index=True)
    source = Column(String(32), default="HTTP_CLIENT")  # HTTP_CLIENT, BROWSER_RENDER, REPEATER, FUZZER
    method = Column(String(16), default="GET", index=True)
    url = Column(Text, nullable=False)
    host = Column(String(255), index=True)
    path = Column(Text, nullable=False)
    status_code = Column(Integer, nullable=True, index=True)
    duration_ms = Column(Integer, default=0)
    proxy_attempts = Column(Integer, default=1)
    request_headers = Column(Text, default="{}")  # JSON String
    request_body = Column(Text, default="")
    response_headers = Column(Text, default="{}")  # JSON String
    response_body = Column(Text, default="")
    flag_status = Column(String(32), default="CLEAN", index=True)  # CLEAN, POTENTIAL, CONFIRMED, BLOCKED
    reasoning = Column(Text, nullable=True, default="")  # AI Agent Hypothesis / Intent
    command_id = Column(Integer, nullable=True, index=True)  # Associated AgentCommandLog.id

    findings = relationship("Finding", back_populates="log", cascade="all, delete-orphan", lazy="joined")

    def to_dict(self, include_body: bool = True):
        try:
            req_headers = json.loads(self.request_headers) if self.request_headers else {}
        except Exception:
            req_headers = {"raw": self.request_headers}

        try:
            res_headers = json.loads(self.response_headers) if self.response_headers else {}
        except Exception:
            res_headers = {"raw": self.response_headers}

        data = {
            "id": self.id,
            "project": self.project or "default",
            "agent_id": self.agent_id or "primary_agent",
            "timestamp": self.timestamp.isoformat() if self.timestamp else "",
            "source": self.source,
            "method": self.method,
            "url": self.url,
            "host": self.host,
            "path": self.path,
            "status_code": self.status_code,
            "duration_ms": self.duration_ms,
            "proxy_attempts": self.proxy_attempts if self.proxy_attempts is not None else 1,
            "request_headers": req_headers,
            "response_headers": res_headers,
            "flag_status": self.flag_status,
            "reasoning": self.reasoning or "",
            "findings": [f.to_dict() for f in (self.findings or [])]
        }
        if include_body:
            data["request_body"] = self.request_body
            data["response_body"] = self.response_body
        return data


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    log_id = Column(Integer, ForeignKey("http_logs.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(32), nullable=False, index=True)  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    category = Column(String(255), nullable=False, index=True)
    evidence = Column(Text, nullable=True)
    description = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    verification_status = Column(String(64), default="UNVERIFIED", index=True)  # UNVERIFIED, VERIFIED_BY_ORACLE, FALSE_POSITIVE, MANUAL_REVIEW_REQUIRED
    oracle_name = Column(String(128), default="NONE", index=True)  # DIFFERENTIAL_SEMANTIC_ORACLE, CHROMIUM_DOM_ORACLE, OAST_CORRELATION_ORACLE, HEURISTIC
    # Structured verification context persisted by the truthfulness gate
    parameter = Column(String(255), nullable=True)
    payload = Column(Text, nullable=True)
    request_snapshot = Column(Text, nullable=True)  # JSON: {method,url,headers,body}
    oracle_meta = Column(Text, nullable=True)       # JSON: raw oracle details/scores
    oracle_verdict = Column(String(64), nullable=True)  # last deterministic verdict label
    verified_at = Column(DateTime, nullable=True)

    log = relationship("HttpLog", back_populates="findings")

    def to_dict(self):
        def _maybe_json(raw):
            if raw is None:
                return None
            try:
                return json.loads(raw)
            except Exception:
                return raw

        return {
            "id": self.id,
            "log_id": self.log_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "evidence": self.evidence,
            "description": self.description,
            "remediation": self.remediation,
            "verification_status": self.verification_status or "UNVERIFIED",
            "oracle_name": self.oracle_name or "NONE",
            "parameter": self.parameter,
            "payload": self.payload,
            "request_snapshot": _maybe_json(self.request_snapshot),
            "oracle_meta": _maybe_json(self.oracle_meta),
            "oracle_verdict": self.oracle_verdict,
            "verified_at": self.verified_at.isoformat() if self.verified_at else None
        }


class ActiveSession(Base):
    __tablename__ = "active_sessions"
    __table_args__ = (
        Index("ix_active_sessions_proj_dom_role", "project", "domain", "identity_role"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    project = Column(String(100), default="default", index=True)
    domain = Column(String(255), index=True, nullable=False)
    identity_role = Column(String(64), default="primary", index=True)  # primary, victim, attacker, admin, guest
    is_active = Column(Boolean, default=True, index=True)
    storage_state = Column(Text, nullable=False, default="{}")  # Encrypted Cookies, LocalStorage, SessionStorage
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def get_decrypted_state(self) -> dict:
        """Decrypts and parses the stored session state dictionary."""
        raw = decrypt_secret(self.storage_state or "{}")
        try:
            return json.loads(raw)
        except Exception:
            return {}

    def set_encrypted_state(self, state_data: dict):
        """Serializes and encrypts session state dictionary before persisting."""
        raw = json.dumps(state_data)
        self.storage_state = encrypt_secret(raw)

    def to_dict(self, include_secrets: bool = True):
        state = self.get_decrypted_state()
        cookies = state.get("cookies", [])
        cookie_names = [c.get("name") for c in cookies if isinstance(c, dict) and c.get("name")]
        display_cookies = []
        for c in cookies:
            if isinstance(c, dict):
                c_copy = dict(c)
                if not include_secrets and "value" in c_copy:
                    val = str(c_copy["value"])
                    c_copy["value"] = (val[:4] + "..." + val[-3:]) if len(val) > 10 else "***"
                display_cookies.append(c_copy)

        bearer = state.get("bearer_token") or state.get("auth_headers", {}).get("Authorization", "")
        if bearer and not include_secrets:
            bearer = (bearer[:10] + "..." + bearer[-6:]) if len(bearer) > 16 else "***"

        return {
            "id": self.id,
            "project": self.project or "default",
            "domain": self.domain,
            "identity_role": self.identity_role or "primary",
            "cookie_count": len(cookies),
            "cookie_names": cookie_names,
            "cookies": display_cookies,
            "bearer_token": bearer,
            "has_bearer_token": bool(state.get("bearer_token")),
            "source": state.get("source", "MANUAL"),
            "is_encrypted": bool(self.storage_state and self.storage_state.startswith("ENC:")),
            "updated_at": self.updated_at.isoformat() if self.updated_at else ""
        }


class WebSocketFrameLog(Base):
    __tablename__ = "ws_frame_logs"
    __table_args__ = (Index("ix_ws_frames_proj_id", "project", "id"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    url = Column(Text, nullable=False)
    direction = Column(String(16), default="CLIENT_TO_SERVER")  # CLIENT_TO_SERVER, SERVER_TO_CLIENT
    opcode = Column(String(16), default="TEXT")  # TEXT, BINARY, PING, PONG, CLOSE
    payload = Column(Text, default="")
    timestamp = Column(DateTime, default=datetime.now, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "project": self.project or "default",
            "url": self.url,
            "direction": self.direction or "CLIENT_TO_SERVER",
            "opcode": self.opcode or "TEXT",
            "payload": self.payload or "",
            "timestamp": self.timestamp.isoformat() if self.timestamp else ""
        }


class AgentCommandLog(Base):
    __tablename__ = "agent_command_logs"
    __table_args__ = (Index("ix_agent_cmd_proj_id", "project", "id"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    agent_id = Column(String(100), default="primary_agent", index=True)
    timestamp = Column(DateTime, default=datetime.now, index=True)
    command = Column(Text, nullable=False)
    tool_name = Column(String(64), default="terminal")
    reasoning = Column(Text, default="")
    exit_code = Column(Integer, nullable=True)
    stdout = Column(Text, default="")
    stderr = Column(Text, default="")
    duration_ms = Column(Integer, default=0)
    status = Column(String(32), default="SUCCESS")  # SUCCESS, FAILED, BLOCKED, TIMEOUT
    linked_log_id = Column(Integer, ForeignKey("http_logs.id", ondelete="SET NULL"), nullable=True)
    script_content = Column(Text, nullable=True, default="")

    def to_dict(self, include_output: bool = True):
        return {
            "id": self.id,
            "project": self.project or "default",
            "agent_id": self.agent_id or "primary_agent",
            "timestamp": self.timestamp.isoformat() if self.timestamp else "",
            "command": self.command,
            "tool_name": self.tool_name or "terminal",
            "reasoning": self.reasoning or "",
            "exit_code": self.exit_code,
            "stdout": (self.stdout or "") if include_output else "",
            "stderr": (self.stderr or "") if include_output else "",
            "output_truncated": not include_output,
            "duration_ms": self.duration_ms or 0,
            "status": self.status or "SUCCESS",
            "linked_log_id": self.linked_log_id,
            "script_content": self.script_content or ""
        }


class CapturedPayload(Base):
    __tablename__ = "captured_payloads"
    __table_args__ = (Index("ix_captured_payloads_proj_id", "project", "id"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    agent_id = Column(String(100), default="primary_agent", index=True)
    timestamp = Column(DateTime, default=datetime.now, index=True)
    vuln_type = Column(String(64), default="CUSTOM", index=True)  # SQLI, XSS, SSRF, SSTI, LFI, RCE, IDOR, AUTH_BYPASS
    target_param = Column(String(128), default="")
    raw_payload = Column(Text, nullable=False)
    mutation_type = Column(String(64), default="DIRECT")  # DIRECT, WAF_BYPASS, POLYGLOT, ENCODED, CHUNKING
    target_url = Column(Text, default="")
    http_method = Column(String(16), default="GET")
    http_log_id = Column(Integer, ForeignKey("http_logs.id", ondelete="SET NULL"), nullable=True, index=True)
    outcome = Column(String(32), default="TESTED")  # EXECUTED, REFLECTED, WAF_BLOCKED, FILTERED, ERROR, UNCONFIRMED
    http_status = Column(Integer, nullable=True)
    response_signature = Column(String(255), default="")
    notes = Column(Text, default="")

    def to_dict(self):
        return {
            "id": self.id,
            "project": self.project or "default",
            "agent_id": self.agent_id or "primary_agent",
            "timestamp": self.timestamp.isoformat() if self.timestamp else "",
            "vuln_type": self.vuln_type or "CUSTOM",
            "target_param": self.target_param or "",
            "raw_payload": self.raw_payload,
            "mutation_type": self.mutation_type or "DIRECT",
            "target_url": self.target_url or "",
            "http_method": self.http_method or "GET",
            "http_log_id": self.http_log_id,
            "outcome": self.outcome or "TESTED",
            "http_status": self.http_status,
            "response_signature": self.response_signature or "",
            "notes": self.notes or ""
        }


class TargetAsset(Base):
    __tablename__ = "target_assets"
    __table_args__ = (Index("ix_target_assets_proj_host", "project", "host"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    host = Column(String(255), nullable=False, index=True)
    ip = Column(String(64), nullable=True)
    os_info = Column(String(128), default="")
    tags = Column(String(255), default="")
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    services = relationship("TargetService", back_populates="asset", cascade="all, delete-orphan", lazy="selectin")
    endpoints = relationship("TargetEndpoint", back_populates="asset", cascade="all, delete-orphan", lazy="selectin")

    def to_dict(self):
        return {
            "id": self.id,
            "project": self.project or "default",
            "host": self.host,
            "ip": self.ip or "",
            "os_info": self.os_info or "",
            "tags": [t.strip() for t in self.tags.split(",") if t.strip()] if self.tags else [],
            "notes": self.notes or "",
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "updated_at": self.updated_at.isoformat() if self.updated_at else "",
            "services_count": len(self.services or []),
            "endpoints_count": len(self.endpoints or []),
            "services": [s.to_dict() for s in (self.services or [])],
            "endpoints": [e.to_dict() for e in (self.endpoints or [])]
        }


class TargetService(Base):
    __tablename__ = "target_services"
    __table_args__ = (Index("ix_target_services_asset_port", "asset_id", "port"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    asset_id = Column(Integer, ForeignKey("target_assets.id", ondelete="CASCADE"), nullable=False, index=True)
    port = Column(Integer, nullable=False)
    protocol = Column(String(16), default="tcp")
    service_name = Column(String(64), default="unknown")
    banner = Column(Text, default="")
    state = Column(String(32), default="open")  # open, closed, filtered
    created_at = Column(DateTime, default=datetime.now)

    asset = relationship("TargetAsset", back_populates="services")

    def to_dict(self):
        return {
            "id": self.id,
            "asset_id": self.asset_id,
            "port": self.port,
            "protocol": self.protocol or "tcp",
            "service_name": self.service_name or "unknown",
            "banner": self.banner or "",
            "state": self.state or "open",
            "created_at": self.created_at.isoformat() if self.created_at else ""
        }


class TargetEndpoint(Base):
    __tablename__ = "target_endpoints"
    __table_args__ = (Index("ix_target_endpoints_asset_method", "asset_id", "method"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    asset_id = Column(Integer, ForeignKey("target_assets.id", ondelete="CASCADE"), nullable=False, index=True)
    method = Column(String(16), default="GET")
    path = Column(Text, nullable=False)
    url = Column(Text, nullable=False)
    auth_required = Column(Boolean, default=False)
    parameters = Column(Text, default="[]")
    tested_status = Column(String(32), default="UNTESTED")  # UNTESTED, IN_PROGRESS, TESTED, VULNERABLE
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.now)

    asset = relationship("TargetAsset", back_populates="endpoints")

    def to_dict(self):
        try:
            params = json.loads(self.parameters) if self.parameters else []
        except Exception:
            params = [self.parameters] if self.parameters else []
        return {
            "id": self.id,
            "asset_id": self.asset_id,
            "method": self.method or "GET",
            "path": self.path or "/",
            "url": self.url or "",
            "auth_required": bool(self.auth_required),
            "parameters": params,
            "tested_status": self.tested_status or "UNTESTED",
            "notes": self.notes or "",
            "created_at": self.created_at.isoformat() if self.created_at else ""
        }


class OastEvent(Base):
    __tablename__ = "oast_events"
    __table_args__ = (
        Index("ix_oast_events_proj_id", "project", "id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    token = Column(String(64), nullable=False, index=True)
    vuln_type = Column(String(64), default="BLIND_CALLBACK")
    protocol = Column(String(16), default="HTTP")  # HTTP, DNS
    client_ip = Column(String(64), nullable=True)
    method = Column(String(16), default="GET")
    path = Column(Text, default="")
    request_headers = Column(Text, default="{}")
    query_params = Column(Text, default="{}")
    request_body = Column(Text, default="")
    description = Column(Text, default="")
    timestamp = Column(DateTime, default=datetime.now, index=True)

    def to_dict(self):
        try:
            hdrs = json.loads(self.request_headers) if self.request_headers else {}
        except Exception:
            hdrs = {}
        try:
            params = json.loads(self.query_params) if self.query_params else {}
        except Exception:
            params = {}
        return {
            "id": self.id,
            "project": self.project or "default",
            "token": self.token,
            "vuln_type": self.vuln_type or "BLIND_CALLBACK",
            "protocol": self.protocol or "HTTP",
            "client_ip": self.client_ip or "",
            "method": self.method or "GET",
            "path": self.path or "",
            "headers": hdrs,
            "query_params": params,
            "request_body": self.request_body or "",
            "description": self.description or "",
            "timestamp": self.timestamp.isoformat() if self.timestamp else ""
        }


class TestingHypothesis(Base):
    __tablename__ = "testing_hypotheses"
    __table_args__ = (
        Index("ix_hypotheses_proj_status", "project", "status"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    agent_id = Column(String(100), default="primary_agent", index=True)
    target = Column(String(255), nullable=False)  # Endpoint, URL, or host:port
    vuln_type = Column(String(64), default="GENERAL")  # BOLA, SQLI, SSRF, BAC, RACE, XSS, AUTH_BYPASS
    hypothesis = Column(Text, nullable=False)
    status = Column(String(32), default="PLANNED")  # PLANNED, TESTING, CONFIRMED, DISPROVEN, BLOCKED
    evidence_notes = Column(Text, default="")
    linked_log_id = Column(Integer, ForeignKey("http_logs.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self):
        return {
            "id": self.id,
            "project": self.project or "default",
            "agent_id": self.agent_id or "primary_agent",
            "target": self.target,
            "vuln_type": self.vuln_type or "GENERAL",
            "hypothesis": self.hypothesis,
            "status": self.status or "PLANNED",
            "evidence_notes": self.evidence_notes or "",
            "linked_log_id": self.linked_log_id,
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "updated_at": self.updated_at.isoformat() if self.updated_at else ""
        }


class InterceptionRule(Base):
    __tablename__ = "interception_rules"
    __table_args__ = (
        Index("ix_rules_proj_enabled", "project", "enabled"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    name = Column(String(128), nullable=False)
    project = Column(String(100), default="default", index=True)
    enabled = Column(Boolean, default=True)
    priority = Column(Integer, default=10)  # Lower number = higher priority
    rule_type = Column(String(32), default="REQUEST")  # REQUEST, RESPONSE, MOCK

    # Match criteria
    match_url = Column(String(255), default="*")  # regex or wildcard
    match_method = Column(String(32), default="*")  # GET, POST, or *
    match_header = Column(String(255), default="")  # e.g. "User-Agent: curl*" or header name
    match_body = Column(Text, default="")  # substring or regex

    # Action configuration
    action_type = Column(String(32), default="REPLACE_HEADER")  # REPLACE_HEADER, REMOVE_HEADER, REPLACE_BODY, REWRITE_URL, MOCK_RESPONSE
    action_target = Column(String(255), default="")  # Header name, target regex, or mock status code
    action_value = Column(Text, default="")  # Replacement value or mock response body
    action_extra = Column(Text, default="{}")  # JSON metadata (e.g. mock headers)

    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self):
        try:
            extra = json.loads(self.action_extra) if self.action_extra else {}
        except Exception:
            extra = {}
        return {
            "id": self.id,
            "name": self.name,
            "project": self.project or "default",
            "enabled": bool(self.enabled),
            "priority": self.priority or 10,
            "rule_type": self.rule_type or "REQUEST",
            "match_url": self.match_url or "*",
            "match_method": self.match_method or "*",
            "match_header": self.match_header or "",
            "match_body": self.match_body or "",
            "action_type": self.action_type or "REPLACE_HEADER",
            "action_target": self.action_target or "",
            "action_value": self.action_value or "",
            "action_extra": extra,
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "updated_at": self.updated_at.isoformat() if self.updated_at else ""
        }



class CampaignRecord(Base):
    __tablename__ = "campaign_records"
    __table_args__ = (
        Index("ix_campaign_proj_id", "project", "id"),
        Index("ix_campaign_cid", "campaign_id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    campaign_id = Column(String(64), unique=True, index=True, nullable=False)
    project = Column(String(100), default="default", index=True)
    status = Column(String(32), default="RUNNING", index=True)
    current_phase = Column(String(64), default="INITIALIZING")
    target_input = Column(Text, default="")
    started_at = Column(String(64), default="")
    completed_at = Column(String(64), nullable=True)
    report_json = Column(Text, default="{}")
    checkpoint_json = Column(Text, default="{}")  # Resumable track checkpoint state
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self):
        try:
            rep = json.loads(self.report_json) if self.report_json else {}
        except Exception:
            rep = {}
        try:
            rep["checkpoint"] = json.loads(self.checkpoint_json) if self.checkpoint_json else {}
        except Exception:
            rep["checkpoint"] = {}
        rep["campaign_id"] = self.campaign_id
        rep["project"] = self.project or "default"
        rep["status"] = self.status or "RUNNING"
        rep["current_phase"] = self.current_phase or "INITIALIZING"
        rep["target_input"] = self.target_input or ""
        rep["started_at"] = self.started_at or ""
        rep["completed_at"] = self.completed_at
        return rep


class FuzzerPayloadEntry(Base):
    __tablename__ = "fuzzer_payload_vault"
    __table_args__ = (
        Index("ix_payload_category_stack", "vuln_category", "tech_stack"),
        Index("ix_payload_context_category", "param_context", "vuln_category"),
        Index("ix_payload_source", "source"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    source = Column(String(64), default="PayloadsAllTheThings", index=True)  # PayloadsAllTheThings, SecLists, FuzzDB, PortSwigger, Custom
    vuln_category = Column(String(64), nullable=False, index=True)  # SQLI, XSS, SSTI, LFI, RCE, SSRF, PROTOTYPE_POLLUTION, OPEN_REDIRECT, XXE, CORS, GRAPHQL
    tech_stack = Column(String(64), default="ALL", index=True)  # ALL, PHP, NODE, PYTHON, JAVA, RUBY, ASPNET, GO, WORDPRESS, DJANGO, FLASK, SPRING, EXPRESS, LARAVEL
    param_context = Column(String(64), default="ALL", index=True)  # ALL, NUMERIC, STRING, PATH_FILE, URL_REDIRECT, CODE_TEMPLATE, JSON_OBJECT, AUTH_HEADER
    payload = Column(Text, nullable=False)
    description = Column(Text, default="")
    risk_level = Column(String(32), default="HIGH")  # LOW, MEDIUM, HIGH, CRITICAL
    tags = Column(String(255), default="")  # comma-separated: time-based, error-based, waf-bypass, oob, etc.
    waf_vendor = Column(String(64), default="ALL", index=True)  # ALL, Cloudflare, AWS WAF, Akamai, ModSecurity, Imperva / Incapsula
    is_active = Column(Boolean, default=True)
    success_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.now)

    def to_dict(self):
        return {
            "id": self.id,
            "source": self.source,
            "vuln_category": self.vuln_category,
            "tech_stack": self.tech_stack,
            "param_context": self.param_context,
            "payload": self.payload,
            "description": self.description or "",
            "risk_level": self.risk_level or "HIGH",
            "tags": [t.strip() for t in (self.tags or "").split(",") if t.strip()],
            "waf_vendor": self.waf_vendor or "ALL",
            "is_active": bool(self.is_active),
            "success_count": self.success_count or 0,
            "created_at": self.created_at.isoformat() if self.created_at else ""
        }


class WafProfile(Base):
    """Persistent adaptive WAF fingerprint + bandit strategy statistics per project/host."""
    __tablename__ = "waf_profiles"
    __table_args__ = (
        Index("ix_waf_profiles_proj_host", "project", "host"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    host = Column(String(255), default="", index=True)
    vendor = Column(String(128), default="UNKNOWN")
    confidence = Column(String(32), default="MEDIUM")
    detection_count = Column(Integer, default=1)
    stats_json = Column(Text, default="{}")  # {vuln_type: {strategy: {successes, failures, attempts}}}
    recommendations_json = Column(Text, default="[]")
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def get_stats(self) -> dict:
        try:
            data = json.loads(self.stats_json) if self.stats_json else {}
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def set_stats(self, stats: dict):
        self.stats_json = json.dumps(stats or {})

    def to_dict(self):
        try:
            recs = json.loads(self.recommendations_json) if self.recommendations_json else []
        except Exception:
            recs = []
        return {
            "id": self.id,
            "project": self.project or "default",
            "host": self.host or "",
            "vendor": self.vendor or "UNKNOWN",
            "confidence": self.confidence or "MEDIUM",
            "detection_count": self.detection_count or 1,
            "stats": self.get_stats(),
            "recommendations": recs,
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "updated_at": self.updated_at.isoformat() if self.updated_at else ""
        }


class FeatureNode(Base):
    """Normalized application feature extracted from routes, forms and observed traffic."""
    __tablename__ = "feature_nodes"
    __table_args__ = (
        Index("ix_feature_nodes_proj_key", "project", "feature_key"),
        Index("ix_feature_nodes_proj_kind", "project", "kind"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    host = Column(String(255), default="", index=True)
    feature_key = Column(String(255), nullable=False, index=True)
    name = Column(String(255), default="")
    kind = Column(String(64), default="ENDPOINT")  # ENDPOINT, WORKFLOW, RESOURCE, AUTH, FORM, ADMIN, API, SCRIPT, FEATURE
    method = Column(String(16), default="GET")
    route = Column(String(512), default="")
    params_json = Column(Text, default="[]")
    source = Column(String(64), default="ENDPOINT")  # ENDPOINT, HTTP_LOG, SPIDER, JS_MINE, WORKFLOW
    confidence = Column(String(16), default="MEDIUM")
    metadata_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self):
        try:
            params = json.loads(self.params_json) if self.params_json else []
        except Exception:
            params = []
        try:
            metadata = json.loads(self.metadata_json) if self.metadata_json else {}
        except Exception:
            metadata = {}
        return {
            "id": self.id,
            "project": self.project or "default",
            "host": self.host or "",
            "feature_key": self.feature_key,
            "name": self.name or self.feature_key,
            "kind": self.kind or "ENDPOINT",
            "method": self.method or "GET",
            "route": self.route or "",
            "params": params,
            "source": self.source or "ENDPOINT",
            "confidence": self.confidence or "MEDIUM",
            "metadata": metadata,
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "updated_at": self.updated_at.isoformat() if self.updated_at else ""
        }


class FeatureEdge(Base):
    """Directed relationship between two application features."""
    __tablename__ = "feature_edges"
    __table_args__ = (
        Index("ix_feature_edges_proj_src", "project", "src_key"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    src_key = Column(String(255), nullable=False, index=True)
    dst_key = Column(String(255), nullable=False, index=True)
    relation = Column(String(64), default="RELATED_TO")  # USES, FOLLOWS, REQUIRES_AUTH, PARENT_OF, TRIGGERS, MUTATES
    evidence = Column(Text, default="")
    weight = Column(Integer, default=1)
    created_at = Column(DateTime, default=datetime.now)

    def to_dict(self):
        return {
            "id": self.id,
            "project": self.project or "default",
            "src_key": self.src_key,
            "dst_key": self.dst_key,
            "relation": self.relation or "RELATED_TO",
            "evidence": self.evidence or "",
            "weight": self.weight or 1,
            "created_at": self.created_at.isoformat() if self.created_at else ""
        }


class ChainRule(Base):
    """Forward-chaining capability rule used to synthesize exploit chains."""
    __tablename__ = "chain_rules"
    __table_args__ = (
        Index("ix_chain_rules_enabled_priority", "enabled", "priority"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    name = Column(String(128), unique=True, index=True, nullable=False)
    project = Column(String(100), default="GLOBAL", index=True)
    enabled = Column(Boolean, default=True)
    priority = Column(Integer, default=100)
    description = Column(Text, default="")
    requires_json = Column(Text, default="[]")  # capability names required
    produces_json = Column(Text, default="[]")  # capability names derived
    severity = Column(String(16), default="HIGH")
    category = Column(String(64), default="CHAIN")
    crown_jewel_target = Column(Text, default="")
    hop_template_json = Column(Text, default="[]")
    created_at = Column(DateTime, default=datetime.now)

    def to_dict(self):
        def _load(raw, fallback):
            try:
                val = json.loads(raw) if raw else fallback
                return val if isinstance(val, list) else fallback
            except Exception:
                return fallback
        return {
            "id": self.id,
            "name": self.name,
            "project": self.project or "GLOBAL",
            "enabled": bool(self.enabled),
            "priority": self.priority or 100,
            "description": self.description or "",
            "requires": _load(self.requires_json, []),
            "produces": _load(self.produces_json, []),
            "severity": self.severity or "HIGH",
            "category": self.category or "CHAIN",
            "crown_jewel_target": self.crown_jewel_target or "",
            "hop_template": _load(self.hop_template_json, []),
            "created_at": self.created_at.isoformat() if self.created_at else ""
        }


class AgentTask(Base):
    """Durable task node for the autonomous engagement runtime (orchestrator -> sub-agent work graph)."""
    __tablename__ = "agent_tasks"
    __table_args__ = (
        Index("ix_agent_tasks_campaign_status", "campaign_id", "status", "priority"),
        Index("ix_agent_tasks_project_role", "project", "role", "status"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    task_id = Column(String(64), unique=True, index=True, nullable=False)
    campaign_id = Column(String(64), index=True, nullable=False, default="")
    parent_id = Column(String(64), nullable=True, index=True)
    project = Column(String(100), default="default", index=True)
    role = Column(String(64), default="recon", index=True)
    objective = Column(Text, default="")
    dedupe_key = Column(String(255), index=True, default="")
    inputs_json = Column(Text, default="{}")
    status = Column(String(24), default="PENDING", index=True)  # PENDING, RUNNING, DONE, FAILED, CANCELLED
    priority = Column(Integer, default=50)
    lease_owner = Column(String(128), nullable=True)
    lease_expires_at = Column(DateTime, nullable=True)
    attempts = Column(Integer, default=0)
    max_attempts = Column(Integer, default=2)
    result_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=datetime.now)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self, include_inputs: bool = True) -> dict:
        def _load(raw, fallback):
            try:
                val = json.loads(raw) if raw else fallback
                return val
            except Exception:
                return fallback
        out = {
            "task_id": self.task_id,
            "campaign_id": self.campaign_id,
            "parent_id": self.parent_id,
            "project": self.project or "default",
            "role": self.role,
            "objective": self.objective or "",
            "status": self.status,
            "priority": self.priority,
            "lease_owner": self.lease_owner,
            "attempts": self.attempts,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "result": _load(self.result_json, {}),
        }
        if include_inputs:
            out["inputs"] = _load(self.inputs_json, {})
        return out


class AgentArtifact(Base):
    """Durable artifact produced by an agent task (behavior anomaly, surface snapshot, plan, ...)."""
    __tablename__ = "agent_artifacts"
    __table_args__ = (
        Index("ix_agent_artifacts_campaign_kind", "campaign_id", "kind"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    campaign_id = Column(String(64), index=True, nullable=False, default="")
    task_id = Column(String(64), nullable=True, index=True)
    project = Column(String(100), default="default", index=True)
    kind = Column(String(64), default="note", index=True)
    payload_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=datetime.now)

    def to_dict(self) -> dict:
        try:
            payload = json.loads(self.payload_json) if self.payload_json else {}
        except Exception:
            payload = {}
        return {
            "id": self.id,
            "campaign_id": self.campaign_id,
            "task_id": self.task_id,
            "project": self.project or "default",
            "kind": self.kind,
            "payload": payload,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


def _run_migrations():
    """Safely adds newly introduced columns and high-performance indexes to existing SQLite tables."""
    import sqlite3
    con = None
    try:
        con = sqlite3.connect(DB_PATH)
        cur = con.cursor()
        cur.execute("PRAGMA table_info(projects)")
        proj_cols = [row[1] for row in cur.fetchall()]
        if "delay_ms" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN delay_ms INTEGER DEFAULT 0")
        if "upstream_proxy" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN upstream_proxy VARCHAR(255) DEFAULT ''")
        if "allow_internal_networks" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN allow_internal_networks BOOLEAN DEFAULT 1")
        if "verify_ssl" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN verify_ssl BOOLEAN DEFAULT 0")
        if "bola_matrix_enabled" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN bola_matrix_enabled BOOLEAN DEFAULT 1")

        cur.execute("PRAGMA table_info(http_logs)")
        log_cols = [row[1] for row in cur.fetchall()]
        if "agent_id" not in log_cols:
            cur.execute("ALTER TABLE http_logs ADD COLUMN agent_id VARCHAR(100) DEFAULT 'primary_agent'")
        if "proxy_attempts" not in log_cols:
            cur.execute("ALTER TABLE http_logs ADD COLUMN proxy_attempts INTEGER DEFAULT 1")
        if "command_id" not in log_cols:
            cur.execute("ALTER TABLE http_logs ADD COLUMN command_id INTEGER DEFAULT NULL")
            cur.execute("CREATE INDEX IF NOT EXISTS ix_http_logs_command_id ON http_logs(command_id)")

        cur.execute("PRAGMA table_info(active_sessions)")
        sess_cols = [row[1] for row in cur.fetchall()]
        if "identity_role" not in sess_cols:
            cur.execute("ALTER TABLE active_sessions ADD COLUMN identity_role VARCHAR(64) DEFAULT 'primary'")

        cur.execute("PRAGMA table_info(agent_command_logs)")
        cmd_cols = [row[1] for row in cur.fetchall()]
        if "script_content" not in cmd_cols:
            cur.execute("ALTER TABLE agent_command_logs ADD COLUMN script_content TEXT DEFAULT ''")

        cur.execute("PRAGMA table_info(findings)")
        finding_cols = [row[1] for row in cur.fetchall()]
        if "verification_status" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN verification_status VARCHAR(64) DEFAULT 'UNVERIFIED'")
        if "oracle_name" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN oracle_name VARCHAR(128) DEFAULT 'NONE'")
        if "parameter" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN parameter VARCHAR(255) DEFAULT NULL")
        if "payload" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN payload TEXT DEFAULT NULL")
        if "request_snapshot" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN request_snapshot TEXT DEFAULT NULL")
        if "oracle_meta" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN oracle_meta TEXT DEFAULT NULL")
        if "oracle_verdict" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN oracle_verdict VARCHAR(64) DEFAULT NULL")
        if "verified_at" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN verified_at DATETIME DEFAULT NULL")

        cur.execute("PRAGMA table_info(campaign_records)")
        camp_cols = [row[1] for row in cur.fetchall()]
        if "checkpoint_json" not in camp_cols:
            cur.execute("ALTER TABLE campaign_records ADD COLUMN checkpoint_json TEXT DEFAULT '{}'")

        cur.execute("PRAGMA table_info(fuzzer_payload_vault)")
        payload_cols = [row[1] for row in cur.fetchall()]
        if "waf_vendor" not in payload_cols:
            cur.execute("ALTER TABLE fuzzer_payload_vault ADD COLUMN waf_vendor VARCHAR(64) DEFAULT 'ALL'")

        # Performance Indexes for zero-lag filtering & sorting
        cur.execute("CREATE INDEX IF NOT EXISTS ix_http_logs_proj_id ON http_logs(project, id DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_http_logs_id_desc ON http_logs(id DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_http_logs_flag ON http_logs(flag_status)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_http_logs_method ON http_logs(method)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_agent_cmd_proj_id ON agent_command_logs(project, id DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_agent_cmd_id_desc ON agent_command_logs(id DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_agent_cmd_status ON agent_command_logs(status)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_captured_payloads_proj_id ON captured_payloads(project, id DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_captured_payloads_id_desc ON captured_payloads(id DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_captured_payloads_vuln_type ON captured_payloads(vuln_type)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_captured_payloads_outcome ON captured_payloads(outcome)")

        # Target Knowledge Graph & OAST indexes
        cur.execute("CREATE INDEX IF NOT EXISTS ix_target_assets_proj_host ON target_assets(project, host)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_target_services_asset_port ON target_services(asset_id, port)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_target_endpoints_asset_method ON target_endpoints(asset_id, method)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_oast_events_token ON oast_events(token)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_oast_events_proj_id ON oast_events(project, id DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_active_sessions_proj_dom_role ON active_sessions(project, domain, identity_role)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_ws_frames_proj_id ON ws_frame_logs(project, id DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_hypotheses_proj_status ON testing_hypotheses(project, status)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_rules_proj_enabled ON interception_rules(project, enabled)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_campaign_proj_id ON campaign_records(project, id DESC)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_campaign_cid ON campaign_records(campaign_id)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_payload_category_stack ON fuzzer_payload_vault(vuln_category, tech_stack)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_payload_context_category ON fuzzer_payload_vault(param_context, vuln_category)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_payload_source ON fuzzer_payload_vault(source)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_findings_verif_status ON findings(verification_status)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_findings_oracle ON findings(oracle_name)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_waf_profiles_proj_host ON waf_profiles(project, host)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_feature_nodes_proj_key ON feature_nodes(project, feature_key)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_feature_nodes_proj_kind ON feature_nodes(project, kind)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_feature_edges_proj_src ON feature_edges(project, src_key)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_chain_rules_enabled_priority ON chain_rules(enabled, priority)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_payload_waf_vendor ON fuzzer_payload_vault(waf_vendor)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_agent_tasks_campaign_status ON agent_tasks(campaign_id, status, priority)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_agent_tasks_project_role ON agent_tasks(project, role, status)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_agent_artifacts_campaign_kind ON agent_artifacts(campaign_id, kind)")
        con.commit()
    except Exception:
        pass
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


def init_db():
    """Create all database tables, perform schema migrations, and ensure default project exists with zero default guardrails."""
    Base.metadata.create_all(bind=engine)
    
    # Run column migrations for SQLite
    _run_migrations()

    # Auto-seed curated payload vault if empty
    try:
        from backend.payload_database import seed_github_payload_vault
        seed_github_payload_vault()
    except Exception:
        pass

    db = SessionLocal()
    try:
        default_proj = db.query(Project).filter(Project.name == "default").first()
        if not default_proj:
            db.add(Project(
                name="default",
                description="Default security testing workspace (unrestricted guardrails)",
                scope_enabled=False,
                allowed_hosts=json.dumps(["*"]),
                blocked_patterns=json.dumps([]),
                allow_internal_networks=True,
                verify_ssl=False,
                delay_ms=0,
                upstream_proxy=""
            ))
            db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


def get_db() -> Generator[Session, None, None]:
    """Dependency for obtaining a SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

