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
    Index,
    Float,
    UniqueConstraint
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, Session
from backend.security_utils import encrypt_secret, decrypt_secret


def _resolve_db_path() -> str:
    from backend.paths import get_db_path
    proxsynth_candidate = str(get_db_path())
    proxynth_candidate = os.path.join(os.path.dirname(proxsynth_candidate), "proxynth.db")
    if os.path.exists(proxsynth_candidate):
        return proxsynth_candidate
    if os.path.exists(proxynth_candidate) and not os.path.exists(proxsynth_candidate):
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

    # Strict / fail-closed default for projects created through onboarding API/UI
    strict_mode = Column(Boolean, default=False)
    lab_permissive = Column(Boolean, default=True)

    # Optional per-project mTLS upstream client certificate/key (encrypted at rest)
    client_cert_enc = Column(Text, default="")
    client_key_enc = Column(Text, default="")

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
            "bola_matrix_enabled": bool(self.bola_matrix_enabled if self.bola_matrix_enabled is not None else True),
            "strict_mode": bool(getattr(self, "strict_mode", False)),
            "lab_permissive": bool(getattr(self, "lab_permissive", True)),
            "mtls_configured": bool(getattr(self, "client_cert_enc", "") and getattr(self, "client_key_enc", "")),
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
    http_version = Column(String(16), default="HTTP/1.1")
    grpc_detected = Column(Boolean, default=False)
    h2_upgrade_requested = Column(Boolean, default=False)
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
            "http_version": getattr(self, "http_version", None) or "HTTP/1.1",
            "grpc_detected": bool(getattr(self, "grpc_detected", False)),
            "h2_upgrade_requested": bool(getattr(self, "h2_upgrade_requested", False)),
            "findings": [f.to_dict() for f in (self.findings or [])]
        }
        if include_body:
            data["request_body"] = self.request_body
            data["response_body"] = self.response_body
        return data


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    log_id = Column(Integer, ForeignKey("http_logs.id", ondelete="CASCADE"), nullable=True, index=True)
    evidence_id = Column(String(64), nullable=True, index=True)
    platform = Column(String(24), default="WEB", index=True)
    control_ref = Column(String(128), default="")
    mitre_attack_id = Column(String(32), default="")
    iec62443_ref = Column(String(64), default="")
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
    # Manual/operator findings have no HttpLog/EvidenceRecord; store their project explicitly.
    project = Column(String(100), default="", index=True)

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
            "evidence_id": self.evidence_id,
            "platform": self.platform or "WEB",
            "control_ref": self.control_ref or "",
            "mitre_attack_id": self.mitre_attack_id or "",
            "iec62443_ref": self.iec62443_ref or "",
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
            "verified_at": self.verified_at.isoformat() if self.verified_at else None,
            "project": getattr(self, "project", "") or ""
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
    asset_type = Column(String(32), default="")
    platform = Column(String(24), default="WEB")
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
            "asset_type": self.asset_type or "",
            "platform": self.platform or "WEB",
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
    transport = Column(String(16), default="tcp")
    tls = Column(Boolean, default=False)
    product = Column(String(128), default="")
    version = Column(String(64), default="")
    metadata_json = Column(Text, default="{}")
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
            "transport": self.transport or "tcp",
            "tls": bool(self.tls),
            "product": self.product or "",
            "version": self.version or "",
            "metadata": _loads(self.metadata_json, {}),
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


class WorkflowRecord(Base):
    """Persisted inferred multi-step business workflow with enriched steps, invariants and test candidates."""
    __tablename__ = "workflow_records"
    __table_args__ = (
        UniqueConstraint("project", "workflow_id", name="uq_workflow_records_project_workflow"),
        Index("ix_workflow_records_proj_wf", "project", "workflow_id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    workflow_id = Column(String(512), nullable=False)
    host = Column(String(255), default="")
    root_path = Column(String(512), default="")
    name = Column(String(255), default="")
    steps_json = Column(Text, default="[]")
    roles_json = Column(Text, default="[]")
    entities_json = Column(Text, default="[]")
    state_fields_json = Column(Text, default="[]")
    numeric_fields_json = Column(Text, default="[]")
    owner_fields_json = Column(Text, default="[]")
    invariants_json = Column(Text, default="[]")
    candidates_json = Column(Text, default="[]")
    observations_json = Column(Text, default="[]")
    confidence = Column(String(16), default="MEDIUM")
    source = Column(String(32), default="TRAFFIC")
    score = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self):
        def _load(raw, fallback):
            try:
                val = json.loads(raw) if raw else fallback
                return val if isinstance(val, list) else fallback
            except Exception:
                return fallback

        return {
            "id": self.id,
            "project": self.project or "default",
            "workflow_id": self.workflow_id,
            "host": self.host or "",
            "root_path": self.root_path or "",
            "name": self.name or "",
            "steps": _load(self.steps_json, []),
            "roles": _load(self.roles_json, []),
            "entities": _load(self.entities_json, []),
            "state_fields": _load(self.state_fields_json, []),
            "numeric_fields": _load(self.numeric_fields_json, []),
            "owner_fields": _load(self.owner_fields_json, []),
            "invariants": _load(self.invariants_json, []),
            "candidates": _load(self.candidates_json, []),
            "observations": _load(self.observations_json, []),
            "confidence": self.confidence or "MEDIUM",
            "source": self.source or "TRAFFIC",
            "score": self.score or 0,
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "updated_at": self.updated_at.isoformat() if self.updated_at else "",
        }


class GraphEdge(Base):
    """Unified relationship edge for the multi-target attack surface graph.

    Connects typed node keys (host:<host>, service:<host>:<port>/<proto>,
    endpoint:<id>, ad:<object>, domain:<fqdn>, feature:<key>, finding:<id>,
    share:<host>:<name>, identity:<name>) with provenance (tool + evidence).
    ``derived`` marks computed projection edges that are rebuilt by
    backend.graph_builder; collector edges persist.
    """
    __tablename__ = "graph_edges"
    __table_args__ = (
        Index("ix_graph_edges_proj_rel", "project", "relation"),
        Index("ix_graph_edges_proj_src", "project", "src_key"),
        Index("ix_graph_edges_proj_dst", "project", "dst_key"),
        UniqueConstraint("project", "src_key", "dst_key", "relation", name="uq_graph_edges_project_relation"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    src_type = Column(String(32), default="")
    src_key = Column(String(512), nullable=False, index=True)
    dst_type = Column(String(32), default="")
    dst_key = Column(String(512), nullable=False, index=True)
    relation = Column(String(64), nullable=False, index=True)
    confidence = Column(Float, default=0.8)
    source_tool = Column(String(96), default="")
    evidence_id = Column(String(64), default="", index=True)
    metadata_json = Column(Text, default="{}")
    derived = Column(Boolean, default=False)
    first_seen = Column(DateTime, default=datetime.now)
    last_seen = Column(DateTime, default=datetime.now)

    def to_dict(self):
        try:
            md = json.loads(self.metadata_json) if self.metadata_json else {}
        except Exception:
            md = {}
        return {
            "id": self.id,
            "project": self.project or "default",
            "campaign_id": self.campaign_id or "",
            "src_type": self.src_type or "",
            "src_key": self.src_key,
            "dst_type": self.dst_type or "",
            "dst_key": self.dst_key,
            "source": self.src_key,
            "target": self.dst_key,
            "relation": (self.relation or "RELATED_TO").upper(),
            "confidence": round(float(self.confidence if self.confidence is not None else 0.8), 3),
            "source_tool": self.source_tool or "",
            "evidence_id": self.evidence_id or "",
            "metadata": md,
            "derived": bool(self.derived),
            "first_seen": self.first_seen.isoformat() if self.first_seen else "",
            "last_seen": self.last_seen.isoformat() if self.last_seen else "",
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


# ---------------------------------------------------------------------------
# Cross-domain foundation (multi-domain expansion)
# ---------------------------------------------------------------------------

import uuid as _uuid


def _uuid4() -> str:
    return str(_uuid.uuid4())


def _row_to_dict(row) -> dict:
    out = {}
    for col in row.__table__.columns:
        val = getattr(row, col.name)
        if isinstance(val, datetime):
            out[col.name] = val.isoformat()
        else:
            out[col.name] = val
    return out


def _loads(raw, fallback):
    if raw is None:
        return fallback
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return fallback


class EvidenceRecord(Base):
    """Hash-verified proof for any domain (HTTP, network, AD, mobile, firmware, OT)."""
    __tablename__ = "evidence_records"
    __table_args__ = (
        Index("ix_evidence_proj_campaign", "project", "campaign_id"),
        Index("ix_evidence_sha_project", "project", "sha256"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    evidence_id = Column(String(64), unique=True, index=True, default=_uuid4, nullable=False)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    kind = Column(String(48), default="TOOL_OUTPUT", index=True)
    platform = Column(String(24), default="WEB", index=True)
    target_ref = Column(Text, default="")
    sha256 = Column(String(64), default="", index=True)
    path = Column(Text, default="")
    size_bytes = Column(Integer, default=0)
    mime = Column(String(96), default="text/plain")
    summary_json = Column(Text, default="{}")
    raw_excerpt = Column(Text, default="")
    tool = Column(String(96), default="")
    tool_version = Column(String(96), default="")
    created_by = Column(String(96), default="")
    created_at = Column(DateTime, default=datetime.now)

    def to_dict(self, include_excerpt: bool = False) -> dict:
        out = {
            "id": self.id,
            "evidence_id": self.evidence_id,
            "project": self.project,
            "campaign_id": self.campaign_id,
            "kind": self.kind,
            "platform": self.platform,
            "target_ref": self.target_ref,
            "sha256": self.sha256,
            "path": self.path,
            "size_bytes": self.size_bytes,
            "mime": self.mime,
            "summary": _loads(self.summary_json, {}),
            "tool": self.tool,
            "tool_version": self.tool_version,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_excerpt:
            out["raw_excerpt"] = (self.raw_excerpt or "")[:2000]
        return out


class ProtocolExchange(Base):
    """Raw request/response exchange for non-HTTP protocols (SMB, LDAP, Modbus, ...)."""
    __tablename__ = "protocol_exchanges"
    __table_args__ = (Index("ix_protocol_exchanges_proj", "project", "id"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    exchange_id = Column(String(64), unique=True, index=True, default=_uuid4, nullable=False)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    evidence_id = Column(String(64), default="", index=True)
    src = Column(String(128), default="")
    dst = Column(String(128), default="", index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(32), default="")
    transport = Column(String(16), default="tcp")
    request_b64 = Column(Text, default="")
    response_b64 = Column(Text, default="")
    parsed_json = Column(Text, default="{}")
    status = Column(String(48), default="")
    duration_ms = Column(Integer, default=0)
    tool = Column(String(96), default="")
    tool_version = Column(String(64), default="")
    created_at = Column(DateTime, default=datetime.now)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "exchange_id": self.exchange_id,
            "project": self.project,
            "campaign_id": self.campaign_id,
            "evidence_id": self.evidence_id,
            "src": self.src,
            "dst": self.dst,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "transport": self.transport,
            "parsed": _loads(self.parsed_json, {}),
            "status": self.status,
            "duration_ms": self.duration_ms,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class EngagementScope(Base):
    __tablename__ = "engagement_scopes"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project = Column(String(100), unique=True, index=True, nullable=False)
    allowed_cidrs = Column(Text, default="[]")
    denied_cidrs = Column(Text, default="[]")
    allowed_ports = Column(Text, default="[]")
    allowed_domains = Column(Text, default="[]")
    denied_domains = Column(Text, default="[]")
    allowed_sid_prefixes = Column(Text, default="[]")
    allowed_packages = Column(Text, default="[]")
    allowed_package_cert_hashes = Column(Text, default="[]")
    allowed_firmware_hashes = Column(Text, default="[]")
    allowed_ot_endpoints = Column(Text, default="[]")
    ot_write_policy = Column(String(24), default="read_only")
    ot_register_ranges = Column(Text, default="[]")
    device_serials = Column(Text, default="[]")
    # "allow" (legacy permissive) or "deny" (strict fail-closed when allowlists are empty)
    default_policy = Column(String(16), default="allow")
    strict_mode = Column(Boolean, default=False)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self) -> dict:
        return {
            "project": self.project,
            "allowed_cidrs": _loads(self.allowed_cidrs, []),
            "denied_cidrs": _loads(self.denied_cidrs, []),
            "allowed_ports": _loads(self.allowed_ports, []),
            "allowed_domains": _loads(self.allowed_domains, []),
            "denied_domains": _loads(self.denied_domains, []),
            "allowed_sid_prefixes": _loads(self.allowed_sid_prefixes, []),
            "allowed_packages": _loads(self.allowed_packages, []),
            "allowed_package_cert_hashes": _loads(self.allowed_package_cert_hashes, []),
            "allowed_firmware_hashes": _loads(self.allowed_firmware_hashes, []),
            "allowed_ot_endpoints": _loads(self.allowed_ot_endpoints, []),
            "ot_write_policy": self.ot_write_policy or "read_only",
            "ot_register_ranges": _loads(self.ot_register_ranges, []),
            "device_serials": _loads(self.device_serials, []),
            "default_policy": self.default_policy or "allow",
            "strict_mode": bool(self.strict_mode) if self.strict_mode is not None else False,
        }


class EngagementInput(Base):
    __tablename__ = "engagement_inputs"
    __table_args__ = (Index("ix_engagement_inputs_proj", "project", "campaign_id"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    input_type = Column(String(32), default="")  # apk, ipa, firmware, pcap, uri, host
    path_or_uri = Column(Text, default="")
    sha256 = Column(String(64), default="", index=True)
    size_bytes = Column(Integer, default=0)
    metadata_json = Column(Text, default="{}")
    scope_checked = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.now)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "project": self.project,
            "campaign_id": self.campaign_id,
            "input_type": self.input_type,
            "path_or_uri": self.path_or_uri,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "metadata": _loads(self.metadata_json, {}),
            "scope_checked": bool(self.scope_checked),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class DomainCoverageCell(Base):
    __tablename__ = "domain_coverage_cells"
    __table_args__ = (
        Index("ix_domain_cov_proj_domain", "project", "domain", "status"),
        Index("ix_domain_cov_key", "project", "domain", "target_kind", "target_id", "category"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    domain = Column(String(24), default="NETWORK", index=True)
    target_id = Column(String(128), default="", index=True)
    target_kind = Column(String(32), default="")
    category = Column(String(64), default="", index=True)
    std_control = Column(String(128), default="")
    status = Column(String(32), default="UNTESTED", index=True)
    claimed_by = Column(String(96), default="")
    claimed_at = Column(String(64), default="")
    lease_expires_at = Column(String(64), default="")
    attempts = Column(Integer, default=0)
    evidence_id = Column(String(64), default="")
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "project": self.project,
            "campaign_id": self.campaign_id,
            "domain": self.domain,
            "target_id": self.target_id,
            "target_kind": self.target_kind,
            "category": self.category,
            "std_control": self.std_control,
            "status": self.status,
            "claimed_by": self.claimed_by,
            "claimed_at": self.claimed_at,
            "lease_expires_at": self.lease_expires_at,
            "attempts": self.attempts or 0,
            "evidence_id": self.evidence_id,
            "notes": self.notes or "",
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class ToolCapability(Base):
    __tablename__ = "tool_capabilities"
    __table_args__ = (Index("ix_tool_capabilities_bin_proj", "binary", "project"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    tool = Column(String(96), default="", index=True)
    binary = Column(String(96), default="", index=True)
    version = Column(String(96), default="")
    path = Column(Text, default="")
    source = Column(String(32), default="")  # apt|pipx|preinstalled|fallback
    status = Column(String(32), default="")  # ready|installed|fallback|missing|unavailable
    project = Column(String(100), default="default", index=True)
    installed_at = Column(DateTime, default=datetime.now)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "tool": self.tool,
            "binary": self.binary,
            "version": self.version,
            "path": self.path,
            "source": self.source,
            "status": self.status,
            "project": self.project,
            "installed_at": self.installed_at.isoformat() if self.installed_at else None,
        }


class CveRecord(Base):
    __tablename__ = "cve_records"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    cve_id = Column(String(32), default="", index=True)
    cpe = Column(String(255), default="", index=True)
    vendor = Column(String(128), default="", index=True)
    product = Column(String(128), default="", index=True)
    version_start = Column(String(64), default="")
    version_end = Column(String(64), default="")
    severity = Column(String(32), default="MEDIUM")
    cvss = Column(String(16), default="")
    summary = Column(Text, default="")
    source = Column(String(64), default="local")

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class ADObject(Base):
    __tablename__ = "ad_objects"
    __table_args__ = (Index("ix_ad_objects_proj_domain", "project", "domain"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    domain = Column(String(255), default="", index=True)
    object_type = Column(String(32), default="user", index=True)
    name = Column(String(255), default="")
    samaccountname = Column(String(255), default="", index=True)
    dn = Column(Text, default="")
    sid = Column(String(128), default="", index=True)
    spn = Column(Text, default="")
    flags_json = Column(Text, default="{}")
    description = Column(Text, default="")

    def to_dict(self) -> dict:
        out = _row_to_dict(self)
        out["flags"] = _loads(self.flags_json, {})
        out.pop("flags_json", None)
        return out


class ADEdge(Base):
    __tablename__ = "ad_edges"
    __table_args__ = (Index("ix_ad_edges_proj", "project", "relation"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    src = Column(String(512), default="", index=True)
    dst = Column(String(512), default="", index=True)
    relation = Column(String(64), default="", index=True)
    metadata_json = Column(Text, default="{}")

    def to_dict(self) -> dict:
        out = _row_to_dict(self)
        out["metadata"] = _loads(self.metadata_json, {})
        out.pop("metadata_json", None)
        return out


class ADCertificateTemplate(Base):
    __tablename__ = "ad_certificate_templates"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    name = Column(String(255), default="", index=True)
    esc_flags = Column(Text, default="[]")
    enrollment_rights = Column(Text, default="[]")
    raw_json = Column(Text, default="{}")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "esc_flags": _loads(self.esc_flags, []),
            "enrollment_rights": _loads(self.enrollment_rights, []),
        }


class ADDomainInfo(Base):
    __tablename__ = "ad_domain_info"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    domain = Column(String(255), default="", index=True)
    functional_level = Column(String(64), default="")
    password_policy_json = Column(Text, default="{}")
    signing = Column(String(64), default="")
    trusts_json = Column(Text, default="[]")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "domain": self.domain,
            "functional_level": self.functional_level,
            "password_policy": _loads(self.password_policy_json, {}),
            "signing": self.signing,
            "trusts": _loads(self.trusts_json, []),
        }


class MobileApp(Base):
    __tablename__ = "mobile_apps"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    package = Column(String(255), default="", index=True)
    platform = Column(String(24), default="android")
    version = Column(String(64), default="")
    app_label = Column(String(255), default="")
    path = Column(Text, default="")
    sha256 = Column(String(64), default="")
    debuggable = Column(Boolean, default=False)
    allow_backup = Column(Boolean, default=False)
    uses_cleartext = Column(Boolean, default=False)
    min_sdk = Column(String(16), default="")
    target_sdk = Column(String(16), default="")

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class MobileComponent(Base):
    __tablename__ = "mobile_components"
    __table_args__ = (Index("ix_mobile_comp_app", "app_id", "type"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    app_id = Column(Integer, default=0, index=True)
    type = Column(String(32), default="activity")
    name = Column(String(512), default="")
    exported = Column(Boolean, default=False)
    intent_filters_json = Column(Text, default="[]")
    deep_links_json = Column(Text, default="[]")
    permission = Column(String(255), default="")
    evidence_id = Column(String(64), default="")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "app_id": self.app_id,
            "type": self.type,
            "name": self.name,
            "exported": bool(self.exported),
            "intent_filters": _loads(self.intent_filters_json, []),
            "deep_links": _loads(self.deep_links_json, []),
            "permission": self.permission,
            "evidence_id": self.evidence_id,
        }


class MobilePermission(Base):
    __tablename__ = "mobile_permissions"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    app_id = Column(Integer, default=0, index=True)
    name = Column(String(255), default="")
    protection_level = Column(String(64), default="")

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class MobileSession(Base):
    __tablename__ = "mobile_sessions"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    app_id = Column(Integer, default=0, index=True)
    device_serial = Column(String(128), default="")
    device_mode = Column(String(32), default="emulator")
    frida_script = Column(Text, default="")
    logcat_path = Column(Text, default="")
    screenshot_path = Column(Text, default="")
    evidence_id = Column(String(64), default="")

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class FirmwareImage(Base):
    __tablename__ = "firmware_images"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="", index=True)
    path = Column(Text, default="")
    filename = Column(String(255), default="")
    sha256 = Column(String(64), default="", index=True)
    vendor = Column(String(128), default="")
    model = Column(String(128), default="")
    version = Column(String(64), default="")
    format = Column(String(64), default="")
    extraction_status = Column(String(32), default="pending")
    rootfs_path = Column(Text, default="")
    evidence_id = Column(String(64), default="")

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class FirmwareComponent(Base):
    __tablename__ = "firmware_components"
    __table_args__ = (Index("ix_fw_comp_image", "image_id", "name"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    image_id = Column(Integer, default=0, index=True)
    type = Column(String(32), default="binary")
    name = Column(String(255), default="")
    version = Column(String(64), default="")
    path = Column(Text, default="")
    arch = Column(String(32), default="")
    checksec_json = Column(Text, default="{}")
    cpe = Column(String(255), default="")

    def to_dict(self) -> dict:
        out = _row_to_dict(self)
        out["checksec"] = _loads(self.checksec_json, {})
        out.pop("checksec_json", None)
        return out


class FirmwareVulnerability(Base):
    __tablename__ = "firmware_vulnerabilities"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    image_id = Column(Integer, default=0, index=True)
    component_id = Column(Integer, default=0, index=True)
    component_name = Column(String(255), default="")
    cve_id = Column(String(32), default="", index=True)
    source = Column(String(32), default="sbom")
    severity = Column(String(32), default="MEDIUM")
    cpe = Column(String(255), default="")

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class FirmwareSecret(Base):
    __tablename__ = "firmware_secrets"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    image_id = Column(Integer, default=0, index=True)
    kind = Column(String(48), default="password")
    location = Column(Text, default="")
    value_hash = Column(String(64), default="")
    redacted_value = Column(String(128), default="")
    evidence_id = Column(String(64), default="")

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class FirmwareUpdate(Base):
    __tablename__ = "firmware_updates"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    image_id = Column(Integer, default=0, index=True)
    url = Column(Text, default="")
    transport = Column(String(16), default="")
    signature_verified = Column(Boolean, nullable=True)
    mechanism = Column(Text, default="")

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class OTDevice(Base):
    __tablename__ = "ot_devices"
    __table_args__ = (Index("ix_ot_devices_proj_ip", "project", "ip"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    ip = Column(String(64), default="", index=True)
    mac = Column(String(32), default="")
    vendor = Column(String(128), default="")
    model = Column(String(128), default="")
    firmware_version = Column(String(64), default="")
    protocols = Column(Text, default="[]")
    purdue_level = Column(String(16), default="")
    services_json = Column(Text, default="[]")
    evidence_id = Column(String(64), default="")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ip": self.ip,
            "mac": self.mac,
            "vendor": self.vendor,
            "model": self.model,
            "firmware_version": self.firmware_version,
            "protocols": _loads(self.protocols, []),
            "purdue_level": self.purdue_level,
            "services": _loads(self.services_json, []),
            "evidence_id": self.evidence_id,
        }


class OTEndpoint(Base):
    __tablename__ = "ot_endpoints"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    device_id = Column(Integer, default=0, index=True)
    ip = Column(String(64), default="")
    port = Column(Integer, default=0)
    protocol = Column(String(32), default="")

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class OTPointMap(Base):
    __tablename__ = "ot_point_maps"

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    device_id = Column(Integer, default=0, index=True)
    function = Column(String(32), default="holding_register")
    address_start = Column(Integer, default=0)
    address_end = Column(Integer, default=0)
    access = Column(String(16), default="r")
    observed_value = Column(Text, default="")
    scope_allowed = Column(Boolean, default=False)

    def to_dict(self) -> dict:
        return _row_to_dict(self)


class OTFlow(Base):
    __tablename__ = "ot_flows"
    __table_args__ = (Index("ix_ot_flows_proj", "project", "dst"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    src = Column(String(64), default="")
    dst = Column(String(64), default="")
    protocol = Column(String(32), default="")
    function_codes = Column(Text, default="[]")
    packet_count = Column(Integer, default=0)
    pcap_ref = Column(String(64), default="")
    anomaly = Column(String(128), default="")

    def to_dict(self) -> dict:
        out = _row_to_dict(self)
        out["function_codes"] = _loads(self.function_codes, [])
        return out


class HitlApproval(Base):
    """Human-in-the-Loop approval requests for high-risk actions."""
    __tablename__ = "hitl_approvals"
    __table_args__ = (Index("ix_hitl_proj_status", "project", "status"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    request_id = Column(String(64), unique=True, index=True, default=_uuid4, nullable=False)
    project = Column(String(100), default="default", index=True)
    campaign_id = Column(String(64), default="")
    action_type = Column(String(64), default="")
    target = Column(Text, default="")
    risk_level = Column(String(16), default="HIGH")
    details_json = Column(Text, default="{}")
    action_fingerprint = Column(String(64), default="", index=True)
    status = Column(String(16), default="PENDING", index=True)  # PENDING, APPROVED, DENIED, EXPIRED, CONSUMED
    requested_by = Column(String(96), default="agent")
    decided_by = Column(String(96), default="")
    reason = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.now)
    decided_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)
    consumed_at = Column(DateTime, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "request_id": self.request_id,
            "project": self.project,
            "campaign_id": self.campaign_id,
            "action_type": self.action_type,
            "target": self.target,
            "risk_level": self.risk_level,
            "details": _loads(self.details_json, {}),
            "action_fingerprint": self.action_fingerprint or "",
            "status": self.status,
            "requested_by": self.requested_by,
            "decided_by": self.decided_by,
            "reason": self.reason,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "decided_at": self.decided_at.isoformat() if self.decided_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "consumed_at": self.consumed_at.isoformat() if self.consumed_at else None,
        }


class EngagementAuditLog(Base):
    """Append-only, SHA-256 hash-chained engagement audit trail."""
    __tablename__ = "engagement_audit_logs"
    __table_args__ = (Index("ix_audit_log_proj_id", "project", "id"),)

    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    project = Column(String(100), default="default", index=True)
    actor_type = Column(String(24), default="SYSTEM")  # OPERATOR / AI_AGENT / SYSTEM
    actor_id = Column(String(128), default="")
    action = Column(String(128), default="")
    resource_type = Column(String(64), default="")
    resource_id = Column(String(128), default="")
    details_json = Column(Text, default="{}")
    prev_hash = Column(String(64), default="")
    entry_hash = Column(String(64), default="")
    created_at = Column(DateTime, default=datetime.now)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "project": self.project,
            "actor_type": self.actor_type,
            "actor_id": self.actor_id,
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "details": _loads(self.details_json, {}),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ProjectHeader(Base):
    """Per-project custom HTTP header injected into outbound requests (encrypted at rest)."""
    __tablename__ = "project_headers"
    __table_args__ = (
        UniqueConstraint("project", "name", name="uq_project_headers_project_name"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    project = Column(String(100), index=True, nullable=False)
    name = Column(String(128), nullable=False)
    value_enc = Column(Text, default="")
    match_patterns_json = Column(Text, default="[]")
    is_secret = Column(Boolean, default=False)
    enabled = Column(Boolean, default=True)
    priority = Column(Integer, default=50)
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self, include_value: bool = False) -> dict:
        try:
            plaintext = decrypt_secret(self.value_enc or "")
        except Exception:
            plaintext = ""
        has_value = bool(self.value_enc)
        patterns = _loads(self.match_patterns_json, [])
        if not isinstance(patterns, list):
            patterns = []
        is_secret = bool(self.is_secret)
        if is_secret and not include_value:
            value_preview = "***" if has_value else ""
        else:
            value_preview = plaintext
        data = {
            "id": self.id,
            "project": self.project or "default",
            "name": self.name,
            "value_preview": value_preview,
            "has_value": has_value,
            "host_patterns": patterns,
            "match_patterns": patterns,
            "is_secret": is_secret,
            "enabled": bool(self.enabled) if self.enabled is not None else True,
            "priority": self.priority if self.priority is not None else 50,
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "updated_at": self.updated_at.isoformat() if self.updated_at else "",
        }
        if include_value:
            data["value"] = plaintext
        return data


class BountyProgram(Base):
    """Imported bug bounty program scope (one row per project)."""
    __tablename__ = "bounty_programs"
    __table_args__ = (
        Index("ix_bounty_programs_project", "project"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    project = Column(String(100), unique=True, nullable=False)
    platform = Column(String(32), default="generic")
    program_name = Column(String(255), default="")
    program_url = Column(Text, default="")
    in_scope_json = Column(Text, default="[]")
    out_of_scope_json = Column(Text, default="[]")
    metadata_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)

    def to_dict(self) -> dict:
        in_scope = _loads(self.in_scope_json, [])
        if not isinstance(in_scope, list):
            in_scope = []
        out_of_scope = _loads(self.out_of_scope_json, [])
        if not isinstance(out_of_scope, list):
            out_of_scope = []
        metadata = _loads(self.metadata_json, {})
        if not isinstance(metadata, dict):
            metadata = {}
        counts = metadata.get("counts", {})
        if not isinstance(counts, dict):
            counts = {}
        return {
            "id": self.id,
            "project": self.project or "default",
            "platform": self.platform or "generic",
            "program_name": self.program_name or "",
            "program_url": self.program_url or "",
            "in_scope": in_scope,
            "out_of_scope": out_of_scope,
            "metadata": metadata,
            "counts": counts,
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "updated_at": self.updated_at.isoformat() if self.updated_at else "",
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
        if "strict_mode" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN strict_mode BOOLEAN DEFAULT 0")
        if "lab_permissive" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN lab_permissive BOOLEAN DEFAULT 1")
        if "client_cert_enc" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN client_cert_enc TEXT DEFAULT ''")
        if "client_key_enc" not in proj_cols:
            cur.execute("ALTER TABLE projects ADD COLUMN client_key_enc TEXT DEFAULT ''")

        try:
            cur.execute("PRAGMA table_info(engagement_scopes)")
            es_cols = [row[1] for row in cur.fetchall()]
            if es_cols and "default_policy" not in es_cols:
                cur.execute("ALTER TABLE engagement_scopes ADD COLUMN default_policy VARCHAR(16) DEFAULT 'allow'")
            if es_cols and "strict_mode" not in es_cols:
                cur.execute("ALTER TABLE engagement_scopes ADD COLUMN strict_mode BOOLEAN DEFAULT 0")
            if es_cols and "denied_domains" not in es_cols:
                cur.execute("ALTER TABLE engagement_scopes ADD COLUMN denied_domains TEXT DEFAULT '[]'")
        except Exception:
            pass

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
        if finding_cols and "project" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN project VARCHAR(100) DEFAULT ''")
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
        if "evidence_id" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN evidence_id VARCHAR(64) DEFAULT NULL")
        if "platform" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN platform VARCHAR(24) DEFAULT 'WEB'")
        if "control_ref" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN control_ref VARCHAR(128) DEFAULT ''")
        if "mitre_attack_id" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN mitre_attack_id VARCHAR(32) DEFAULT ''")
        if "iec62443_ref" not in finding_cols:
            cur.execute("ALTER TABLE findings ADD COLUMN iec62443_ref VARCHAR(64) DEFAULT ''")

        # Make findings.log_id nullable (SQLite requires table rebuild)
        try:
            cur.execute("PRAGMA table_info(findings)")
            f_info = cur.fetchall()
            log_col = [r for r in f_info if r[1] == "log_id"]
            if log_col and int(log_col[0][3] or 0) == 1:
                cur.execute("PRAGMA foreign_keys=OFF")
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS findings_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        log_id INTEGER,
                        project VARCHAR(100) DEFAULT '',
                        evidence_id VARCHAR(64),
                        platform VARCHAR(24) DEFAULT 'WEB',
                        control_ref VARCHAR(128) DEFAULT '',
                        mitre_attack_id VARCHAR(32) DEFAULT '',
                        iec62443_ref VARCHAR(64) DEFAULT '',
                        title VARCHAR(255) NOT NULL,
                        severity VARCHAR(32) NOT NULL,
                        category VARCHAR(255) NOT NULL,
                        evidence TEXT,
                        description TEXT,
                        remediation TEXT,
                        verification_status VARCHAR(64) DEFAULT 'UNVERIFIED',
                        oracle_name VARCHAR(128) DEFAULT 'NONE',
                        parameter VARCHAR(255),
                        payload TEXT,
                        request_snapshot TEXT,
                        oracle_meta TEXT,
                        oracle_verdict VARCHAR(64),
                        verified_at DATETIME,
                        FOREIGN KEY(log_id) REFERENCES http_logs (id) ON DELETE CASCADE
                    )
                """)
                old_cols = [r[1] for r in f_info]
                common = [c for c in (
                    "id", "log_id", "project", "evidence_id", "platform", "control_ref", "mitre_attack_id",
                    "iec62443_ref", "title", "severity", "category", "evidence", "description",
                    "remediation", "verification_status", "oracle_name", "parameter", "payload",
                    "request_snapshot", "oracle_meta", "oracle_verdict", "verified_at",
                ) if c in old_cols]
                cur.execute(
                    f"INSERT INTO findings_new ({','.join(common)}) SELECT {','.join(common)} FROM findings"
                )
                cur.execute("DROP TABLE findings")
                cur.execute("ALTER TABLE findings_new RENAME TO findings")
                cur.execute("CREATE INDEX IF NOT EXISTS ix_findings_log_id ON findings(log_id)")
                cur.execute("CREATE INDEX IF NOT EXISTS ix_findings_evidence_id ON findings(evidence_id)")
                cur.execute("CREATE INDEX IF NOT EXISTS ix_findings_platform ON findings(platform)")
        except Exception:
            pass

        cur.execute("PRAGMA table_info(target_assets)")
        asset_cols = [row[1] for row in cur.fetchall()]
        if "asset_type" not in asset_cols:
            cur.execute("ALTER TABLE target_assets ADD COLUMN asset_type VARCHAR(32) DEFAULT ''")
        if "platform" not in asset_cols:
            cur.execute("ALTER TABLE target_assets ADD COLUMN platform VARCHAR(24) DEFAULT 'WEB'")

        cur.execute("PRAGMA table_info(target_services)")
        svc_cols = [row[1] for row in cur.fetchall()]
        if "transport" not in svc_cols:
            cur.execute("ALTER TABLE target_services ADD COLUMN transport VARCHAR(16) DEFAULT 'tcp'")
        if "tls" not in svc_cols:
            cur.execute("ALTER TABLE target_services ADD COLUMN tls BOOLEAN DEFAULT 0")
        if "product" not in svc_cols:
            cur.execute("ALTER TABLE target_services ADD COLUMN product VARCHAR(128) DEFAULT ''")
        if "version" not in svc_cols:
            cur.execute("ALTER TABLE target_services ADD COLUMN version VARCHAR(64) DEFAULT ''")
        if "metadata_json" not in svc_cols:
            cur.execute("ALTER TABLE target_services ADD COLUMN metadata_json TEXT DEFAULT '{}'")

        cur.execute("PRAGMA table_info(campaign_records)")
        camp_cols = [row[1] for row in cur.fetchall()]
        if "checkpoint_json" not in camp_cols:
            cur.execute("ALTER TABLE campaign_records ADD COLUMN checkpoint_json TEXT DEFAULT '{}'")

        cur.execute("PRAGMA table_info(fuzzer_payload_vault)")
        payload_cols = [row[1] for row in cur.fetchall()]
        if "waf_vendor" not in payload_cols:
            cur.execute("ALTER TABLE fuzzer_payload_vault ADD COLUMN waf_vendor VARCHAR(64) DEFAULT 'ALL'")

        # HTTP/2 / gRPC protocol readiness metadata columns on captured proxy logs
        try:
            cur.execute("PRAGMA table_info(http_logs)")
            http_cols = [row[1] for row in cur.fetchall()]
            if http_cols and "http_version" not in http_cols:
                cur.execute("ALTER TABLE http_logs ADD COLUMN http_version VARCHAR(16) DEFAULT 'HTTP/1.1'")
            if http_cols and "grpc_detected" not in http_cols:
                cur.execute("ALTER TABLE http_logs ADD COLUMN grpc_detected BOOLEAN DEFAULT 0")
            if http_cols and "h2_upgrade_requested" not in http_cols:
                cur.execute("ALTER TABLE http_logs ADD COLUMN h2_upgrade_requested BOOLEAN DEFAULT 0")
        except Exception:
            pass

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
        cur.execute("CREATE INDEX IF NOT EXISTS ix_evidence_proj_campaign ON evidence_records(project, campaign_id)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_evidence_sha_project ON evidence_records(project, sha256)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_protocol_exchanges_proj ON protocol_exchanges(project, id)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_domain_cov_proj_domain ON domain_coverage_cells(project, domain, status)")
        try:
            cur.execute("PRAGMA table_info(hitl_approvals)")
            hitl_cols = [row[1] for row in cur.fetchall()]
            if hitl_cols and "action_fingerprint" not in hitl_cols:
                cur.execute("ALTER TABLE hitl_approvals ADD COLUMN action_fingerprint VARCHAR(64) DEFAULT ''")
            if hitl_cols and "expires_at" not in hitl_cols:
                cur.execute("ALTER TABLE hitl_approvals ADD COLUMN expires_at DATETIME DEFAULT NULL")
            if hitl_cols and "consumed_at" not in hitl_cols:
                cur.execute("ALTER TABLE hitl_approvals ADD COLUMN consumed_at DATETIME DEFAULT NULL")
        except Exception:
            pass

        cur.execute("CREATE INDEX IF NOT EXISTS ix_domain_cov_key ON domain_coverage_cells(project, domain, target_kind, target_id, category)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_hitl_proj_status ON hitl_approvals(project, status)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_hitl_fingerprint ON hitl_approvals(project, action_fingerprint, status)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_audit_log_proj_id ON engagement_audit_logs(project, id)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_project_headers_project ON project_headers(project)")
        try:
            cur.execute("CREATE INDEX IF NOT EXISTS ix_bounty_programs_project ON bounty_programs(project)")
        except Exception:
            pass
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

