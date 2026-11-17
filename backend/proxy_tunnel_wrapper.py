"""
PROXSYNTH COGNITIVE HARNESS: CLI-TO-PROXY ENVIRONMENT BINDING & CORRELATION
Binds terminal / script executions to the ProxSynth Forward Proxy (port 8088)
and correlates real-time HTTP traffic logs with agent command executions.
"""

import os
import re
import urllib.parse
from datetime import datetime, timedelta
from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc

from backend.database import AgentCommandLog, HttpLog
from backend.forward_proxy import get_ca_dir


def get_agent_proxy_env(
    project: str = "default",
    agent_id: str = "primary_agent",
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8088
) -> Dict[str, str]:
    """
    Returns environment variable mappings for subprocesses and CLI tools
    to ensure 100% of outbound HTTP/HTTPS traffic routes through ProxSynth.
    """
    clean_proj = (project or "default").strip().lower()
    clean_agent = (agent_id or "primary_agent").strip()
    p_host = proxy_host or os.getenv("PROXSYNTH_PROXY_HOST", "127.0.0.1")
    p_port = proxy_port or int(os.getenv("PROXSYNTH_PROXY_PORT", "8088"))
    proxy_url = f"http://{p_host}:{p_port}"

    env = {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "PROXSYNTH_PROJECT": clean_proj,
        "PROXSYNTH_AGENT": clean_agent,
        "X_PROXSYNTH_PROJECT": clean_proj,
        "X_PROXSYNTH_AGENT": clean_agent
    }

    # Attach Root CA certificate if available so Python requests / curl can trust TLS interception
    try:
        ca_dir = get_ca_dir()
        ca_cert_path = os.path.join(ca_dir, "ca.crt")
        if os.path.exists(ca_cert_path):
            env["SSL_CERT_FILE"] = ca_cert_path
            env["REQUESTS_CA_BUNDLE"] = ca_cert_path
            env["CURL_CA_BUNDLE"] = ca_cert_path
            env["NODE_EXTRA_CA_CERTS"] = ca_cert_path
    except Exception:
        pass

    return env


def correlate_cli_command_to_traffic(
    db: Session,
    project: str,
    agent_id: str,
    url: str,
    path: str = "/",
    time_window_sec: float = 8.0
) -> Optional[int]:
    """
    Correlates an incoming HttpLog with a recently executed AgentCommandLog.
    Matches commands within the last time_window_sec seconds that contain the host or path,
    or falls back to the most recent command by the same agent.
    """
    if not db or not url:
        return None

    clean_proj = (project or "default").strip().lower()
    clean_agent = (agent_id or "primary_agent").strip()

    parsed = urllib.parse.urlparse(url)
    target_host = parsed.netloc or parsed.path.split("/")[0]
    target_path = parsed.path or path

    cutoff = datetime.now() - timedelta(seconds=time_window_sec)

    # Query recent command logs in this project
    recent_cmds = db.query(AgentCommandLog).filter(
        AgentCommandLog.project == clean_proj,
        AgentCommandLog.timestamp >= cutoff
    ).order_by(desc(AgentCommandLog.id)).limit(10).all()

    if not recent_cmds:
        return None

    # Priority 1: Match command containing exact target path or host
    for cmd in recent_cmds:
        cmd_text = (cmd.command or "").lower()
        if (target_host and target_host.lower() in cmd_text) or (target_path and len(target_path) > 1 and target_path.lower() in cmd_text):
            return cmd.id

    # Priority 2: Fallback to the latest active command by this agent
    for cmd in recent_cmds:
        if cmd.agent_id == clean_agent:
            return cmd.id

    return recent_cmds[0].id if recent_cmds else None


def wrap_cli_command_with_proxy(
    command: str,
    project: str = "default",
    agent_id: str = "primary_agent",
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 8088
) -> str:
    """
    Rewrites common CLI command strings (like curl) to explicitly route through the forward proxy.
    """
    clean_cmd = (command or "").strip()
    if not clean_cmd:
        return ""

    p_host = proxy_host or "127.0.0.1"
    p_port = proxy_port or 8088
    proxy_addr = f"{p_host}:{p_port}"

    # If it's a curl command and doesn't already have proxy flag
    if clean_cmd.startswith("curl") and not re.search(r'\s(-x|--proxy)\s', clean_cmd):
        header_flags = f'-H "X-Proxsynth-Project: {project}" -H "X-Proxsynth-Agent: {agent_id}"'
        return f'curl -k -x http://{proxy_addr} {header_flags} {clean_cmd[4:].strip()}'

    return clean_cmd
