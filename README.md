# Proxsynth — AI Pentesting MITM Proxy & Multi-Domain MCP Security Testing Gateway

[![ProxSynth CI Pipeline](https://github.com/angganovryanputra/proxsynth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/angganovryanputra/proxsynth/actions/workflows/ci.yml)
[![Live Kali Worker Tests](https://github.com/angganovryanputra/proxsynth/actions/workflows/live-worker.yml/badge.svg?branch=main)](https://github.com/angganovryanputra/proxsynth/actions/workflows/live-worker.yml)
![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![MCP FastMCP](https://img.shields.io/badge/MCP-FastMCP-8A2BE2)
![Kali Docker Worker](https://img.shields.io/badge/worker-kalilinux%2Fkali--rolling-2C3E50)
![License MIT](https://img.shields.io/badge/license-MIT-yellow)

**Proxsynth** is an open-source, air-gapped **HTTP/WebSocket/SSE MITM intercepting proxy** and **autonomous AI penetration testing gateway** powered by the **Model Context Protocol (MCP)**. Built for security researchers, red teams, and AI pentesting agents, it unites a modern web proxy workbench with a multi-domain offensive security harness covering **Web/API, Network, Active Directory, Mobile (Android/iOS), Firmware, and OT/ICS**.

> **New to Proxsynth?** Read the complete **[End-to-End Workflow & Architecture Guide](docs/WORKFLOW.md)** for visual Mermaid flowcharts covering the 8-phase autonomous orchestrator, HITL approval gate, anti-hallucination verification, and portable `.zip` handoff bundles.

### Why Proxsynth?

- **Evidence-first anti-hallucination gate** — every finding is bound to a same-project `HttpLog` or SHA-256 verified `EvidenceRecord`; deterministic domain oracles decide `VERIFIED` / `REFUTED` / `INCONCLUSIVE` and reject ungrounded AI claims.
- **Dual-transport MCP & unified CLI** — connect any AI harness (**Claude Code, OpenCode, Cursor, Windsurf, Hermes, Oh-My-Pi, DeepSeek**) over **Streamable HTTP (`/mcp`)**, **SSE (`/mcp/sse`)**, or legacy **`stdio`** with three commands: `proxsynth up`, `proxsynth doctor`, and `proxsynth connect <harness> --install`.
- **Tool-first Kali Linux execution (auto-live + proxy-aware)** — domain workers invoke real tools inside a long-lived `kalilinux/kali-rolling` container with automatic live detection (`is_live_mode()`), per-command `HTTP_PROXY` + Root CA injection for `WEB` tools, on-demand apt/pipx provisioning, and pure-Python fallbacks.
- **Zero-rebuild architecture** — Proxsynth runs natively on the host (zero `docker.sock` exposure, native VPN/ADB/browser proxy access) while the Kali worker stays a stock container.
- **Fail-closed scope & Tier-2 HITL safety** — per-domain `EngagementScope` allowlists default to `strict_mode=true`, while high-risk actions (OT writes, live AD ACL edits, out-of-catalog `tool_install` packages, destructive CLI) pause at a SHA-256 fingerprinted, TTL-bound, single-use **Human-in-the-Loop (HITL)** approval gate.
- **Token-efficient MCP Hexagon** — the default **hexagon** surface exposes **8 super-tools** (11,221 schema chars ≈ 2,805 tokens) instead of 106 granular tools (89,335 chars ≈ 22,334 tokens), saving ~87% context window overhead.
- **100% air-gapped & portable** — zero external CDN dependencies, zero `innerHTML` sinks, tamper-evident SHA-256 hash-chained audit logs, `PROXSYNTH_HOME` runtime isolation, and secure `.zip` project bundle export/import.

---

## Table of Contents

- [Architecture & Workflow](#architecture)
- [Complete Workflow Guide (`docs/WORKFLOW.md`)](docs/WORKFLOW.md)
- [Feature Overview](#feature-overview)
- [Quick Start](#quick-start)
- [Kali Docker Worker (Zero-Rebuild)](#kali-docker-worker-zero-rebuild)
- [MCP Surfaces & Tools](#mcp-surfaces--tools)
- [Multi-Domain Usage](#multi-domain-usage)
- [Evidence, Oracles & Coverage](#evidence-oracles--coverage)
- [Dashboard, API & Reporting](#dashboard-api--reporting)
- [Configuration & Environment Variables](#configuration--environment-variables)
- [Testing & CI/CD](#testing--cicd)
- [Project Layout](#project-layout)
- [Troubleshooting](#troubleshooting)
- [License & Ethics](#license--ethics)

---

## Architecture

```
Host (Windows / Linux / macOS / WSL)
  Proxsynth Unified Runtime (proxsynth up | PROXSYNTH_HOME)
  ├─ FastAPI backend :8000  + WebSocket telemetry + SOC dashboard (frontend/)
  │    ├─ Mounted MCP Streamable HTTP (/mcp) & SSE (/mcp/sse) + /api/mcp/info
  │    └─ API Key Auth (X-Proxsynth-Key / Authorization: Bearer) + DNS-rebinding guard
  ├─ Forward MITM proxy :8088 (TLS Root CA in .proxsynth_ca/)
  ├─ OAST listeners (HTTP, DNS :5353, LDAP :1390)
  ├─ Legacy MCP stdio server (mcp_server.py): 8 hexagon super-tools (or power/ultra/full)
  ├─ SQLite (proxsynth.db, WAL): projects, HTTP logs, findings, evidence, tasks, coverage
  ├─ evidence/ : hash-verified artifacts, extracted firmware, worker staging
  └─ script_runner / worker_exec (auto-live + per-command WEB proxy/CA injection)
        │
        └─ docker exec -i -w /work proxsynth-kali-worker ...   (stock kalilinux/kali-rolling)
              ├─ /work/evidence  <->  host $PROXSYNTH_EVIDENCE_HOST
              ├─ /work/ca (ro)   <->  host $PROXSYNTH_CA_HOST (Root CA for WEB tools)
              ├─ Tier-1 allowlist auto-provision (apt/pipx) + Tier-2 HITL custom install
              └─ nmap · nxc · ldapsearch · impacket · certipy · bloodhound · httpx
                 aapt · jadx · adb · frida · unsquashfs · binwalk · tshark · ...
```

One unified host runtime (`proxsynth up`) serves both the web workbench and MCP over HTTP/SSE, while `mcp_server.py` remains available for `stdio` clients:

1. **FastAPI backend & mounted MCP gateway** (`backend/app.py` + `mcp_core/server.py`) — REST API, mounted Streamable HTTP (`/mcp`) and SSE (`/mcp/sse`), WebSocket live telemetry (`ws_manager`), SOC web UI (`frontend/`), forward proxy (`backend/forward_proxy.py`), OAST listeners, and session keeper.
2. **Standalone MCP CLI** (`mcp_server.py` → `mcp_core/`) — supports `--transport stdio|http|sse` (default `stdio` for backward compatibility). `mcp_core/gateway.py` dispatches to the backend over HTTP, streams events to the dashboard, and falls back to SQLite.
3. **Runtime home isolation** (`backend/paths.py`) — defaults to the repo root in git checkouts and `~/.proxsynth` (or `$PROXSYNTH_HOME`) for wheel/`uv`/`pipx` installations.

**Project scoping:** every query resolves a project via `_resolve_project()`; reads may use the global `all` view, writes always target a concrete project (`_active_write_project`, target host's tagged project, explicit `project=`, or `default`).

> Naming note: legacy artifacts use `proxynth` (`proxynth.db`, `.proxynth_ca/`), current artifacts use `proxsynth` (`proxsynth.db`, `.proxsynth_ca/`). Both CA directories are supported.

**`sitecustomize.py`** auto-hooks Python subprocesses to route HTTP(S) through the proxy on `:8088` and trust the generated CA (disable with `PROXSYNTH_DISABLE_AUTO_PROXY=1` or `PROXSYNTH_IS_PROXY=1`).

---

## Feature Overview

### Web / HTTP engine
- TLS-MITM forwarding proxy with CA management, match & replace rules, mock responses, intercept/repeater, live WebSocket frames.
- SPA spider, JS miner, OpenAPI import/inference, JS/API hidden-endpoint inference, tech fingerprinter, domain/health recon.
- Context-aware fuzzer (SQLi/XSS/SSTI/LFI/RCE), BOLA/IDOR matrix with offset replay, BFLA/verb tampering, JWT tester, race engine, CSRF/CORS/cache/smuggling/upload/mass-assignment/business-logic auditors.
- Deterministic HTTP oracles (XSS DOM via Playwright, differential/timing, OAST correlation, role shadow replay).
- Multi-role session vault (`ActiveSession`, encrypted), CSRF token cache, 401 auto-refresh.
- 16-category web coverage matrix with atomic cell claims and retry caps.

### Multi-domain packs (tool-first)
| Platform | Recon / audit capabilities | Live tools |
|---|---|---|
| `network` | TCP/UDP discovery, service fingerprint, SMB signing/null session, LDAP anonymous, SNMP community, NFS exports, TLS posture, DNS AXFR, management/RDP exposure | `nmap`, `nxc`, `smbclient`, `snmpwalk`, `showmount`, `testssl.sh`, `dig` + pure-Python socket fallbacks |
| `ad` | BloodHound graph, shortest path to Domain Admin, ACL abuse paths, DCSync, delegation, ADCS ESC, trust, password policy; MITRE ATT&CK refs | `dig`, `ldapsearch`, `nxc`, `impacket-GetNPUsers/GetUserSPNs/findDelegation`, `bloodhound-python`, `certipy`; credentials from inputs → env → session vault; Kerberos ccache; gated ACL write verification |
| `mobile` | APK manifest/components/deep links/permissions, IPA plist/ATS, secret scan (redacted), crypto/WebView/network-security-config; dynamic deep link/content query/logcat/Frida | `aapt`, `jadx`, `adb`, `frida` (+ pure-Python AXML/plist fallbacks) |
| `firmware` | Identify, extract (zip/tar/squashfs/ubifs/cramfs/jffs2/binwalk), SBOM (opkg/dpkg, BusyBox, ELF arch, checksec), secret audit (redacted), update/debug/secure-boot audit, CVE correlation, QEMU emulation, CycloneDX | `binwalk`, `unsquashfs`, `ubireader_extract_*`, `cve-bin-tool`, `qemu-*-static`, `checksec` |
| `ot` | PCAP analysis (Modbus/TCP pure-Python + tshark), inventory/flows/anomalies, Purdue levels, IEC 62443 refs, active reads (Modbus, S7 COTP, DNP3, BACnet Who-Is, EtherNet/IP ListIdentity, OPC-UA), default HMI HTTP credentials, write allowlist | `tshark`, worker Python (`pymodbus`/`asyncua`) + raw socket probes |

### Security Hardening & Modern Pentester UX Workbench
- **Air-gapped UI & API Auth:** All frontend assets (`alpinejs@3.13.5`, `lucide@0.468.0`, local fonts) are vendored under `frontend/vendor/` with **zero external CDN requests** and **zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` sinks** across `frontend/js/`. `frontend/js/core/api.js` injects `X-Proxsynth-Key` on same-origin calls and appends `?api_key=` only for WebSockets.
- **Modern Dual Theme & Anti-Lag Performance:** Crisp **Dark / Light** theme toggle (`localStorage` persisted, zero FOUC), collapsible navigation rail, offline Sans/Mono typography hierarchy (`tabular-nums`), **zero `backdrop-filter`** on sticky/scrolling layers, scoped Lucide icon rendering (`refreshIcons(rootEl)`), `requestAnimationFrame` WebSocket UI batching, and visibility-aware background polling.
- **Fast Onboarding & Keyboard Ergonomics:** **`Ctrl+K` / `Cmd+K` Command Palette** (`frontend/js/modals/command-palette.js`) for instant navigation, theme/sidebar toggles, and project switching; topbar **Connect AI** onboarding modal (`frontend/js/modals/connect-ai.js`) fetching live `/api/mcp/info` with 7 harness tabs and 1-click Copy JSON/CLI; plus live **Worker Online / Web-Only** status pill.
- **Fail-closed Scope & Tier-2 HITL Gate:** New projects and imported bundles default to `strict_mode=true` / `lab_permissive=false`. High-risk operations (`ot_write`, `modbus_write`, `ad_acl_write`, Tier-2 `tool_install`, destructive CLI) pause at the header/sidebar **HITL Approval Queue** (`frontend/js/modals/hitl.js`, Pending + History tabs) with live pending counters, first-class `tool_install` package/source/reason/TTL rendering, SHA-256 action fingerprinting, and single-use `CONSUMED` enforcement.
- **Pentester Proxy & Triage Ergonomics:** Docked split-pane Proxy Inspector (`bottom` / `right` / `modal-expanded`) with keyboard navigation, persisted 1-click **Hide Static Assets** toggle, DOM-safe JSON syntax highlighting, inline JWT/Base64/URL decoder, **Side-by-Side LCS Response Diff** (Repeater & BOLA Matrix), **WebSocket Frames Viewer** with server-side search, **Swissky Payload Vault** (280 vectors with `§PAYLOAD§` fuzzer markers), and **1-Click Promote to Finding** across Proxy, Repeater, and WebSockets (enforcing same-project `log_id` isolation).
- **Protocols, CA/mTLS & Governance:** Forward proxy supports `ws://`/`wss://` WebSocket MITM relay, chunked SSE pass-through, gRPC tagging, dynamic Root CA + Frida presets (`127.0.0.1`, `10.0.2.2` AVD, LAN IP), encrypted per-project mTLS loaded via zero-overwritten ephemeral temp files, SHA-256 hash-chained `EngagementAuditLog`, and **Portable Project Bundles (`.json` and `.zip` + verified evidence)** with chunked upload limits, Zip Slip/symlink/zip-bomb rejection, and SHA-256 verification.
- **Modular 8-Workspace Navigation:** Consolidated into 8 workspaces (`Alt+Shift+1..8`) with shared UI core (`frontend/js/core/ui.js`), non-blocking `confirmDialog`, `GLOBAL SCOPE` warning banner, and inline Multi-Domain Console.
- **Known limits:** Forward proxy uses HTTP/1.1 internally (gRPC is tagged and `grpc-*` headers preserved without full HTTP/2 framing/trailers); WebSocket frame interception is programmatic (`register_ws_interceptor()`) without a visual rewrite rule editor; legacy Alpine state remains in `index.html` while views/modals live in zero-build ES5-safe modules.

### Platform infrastructure
- **Evidence store** (`backend/evidence_store.py`): `EvidenceRecord` (sha256, kind, platform, path, summary), `ProtocolExchange` (raw request/response for SMB/LDAP/Kerberos/Modbus/…), retention/prune (`backend/evidence_retention.py`).
- **Oracle registry** (`backend/oracles/`): HTTP adapter + deterministic Network/AD/Mobile/Firmware/OT oracles.
- **Domain coverage** (`backend/domain_coverage.py`, `backend/coverage_taxonomy.py`): 63 categories (NETWORK 13, AD 14, MOBILE 13, FIRMWARE 12, OT 11) with atomic claims, leases and standard mappings (MITRE ATT&CK, MASVS/MSTG, CWE, IEC 62443).
- **Engagement harness** (`backend/engagement_orchestrator.py`, `backend/agent_runtime.py`): durable `AgentTask`/`AgentArtifact` graph with atomic leases, retries, host-delegation blocks; phases `TARGET_CLASSIFICATION → CAPABILITY_PREFLIGHT → PLANNING → WORKER_POOL → VERIFICATION → REPORTING`.
- **Tool layer** (`backend/tool_catalog.py`, `backend/tool_provisioner.py`, `backend/worker_exec.py`, `backend/version_lock.py`): allowlisted capability catalog, on-demand apt/pipx install, Docker execution bridge with evidence path mapping/staging, version-lock baselines.

---

## Quick Start

Requirements: Python **3.10–3.13**, Docker (optional — auto-enables Kali worker domains; Proxsynth runs in web-only mode without Docker). Node.js 20+ is only needed for frontend syntax checks.

### 3-Step Quick Start (Recommended — Unified CLI)

```bash
# 1. Install (editable checkout or isolated CLI via uv/pipx)
pip install -e .                        # or: uv tool install .

# 2. Start Dashboard (:8000), MITM Proxy (:8088), Mounted MCP (/mcp) & Kali Worker
proxsynth up

# 3. Connect your AI agent (claude | opencode | cursor | windsurf | hermes | oh-my-pi | deepseek)
proxsynth connect claude --install      # or open http://127.0.0.1:8000 -> "Connect AI"
```

Check environment health anytime (human-readable or JSON):

```bash
proxsynth doctor --json
```

### Repository Runner Scripts (Windows / Linux / macOS / WSL)

```powershell
# Windows (PowerShell)
.\install.ps1                          # creates venv, installs requirements, Playwright Chromium, CA
.\run.ps1 up                           # FastAPI + Proxy + /mcp HTTP/SSE + auto-start Kali worker
.\run.ps1 doctor --json                # verify Python, SQLite, CA, ports, Docker & worker
.\run.ps1 connect opencode --install   # configure MCP (default HTTP transport, hexagon mode)
```

```bash
# Linux / macOS / WSL
./install.sh
./run.sh up
./run.sh doctor --json
./run.sh connect claude --install
```

> Legacy modes (`dashboard`, `mcp`, `all`, `config`) remain supported in `run.ps1` / `run.sh`. When using legacy `stdio` transport (`mcp_server.py`), stdout is reserved for JSON-RPC and logs go to stderr only.

---

## Kali Docker Worker (Zero-Rebuild)

The worker is a **long-lived stock Kali container**. Proxsynth code stays on the host, so code updates only require reloading the host app/MCP session — **no image rebuild**.

```powershell
# Recommended (compose, no build step)
docker compose -f docker/docker-compose.yml up -d

# Equivalent one-liner
docker run -d --name proxsynth-kali-worker --restart unless-stopped `
  -v "${PWD}/evidence:/work/evidence" -v "${PWD}/docker/state/pipx:/root/.local" `
  -w /work kalilinux/kali-rolling sleep infinity
```

How it works:
- **Auto-start & Auto-live:** `proxsynth up` automatically starts `proxsynth-kali-worker` when Docker is reachable (or gracefully falls back to web-only mode). Centralized `backend/worker_exec.py:is_live_mode()` activates live tool execution automatically whenever the container is running (disabled under `unittest`/`pytest` or `PROXSYNTH_TOOL_PROVIDER=mock`).
- **Dynamic `PROXSYNTH_HOME` mounts:** `docker/docker-compose.yml` mounts `${PROXSYNTH_EVIDENCE_HOST:-../evidence}:/work/evidence`, `${PROXSYNTH_CA_HOST:-../.proxsynth_ca}:/work/ca:ro`, and `${PROXSYNTH_PIPX_STATE_HOST:-./state/pipx}:/root/.local`, populated automatically by `proxsynth up`.
- **Per-command Proxy & Root CA injection:** Global `HTTP_PROXY` stays unset in the container so `apt-get`/`pipx` never route through MITM, while `WEB`-domain / `proxy_aware` executions automatically receive `HTTP_PROXY`/`HTTPS_PROXY=http://host.docker.internal:<proxy_port>` and `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE=/work/ca/proxsynth_ca.crt`.
- **Tier-1 Auto-Provision & Tier-2 HITL Custom Install:** Allowlisted capabilities in `backend/tool_catalog.py` install on demand (`apt`/`pipx` under flock). Non-catalog custom packages (`POST /api/tools/custom-install` or Hexagon `action="custom_install"`) validate package names strictly (`^[a-z0-9][a-z0-9.+\-]{0,63}$`), fail closed behind single-use SHA-256 fingerprinted HITL approval, and execute via argument arrays (zero `sh -c` interpolation).
- Prewarm or inspect capabilities: `proxsynth_autonomous_step(action="recommend_capabilities", platform="web")`, `action="provision"`, `GET /api/tools/capabilities`, and `GET /api/worker/status`.
- Optional production image: `docker/kali-worker.Dockerfile` + `docker/versions.lock` (baseline minimum versions, checked by `backend/version_lock.py`).

---

## MCP Surfaces & Tools

Select mode with `PROXSYNTH_TOOL_MODE` (default `hexagon`):

| Mode | Tools | Schema size | Purpose |
|---|---:|---|---|
| `hexagon` | 8 | 11,221 chars ≈ 2,805 tok | Default AI-agent surface |
| `power` | 12 | 16,062 chars ≈ 4,016 tok | Hexagon + 4 domain managers |
| `ultra` / `compact` | 1 | 715 chars ≈ 179 tok | `proxsynth_dispatch` calls any of 106+ tools in-process |
| `full` | 106 | 89,335 chars ≈ 22,334 tok | Granular tool access |

### Default 8 Hexagon Super-Tools
1. `proxsynth_recon(target, mode, platform="auto", ...)` — auto-routes URL/IP/domain/OpenAPI or domain pack.
2. `proxsynth_traffic(url, action="send"|"diff"|"distill"|"search"|"vault", ...)` — HTTP request/replay/diff/distill/search.
3. `proxsynth_audit(target_url, vuln_focus="auto", action="auto"|"batch"|"autonomous", platform="auto", category=None, ...)` — web or domain audit.
4. `proxsynth_session(domain, action="set"|"get"|"list"|"refresh"|"configure_refresher", ...)` — multi-role identity vault.
5. `proxsynth_verify_and_export(finding_id, format="verify"|"nuclei"|"report_markdown"|"sarif"|"ci_report", ...)` — oracle verification + dossiers (domain findings supported via oracle registry).
6. `proxsynth_execute(command, script_content, ...)` — run CLI/script through the MITM engine; cataloged Kali binaries (`known_worker_binaries()`) route into the worker with Proxy/CA injection; `EngagementScope` enforced on parsed targets.
7. `proxsynth_autonomous_step(action, target, platform="auto", ...)` — autonomous step/campaign/engage; actions include `engage`, `engagement_status`, `engagements`, `agents`, `delegate`, `complete_task`, `resume`, `cancel`, `capabilities`, `recommend_capabilities`/`catalog`, `provision`, and HITL-gated `custom_install`/`install_tool`.
8. `proxsynth_context(action="get"|"set"|"proxy_env"|"manifest"|"init_target"|"harness_state"|"compress"|"coverage"|"system_update"|"features"|"behavior"|"capabilities", platform=None)` — workspace/context hub.

### MCP Resources
`resource://traffic/latest`, `resource://findings/confirmed`, `resource://attack_surface/graph`, `resource://payloads/vault`, `resource://harness/manifest`, `resource://surface/features`, `resource://surface/{network,ad,mobile,firmware,ot}`, `resource://agents/tasks`, `resource://campaigns/{campaign_id}/status`, `resource://campaigns/{campaign_id}/capability-gaps`, `resource://tools/catalog`, `resource://playbooks/{hexagon,autonomous-pentest,finding-triage}`.

---

## Multi-Domain Usage

Targets: CIDR/host/IP:port → `network`; `ad://<domain>` → `ad`; `.apk`/`.ipa`/`mobile://<package>` → `mobile`; `firmware://<path>` or `.bin/.img/.trx/.squashfs/.ubi` → `firmware`; `ot://<host>` or `.pcap/.pcapng` → `ot`.

```python
# Start a domain engagement (returns campaign_id; run_to_completion=true waits)
proxsynth_autonomous_step(action="engage", target="ad://corp.lab", platform="ad",
                          project="client-alpha", run_to_completion=True)

# Targeted checks / context
proxsynth_audit(target_url="10.10.0.5", platform="network", category="SMB_SIGNING", project="client-alpha")
proxsynth_context(action="features", platform="firmware", project="client-alpha")
proxsynth_autonomous_step(action="capabilities", platform="ot", project="client-alpha")
```

Live mode (real tools): **automatically enabled** via `is_live_mode()` whenever `proxsynth-kali-worker` is running (and can be explicitly forced with `PROXSYNTH_LIVE=1` / `PROXSYNTH_OT_LIVE=1` or disabled with `PROXSYNTH_LIVE=0`). When offline or under tests, domain roles accept fixtures in `inputs` or report `SKIPPED_OFFLINE`.

**AD credentials:** `inputs` (`username`/`password`/`dc_ip`/`ticket_path`) → env (`PROXSYNTH_AD_USER/PASS/DOMAIN/DC/CCACHE`) → `ActiveSession` vault (domain match, incl. Basic auth header). Passwords travel via container env, never argv/logs, and are redacted. Controlled ACL write verification: `verify_acl_edge_live(..., allow_write=True)` requires `PROXSYNTH_AD_LIVE_WRITE=1` + `EngagementScope` allowlist (or a `before`/`after` fixture).

**Mobile dynamic in Docker:** run `adb -a -P 5037 server nodaemon` on the host and set `ADB_SERVER_SOCKET=tcp:host.docker.internal:5037`; Frida runs inside the worker using the same device connection.

**Firmware CVE feed:** `python -m backend.cve_correlator import <feed.json>` (direct list, OSV or NVD 2.0). Live `cve-bin-tool` and QEMU emulation (`fw:emulate`) are opt-in via `PROXSYNTH_LIVE=1`.

**OT safety:** active reads are unauthenticated; writes are denied unless `ot_write_policy="allowlist"` and the endpoint/register range is allowlisted (`check_ot_write` hard gate). Default-credential checks store only a password hash prefix.

---

## Evidence, Oracles & Coverage

- **EvidenceRecord** (`evidence_records`): every finding non-HTTP has `evidence_id` → sha256-verified artifact (`store_blob`, `store_exchange`). Anti-hallucination gate accepts HTTP `log_id` OR hash-verified `evidence_id`; cross-project evidence is rejected.
- **Oracle registry** (`backend/oracles/registry.py`): `register_oracle(platform, category, fn)`, `verify_finding(finding_id)` persists `verification_status` (`VERIFIED_BY_ORACLE` / `FALSE_POSITIVE` / `MANUAL_REVIEW_REQUIRED`), `oracle_name`, `oracle_verdict`.
- **Coverage cells** (`domain_coverage_cells`): 63 categories with atomic claims/leases and statuses `UNTESTED|TESTING|TESTED|VULNERABLE|SKIPPED_NO_TOOL|SKIPPED_OUT_OF_SCOPE`. Web coverage matrix cells count retry-capped `SKIPPED`/`BLOCKED` as `NOT_APPLICABLE` after 3 attempts.
- **Retention:** `POST /api/evidence/prune?project=...&max_age_days=&max_total_mb=&dry_run=true`, CLI `python -m backend.evidence_retention`, env `PROXSYNTH_EVIDENCE_MAX_AGE_DAYS` / `PROXSYNTH_EVIDENCE_MAX_TOTAL_MB`. Evidence referenced by findings is kept by default.

---

## Dashboard, API & Reporting

Start dashboard and open `http://127.0.0.1:8000`. The **Attack Surface -> Multi-Domain Console** workspace opens the native console: tabs `WEB/NETWORK/AD/MOBILE/FIRMWARE/OT`, coverage, findings filter, AD graph paths, mobile app badges, firmware SBOM/CVEs, Purdue/flows, network services, Tools & Worker panel, Prune evidence.

Selected endpoints:
- `POST /api/engagements/upload?project=&filename=&platform=` — upload APK/IPA/firmware/PCAP to evidence store.
- `GET /api/engagements/{campaign_id}/domain-summary`, `GET /api/domains/summary`, `GET /api/domains/sarif`
- `GET /api/engagements/{campaign_id}/report/sarif|markdown`, `GET /api/findings`, `GET /api/stats`, `GET /api/findings/{id}/nuclei`
- Findings/triage: `POST /api/findings/manual` (same-project `log_id` enforced), `PATCH|DELETE /api/findings/{id}`, `GET /api/findings/export?format=sarif|markdown|nuclei`, `GET /api/evidence/screenshot/{file}`
- Engagement scope: `GET|PUT /api/projects/{name}/engagement-scope`; mTLS: `GET|PUT /api/projects/{name}/mtls`; CA: `GET /api/ca/export?format=pem|der|android`, `GET /api/ca/frida-snippet?host=&port=`
- MCP discovery & transports: `GET /api/mcp/info` (public metadata, never leaks keys), `/mcp` (Streamable HTTP), `/mcp/sse` (SSE)
- HITL & agent controls: `GET|POST /api/hitl/approvals`, `POST /api/hitl/approvals/{request_id}/decide`, `POST /api/tools/custom-install` (Tier-2 HITL), `POST /api/engagements/{id}/pause|resume|cancel|steer`, `POST /api/commands/kill`
- Protocols, audit & portable bundles: `GET|POST /api/ws-frames`, `GET /api/audit/log?project=`, `POST /api/audit/log/verify?project=`, `GET /api/projects/{name}/bundle/export?format=json|zip`, `POST /api/projects/bundle/import`, `POST /api/projects/bundle/import-zip`, `GET /api/vault/payloads`
- `GET /api/evidence/{evidence_id}`, `POST /api/evidence/prune`
- `GET /api/tools/capabilities`, `GET /api/tools/versions`, `GET /api/worker/status`
- Web UI, projects, scope, traffic, repeater, intercept, OAST, payload vault, sessions, campaigns, audit/report endpoints.

Reports include OASIS SARIF 2.1.0 (multi-domain rules with MITRE/MASVS/IEC controls), Markdown, CycloneDX SBOM, Nuclei YAML, HackerOne/HTML/Python PoC dossiers.

---

## Configuration & Environment Variables

Runtime config is environment-driven (`.env`, loaded by runners). Core variables:

| Variable | Purpose |
|---|---|
| `PROXSYNTH_HOME` | Runtime data root (`proxsynth.db`, `.proxsynth_ca/`, `evidence/`); defaults to repo root in checkouts or `~/.proxsynth` when installed via `uv`/`pipx` |
| `PROXSYNTH_TOOL_MODE` | `hexagon` (default) / `power` / `ultra` / `compact` / `full` |
| `PROXSYNTH_BACKEND_URL`, `PROXSYNTH_DASHBOARD_PORT` | FastAPI backend URL (default `http://127.0.0.1:8000`) & dashboard/MCP port |
| `PROXSYNTH_PROJECT` | Default project |
| `PROXSYNTH_API_KEY` | API/MCP auth key (`X-Proxsynth-Key` or `Authorization: Bearer`) |
| `PROXSYNTH_ALLOWED_ORIGINS`, `PROXSYNTH_ALLOW_REMOTE` | Network exposure & DNS-rebinding controls |
| `PROXSYNTH_MAX_BODY_SIZE`, `PROXSYNTH_PROXY_PORT` | Proxy/body limits (default proxy port `8088`) |
| `PROXSYNTH_WORKER_PROXY_INJECT`, `PROXSYNTH_WORKER_CA_PATH` | Per-command `WEB` proxy/CA injection into Kali worker (default enabled) |
| `PROXSYNTH_EVIDENCE_HOST`, `PROXSYNTH_CA_HOST`, `PROXSYNTH_PIPX_STATE_HOST` | Host volume overrides passed by `proxsynth up` to `docker/docker-compose.yml` |
| `PROXSYNTH_DISABLE_AUTO_PROXY`, `PROXSYNTH_IS_PROXY` | `sitecustomize.py` control |
| `PROXSYNTH_TOOL_PROVIDER` | `auto` / `docker` / `local` / `mock` |
| `PROXSYNTH_KALI_CONTAINER` | Worker container name (default `proxsynth-kali-worker`) |
| `PROXSYNTH_TOOL_AUTOPROVISION` | `1`/`0`; default true in docker mode |
| `PROXSYNTH_TOOL_OFFLINE` | `1` disables installs |
| `PROXSYNTH_TOOL_INSTALL_TIMEOUT` | apt/pipx install timeout (s) |
| `PROXSYNTH_LIVE`, `PROXSYNTH_OT_LIVE`, `PROXSYNTH_NETWORK_LIVE` | Explicit live-mode override (auto-enabled when Kali worker is running) |
| `PROXSYNTH_EXECUTE_VIA_WORKER` | `auto` (cataloged binaries only) / `0` / `force` |
| `PROXSYNTH_CLI_SCOPE_ENFORCE` | `0` opts out of CLI target scope enforcement |
| `PROXSYNTH_AUTO_APPROVE_HIGH_RISK` | `true` bypasses the HITL approval gate for CI/lab (default `false`: OT writes/AD ACL writes/custom `tool_install`/high-risk CLI pause for operator approval) |
| `PROXSYNTH_HITL_TTL_SECONDS` | HITL approval validity window in seconds (default `600`; single-use `ot_write`/`modbus_write`/`ad_acl_write`/`tool_install` are consumed on first grant) |
| `PROXSYNTH_AD_USER/PASS/DOMAIN/DC/CCACHE` | AD credential fallback |
| `PROXSYNTH_AD_LIVE_WRITE` | `1` enables controlled ACL LDAP write verification |
| `PROXSYNTH_EVIDENCE_DIR`, `PROXSYNTH_EVIDENCE_MAX_MB` | Evidence root / max blob size |
| `PROXSYNTH_EVIDENCE_MAX_AGE_DAYS`, `PROXSYNTH_EVIDENCE_MAX_TOTAL_MB` | Retention limits |
| `PROXSYNTH_BUNDLE_ZIP_MAX_MB`, `PROXSYNTH_BUNDLE_ZIP_MAX_UNCOMPRESSED_MB` | `.zip` bundle compressed (50 MB) and extracted (150 MB) caps |
| `PROXSYNTH_BUNDLE_ZIP_MAX_ENTRIES`, `PROXSYNTH_BUNDLE_ZIP_MAX_RATIO` | `.zip` entry cap (500) and zip-bomb ratio guard (200x) |
| `PROXSYNTH_DEBUG` | Verbose stderr diagnostics |
| `ADB_SERVER_SOCKET` | Host adb server for containerized dynamic mobile |

---

## Testing & CI/CD

```bash
# Full offline suite (401 tests; live worker tests skip unless PROXSYNTH_LIVE=1)
.\venv\Scripts\python.exe -m unittest discover -s tests
# Focused suites: hardening, connectivity, catalog/HITL/proxy/packaging, UI refresh & onboarding
.\venv\Scripts\python.exe -m unittest tests.test_remediation_hardening tests.test_connectivity_architecture tests.test_catalog_hitl_proxy_packaging tests.test_ui_refresh_and_onboarding -v

# Acceptance gate & hexagon TDD scripts (run in CI/release)
python scripts/self_test.py
python test_cognitive_hexagon.py

# Live Kali worker tests (requires running proxsynth-kali-worker)
PROXSYNTH_LIVE=1 PROXSYNTH_TOOL_PROVIDER=docker python -m unittest discover -s tests/live -t . -v
```

Unit tests run offline with `PROXSYNTH_TOOL_PROVIDER=mock` and never require Docker, network, or devices. Live hardware/protocol validation uses `tests/live/`.

GitHub Actions workflows:
- **`ci.yml`** — matrix Ubuntu/Windows × Python 3.10–3.13: dependency install, Playwright Chromium, Python `compileall`, Node.js syntax gate (external + inline scripts), full unit suite (`PROXSYNTH_TOOL_PROVIDER=mock`), `scripts/self_test.py`, `test_cognitive_hexagon.py`, git-hygiene/secret-leak gate.
- **`live-worker.yml`** — manual + nightly: starts stock Kali worker container and runs `tests/live/test_live_worker.py` (container status, auto-provision + execute `nmap`, evidence mount round-trip).
- **`release.yml`** — tag `v*.*.*` or manual: runs verification gates, packages zip/tar (excluding venv, DB, evidence, docker state) and publishes a GitHub Release.

---

## Project Layout

```
pyproject.toml, proxsynth_cli.py (unified CLI: up | doctor | connect), mcp_server.py
backend/
  app.py, paths.py (PROXSYNTH_HOME & wheel asset resolution), cognitive_hexagon.py
  engagement_orchestrator.py, agent_runtime.py        # sub-agent task graph harness
  evidence_store.py, finding_store.py, scope_policy.py, target_classifier.py
  domain_coverage.py, coverage_taxonomy.py, domain_intake.py, domain_report.py
  tool_catalog.py, tool_provisioner.py, worker_exec.py, version_lock.py
  evidence_retention.py
  domain_network.py, ad_graph.py, mobile_static.py, mobile_dynamic.py
  firmware_pipeline.py, cve_correlator.py, ot_pcap.py, domain_ot.py
  oracles/ (base, registry, network_oracle, ad_oracle, mobile_oracle,
            firmware_oracle, ot_oracle, http_oracle)
  verification_gate.py, coverage_matrix.py, worker_swarm.py, exploit_chainer.py, ...
  hitl.py (single-use approval gate), audit_log.py (hash chain), project_bundle.py (export/import)
mcp_core/
  server.py (Streamable HTTP + SSE + stdio), envelope.py, gateway.py, tool_meta.py, resources.py
  tools/hexagon.py, context.py, report.py, ... (106 tools)
frontend/
  index.html (zero-build modules), css/ (Dark/Light tokens, zero backdrop-filter), vendor/ (pinned alpine/lucide/local fonts)
  js/domains.js (native Multi-Domain Console workspace), js/attack_surface.js, ...
  js/core/{api.js,store.js,ui.js}, js/views/{proxy,websockets,findings,vault,repeater,fuzzer,campaigns,scope,audit,settings}.js
  js/modals/{wizard,hitl,auth,connect-ai,command-palette}.js, js/agent_controls.js, js/components/harness-token-monitor.js
docs/
  WORKFLOW.md (end-to-end architecture, Mermaid flowcharts & workspace guide), PRD_COMPLIANCE.md
docker/
  docker-compose.yml (zero-rebuild stock Kali + dynamic PROXSYNTH_HOME mounts), kali-worker.Dockerfile, versions.lock
tests/ (401 unit/integration tests + live/), tests/fixtures data inline
scripts/configure_agent.py, scripts/self_test.py, test_cognitive_hexagon.py
```

---

## Troubleshooting

- **`docker exec` fails / tools missing**: confirm `docker ps` shows `proxsynth-kali-worker`; run `docker compose -f docker/docker-compose.yml up -d`; check `GET /api/worker/status` and `GET /api/tools/capabilities`. Force a re-probe with `proxsynth_autonomous_step(action="provision", platform="...")`.
- **Tools never install**: ensure `PROXSYNTH_TOOL_OFFLINE` is not `1`, `PROXSYNTH_TOOL_AUTOPROVISION` is unset or `1`, and the container can reach apt/pip mirrors. Logs are in `evidence/<project>/<campaign>/provision/`/ToolCapability rows.
- **AD live returns `SKIPPED_OFFLINE`/no data**: set `PROXSYNTH_LIVE=1`, provide credentials via inputs/env/vault, ensure DC reachability from the worker; for ccache pass `ticket_path` (staged into `/work/evidence`).
- **Mobile dynamic cannot see device**: run `adb -a -P 5037 server nodaemon` on host and set `ADB_SERVER_SOCKET=tcp:host.docker.internal:5037` (Docker Desktop cannot pass USB devices directly).
- **Firmware extraction unavailable**: install `squashfs-tools`/`binwalk` via provisioning (`PROXSYNTH_LIVE=1`) or use zip/tar/firmware fixture inputs.
- **OT writes denied**: expected unless `ot_write_policy="allowlist"` plus endpoint/register allowlist configured via `scope_policy.upsert_scope`.
- **CLI command blocked `OUT_OF_SCOPE`**: adjust `EngagementScope` allowlists or set `PROXSYNTH_CLI_SCOPE_ENFORCE=0`.
- **Python/WSL proxy issues**: `PROXSYNTH_DISABLE_AUTO_PROXY=1` to bypass `sitecustomize.py`.
- **Port conflict**: change `PROXSYNTH_PROXY_PORT` or run dashboard on another port; MCP points to `PROXSYNTH_BACKEND_URL`.

---

## License & Ethics

ProxSynth is released under the **MIT License**.

> **Legal Notice**: ProxSynth is engineered exclusively for authorized security audits, internal penetration testing, academic research, and bug bounty programs on targets where you have explicit, written authorization. Scanning, intercepting, or testing targets without prior permission is strictly illegal. The authors assume no liability for misuse.
