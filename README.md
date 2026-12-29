<p align="center">
  <img src="docs/assets/proxsynth-logo.png" alt="Proxsynth — Open-Source AI Penetration Testing MITM Proxy & MCP Security Gateway" width="220" />
</p>

# Proxsynth — Open-Source AI Penetration Testing MITM Proxy & MCP Security Gateway

[![ProxSynth CI Pipeline](https://github.com/angganovryanputra/proxsynth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/angganovryanputra/proxsynth/actions/workflows/ci.yml)
[![Live Kali Worker Tests](https://github.com/angganovryanputra/proxsynth/actions/workflows/live-worker.yml/badge.svg?branch=main)](https://github.com/angganovryanputra/proxsynth/actions/workflows/live-worker.yml)
![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![MCP FastMCP](https://img.shields.io/badge/MCP-FastMCP-8A2BE2)
![Kali Docker Worker](https://img.shields.io/badge/worker-kalilinux%2Fkali--rolling-2C3E50)
![License MIT](https://img.shields.io/badge/license-MIT-yellow)

**Proxsynth** is an open-source, air-gapped **HTTP/HTTPS & WebSocket MITM intercepting proxy** and **autonomous AI penetration testing MCP server**. Designed for pentesters, red teams, bug bounty hunters, and security researchers, Proxsynth pairs a fast modern web proxy workbench (Repeater, Fuzzer, Visual WebSocket Intercept, BOLA Matrix, Payload Vault) with a tool-first **Kali Linux Docker worker** covering **Web/API, Network, Active Directory, Mobile (Android/iOS), Firmware, and OT/ICS**—all controllable by AI agents like **Claude Code, Cursor, Windsurf, OpenCode, Hermes, Oh-My-Pi, and DeepSeek** via the **Model Context Protocol (MCP)**.

> **New to Proxsynth?** Start with the **[3-Step Quick Start](#quick-start)** below, or read the visual **[End-to-End Workflow & Architecture Guide](docs/WORKFLOW.md)** for step-by-step Mermaid diagrams covering manual proxying, 8-phase autonomous engagements, HITL approvals, and portable `.zip` handoff bundles.

---

## How Proxsynth Works in 60 Seconds

1. **Start one unified local runtime (`proxsynth up`):** Launches the FastAPI dashboard (`:8000`), forward MITM proxy (`:8088`), mounted MCP server (`/mcp` & `/mcp/sse`), OAST listeners, and (optionally) the Kali Linux Docker worker.
2. **Intercept & inspect traffic:** Route your browser, mobile emulator, API client, or Python scripts through `:8088` to inspect HTTP/HTTPS, pause/edit/drop live WebSocket frames, decode JWTs inline, and replay mutations in Repeater or Fuzzer.
3. **Connect your AI pentesting agent (`proxsynth connect claude --install`):** Give your AI assistant access to **8 token-efficient Hexagon super-tools** (~2.8k tokens) with fail-closed `EngagementScope` guardrails, a **Human-in-the-Loop (HITL)** approval queue for high-risk actions, and **75 deterministic verification oracles** that block AI hallucinations.

### Why Security Teams Choose Proxsynth

- **Evidence-first anti-hallucination gate** — every vulnerability finding must link to a same-project `HttpLog` or SHA-256 verified `EvidenceRecord`; **75 deterministic domain oracles** across 6 domains decide `VERIFIED` / `REFUTED` / `INCONCLUSIVE` and reject ungrounded AI claims.
- **Dual-transport MCP & unified CLI** — connect **Claude Code, OpenCode, Cursor, Windsurf, Hermes, Oh-My-Pi, or DeepSeek** over **Streamable HTTP (`/mcp`)**, **SSE (`/mcp/sse`)**, or legacy **`stdio`** using three commands: `proxsynth up`, `proxsynth doctor`, and `proxsynth connect <harness> --install`.
- **Tool-first Kali Linux execution (auto-live + proxy-aware)** — invoke real security tools inside a long-lived `kalilinux/kali-rolling` container (or instant-start **GHCR pre-baked image**) with automatic live detection (`is_live_mode()`), per-command `HTTP_PROXY` + Root CA injection for `WEB` tools, on-demand apt/pipx provisioning, and pure-Python fallbacks.
- **Zero-rebuild host-native security boundary** — Proxsynth runs natively on your host (zero `docker.sock` exposure, direct VPN/ADB/browser proxy access) while the Kali worker remains isolated.
- **Fail-closed scope & Tier-2 HITL safety** — per-domain `EngagementScope` allowlists default to `strict_mode=true`, while high-risk actions (OT writes, live AD ACL edits, out-of-catalog `tool_install` packages, destructive CLI) pause at a SHA-256 fingerprinted, TTL-bound, single-use **Human-in-the-Loop (HITL)** approval gate.
- **Token-efficient MCP Hexagon** — the default **hexagon** surface exposes **8 super-tools** (11,221 schema chars ≈ 2,805 tokens) instead of 106 granular tools (89,335 chars ≈ 22,334 tokens), saving ~87% context window overhead.
- **100% air-gapped & portable** — zero external CDN dependencies, zero `innerHTML` sinks, tamper-evident SHA-256 hash-chained audit logs, `PROXSYNTH_HOME` runtime isolation, and secure `.zip` project bundle export/import.

---

## Table of Contents

- [Quick Start](#quick-start)
- [Architecture Overview](#architecture-overview)
- [Feature Overview](#feature-overview)
- [Kali Docker Worker (Zero-Rebuild & GHCR Pre-Baked)](#kali-docker-worker-zero-rebuild--ghcr-pre-baked)
- [MCP Surfaces & AI Agent Integration](#mcp-surfaces--ai-agent-integration)
- [Multi-Domain Pentesting Usage](#multi-domain-pentesting-usage)
- [Evidence, 75 Oracles & Coverage Matrix](#evidence-75-oracles--coverage-matrix)
- [Dashboard, Modular API & Reporting](#dashboard-modular-api--reporting)
- [Configuration & Environment Variables](#configuration--environment-variables)
- [Testing & CI/CD](#testing--cicd)
- [Project Layout](#project-layout)
- [Troubleshooting](#troubleshooting)
- [Frequently Asked Questions (FAQ)](#frequently-asked-questions-faq)
- [License & Ethics](#license--ethics)

---

## Quick Start

**Requirements:** Python **3.10–3.13**. Docker is optional—Proxsynth automatically enables Kali worker domains when Docker is running and gracefully runs in **Web-Only mode** without Docker. Node.js 20+ is only needed for frontend syntax checks.

**Native Kali Linux (Zero-Docker Auto-Detection):** On WSL Kali Linux, Kali Linux VM, or Bare-Metal Kali Linux (including Parrot/BlackArch hosts), Proxsynth automatically detects `/etc/os-release` and runs **native local tools** in live mode without Docker. Native `WEB` tool execution receives local `HTTP_PROXY=http://127.0.0.1:8088` and host Root CA variables; apt installs are never run via silent `sudo apt-get` (missing packages show an explicit manual install hint; `pipx` tools may install in user space when `PROXSYNTH_TOOL_AUTOPROVISION=1`). Docker isolation remains available at any time with `PROXSYNTH_TOOL_PROVIDER=docker`.

### 3-Step Quick Start (Recommended — Unified CLI)

```bash
# 1. Install (editable checkout or isolated CLI via uv/pipx)
pip install -e .                        # or: uv tool install .

# 2. Start Dashboard (:8000), MITM Proxy (:8088), Mounted MCP (/mcp) & Kali Worker
proxsynth up

# 3. Connect your AI agent (claude | opencode | cursor | windsurf | hermes | oh-my-pi | deepseek)
proxsynth connect claude --install      # or open http://127.0.0.1:8000 -> "Connect AI"
```

Verify your setup anytime (human-readable or JSON):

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

## Architecture Overview

```text
Host (Windows / Linux / macOS / WSL)
  Proxsynth Unified Runtime (proxsynth up | PROXSYNTH_HOME)
  ├─ FastAPI Backend :8000 (backend/app.py + modular backend/routers/)
  │    ├─ Mounted MCP Streamable HTTP (/mcp) & SSE (/mcp/sse) + /api/mcp/info
  │    ├─ WebSocket telemetry + air-gapped SOC Workbench (frontend/)
  │    └─ API Key Auth (X-Proxsynth-Key / Authorization: Bearer) + DNS-rebinding guard
  ├─ Forward MITM Proxy :8088 (TLS Root CA in .proxsynth_ca/)
  │    └─ HTTP/HTTPS, Visual WS Intercept (30s failsafe), SSE, HTTP/2 & gRPC tagging
  ├─ OAST Listeners (HTTP, DNS :5353, LDAP :1390)
  ├─ Legacy MCP stdio server (mcp_server.py): 8 hexagon super-tools (or power/ultra/full)
  ├─ SQLite (proxsynth.db, WAL): projects, HTTP logs, findings, evidence, tasks, coverage
  ├─ evidence/ : SHA-256 hash-verified artifacts, extracted firmware, worker staging
  └─ script_runner / worker_exec (auto-live + per-command WEB proxy/CA injection)
        │
        └─ docker exec -i -w /work proxsynth-kali-worker ...   (stock Kali or GHCR pre-baked)
              ├─ /work/evidence  <->  host $PROXSYNTH_EVIDENCE_HOST
              ├─ /work/ca (ro)   <->  host $PROXSYNTH_CA_HOST (Root CA for WEB tools)
              ├─ Tier-1 allowlist auto-provision (apt/pipx) + Tier-2 HITL custom install
              └─ nmap · nxc · ldapsearch · impacket · certipy · bloodhound · httpx
                 aapt · jadx · adb · frida · unsquashfs · binwalk · tshark · ...
```

1. **FastAPI backend, modular routers & mounted MCP gateway** (`backend/app.py`, `backend/routers/*.py`, `mcp_core/server.py`) — REST API organized into dedicated routers (`mcp`, `hitl`, `tools`, `domains`, `audit_bundle`, `proxy`), mounted Streamable HTTP (`/mcp`) and SSE (`/mcp/sse`), WebSocket live telemetry (`ws_manager`), air-gapped web UI (`frontend/`), forward proxy (`backend/forward_proxy.py`), OAST listeners, and session keeper.
2. **Standalone MCP CLI** (`mcp_server.py` → `mcp_core/`) — supports `--transport stdio|http|sse` (default `stdio` for backward compatibility). `mcp_core/gateway.py` dispatches to the backend over HTTP, streams events to the dashboard, and falls back to SQLite.
3. **Runtime home isolation** (`backend/paths.py`) — defaults to the repo root in git checkouts and `~/.proxsynth` (or `$PROXSYNTH_HOME`) for wheel/`uv`/`pipx` installations.

**Project scoping:** Every query resolves a project via `_resolve_project()`; reads may use the global `all` view, while writes always target a concrete project (`_active_write_project`, target host's tagged project, explicit `project=`, or `default`).

**`sitecustomize.py`** auto-hooks Python subprocesses to route HTTP(S) through the proxy on `:8088` and trust the generated CA (disable with `PROXSYNTH_DISABLE_AUTO_PROXY=1` or `PROXSYNTH_IS_PROXY=1`).

> Naming note: legacy artifacts use `proxynth` (`proxynth.db`, `.proxynth_ca/`), current artifacts use `proxsynth` (`proxsynth.db`, `.proxsynth_ca/`). Both CA directories are supported.

---

## Feature Overview

### Web / API & Protocol Proxy Engine
- **MITM Interception & Visual WebSocket Intercept:** Full HTTP/HTTPS TLS-MITM proxy with Root CA management, Match & Replace rules, mock responses, HTTP intercept/repeater, and **Visual WebSocket Intercept**—toggle ON/OFF to pause, inspect, edit, forward, or drop live `ws://`/`wss://` frames right from the dashboard (with a 30-second auto-forward fail-safe so traffic never deadlocks).
- **Modern Protocol Readiness:** Chunked SSE pass-through, automatic **gRPC detection** (`grpc_detected`) and **HTTP/2 upgrade tagging** (`h2_upgrade_requested`) persisted on `HttpLog` and inspectable via `GET /api/proxy/capabilities`.
- **Recon & Surface Discovery:** SPA spider, JS miner, OpenAPI import/inference, hidden JS/API endpoint inference, tech fingerprinter, and domain/health recon.
- **Automated & Manual Auditing:** Context-aware fuzzer (SQLi/XSS/SSTI/LFI/RCE), BOLA/IDOR matrix with offset replay, BFLA/verb tampering, JWT tester, race engine, CSRF/CORS/cache/smuggling/upload/mass-assignment/business-logic auditors.
- **Multi-Role Auth & Coverage:** Encrypted `ActiveSession` vault, CSRF token cache, 401 auto-refresh, and a 16-category web coverage matrix with atomic cell claims and retry caps.

### Multi-Domain Offensive Security Packs (Tool-First)
| Platform | Recon & Audit Capabilities | Live Kali Tools & Fallbacks |
|---|---|---|
| `network` | TCP/UDP discovery, service fingerprint, SMB signing/null session, LDAP anonymous, SNMP community, NFS exports, TLS posture, DNS AXFR, RDP/management exposure | `nmap`, `nxc`, `smbclient`, `snmpwalk`, `showmount`, `testssl.sh`, `dig` + pure-Python socket fallbacks |
| `ad` | BloodHound graph, shortest path to Domain Admin, ACL abuse paths, DCSync, delegation, ADCS ESC, trust, password policy; MITRE ATT&CK refs | `dig`, `ldapsearch`, `nxc`, `impacket-GetNPUsers/GetUserSPNs/findDelegation`, `bloodhound-python`, `certipy`; Kerberos ccache; HITL-gated ACL write verification |
| `mobile` | APK manifest/components/deep links/permissions, IPA plist/ATS, secret scan (redacted), crypto/WebView/network-security-config; dynamic deep link/logcat/Frida | `aapt`, `jadx`, `adb`, `frida` (+ pure-Python AXML/plist fallbacks) |
| `firmware` | Identify, extract (zip/tar/squashfs/ubifs/cramfs/jffs2/binwalk), SBOM (opkg/dpkg, BusyBox, ELF arch, checksec), secret audit (redacted), update/debug/secure-boot audit, CVE correlation, QEMU emulation, CycloneDX | `binwalk`, `unsquashfs`, `ubireader_extract_*`, `cve-bin-tool`, `qemu-*-static`, `checksec` |
| `ot` | PCAP analysis (Modbus/TCP pure-Python + tshark), inventory/flows/anomalies, Purdue levels, IEC 62443 refs, active reads (Modbus, S7 COTP, DNP3, BACnet Who-Is, EtherNet/IP ListIdentity, OPC-UA), default HMI creds, write allowlist | `tshark`, worker Python (`pymodbus`/`asyncua`) + raw socket probes |

### Security Hardening & Modern Pentester UX Workbench
- **Air-Gapped UI & Zero HTML Sinks:** All frontend assets (`alpinejs@3.13.5`, `lucide@0.468.0`, local fonts) are vendored under `frontend/vendor/` with **0 external CDN requests** and **0 `innerHTML` / `outerHTML` / `insertAdjacentHTML` sinks** across `frontend/js/`. `frontend/js/core/api.js` injects `X-Proxsynth-Key` on same-origin calls and appends `?api_key=` only for WebSockets.
- **One Design System, Dark & Light:** Every colour, size and component comes from `frontend/css/design-system.css` (WCAG AA text contrast in both themes, checked by a test; nothing smaller than 12 px). Text uses the bundled Atkinson Hyperlegible Next and Mono (SIL OFL 1.1), whose 0/O and 1/l/I are easy to tell apart. **0 `backdrop-filter`**, scoped icon rendering, `requestAnimationFrame` WebSocket batching and visibility-aware polling keep long lists fast.
- **Works at Any Window Width:** Wide windows show menu, list and detail side by side. Below 900 px the detail opens over the full screen and a bottom bar (Traffic, Targets, Test, Findings, More) replaces the menu, so the console fits beside a terminal.
- **Fast Onboarding & Keyboard Ergonomics:** **`Ctrl+K` / `Cmd+K`** finds every screen, action and project (`frontend/js/modals/command-palette.js`); the four-step project setup (`wizard.js`) covers target, scope, sign-in and start; **Connect AI** (`frontend/js/modals/connect-ai.js`) reads live `/api/mcp/info` and offers copy-ready CLI and JSON for 7 agents; a status pill shows whether the Kali worker is available.
- **Fail-Closed Scope & Tier-2 HITL Gate:** New projects and imported bundles default to `strict_mode=true` / `lab_permissive=false`. High-risk operations (`ot_write`, `modbus_write`, `ad_acl_write`, Tier-2 `tool_install`, destructive CLI) pause under **Approvals** in the top bar (`frontend/js/modals/hitl.js`, Waiting + History tabs) with live counters, `tool_install` package/source/reason/TTL cards, SHA-256 fingerprinting, and single-use `CONSUMED` enforcement.
- **Pentester Proxy & Triage Ergonomics:** Full-height request list with the detail at the side, below or full width, keyboard navigation, **Hide static files**, DOM-safe JSON highlighting, inline JWT/Base64/URL decoder, **side-by-side response diff** (Repeater & Access matrix), **WebSocket viewer + intercept**, **Swissky payloads** (280 vectors with `§PAYLOAD§` markers), and **Promote to finding** across Requests, Repeater, and WebSockets (enforcing same-project `log_id` isolation).
- **One Target View:** Website pages, API operations (OpenAPI) and other systems share one list and one zoomable, keyboard-operable map with four lenses: Structure, Features, Workflow and Attack paths.
- **CA/mTLS, Tamper-Evident Audit & Portable Bundles:** Dynamic Root CA + Frida presets (`127.0.0.1`, `10.0.2.2` AVD, LAN IP), AES-encrypted per-project mTLS loaded via zero-overwritten ephemeral temp files, SHA-256 hash-chained `EngagementAuditLog`, and **Portable Project Bundles (`.json` and `.zip` + verified evidence)** with Zip Slip/symlink/zip-bomb protection.
- **Known limits:** Forward proxy relays traffic over HTTP/1.1 internally while persisting HTTP/2 upgrade & gRPC protocol metadata (`GET /api/proxy/capabilities`); full native HTTP/2 multiplexing/trailers framing is tracked for a future phase alongside Domain 7 (Cloud & Kubernetes Posture Audit).

---

## Kali Docker Worker (Zero-Rebuild & GHCR Pre-Baked)

The worker is a **long-lived Kali container**. Proxsynth code stays on your host, so updating Proxsynth never requires rebuilding Docker images. Choose between the **stock Kali image** (zero setup) or the **pre-baked GHCR image** (instant cold-start with core pentesting tools pre-installed):

```bash
# Option A: Default zero-rebuild stock Kali worker
docker compose -f docker/docker-compose.yml up -d

# Option B: Fast-start pre-baked GHCR image (nmap, tshark, httpx-toolkit, testssl.sh, pipx, etc.)
PROXSYNTH_KALI_IMAGE=ghcr.io/angganovryanputra/proxsynth-kali-worker:latest \
  docker compose -f docker/docker-compose.yml up -d
```

How the worker bridge operates:
- **Auto-start & Auto-live:** `proxsynth up` automatically starts `proxsynth-kali-worker` when Docker is reachable (or falls back to Web-Only mode). `backend/worker_exec.py:is_live_mode()` enables live tool execution automatically whenever the container is running (disabled under `unittest`/`pytest` or `PROXSYNTH_TOOL_PROVIDER=mock`).
- **Dynamic `PROXSYNTH_HOME` mounts:** `docker/docker-compose.yml` mounts `${PROXSYNTH_EVIDENCE_HOST:-../evidence}:/work/evidence`, `${PROXSYNTH_CA_HOST:-../.proxsynth_ca}:/work/ca:ro`, and `${PROXSYNTH_PIPX_STATE_HOST:-./state/pipx}:/root/.local`, populated automatically by `proxsynth up`.
- **Per-command Proxy & Root CA injection:** Global `HTTP_PROXY` stays unset in the container so `apt-get`/`pipx` never route through MITM, while `WEB`-domain / `proxy_aware` executions automatically receive `HTTP_PROXY`/`HTTPS_PROXY=http://host.docker.internal:<proxy_port>` and `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE=/work/ca/proxsynth_ca.crt`.
- **Tier-1 Auto-Provision & Tier-2 HITL Custom Install:** Allowlisted capabilities in `backend/tool_catalog.py` install on demand (`apt`/`pipx` under flock). Non-catalog packages (`POST /api/tools/custom-install` or Hexagon `action="custom_install"`) strictly validate package names (`^[a-z0-9][a-z0-9.+\-]{0,63}$`), fail closed behind single-use SHA-256 fingerprinted HITL approval, and execute via argument arrays (zero `sh -c` interpolation).
- **Prewarm or inspect:** `proxsynth_autonomous_step(action="recommend_capabilities", platform="web")`, `action="provision"`, `GET /api/tools/capabilities`, and `GET /api/worker/status`.

- **Native Kali Zero-Docker Mode:** `proxsynth up` skips Docker startup automatically on detected Kali/Parrot/BlackArch hosts (`worker_mode="native_local"`), probes host tools via `PATH`, exposes `Native Kali` in the Connect AI status pill, and reports `PASS` worker/live-mode checks in `proxsynth doctor --json` without Docker warnings. Force the container worker with `PROXSYNTH_TOOL_PROVIDER=docker`.

---

## MCP Surfaces & AI Agent Integration

Select your MCP tool surface with `PROXSYNTH_TOOL_MODE` (default `hexagon`):

| Mode | Tools | Schema Size | Purpose |
|---|---:|---|---|
| `hexagon` | 8 | 11,221 chars ≈ 2,805 tok | Default AI-agent surface (saves ~87% context window) |
| `power` | 12 | 16,062 chars ≈ 4,016 tok | Hexagon + 4 domain managers |
| `ultra` / `compact` | 1 | 715 chars ≈ 179 tok | `proxsynth_dispatch` calls any of 106+ tools in-process |
| `full` | 106 | 89,335 chars ≈ 22,334 tok | Granular individual tool access |

### Default 8 Hexagon Super-Tools
1. `proxsynth_recon(target, mode, platform="auto", ...)` — auto-routes URL/IP/domain/OpenAPI or domain pack.
2. `proxsynth_traffic(url, action="send"|"diff"|"distill"|"search"|"vault", ...)` — HTTP request/replay/diff/distill/search.
3. `proxsynth_audit(target_url, vuln_focus="auto", action="auto"|"batch"|"autonomous", platform="auto", category=None, ...)` — web or multi-domain audit.
4. `proxsynth_session(domain, action="set"|"get"|"list"|"refresh"|"configure_refresher", ...)` — multi-role identity vault.
5. `proxsynth_verify_and_export(finding_id, format="verify"|"nuclei"|"report_markdown"|"sarif"|"ci_report", ...)` — deterministic oracle verification + dossiers across all 6 domains.
6. `proxsynth_execute(command, script_content, ...)` — run CLI/script through the MITM engine; cataloged Kali binaries (`known_worker_binaries()`) route into the worker with Proxy/CA injection; `EngagementScope` enforced on parsed targets.
7. `proxsynth_autonomous_step(action, target, platform="auto", ...)` — autonomous step/campaign/engage (`engage`, `engagement_status`, `engagements`, `agents`, `delegate`, `complete_task`, `resume`, `cancel`, `capabilities`, `recommend_capabilities`/`catalog`, `provision`, and HITL-gated `custom_install`/`install_tool`).
8. `proxsynth_context(action="get"|"set"|"proxy_env"|"manifest"|"init_target"|"harness_state"|"compress"|"coverage"|"system_update"|"features"|"behavior"|"capabilities", platform=None)` — workspace/context hub.

### MCP Resources
`resource://traffic/latest`, `resource://findings/confirmed`, `resource://attack_surface/graph`, `resource://payloads/vault`, `resource://harness/manifest`, `resource://surface/features`, `resource://surface/{network,ad,mobile,firmware,ot}`, `resource://agents/tasks`, `resource://campaigns/{campaign_id}/status`, `resource://campaigns/{campaign_id}/capability-gaps`, `resource://tools/catalog`, `resource://playbooks/{hexagon,autonomous-pentest,finding-triage}`.

---

## Multi-Domain Pentesting Usage

Targets auto-route by format: CIDR/host/IP:port → `network`; `ad://<domain>` → `ad`; `.apk`/`.ipa`/`mobile://<package>` → `mobile`; `firmware://<path>` or `.bin/.img/.trx/.squashfs/.ubi` → `firmware`; `ot://<host>` or `.pcap/.pcapng` → `ot`.

```python
# Start a domain engagement (returns campaign_id; run_to_completion=True waits)
proxsynth_autonomous_step(action="engage", target="ad://corp.lab", platform="ad",
                          project="client-alpha", run_to_completion=True)

# Targeted checks & domain context
proxsynth_audit(target_url="10.10.0.5", platform="network", category="SMB_SIGNING", project="client-alpha")
proxsynth_context(action="features", platform="firmware", project="client-alpha")
proxsynth_autonomous_step(action="capabilities", platform="ot", project="client-alpha")
```

- **Auto-Live Execution:** Automatically active via `is_live_mode()` whenever `proxsynth-kali-worker` is running (override with `PROXSYNTH_LIVE=1` or `PROXSYNTH_LIVE=0`). When offline or under unit tests, domain roles accept fixtures in `inputs` or report `SKIPPED_OFFLINE`.
- **AD Credentials:** Resolved in order `inputs` → env (`PROXSYNTH_AD_USER/PASS/DOMAIN/DC/CCACHE`) → `ActiveSession` vault. Passwords travel via container env (never argv/logs) and are redacted. Controlled ACL write verification requires `PROXSYNTH_AD_LIVE_WRITE=1` + `EngagementScope` allowlist + HITL approval.
- **Mobile Dynamic in Docker:** Run `adb -a -P 5037 server nodaemon` on the host and set `ADB_SERVER_SOCKET=tcp:host.docker.internal:5037`; Frida runs inside the worker using the same device connection.
- **Firmware CVE Feed:** `python -m backend.cve_correlator import <feed.json>` (direct list, OSV, or NVD 2.0). Live `cve-bin-tool` and QEMU emulation (`fw:emulate`) are opt-in via `PROXSYNTH_LIVE=1`.
- **OT Safety:** Active reads are unauthenticated; writes are denied unless `ot_write_policy="allowlist"` and the endpoint/register range is allowlisted (`check_ot_write` hard gate + HITL approval).

---

## Evidence, 75 Oracles & Coverage Matrix

- **EvidenceRecord (`evidence_records`):** Every non-HTTP finding binds to an `evidence_id` backed by a SHA-256 verified artifact (`store_blob`, `store_exchange`). The anti-hallucination gate requires either a same-project HTTP `log_id` or a hash-verified `evidence_id`.
- **Unified Oracle Registry (`backend/oracles/registry.py`):** **75 deterministic verification oracles** across all 6 domains (`WEB: 7` covering XSS, SQLi, BOLA, SSRF, JWT, CSRF, and generic HTTP; `NETWORK: 14`; `AD: 15`; `MOBILE: 14`; `FIRMWARE: 13`; `OT: 12`). `verify_finding(finding_id)` persists `verification_status` (`VERIFIED_BY_ORACLE` / `FALSE_POSITIVE` / `MANUAL_REVIEW_REQUIRED`), `oracle_name`, and `oracle_verdict`.
- **Coverage Cells (`domain_coverage_cells`):** 16 web categories + 63 multi-domain categories (`NETWORK 13`, `AD 14`, `MOBILE 13`, `FIRMWARE 12`, `OT 11`) mapped to MITRE ATT&CK, OWASP MASVS/MSTG, CWE, and IEC 62443 with atomic claims and leases.
- **Evidence Retention:** `POST /api/evidence/prune?project=...&max_age_days=&max_total_mb=&dry_run=true` or CLI `python -m backend.evidence_retention`. Evidence referenced by findings is protected by default.

---

## Dashboard, Modular API & Reporting

Open `http://127.0.0.1:8000`. The menu has six groups: **Traffic, Targets, Test, Findings, Agent, Settings**. `Alt+Shift+1..8` opens the main screens and `Ctrl+K` finds everything else.

Key REST & MCP endpoints (organized across `backend/app.py` and `backend/routers/`):
- **MCP Discovery & Transports (`mcp_routes.py`):** `GET /api/mcp/info` (public metadata, never leaks keys), `/mcp` (Streamable HTTP), `/mcp/sse` (SSE)
- **Visual WS Intercept & Proxy Capabilities (`proxy_routes.py`):** `GET /api/proxy/capabilities`, `GET /api/ws-intercept/status`, `POST /api/ws-intercept/toggle`, `GET /api/ws-intercept/pending`, `POST /api/ws-intercept/{frame_id}/resolve`
- **HITL & Tier-2 Tool Install (`hitl_routes.py`):** `GET|POST /api/hitl/approvals`, `POST /api/hitl/approvals/{request_id}/decide`, `POST /api/tools/custom-install`
- **Tools & Worker (`tools_routes.py`):** `GET /api/tools/capabilities`, `GET /api/tools/versions`, `GET /api/worker/status`
- **Multi-Domain & Evidence (`domains_routes.py`):** `POST /api/engagements/upload`, `GET /api/domains/summary`, `GET /api/domains/sarif`, `GET /api/evidence/{evidence_id}`, `POST /api/evidence/prune`
- **Audit, WebSockets & Portable Bundles (`audit_bundle_routes.py`):** `GET|POST /api/ws-frames`, `GET /api/audit/log`, `POST /api/audit/log/verify`, `GET /api/projects/{name}/bundle/export?format=json|zip`, `POST /api/projects/bundle/import`, `POST /api/projects/bundle/import-zip`
- **Findings, Scope, CA & Campaigns (`app.py`):** `POST /api/findings/manual`, `PATCH|DELETE /api/findings/{id}`, `GET /api/findings/export?format=sarif|markdown|nuclei`, `GET|PUT /api/projects/{name}/engagement-scope`, `GET|PUT /api/projects/{name}/mtls`, `GET /api/ca/export?format=pem|der|android`, `GET /api/ca/frida-snippet`, `POST /api/engagements/{id}/pause|resume|cancel|steer`, `POST /api/commands/kill`

Reports export to **OASIS SARIF 2.1.0** (with MITRE/MASVS/IEC controls), **Markdown**, **CycloneDX SBOM**, **Nuclei YAML**, and **HackerOne/HTML/Python PoC dossiers**.

---

## Configuration & Environment Variables

Runtime configuration is environment-driven (`.env` loaded automatically by runners):

| Variable | Purpose |
|---|---|
| `PROXSYNTH_HOME` | Runtime data root (`proxsynth.db`, `.proxsynth_ca/`, `evidence/`); defaults to repo root in checkouts or `~/.proxsynth` for `uv`/`pipx` installs |
| `PROXSYNTH_TOOL_MODE` | `hexagon` (default) / `power` / `ultra` / `compact` / `full` |
| `PROXSYNTH_BACKEND_URL`, `PROXSYNTH_DASHBOARD_PORT` | FastAPI backend URL (default `http://127.0.0.1:8000`) & dashboard/MCP port |
| `PROXSYNTH_PROJECT` | Default active project |
| `PROXSYNTH_API_KEY` | API/MCP auth key (`X-Proxsynth-Key` or `Authorization: Bearer`) |
| `PROXSYNTH_ALLOWED_ORIGINS`, `PROXSYNTH_ALLOW_REMOTE` | Network exposure & DNS-rebinding controls |
| `PROXSYNTH_MAX_BODY_SIZE`, `PROXSYNTH_PROXY_PORT` | Proxy/body limits (default proxy port `8088`) |
| `PROXSYNTH_KALI_IMAGE` | Docker image for worker compose (default `kalilinux/kali-rolling:latest`; set to `ghcr.io/angganovryanputra/proxsynth-kali-worker:latest` for fast-start pre-baked tools) |
| `PROXSYNTH_KALI_CONTAINER` | Worker container name (default `proxsynth-kali-worker`) |
| `PROXSYNTH_WORKER_PROXY_INJECT`, `PROXSYNTH_WORKER_CA_PATH` | Per-command `WEB` proxy/CA injection into Kali worker (default enabled) |
| `PROXSYNTH_EVIDENCE_HOST`, `PROXSYNTH_CA_HOST`, `PROXSYNTH_PIPX_STATE_HOST` | Host volume overrides passed by `proxsynth up` to `docker/docker-compose.yml` |
| `PROXSYNTH_TOOL_PROVIDER` | `auto` / `docker` / `local` / `mock` |
| `PROXSYNTH_TOOL_AUTOPROVISION`, `PROXSYNTH_TOOL_OFFLINE`, `PROXSYNTH_TOOL_INSTALL_TIMEOUT` | On-demand apt/pipx provisioning controls |
| `PROXSYNTH_LIVE`, `PROXSYNTH_OT_LIVE`, `PROXSYNTH_NETWORK_LIVE` | Explicit live-mode override (auto-enabled when Kali worker is running) |
| `PROXSYNTH_EXECUTE_VIA_WORKER`, `PROXSYNTH_CLI_SCOPE_ENFORCE` | Worker binary routing (`auto`/`0`/`force`) & CLI target scope guard |
| `PROXSYNTH_AUTO_APPROVE_HIGH_RISK`, `PROXSYNTH_HITL_TTL_SECONDS` | HITL approval gate toggle (default `false`) and approval TTL (default `600s`) |
| `PROXSYNTH_AD_USER/PASS/DOMAIN/DC/CCACHE`, `PROXSYNTH_AD_LIVE_WRITE` | AD credential fallback & controlled ACL LDAP write verification |
| `PROXSYNTH_EVIDENCE_DIR`, `PROXSYNTH_EVIDENCE_MAX_MB`, `PROXSYNTH_EVIDENCE_MAX_AGE_DAYS`, `PROXSYNTH_EVIDENCE_MAX_TOTAL_MB` | Evidence storage and retention limits |
| `PROXSYNTH_BUNDLE_ZIP_MAX_MB`, `PROXSYNTH_BUNDLE_ZIP_MAX_UNCOMPRESSED_MB`, `PROXSYNTH_BUNDLE_ZIP_MAX_ENTRIES`, `PROXSYNTH_BUNDLE_ZIP_MAX_RATIO` | `.zip` bundle safety caps (50 MB / 150 MB / 500 entries / 200x ratio) |
| `PROXSYNTH_UI_E2E` | Set to `1` to run the opt-in Playwright headless browser UI E2E smoke test |
| `PROXSYNTH_DISABLE_AUTO_PROXY`, `PROXSYNTH_IS_PROXY`, `PROXSYNTH_DEBUG`, `ADB_SERVER_SOCKET` | Auto-proxy hook, verbose stderr logs, and containerized ADB socket |

---

## Testing & CI/CD

```bash
# Full offline regression suite (640+ unit & integration tests; live/E2E tests skip by default)
.\venv\Scripts\python.exe -m unittest discover -s tests

# Fast bug-catching lint gate (see docs/DEVELOPMENT.md)
.\venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\venv\Scripts\python.exe -m ruff check .

# Focused architecture, connectivity, HITL, and UI suites
.\venv\Scripts\python.exe -m unittest tests.test_architecture_wave2 tests.test_remediation_hardening tests.test_connectivity_architecture tests.test_catalog_hitl_proxy_packaging tests.test_ui_refresh_and_onboarding -v

# Opt-in Playwright browser UI E2E smoke test (headless Chromium, ephemeral mock server)
PROXSYNTH_UI_E2E=1 .\venv\Scripts\python.exe -m unittest tests.test_ui_e2e_smoke -v

# Acceptance gate & hexagon TDD scripts
python scripts/self_test.py
python test_cognitive_hexagon.py

# Live Kali worker tests (requires running proxsynth-kali-worker)
PROXSYNTH_LIVE=1 PROXSYNTH_TOOL_PROVIDER=docker python -m unittest discover -s tests/live -t . -v
```

Unit tests run completely offline with `PROXSYNTH_TOOL_PROVIDER=mock` and never require Docker, internet access, or external devices.

GitHub Actions workflows:
- **`ci.yml`** — Ubuntu/Windows × Python 3.10–3.13 matrix: `compileall`, Ruff bug-catching lint gate, Node.js frontend syntax gate, full unit suite, `scripts/self_test.py`, `test_cognitive_hexagon.py`, and secret-leak/git-hygiene gate.
- **`live-worker.yml`** — manual + nightly: starts the Kali worker container and executes `tests/live/test_live_worker.py` (status, auto-provision + `nmap`, evidence mount round-trip).
- **`kali-worker-image.yml`** — manual, weekly cron, and docker-path pushes: builds and publishes the pre-baked Kali worker image to `ghcr.io/<owner>/proxsynth-kali-worker:latest` with GHA caching, provenance, and SBOM attestation.
- **`release.yml`** — tag `v*.*.*` or manual: runs verification gates, packages clean zip/tar archives, and publishes a GitHub Release.

---

## Project Layout

```text
pyproject.toml, proxsynth_cli.py (unified CLI: up | doctor | connect), mcp_server.py
backend/
  app.py, paths.py (PROXSYNTH_HOME & wheel asset resolution), cognitive_hexagon.py
  routers/ (mcp_routes, hitl_routes, tools_routes, domains_routes, audit_bundle_routes, bounty_routes, proxy_routes)
  engagement_orchestrator.py, agent_runtime.py        # sub-agent task graph harness
  evidence_store.py, finding_store.py, scope_policy.py, target_classifier.py
  domain_coverage.py, coverage_taxonomy.py, domain_intake.py, domain_report.py
  tool_catalog.py, tool_provisioner.py, worker_exec.py, version_lock.py
  evidence_retention.py, forward_proxy.py (MITM, Visual WS Intercept, HTTP/2 & gRPC tagging)
  domain_network.py, ad_graph.py, mobile_static.py, mobile_dynamic.py
  firmware_pipeline.py, cve_correlator.py, ot_pcap.py, domain_ot.py
  oracles/ (base, registry [75 oracles], http_oracle, network_oracle, ad_oracle,
            mobile_oracle, firmware_oracle, ot_oracle)
  verification_gate.py, coverage_matrix.py, worker_swarm.py, exploit_chainer.py, ...
  hitl.py (single-use approval gate), audit_log.py (hash chain), project_bundle.py (export/import)
mcp_core/
  server.py (Streamable HTTP + SSE + stdio), envelope.py, gateway.py, tool_meta.py, resources.py
  tools/hexagon.py, context.py, report.py, ... (106 tools)
frontend/
  index.html (zero-build modules), css/ (Dark/Light tokens, zero backdrop-filter), vendor/ (pinned alpine/lucide/local fonts)
  js/attack_surface.js + js/graph_view.js (targets and map), js/domains.js (other systems), js/agent_controls.js
  js/core/{api.js,store.js,ui.js}, js/views/{proxy,websockets,findings,vault,repeater,fuzzer,campaigns,scope,audit,settings}.js
  js/modals/{wizard,hitl,auth,connect-ai,command-palette}.js, js/components/harness-token-monitor.js
docs/
  WORKFLOW.md (end-to-end architecture, Mermaid flowcharts & workspace guide), DEVELOPMENT.md (dev setup, gates, conventions),
  PRD_COMPLIANCE.md
docker/
  docker-compose.yml (stock Kali or GHCR pre-baked + dynamic PROXSYNTH_HOME mounts), kali-worker.Dockerfile, versions.lock
tests/ (unit/integration regression suites + opt-in UI E2E + live/)
scripts/configure_agent.py, scripts/self_test.py, test_cognitive_hexagon.py
```

---

## Troubleshooting

- **`docker exec` fails / tools missing:** Confirm `docker ps` shows `proxsynth-kali-worker`; run `docker compose -f docker/docker-compose.yml up -d`; check `GET /api/worker/status` and `GET /api/tools/capabilities`. Force a re-probe with `proxsynth_autonomous_step(action="provision", platform="...")`.
- **Tools never install:** Ensure `PROXSYNTH_TOOL_OFFLINE` is not `1`, `PROXSYNTH_TOOL_AUTOPROVISION` is unset or `1`, and the container can reach apt/pip mirrors (or switch to `PROXSYNTH_KALI_IMAGE=ghcr.io/angganovryanputra/proxsynth-kali-worker:latest`).
- **AD live returns `SKIPPED_OFFLINE`:** Set `PROXSYNTH_LIVE=1`, provide credentials via inputs/env/vault, and ensure DC reachability from the worker; for ccache pass `ticket_path` (staged into `/work/evidence`).
- **Mobile dynamic cannot see device:** Run `adb -a -P 5037 server nodaemon` on the host and set `ADB_SERVER_SOCKET=tcp:host.docker.internal:5037`.
- **OT writes denied:** Expected unless `ot_write_policy="allowlist"` plus endpoint/register allowlist are configured via `scope_policy.upsert_scope` and approved in the HITL queue.
- **CLI command blocked `OUT_OF_SCOPE`:** Adjust `EngagementScope` allowlists or set `PROXSYNTH_CLI_SCOPE_ENFORCE=0`.
- **Python/WSL proxy issues:** Set `PROXSYNTH_DISABLE_AUTO_PROXY=1` to bypass `sitecustomize.py`.
- **Port conflict:** Change `PROXSYNTH_PROXY_PORT` or `PROXSYNTH_DASHBOARD_PORT`; MCP automatically targets `PROXSYNTH_BACKEND_URL`.

---

## Frequently Asked Questions (FAQ)

### Can Proxsynth replace or complement Burp Suite?
Proxsynth works both as a standalone open-source MITM web proxy (with Repeater, Fuzzer, Visual WebSocket Intercept, BOLA Matrix, Payload Vault, and Match & Replace) and as an **AI-native MCP companion** that automates multi-domain recon, verification, and SARIF reporting without per-seat license costs.

### Does Proxsynth require Docker to run?
No. Docker is optional. Without Docker, `proxsynth up` runs in **Web-Only mode** with the full MITM proxy, Repeater, Fuzzer, WebSocket intercept, OAST listeners, and MCP server. Starting the Kali Docker worker unlocks live multi-domain tools (`nmap`, `bloodhound-python`, `certipy`, `jadx`, `binwalk`, `tshark`, etc.).

### How does Proxsynth prevent AI pentesting hallucinations?
Every vulnerability finding must attach either a real same-project `HttpLog` ID or a SHA-256 hash-verified `EvidenceRecord`. Findings are then evaluated by **75 deterministic oracles** across Web, Network, AD, Mobile, Firmware, and OT before being marked `VERIFIED_BY_ORACLE`.

### Which AI agents and IDEs work with Proxsynth MCP?
Proxsynth natively configures **Claude Code, OpenCode, Cursor, Windsurf, Hermes, Oh-My-Pi, and DeepSeek**—plus any generic MCP client supporting Streamable HTTP (`/mcp`), SSE (`/mcp/sse`), or `stdio`.

---

## License & Ethics

ProxSynth is released under the **MIT License**.

> **Legal Notice**: ProxSynth is engineered exclusively for authorized security audits, internal penetration testing, academic research, and bug bounty programs on targets where you have explicit, written authorization. Scanning, intercepting, or testing targets without prior permission is strictly illegal. The authors assume no liability for misuse.
