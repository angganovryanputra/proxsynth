# Proxsynth

[![ProxSynth CI Pipeline](https://github.com/angganovryanputra/proxsynth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/angganovryanputra/proxsynth/actions/workflows/ci.yml)
[![Live Kali Worker Tests](https://github.com/angganovryanputra/proxsynth/actions/workflows/live-worker.yml/badge.svg?branch=main)](https://github.com/angganovryanputra/proxsynth/actions/workflows/live-worker.yml)
![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![MCP FastMCP](https://img.shields.io/badge/MCP-FastMCP-8A2BE2)
![Kali Docker Worker](https://img.shields.io/badge/worker-kalilinux%2Fkali--rolling-2C3E50)
![License MIT](https://img.shields.io/badge/license-MIT-yellow)

**Proxsynth** is an interception proxy and security-testing gateway built for **autonomous AI pentesting agents** over the **Model Context Protocol (MCP)**. It combines a classic HTTP intercepting proxy with a multi-domain offensive testing harness: **Network, Active Directory, Mobile, Firmware, and OT/ICS**.

Key principles:

- **Evidence-first truthfulness** — every non-HTTP finding is bound to a hash-verified `EvidenceRecord`; deterministic domain oracles decide `VERIFIED` / `REFUTED` / `INCONCLUSIVE`; the anti-hallucination gate rejects ungrounded findings.
- **Tool-first execution** — domain workers call real Kali Linux tools (`nmap`, `nxc`, `ldapsearch`, `impacket`, `bloodhound-python`, `certipy`, `aapt`, `jadx`, `adb`, `frida`, `unsquashfs`, `binwalk`, `cve-bin-tool`, `tshark`, …) inside a long-lived `kalilinux/kali-rolling` container, with on-demand apt/pipx provisioning and pure-Python fallbacks.
- **Zero-rebuild development** — Proxsynth code runs on the host; the Kali worker is a stock container. Updating the application never requires rebuilding an image.
- **Scope & safety** — per-domain `EngagementScope` allowlists (CIDR, ports, domains, SIDs, packages, firmware hashes, OT endpoints/registers, device serials) enforced before probes and CLI execution. OT writes require `ot_write_policy=allowlist` plus an allowlisted register range.
- **Token-efficient MCP** — the default **hexagon** surface exposes **8 super-tools** (11,221 schema chars ≈ 2,805 tokens) instead of 106 granular tools (89,335 chars ≈ 22,334 tokens).

---

## Table of Contents

- [Architecture](#architecture)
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
Host (Windows / Linux / macOS)
  core Proxsynth (Python)
  ├─ FastAPI backend :8000  + WebSocket telemetry + SOC dashboard (frontend/)
  ├─ Forward MITM proxy :8088 (TLS CA in .proxsynth_ca/)
  ├─ OAST listeners (HTTP, DNS :5353, LDAP :1390)
  ├─ MCP server (stdio, FastMCP): 8 hexagon super-tools (or power/ultra/full)
  ├─ SQLite (proxsynth.db, WAL): projects, HTTP logs, findings, evidence, tasks, coverage
  ├─ evidence/ : hash-verified artifacts, extracted firmware, worker staging
  └─ script_runner / worker_exec
        │
        └─ docker exec -i -w /work proxsynth-kali-worker ...   (stock kalilinux/kali-rolling)
              ├─ /work/evidence  <->  host ./evidence
              ├─ apt / pipx tools provisioned on demand
              └─ nmap · nxc · ldapsearch · impacket · certipy · bloodhound
                 aapt · jadx · adb · frida · unsquashfs · binwalk · tshark · ...
```

Two processes cooperate through one SQLite database:

1. **FastAPI backend** (`backend/app.py`) — REST API, WebSocket live telemetry (`ws_manager`), SOC web UI (`frontend/`), forward proxy (`backend/forward_proxy.py`), OAST listeners, session keeper.
2. **MCP server** (`mcp_server.py` → `mcp_core/`) — AI agent interface over stdio. `mcp_core/gateway.py` dispatches to the backend over HTTP, streams events to the dashboard, and has direct SQLite fallbacks.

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

### Remediation & Hardening (P0-P3)
- **P0 UI/auth/offline**: vendored `alpinejs@3.13.5`, `lucide@0.468.0` and local fonts under `frontend/vendor/` (zero external CDN script/link requests). `frontend/js/core/api.js` injects `PROXSYNTH_API_KEY` (`X-Proxsynth-Key`) into same-origin API calls, renders an API Key Auth Modal (test/save/remember/reconnect/clear) and appends `?api_key=` only for `/ws` and `/ws/terminal`. Header consolidated: Export dropdown (HAR/Report/OpenAPI/SARIF), Root CA moved to Scope/Settings + Wizard, destructive `Clear History` lives in Scope Danger Zone behind a typed-confirmation modal (`CLEAR ALL` or project name).
- **P1 safety & operator workflow**: new projects default to fail-closed strict scope (`strict_mode=true`, empty host allowlist; explicit `lab_permissive=true` escape); `EngagementScope` supports `strict_mode` / `default_policy: "deny" | "allow"` (empty allowlists deny non-loopback in strict mode). HITL approval gate (`backend/hitl.py`, `HitlApproval`, `/api/hitl/approvals` + decide, WS `HITL_APPROVAL_REQUIRED/DECIDED`, floating drawer/toasts) pauses OT live writes, live AD ACL changes and high-risk CLI commands (`PROXSYNTH_AUTO_APPROVE_HIGH_RISK=true` override for CI/lab). Approvals are bound to a deterministic SHA-256 action fingerprint (project + action type + target + canonical details), expire after a short TTL (`PROXSYNTH_HITL_TTL_SECONDS`, default 600s) and `ot_write`/`modbus_write`/`ad_acl_write` are single-use (`CONSUMED` on grant) so an approval can never be replayed for a different action. Unified Findings & Triage Hub (`/api/findings`, `/api/findings/manual`, PATCH/DELETE `/api/findings/{id}`, `/api/findings/export`, `/api/evidence/screenshot/{file}`) with filters, evidence viewer (incl. DOM XSS proof preview), log jump, hash provenance badges, inline description/remediation editing, triage actions and bulk status/export. Docked split-pane Proxy inspector (`bottom` / `right` / `modal-expanded`, persisted in `localStorage`) with draggable divider and keyboard nav (`j/k`, arrows, `Enter`, `Esc`, `Ctrl+R`, `Alt+1..4`). Swissky Payload Vault UI (`/api/vault/payloads`) with search/category/stack filters, preview, copy, send-to-Fuzzer/Repeater and quick proxy test with reflection result. 4-step New Engagement Wizard (target/platform, scope/guardrails, optional auth/session, execution mode + Root CA check) wired to project, scopes, cookies/cURL import, login macro and optional engagement start. Agent controls: pause/resume/cancel/steer (`/api/engagements/{id}/pause|resume|cancel|steer`, WS `ENGAGEMENT_CONTROL`) and kill active CLI subprocess (`/api/commands/kill`, `/ws/terminal` `kill/cancel`), surfaced in the Live Agent Terminal Drawer (`Alt+J`) and Auto Campaign view.
- **P2 protocols & governance**: forward proxy WebSocket MITM relay for `ws://`/`wss://` logging frames to `WebSocketFrameLog` + dashboard broadcast (`POST /api/ws-frames`, WS `WS_FRAME`) with optional programmatic `register_ws_interceptor()` hook; SSE (`text/event-stream`) chunked pass-through streaming without buffering deadlock/truncation with safe event summary logging (`X-Proxsynth-Protocol: SSE`); gRPC (`application/grpc`) detection/tagging (`X-Proxsynth-Protocol: GRPC`) preserving `grpc-status`/`grpc-message` headers; HTTP/2 ALPN readiness via explicit `http/1.1` negotiation (clean fallback). Per-project mTLS client cert/key encrypted at rest (`/api/projects/{name}/mtls`, never returned raw) loaded into `httpx`/`ssl.SSLContext` by the proxy from a short-lived in-memory temporary file (no plaintext key persisted; stale `.proxsynth_ca/mtls/` files cleaned on startup). Root CA Wizard APIs/UI: PEM/DER/Android `<subject_hash_old>.0` (`/api/ca/export?format=`) and copyable Frida SSL-pinning bypass snippet (`/api/ca/frida-snippet`). Append-only SHA-256 hash-chained engagement audit log (`backend/audit_log.py`, `EngagementAuditLog`, `/api/audit/log`, `/api/audit/log/verify`, Audit Log UI tab; per-process lock + `BEGIN IMMEDIATE` write transaction, UTC timestamps) and portable Project Bundle export/import (`backend/project_bundle.py`, `/api/projects/{name}/bundle/export`, `/api/projects/bundle/import`; imported evidence paths are confined to the project's `evidence/` directory and missing strict-scope flags default fail-closed).
- **P3 frontend structure**: zero-build modules under `frontend/js/` (`core/api.js`, `core/store.js`, `views/{proxy,findings,vault,repeater,fuzzer,campaigns,scope,audit,settings}.js`, `modals/{wizard,hitl,auth}.js`, `agent_controls.js`). Sidebar is an empty `#proxsynth-nav-rail` mount populated by `store.js` (no legacy 14-item static nav flash), consolidated into 8 workspaces with nested sub-tabs (Traffic & Intercept, Manual Testing, Findings, Attack Surface, Autonomous Ops, Auth & OAST, Audit & Compliance, Scope & Settings), hash deep links and `Alt+Shift+1..8` switching. Multi-Domain Console mounts inline inside the Attack Surface workspace (`#domainsWorkspaceMount`, no floating launcher; explicit `openModal()` overlay only), bound to `selectedProject`, auto-refreshing on project change and WS telemetry, styled with `--ds-*` tokens. Legacy palette utilities remapped to `--ds-*` tokens in `design-system.css` (shell aside/header/update pill/export dropdown use `ds-card`/`ds-btn`/`ds-pill`/`ds-bg-*`/`ds-border-line`); glows limited to active LIVE states; WCAG baseline (focus-visible, skip link, tabular-nums, reduced-motion) preserved.
- **Known limits**: forward proxy is still HTTP/1.1 internally (no full HTTP/2/gRPC length-prefixed framing or HTTP/2 trailers; gRPC is tagged and `grpc-*` headers preserved); WS interception hook is programmatic (no visual frame-rewrite rule editor); Project Bundle is JSON (not zipped); legacy Alpine core remains inline in `index.html` while new views/modals live in the zero-build modules.
- **Review follow-up hardening**: HITL approvals are SHA-256 action-fingerprinted, TTL-bound and single-use (`CONSUMED`) for state-changing OT/AD actions; bundle import rejects/clears absolute, drive, UNC, `..` and outside-evidence paths and fails closed on missing strict flags; `verify_evidence` confines reads to `EVIDENCE_ROOT`; decrypted mTLS keys exist only in a short-lived temp directory (wiped/deleted immediately) and stale `.proxsynth_ca/mtls/` files are purged on startup; audit log writes are lock-serialized with `BEGIN IMMEDIATE` transactions and UTC timestamps; the dashboard shell uses the empty `#proxsynth-nav-rail` mount, inline-first Multi-Domain Console, token-migrated colors and BOM/mojibake-free JS modules.

### Platform infrastructure
- **Evidence store** (`backend/evidence_store.py`): `EvidenceRecord` (sha256, kind, platform, path, summary), `ProtocolExchange` (raw request/response for SMB/LDAP/Kerberos/Modbus/…), retention/prune (`backend/evidence_retention.py`).
- **Oracle registry** (`backend/oracles/`): HTTP adapter + deterministic Network/AD/Mobile/Firmware/OT oracles.
- **Domain coverage** (`backend/domain_coverage.py`, `backend/coverage_taxonomy.py`): 63 categories (NETWORK 13, AD 14, MOBILE 13, FIRMWARE 12, OT 11) with atomic claims, leases and standard mappings (MITRE ATT&CK, MASVS/MSTG, CWE, IEC 62443).
- **Engagement harness** (`backend/engagement_orchestrator.py`, `backend/agent_runtime.py`): durable `AgentTask`/`AgentArtifact` graph with atomic leases, retries, host-delegation blocks; phases `TARGET_CLASSIFICATION → CAPABILITY_PREFLIGHT → PLANNING → WORKER_POOL → VERIFICATION → REPORTING`.
- **Tool layer** (`backend/tool_catalog.py`, `backend/tool_provisioner.py`, `backend/worker_exec.py`, `backend/version_lock.py`): allowlisted capability catalog, on-demand apt/pipx install, Docker execution bridge with evidence path mapping/staging, version-lock baselines.

---

## Quick Start

Requirements: Python **3.10–3.13**, Node.js 20+ (only for frontend syntax checks), Docker (for the Kali worker; optional for web-only usage).

```powershell
# Windows (PowerShell)
.\install.ps1            # creates venv, installs requirements, Playwright Chromium, CA
.\run.ps1 dashboard      # FastAPI + proxy + OAST on :8000 / :8088
.\run.ps1 mcp            # MCP stdio server (for AI agents)
.\run.ps1 all            # both (dashboard background + MCP foreground)
```

```bash
# Linux / macOS / WSL
./install.sh
./run.sh dashboard
./run.sh mcp
./run.sh all
```

Manual start:

```bash
python -m venv venv && source venv/bin/activate    # Windows: .\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m playwright install chromium
uvicorn backend.app:app --host 127.0.0.1 --port 8000 --reload
python mcp_server.py
```

MCP stdio rule: stdout is reserved for JSON-RPC; logs go to stderr only.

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
- `PROXSYNTH_TOOL_PROVIDER=auto` (default) selects `docker` when the worker container is running, otherwise `local` (`docker|local|mock` can be forced; tests use `mock`).
- Missing tools are installed on demand inside the container (`apt-get install --no-install-recommends` / `pipx install`) under a lock; a bare `kalilinux/kali-rolling` is bootstrapped once (`python3`, `pipx`, `curl`, `file`, `unzip`, `jq`). Disable with `PROXSYNTH_TOOL_AUTOPROVISION=0` or `PROXSYNTH_TOOL_OFFLINE=1`.
- `backend/worker_exec.py` runs `docker exec -i -w /work [-e ENV_NAME] proxsynth-kali-worker <argv>`; secrets are passed through the docker CLI process environment (never argv). Host `evidence/` is mounted at `/work/evidence`; external files are staged to `/work/evidence/_worker_stage/<sha12>/<name>`.
- Prewarm all tools for a platform: `proxsynth_autonomous_step(action="provision", platform="ad")` or `proxsynth_context(action="capabilities")`.
- `GET /api/tools/capabilities` reports worker status, capability probes, and version-lock status; `GET /api/worker/status` reports container reachability.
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
6. `proxsynth_execute(command, script_content, ...)` — run CLI/script through the MITM engine; known Kali tools execute inside the worker; `EngagementScope` enforced on parsed targets.
7. `proxsynth_autonomous_step(action, target, platform="auto", ...)` — autonomous step/campaign/engage; actions include `engage`, `engagement_status`, `engagements`, `agents`, `delegate`, `complete_task`, `resume`, `cancel`, `capabilities`, `provision`.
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

Live mode (real tools): set `PROXSYNTH_LIVE=1` (and optionally `PROXSYNTH_OT_LIVE=1`). Without it, domain roles stay offline, accept fixtures in `inputs`, or report `SKIPPED_OFFLINE`.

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
- Findings/triage: `POST /api/findings/manual`, `PATCH|DELETE /api/findings/{id}`, `GET /api/findings/export?format=sarif|markdown|nuclei`, `GET /api/evidence/screenshot/{file}`
- Engagement scope: `GET|PUT /api/projects/{name}/engagement-scope`; mTLS: `GET|PUT /api/projects/{name}/mtls`; CA: `GET /api/ca/export?format=pem|der|android`, `GET /api/ca/frida-snippet`
- HITL: `GET|POST /api/hitl/approvals`, `POST /api/hitl/approvals/{request_id}/decide`; agent controls: `POST /api/engagements/{id}/pause|resume|cancel|steer`, `POST /api/commands/kill`
- Protocols/audit/bundle: `GET|POST /api/ws-frames`, `GET /api/audit/log?project=`, `POST /api/audit/log/verify?project=`, `GET /api/projects/{name}/bundle/export`, `POST /api/projects/bundle/import`, `GET /api/vault/payloads`
- `GET /api/evidence/{evidence_id}`, `POST /api/evidence/prune`
- `GET /api/tools/capabilities`, `GET /api/tools/versions`, `GET /api/worker/status`
- Web UI, projects, scope, traffic, repeater, intercept, OAST, payload vault, sessions, campaigns, audit/report endpoints.

Reports include OASIS SARIF 2.1.0 (multi-domain rules with MITRE/MASVS/IEC controls), Markdown, CycloneDX SBOM, Nuclei YAML, HackerOne/HTML/Python PoC dossiers.

---

## Configuration & Environment Variables

Runtime config is environment-driven (`.env`, loaded by runners). Core variables:

| Variable | Purpose |
|---|---|
| `PROXSYNTH_TOOL_MODE` | `hexagon` (default) / `power` / `ultra` / `compact` / `full` |
| `PROXSYNTH_BACKEND_URL` | FastAPI backend URL (default `http://127.0.0.1:8000`) |
| `PROXSYNTH_PROJECT` | Default project |
| `PROXSYNTH_API_KEY` | MCP/API key when remote access enabled |
| `PROXSYNTH_ALLOWED_ORIGINS`, `PROXSYNTH_ALLOW_REMOTE` | Network exposure controls |
| `PROXSYNTH_MAX_BODY_SIZE`, `PROXSYNTH_PROXY_PORT` | Proxy/body limits |
| `PROXSYNTH_DISABLE_AUTO_PROXY`, `PROXSYNTH_IS_PROXY` | `sitecustomize.py` control |
| `PROXSYNTH_TOOL_PROVIDER` | `auto` / `docker` / `local` / `mock` |
| `PROXSYNTH_KALI_CONTAINER` | Worker container name (default `proxsynth-kali-worker`) |
| `PROXSYNTH_TOOL_AUTOPROVISION` | `1`/`0`; default true in docker mode |
| `PROXSYNTH_TOOL_OFFLINE` | `1` disables installs |
| `PROXSYNTH_TOOL_INSTALL_TIMEOUT` | apt/pipx install timeout (s) |
| `PROXSYNTH_LIVE`, `PROXSYNTH_OT_LIVE`, `PROXSYNTH_NETWORK_LIVE` | Enable live domain modes |
| `PROXSYNTH_EXECUTE_VIA_WORKER` | `auto` (known Kali tools only) / `0` / `force` |
| `PROXSYNTH_CLI_SCOPE_ENFORCE` | `0` opts out of CLI target scope enforcement |
| `PROXSYNTH_AUTO_APPROVE_HIGH_RISK` | `true` bypasses the HITL approval gate for CI/lab (default `false`: OT writes/AD ACL writes/high-risk CLI pause for operator approval) |
| `PROXSYNTH_HITL_TTL_SECONDS` | HITL approval validity window in seconds (default `600`; single-use `ot_write`/`modbus_write`/`ad_acl_write` are consumed on first grant) |
| `PROXSYNTH_AD_USER/PASS/DOMAIN/DC/CCACHE` | AD credential fallback |
| `PROXSYNTH_AD_LIVE_WRITE` | `1` enables controlled ACL LDAP write verification |
| `PROXSYNTH_EVIDENCE_DIR`, `PROXSYNTH_EVIDENCE_MAX_MB` | Evidence root / max blob size |
| `PROXSYNTH_EVIDENCE_MAX_AGE_DAYS`, `PROXSYNTH_EVIDENCE_MAX_TOTAL_MB` | Retention limits |
| `PROXSYNTH_DEBUG` | Verbose stderr diagnostics |
| `ADB_SERVER_SOCKET` | Host adb server for containerized dynamic mobile |

---

## Testing & CI/CD

```bash
# Full offline suite (324 tests; live worker tests skip unless PROXSYNTH_LIVE=1)
.\venv\Scripts\python.exe -m unittest discover -s tests
# Remediation hardening tests (P0-P3): strict scope/HITL/audit/bundle/WS/SSE/gRPC/mTLS/UI static
.\venv\Scripts\python.exe -m unittest tests.test_remediation_hardening -v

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
backend/
  app.py, cognitive_hexagon.py, campaign_orchestrator.py, autonomous_engine.py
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
  hitl.py (approval gate), audit_log.py (hash chain), project_bundle.py (export/import)
mcp_core/
  server.py, envelope.py, gateway.py, tool_meta.py, resources.py
  tools/hexagon.py, context.py, report.py, ... (106 tools)
frontend/
  index.html (loads zero-build modules), vendor/ (pinned alpine/lucide/local fonts)
  js/domains.js (native Multi-Domain Console workspace), js/attack_surface.js, ...
  js/core/{api.js,store.js}, js/views/{proxy,findings,vault,repeater,fuzzer,campaigns,scope,audit,settings}.js
  js/modals/{wizard,hitl,auth}.js, js/agent_controls.js
docker/
  docker-compose.yml (zero-rebuild stock Kali), kali-worker.Dockerfile, versions.lock
tests/ (324 unit/integration tests + live/), tests/fixtures data inline
scripts/self_test.py, test_cognitive_hexagon.py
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
