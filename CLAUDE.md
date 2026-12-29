# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Proxsynth (`v0.3.2-powerhouse`) is an interception proxy and security-testing gateway purpose-built for **autonomous AI pentesting agents** that talk to it over the **Model Context Protocol (FastMCP 2.0+)**. It exposes four operational tiers:
1. **The Cognitive Pentest Hexagon (`PROXSYNTH_TOOL_MODE=hexagon`, default)**: 8 high-leverage intent-driven super-tools with deterministic heuristic auto-decision routing (`proxsynth_context`, `proxsynth_recon`, `proxsynth_traffic`, `proxsynth_audit`, `proxsynth_session`, `proxsynth_verify_and_export`, `proxsynth_autonomous_step`, `proxsynth_execute`). Measured schema cost: **10,514 chars ≈ 2,629 tokens** (88% smaller than full mode). Super-tool results are emitted as compact JSON (`separators=(",", ":")`, ~15% fewer output tokens/call). **Decision rule for the LLM:** a single HTTP request/replay/diff → `proxsynth_traffic` (records into Proxy Traffic); running an external tool or a custom/multi-step script → `proxsynth_execute` (records into AI Activity, proxied so emitted HTTP is still captured, re-runnable from the web UI).
2. **Power Mode (`PROXSYNTH_TOOL_MODE=power`)**: the 8 hexagon tools + 4 domain managers (`manage_attack_surface`, `manage_interception_rules`, `manage_oast_and_tunnels`, `manage_testing_agenda`) = 12 tools, 15,355 chars ≈ 3,839 tokens.
3. **Ultra/Compact Mode (`PROXSYNTH_TOOL_MODE=ultra` or `compact`)**: a single dispatcher `proxsynth_dispatch` (715 chars ≈ 179 tokens) with `action="call" | "list" | "schema"` that can invoke any of the 107 Proxsynth callables in-process.
4. **Full Mode (`PROXSYNTH_TOOL_MODE=full`)**: 106 modular FastMCP tools for granular, fine-grained control (88,628 chars ≈ 22k tokens).

Retired duplicates (`render_webpage`, `proxsynth_init_target`, `proxsynth_batch_audit`, `proxsynth_autonomous_audit`, `proxsynth_compress_context`, `proxsynth_harness_state`, `set_active_project`, `get_active_project`, `proxsynth_get_proxy_env`, `get_tool_harness_manifest`, `get_attack_surface_coverage_matrix`, `proxsynth_system_update`, `update_proxsynth_system`, `generate_nuclei_template`, `export_nuclei_template`) remain importable Python callables and are reachable through `proxsynth_dispatch`/router actions, but are absent from every `tools/list` surface.

Key features include:
- **Curated Swissky Payloads Vault (`backend/swissky_payloads.py`)**: 207+ curated attack vectors from Swissky's PayloadsAllTheThings across 30+ tech stacks and 21 vulnerability classes, automatically seeded into SQLite `fuzzer_payload_vault` (266+ vectors).
- **Autonomous BOLA Neighbor Replay (`backend/bola_matrix.py`)**: Automatic object offset mutations (`id + 1`, `id - 1`, `1`) and secondary identity verification.
- **Match & Replace Dynamic Variables & WAF Presets (`backend/interception_engine.py`)**: Live evaluation of `{{TIMESTAMP}}`, `{{UUID}}`, `{{RANDOM_IP}}`, and `{{RANDOM_INT:min:max}}` plus presets (`WAF_IP_BYPASS`, `DROP_CACHE_CONTROL`).
- **In-House Multi-Protocol OAST (`backend/oast_engine.py`, `backend/dns_server.py`, `backend/ldap_server.py`)**: Native HTTP, DNS (`:5353`), and LDAP (`:1390`) listeners with HMAC-SHA256 webhooks and asynchronous log correlation.
- **Deterministic Ground-Truth Oracles & Anti-Hallucination Gate (`backend/verification_gate.py`, `mcp_core/gateway.py`)**: Playwright Chromium DOM/XSS screenshot proof (`evidence/xss_proof_{hash}.png`), 3-point diff, and strict validation rejecting unobserved findings (`ANTI_HALLUCINATION_GATE_REJECTED`).
- **Automated CLI-to-Proxy Environment Binding (`backend/proxy_tunnel_wrapper.py`)**: Enforces forward proxy (`:8088`) and CA trust on all subprocesses and correlates `AgentCommandLog` with `HttpLog`.
- **Closed-Loop Pentest State Machines (`backend/autonomous_engine.py`, `backend/autopilot_engine.py`)**: 7-phase zero-human-interaction campaigns delivering OASIS SARIF v2.1.0, ProjectDiscovery Nuclei YAML, and HackerOne Markdown dossiers.
- **Sub-Agent Engagement Harness (`backend/agent_runtime.py`, `backend/engagement_orchestrator.py`)**: 8-phase background engagement (`TARGET_CLASSIFICATION -> RECON_SEEDING -> SURFACE_MODEL -> BEHAVIOR_BASELINE -> PLANNING -> WORKER_POOL -> VERIFICATION -> REPORTING`) driven by a durable SQLite task graph (`agent_tasks`, `agent_artifacts`) with atomic leases, dedupe-safe planning, per-domain adaptive rate limiting, overflow drain into `run_coverage_swarm`, and a host-delegation block (`delegate` / `complete_task`) for LLM sub-agents. Exposed as `proxsynth_autonomous_step(action="engage"|"engagement_status"|"engagements"|"agents"|"delegate"|"complete_task"|"resume"|"cancel")`; surface/behavior queries via `proxsynth_context(action="features"|"behavior")`; MCP resources `resource://surface/features`, `resource://agents/tasks`, `resource://campaigns/{campaign_id}/status`.
- **Web console (`frontend/`)**: six menu groups (Traffic, Targets, Test, Findings, Agent, Settings), list + detail layout, bottom bar below 900 px, one target map with four lenses (`graph_view.js`), live terminal. All colours, sizes and components live in `css/design-system.css`; UI text is plain sentence case, minimum 12px, mono only for machine data.

- **Remediation & Hardening (P0-P3, `tests/test_remediation_hardening.py`)**:
  - **Strict scope + HITL**: new projects via API/onboarding default to fail-closed (`strict_mode=true`, empty allowlist; `lab_permissive=true` escape). `EngagementScope.default_policy: "deny" | "allow"` denies non-loopback when strict and allowlists are empty. `backend/hitl.py` + `HitlApproval` gate OT writes (`domain_ot.write_register`), live AD ACL writes (`ad_graph.verify_acl_edge_live`) and high-risk CLI commands (`mcp_core/tools/report.py`) behind `/api/hitl/approvals` (WS `HITL_APPROVAL_REQUIRED/DECIDED`, UI drawer/toasts, `PROXSYNTH_AUTO_APPROVE_HIGH_RISK=true` CI/lab bypass). Approvals are fingerprinted (`action_fingerprint` SHA-256 of project + action_type + target + canonical details), TTL-bound (`PROXSYNTH_HITL_TTL_SECONDS`, default 600s) and single-use for `ot_write`/`modbus_write`/`ad_acl_write` (`status=CONSUMED`, `consumed_at`). `HitlApproval`/`EngagementAuditLog` are separate models; task-lease/scope asymmetry is unchanged.
  - **Audit + bundle**: `backend/audit_log.py` append-only SHA-256 hash chain (`EngagementAuditLog`, `verify_chain`, `/api/audit/log`, `/api/audit/log/verify`; serialized by `threading.RLock` + `BEGIN IMMEDIATE` write transaction, UTC timestamps) records scope changes, HITL decisions, finding transitions, manual/clear/export events. `backend/project_bundle.py` exports/imports JSON bundles (`format: "proxsynth-project-bundle"`) with project, scope, findings, evidence metadata/hashes, optional HTTP logs; import is idempotent, rejects/clears unsafe evidence paths (absolute/drive/UNC/`..`/outside project evidence dir → metadata-only) and defaults missing `strict_mode`/`lab_permissive` to `True`/`False`; `evidence_store.verify_evidence` confines reads to `EVIDENCE_ROOT`.
  - **Forward proxy protocols/mTLS**: `backend/forward_proxy.py` relays `ws://`/`wss://` WebSocket upgrades, logs frames via `POST /api/ws-frames` (fallback `ws_manager.record_ws_frame`) and exposes `register_ws_interceptor()`; streams `text/event-stream` SSE chunk-by-chunk with safe summary logging; detects/tags `application/grpc` (`X-Proxsynth-Protocol: GRPC`, preserves `grpc-status`/`grpc-message`); advertises ALPN `http/1.1` only; loads encrypted per-project mTLS client cert (`Project.client_cert_enc`/`client_key_enc`, `/api/projects/{name}/mtls`) into `httpx`/`ssl.SSLContext` via `_get_project_ssl_verify` using a short-lived temporary directory that wipes/deletes cert+key immediately (no `.proxsynth_ca/mtls/*.client.key`; stale files cleaned on startup).
  - **CA/UI/agent controls**: `/api/ca/export?format=pem|der|android` (`<subject_hash_old>.0` Android filename), `/api/ca/frida-snippet`; findings hub `/api/findings` (GET/list, POST `/manual`, PATCH/DELETE `/{id}`, `/export`, `/api/evidence/screenshot/{file}`), `/api/vault/payloads`, `/api/projects/{name}/engagement-scope`, `/api/engagements/{id}/pause|resume|cancel|steer`, `/api/commands/kill`, WS `/ws/terminal` `ENGAGEMENT_CONTROL` + `COMMAND_INPUT` kill/cancel. Pause states live in `engagement_orchestrator.PAUSED_ENGAGEMENTS`; active subprocesses in `backend.app._ACTIVE_SUBPROCESSES`.
  - **Frontend modules (`frontend/js/`)**: `core/api.js` (global `fetch` interceptor + `X-Proxsynth-Key`, `apiFetch`, `wsUrl`, API key dialog), `core/ui.js` (shared toolkit `window.proxsynthUi`: `el`, `field`, `dialog`, `confirmDialog`, `trackDialog`, `toast`, `parseHeaders`, `humanStatus`, `emptyState`, `startVisibleInterval`), `core/store.js` (menu, bottom bar, hash links, `Alt+Shift+1..8`; add a screen in `WORKSPACES`), `views/*.js`, `modals/{wizard,hitl,connect-ai,command-palette,auth}.js`, `attack_surface.js` + `graph_view.js` (targets list and map), `domains.js` (other systems, mounted in `#domainsWorkspaceMount`), `agent_controls.js` (live terminal `Alt+J` + campaign controls). `frontend/vendor/` contains pinned Alpine 3.13.5, Lucide 0.468.0 and Atkinson Hyperlegible Next/Mono (`fonts/`, SIL OFL 1.1; no external CDN). Rebuild `css/tailwind.build.css` after changing utility classes (command in `index.html`). Dialogs in `index.html` use `x-effect="proxsynthUi.trackDialog($el, …)"` for focus. UI behaviour tests: `tests/test_ui_behaviour.py` (Node) and `tests/test_ui_e2e_smoke.py` (`PROXSYNTH_UI_E2E=1`, faked API writes).
- **Known limits**: proxy is HTTP/1.1 internally (no full HTTP/2/gRPC framing or HTTP/2 trailers); WS interceptor is programmatic only; bundle is JSON; legacy Alpine core stays inline in `index.html` while new views/modals are modularized.

## Architecture (the big picture)

Two cooperating processes share one SQLite database (`proxsynth.db`, WAL mode):

1. **FastAPI backend** — `backend/app.py`, served by uvicorn on `:8000`. Provides the REST API, the WebSocket live-telemetry broadcaster, and the SOC web console (`frontend/`). On startup it also launches: the **TLS-MITM forward proxy** (`:8088`, `backend/forward_proxy.py` + `backend/ca_manager.py`), the **OAST listeners** (DNS `backend/dns_server.py`, LDAP `backend/ldap_server.py`, HTTP), the **session keeper** (`backend/session_keeper.py`), and the **background auto-updater** (`backend/update_manager.py`).

2. **MCP server** — `mcp_server.py` (stdio JSON-RPC entrypoint), implemented in the **`mcp_core/`** package. AI agents connect here. The MCP layer does **not** own data: `mcp_core/gateway.py` dispatches each tool call to the FastAPI backend over HTTP and streams results onto the dashboard's WebSocket, with a **direct SQLite fallback** when the backend is down.

**`mcp_core/` layout:**
- `server.py` — builds the single `FastMCP("proxsynth")` instance; importing `mcp_core.tools` triggers the registration decorators.
- `envelope.py` — `register_tool` decorator (wraps each tool, attaches annotations/output schema).
- `tool_meta.py` — **single source of truth** for all tool permissions, categories, and MCP `ToolAnnotations` (`readOnlyHint`/`destructiveHint`). Add a tool's entry here when you add a tool.
- `gateway.py` — backend dispatch, project-scope resolution, WebSocket streaming, SQLite fallbacks, and anti-hallucination validation.
- `tools/` — tool definitions grouped by domain (`traffic`, `browser`, `injection`, `authz`, `api`, `network`, `oast`, `intercept`, `agenda`, `autonomous`, `session`, `report`, `audit_new`, `vault`, `context`, `hexagon`).

**`mcp_server.py` is a backward-compat shim:** it `from mcp_core.tools.* import *` and re-exports everything so existing test suites and CLI runners keep working. When adding/renaming tools, change `mcp_core/`, not this file.

**Data model** — `backend/database.py` (SQLAlchemy). Key tables: `Project` (workspace isolation), `HttpLog`, `Finding` (with `verification_status` and `oracle_name`), `ActiveSession`, `CapturedPayload`, `TargetAsset`/`TargetService`/`TargetEndpoint` (attack surface), `OastEvent`, `TestingHypothesis` (agent working memory), `InterceptionRule`, `WebSocketFrameLog`, `AgentCommandLog`, `FuzzerPayloadEntry`, `FeatureNode`/`FeatureEdge`, `CampaignRecord`, `ChainRule`, `AgentTask` (durable engagement task graph with lease_owner/lease_expires_at/attempts/result_json), `AgentArtifact` (blackboard: surface_model, behavior_baseline, plan, exploit_chains, engagement_report).

**Project scoping** — Every query/mutation resolves a workspace via `_resolve_project()` in `gateway.py`. Reads may use the global `"all"` view; **writes never target `"all"`** — they resolve to `_active_write_project`, the target host's tagged project (`TargetAsset`), an explicit `project=`, or `DEFAULT_PROJECT`. Preserve this read/write asymmetry when touching scoping logic. New `Project` rows also carry `strict_mode`/`lab_permissive` and encrypted mTLS fields (`client_cert_enc`/`client_key_enc`); `Finding` has an optional `project` column for `MANUAL_OPERATOR` findings without HttpLog/EvidenceRecord; `HitlApproval` and `EngagementAuditLog` back the approval queue and hash-chained audit log. Existing projects migrated with `strict_mode=0` (legacy permissive), while `POST /api/projects` defaults new projects to strict fail-closed unless `lab_permissive=true`.

### Naming gotcha — `proxsynth` vs `proxynth`
Legacy artifacts use the older spelling **`proxynth`** (`proxynth.db`, `.proxynth_ca/`, `proxynth_client.py`, `.proxynth_key`) alongside the current **`proxsynth`** spelling. Both certificate dirs and DBs may exist; `sitecustomize.py` deliberately probes both CA directory names. The current active database is `proxsynth.db`.

### Transparent proxy enforcement — `sitecustomize.py`
Python auto-runs `sitecustomize.py` on interpreter startup. This hook force-routes all agent subprocess HTTP(S) traffic (`requests`, `httpx`, `urllib`, `aiohttp`, curl, etc.) through the forward proxy on `:8088` and trusts the generated root CA — so agent-spawned scripts can't bypass scope. It is a no-op when `PROXSYNTH_DISABLE_AUTO_PROXY=1` or `PROXSYNTH_IS_PROXY=1`.

## Commands

Entry wrappers auto-create/populate `venv/` via the installer on first run. The venv Python is `venv/Scripts/python.exe` (Windows) or `venv/bin/python` (Linux/WSL).

```bash
# Install deps + venv + Playwright + CA (pick one)
./install.sh            # Linux/WSL
install.ps1 / install.bat   # Windows
./run.sh install        # via runner

# Run the dashboard (FastAPI + proxy + OAST listeners) on :8000
./run.sh dashboard                      # Linux/WSL
.\run.ps1 dashboard                     # Windows (also: run.bat)
# equivalently: uvicorn backend.app:app --host 127.0.0.1 --port 8000 --reload

# Run the MCP server (stdio) — agents connect here
./run.sh mcp            # -> python mcp_server.py

# Run both (dashboard backgrounded, MCP in foreground)
./run.sh all
```

**MCP stdio rule:** in `mcp` mode nothing may be written to **stdout** — it carries the JSON-RPC protocol. Log to stderr only.

### Tests
The comprehensive regression test suite contains 317 tests across all security, protocol, governance and autonomous subsystems (3 live worker tests skip unless `PROXSYNTH_LIVE=1`).

```bash
# Run the entire test suite (100% Pass)
venv/Scripts/python.exe -m unittest discover -s tests

# Or run individual test modules:
venv/Scripts/python.exe -m unittest tests/test_cognitive_powerhouse_v3.py
venv/Scripts/python.exe -m unittest tests/test_cognitive_harness_v2.py
venv/Scripts/python.exe -m unittest tests/test_autonomous_engine.py
venv/Scripts/python.exe -m unittest tests/test_tech_fingerprinter.py
venv/Scripts/python.exe -m unittest tests/test_payload_database.py
venv/Scripts/python.exe -m unittest tests/test_context_fuzzer.py
venv/Scripts/python.exe -m unittest tests.test_remediation_hardening -v
```

## Configuration
Runtime config is environment-driven (see `.env`, loaded by the runners). Common vars: `PROXSYNTH_TOOL_MODE` (`hexagon` | `power` | `full`), `PROXSYNTH_BACKEND_URL`, `PROXSYNTH_PROJECT`, `PROXSYNTH_API_KEY`, `PROXSYNTH_AUTO_APPROVE_HIGH_RISK` (`true` bypasses HITL gate for CI/lab; default `false`), `PROXSYNTH_ALLOWED_ORIGINS`, `PROXSYNTH_ALLOW_REMOTE`, `PROXSYNTH_MAX_BODY_SIZE`, `PROXSYNTH_PROXY_PORT`, `PROXSYNTH_DISABLE_AUTO_PROXY`.

`AGENT_INSTRUCTIONS.md` and `README.md` are the authoritative functional specs — consult them for tool-level behavior.

## Multi-Domain Expansion (Network, AD, Mobile, Firmware, OT) — tool-first

- **MCP**: 8 hexagon tools; `platform: auto|web|network|ad|mobile|firmware|ot` di `proxsynth_recon`/`proxsynth_audit`/`proxsynth_autonomous_step`/`proxsynth_context`; actions `proxsynth_autonomous_step(action="capabilities"|"provision")`, `proxsynth_context(action="capabilities")`; resources `resource://surface/{network,ad,mobile,firmware,ot}`, `resource://tools/catalog`, `resource://campaigns/{cid}/capability-gaps`.
- **Foundation**: `backend/evidence_store.py` (EvidenceRecord/ProtocolExchange/hash), `backend/scope_policy.py`, `backend/oracles/` (registry + network/ad/mobile/firmware/ot oracles), `backend/domain_coverage.py` + `backend/coverage_taxonomy.py` (63 kategori), `backend/target_classifier.py`, `backend/finding_store.py`, `backend/domain_intake.py`, `backend/domain_report.py`.
- **Tool layer**: `backend/tool_catalog.py` (capability allowlist), `backend/tool_provisioner.py` (auto-provision apt/pipx; bootstrap bare Kali; `PROXSYNTH_TOOL_PROVIDER=auto|docker|local|mock`), `backend/worker_exec.py` (docker exec bridge + `/work/evidence` path mapping/staging), `backend/version_lock.py`, `docker/docker-compose.yml` (stock `kalilinux/kali-rolling`, zero-rebuild), `docker/kali-worker.Dockerfile` (optional pinned prod).
- **Domain packs**:
  - `backend/domain_network.py`: nmap discovery, nxc smb, smbclient -N -L, snmpwalk, showmount, testssl.sh, dig AXFR, nmap -sU + pure-Python fallbacks.
  - `backend/ad_graph.py`: BloodHound/Certipy/nxc/impacket importers; live collector with credentials from inputs/env/session vault; password via env (never argv/log), Kerberos ccache, `verify_acl_edge_live` (gated).
  - `backend/mobile_static.py` + `mobile_dynamic.py`: aapt/jadx live, adb via worker, Frida live hooks.
  - `backend/firmware_pipeline.py` + `cve_correlator.py`: unsquashfs/ubireader/binwalk, cve-bin-tool, QEMU emulation, OSV/NVD feed import CLI.
  - `backend/ot_pcap.py` + `domain_ot.py`: tshark enrichment; Modbus worker, S7/DNP3/BACnet/EtherNet-IP/OPC-UA probes, default HMI creds check, Purdue map.
- **Orchestrator**: `TARGET_CLASSIFICATION → CAPABILITY_PREFLIGHT → PLANNING → WORKER_POOL → VERIFICATION → REPORTING`; `ROLE_EXECUTORS` dispatch `net:/ad:/mobile:/fw:/ot:`; `plan_tasks(platform=..., target=...)`.
- **Scope/safety/ops**: `run_pentest_command` enforces EngagementScope on CLI targets (`PROXSYNTH_CLI_SCOPE_ENFORCE`); `backend/evidence_retention.py` (+ `POST /api/evidence/prune`); live CI `.github/workflows/live-worker.yml` + `tests/live/test_live_worker.py` (skip unless `PROXSYNTH_LIVE=1`); `backend/version_lock.py` + `/api/tools/versions`.
- **API/UI**: `POST /api/engagements/upload`, `GET /api/engagements/{cid}/domain-summary`, `GET /api/domains/summary|sarif`, `GET /api/evidence/{id}`, `GET /api/tools/capabilities|versions`, `GET /api/worker/status`, `GET /api/engagements/{cid}/report/sarif|markdown`; `frontend/js/domains.js` "Other systems" screen (tabs Network/Active Directory/Mobile/Firmware/OT/Web, coverage, findings, AD paths, mobile apps, firmware SBOM/CVE, Purdue, tools/worker, prune).
- **Docker worker**: stock `kalilinux/kali-rolling` long-lived container (`docker compose -f docker/docker-compose.yml up -d`); app code on host, no rebuild on updates; missing tools auto-installed via apt/pipx inside container; live routing for network/AD/mobile/firmware/OT + generic `proxsynth_execute` (`PROXSYNTH_EXECUTE_VIA_WORKER=auto|0`).
- **Tests**: 290 test OK (3 live worker tests skipped without `PROXSYNTH_LIVE=1`); `tests/live/test_live_worker.py` dijalankan workflow live-worker.
