# Proxsynth Workflow Guide: End-to-End AI Penetration Testing, MITM Proxy & Multi-Domain Security Architecture

**Proxsynth** unites an open-source **HTTP/HTTPS & WebSocket MITM intercepting proxy**, a zero-rebuild **Kali Linux Docker worker**, and a token-efficient **Model Context Protocol (MCP)** gateway into one evidence-first penetration testing platform. This operational guide walks through every stage—from 5-minute onboarding and manual proxy testing to 8-phase autonomous AI engagements, Human-in-the-Loop (HITL) approvals, **75 deterministic verification oracles**, and air-gapped `.zip` handoff bundles.

> Looking for installation commands, environment variables, or MCP tool schemas? See the main **[Proxsynth README](../README.md)**.

---

## Table of Contents

1. [At a Glance: 5-Minute Operator Walkthrough](#1-at-a-glance-5-minute-operator-walkthrough)
2. [End-to-End Operational Architecture](#2-end-to-end-operational-architecture)
3. [Six-Stage Penetration Testing Lifecycle](#3-six-stage-penetration-testing-lifecycle)
4. [Autonomous Engagement Orchestrator (Phases 0–7)](#4-autonomous-engagement-orchestrator-phases-07)
5. [Security Governance: HITL Gate & Anti-Hallucination Pipeline](#5-security-governance-hitl-gate--anti-hallucination-pipeline)
6. [Dashboard Workspace Reference (8 Consolidated Workspaces)](#6-dashboard-workspace-reference-8-consolidated-workspaces)
7. [Air-Gapped Collaboration & Portable `.zip` Bundle Workflow](#7-air-gapped-collaboration--portable-zip-bundle-workflow)

---

## 1. At a Glance: 5-Minute Operator Walkthrough

If you are running Proxsynth for the first time, follow this four-step operational loop:

1. **Start the runtime:** Run `proxsynth up` to launch the SOC Dashboard (`http://127.0.0.1:8000`), MITM Proxy (`127.0.0.1:8088`), mounted MCP server (`/mcp` & `/mcp/sse`), and Kali Linux Docker worker (or Web-Only mode if Docker is off).
2. **Create a scoped project:** Click **`+ NEW`** in the sidebar to define target allowlists (`strict_mode=true` by default) and download the Root CA from **Scope & Settings**.
3. **Test manually or connect your AI agent:**
   - **Manual:** Route browser/mobile/API traffic through `:8088`, inspect/edit HTTP or pause live WebSocket frames, replay mutations in **Repeater/Fuzzer**, and click **Promote to Finding**.
   - **AI-Assisted:** Click **Connect AI** in the topbar (or run `proxsynth connect claude --install`) so Claude Code, Cursor, Windsurf, or OpenCode drives recon, fuzzing, and multi-domain checks through **8 Hexagon super-tools**.
4. **Verify, approve & export:** Approve or deny any high-risk action in the **HITL Queue**, let **75 deterministic oracles** verify findings against real evidence, and export **SARIF 2.1.0**, **Markdown**, **Nuclei YAML**, or a portable **`.zip` project bundle**.

---

## 2. End-to-End Operational Architecture

Launched with `proxsynth up`, the host **FastAPI Backend, Modular Routers (`backend/routers/`), SOC Dashboard & Mounted MCP Gateway (`:8000`)** serves **Streamable HTTP (`/mcp`)**, **SSE (`/mcp/sse`)**, and WebSocket telemetry alongside legacy `stdio` (`mcp_server.py`) over one SQLite WAL database (`proxsynth.db`) and a SHA-256 verified `evidence/` store under `PROXSYNTH_HOME`.

```mermaid
flowchart LR
    A["Operator UI (:8000)<br/>& AI Harnesses (/mcp HTTP · SSE · stdio)"] --> B["Scope Policy & Tier-2 HITL Gate<br/>(Fail-Closed · SHA-256 · Single-Use)"]
    B --> C["MITM Proxy (:8088) & OAST<br/>(HTTP · Visual WS · SSE · HTTP/2 & gRPC Tag)"]
    C --> D["Kali Worker (Stock or GHCR Pre-Baked)<br/>(6 Domains · Auto-Live · WEB Proxy/CA Inject)"]
    D --> E["75 Deterministic Oracles & Gate<br/>(Anti-Hallucination · SHA-256)"]
    E --> F["Findings Hub, Audit Log<br/>& Portable Bundle (.zip / SARIF)"]
    F -. "Promote / Re-test / Steer" .-> A
```

### Core Architectural Invariants
- **Read/Write Project Scoping:** Read views may inspect `ALL` projects, while every write operation (proxy logs, findings, scope updates, mTLS keys, bundle imports) resolves to a concrete project—never `ALL`.
- **Fail-Closed Defaults:** New projects and imported bundles default to `strict_mode=true` and `lab_permissive=false`, blocking out-of-scope non-loopback targets until explicitly allowlisted.
- **Evidence-First Truthfulness:** Every finding must link either to a same-project `HttpLog` or a SHA-256 verified `EvidenceRecord` confined inside `EVIDENCE_ROOT`.
- **Host-Native Security Boundary:** The dashboard, proxy, and MCP gateway run on the host (zero `/var/run/docker.sock` mount), while containerized `WEB` tools receive per-command `HTTP_PROXY` and read-only Root CA injection (`/work/ca`) without routing `apt`/`pipx` provisioning through MITM.

---

## 3. Six-Stage Penetration Testing Lifecycle

### Stage 1: Engagement Onboarding, Scope & Device Trust
1. **Launch the 4-Step New Engagement Wizard** via `+ NEW` in the sidebar to define target/platform, strict `EngagementScope` allowlists (hosts, CIDRs, ports, domains, SIDs, mobile packages, firmware hashes, OT endpoints/registers), optional authentication/cookies/cURL import, and execution mode.
2. **Install the Proxsynth Root CA** from **Scope & Settings → CA / mTLS / Bundle** (download PEM `.crt`, DER `.cer`, or Android `<subject_hash_old>.0` system CA).
3. **Configure Mobile & mTLS Targets:** Select a Frida SSL-pinning bypass preset (`127.0.0.1` local, `10.0.2.2` Android AVD, or custom host LAN IP) synced to the live proxy port, and upload per-project mTLS client certificates/keys (AES-encrypted at rest; loaded only into short-lived temporary files that are zero-overwritten and unlinked immediately after use).

### Stage 2: Traffic Interception, Visual WebSocket Control & Manual Testing
Route browser, mobile, API client, or Python subprocess traffic (`sitecustomize.py`) through the forward MITM proxy on `:8088`:
- **Protocol Coverage & Readiness:** Full HTTP/HTTPS interception, `ws://`/`wss://` WebSocket MITM frame relay (`WebSocketFrameLog`), chunked pass-through Server-Sent Events (`X-Proxsynth-Protocol: SSE`), plus **HTTP/2 upgrade (`h2_upgrade_requested`) and gRPC (`grpc_detected`) protocol metadata** persisted on captured logs and exposed at `GET /api/proxy/capabilities`.
- **Visual WebSocket Intercept:** In **Traffic & Intercept → WebSockets**, toggle **WS Intercept ON/OFF** (`/api/ws-intercept/toggle`) to pause live client/server WebSocket frames, edit payloads inline, and click **Forward** or **Drop**—backed by a **30-second auto-forward fail-safe** so applications never deadlock if left unattended.
- **Docked Split-Pane Inspector:** Toggle `Bottom`, `Right`, or `Modal` layout (`j/k` or arrows to navigate, `Enter` to expand, `Esc` to close, `Ctrl+R` to send to Repeater). Filter static asset/CORS preflight noise with the persisted **Hide Static Assets** toggle.
- **Built-in Safe Decoders:** View pretty-printed JSON with DOM-safe syntax highlighting (zero `innerHTML`) and inspect auto-detected JWTs (header/claims), Base64 payloads, and URL-encoded parameters inline.
- **Active Manual Exploitation:**
  - **Repeater:** Pin any response as a baseline and compare mutations using the line-level **Side-by-Side LCS Diff**.
  - **Parameter Fuzzer:** Inject differential payloads using `§PAYLOAD§` markers.
  - **Payload Vault:** Search 280 seeded Swissky vectors by category/stack, quick-test reflection through the proxy, or send directly to Fuzzer/Repeater.
  - **BOLA Matrix:** Replay multi-role access matrices and open inline side-by-side diffs comparing primary vs. vulnerable role responses.

### Stage 3: Autonomous AI Pentesting via Dual-Transport MCP
Connect any MCP-compatible AI harness (**Claude Code, OpenCode, Cursor, Windsurf, Hermes, Oh-My-Pi, DeepSeek, or Generic**) via `proxsynth connect <harness> --install` or the dashboard **Connect AI** modal (`GET /api/mcp/info`):
- **Streamable HTTP (`/mcp`, recommended)** and **SSE (`/mcp/sse`)** work seamlessly across Windows/WSL/macOS/Linux without virtualenv path friction; `mcp_server.py` (`stdio`) remains supported as a fallback.
- **Default `hexagon` Mode (8 Super-Tools, ~2.8k tokens):** `proxsynth_recon`, `proxsynth_traffic`, `proxsynth_audit`, `proxsynth_session`, `proxsynth_verify_and_export`, `proxsynth_execute`, `proxsynth_autonomous_step` (including `recommend_capabilities` & HITL-gated `custom_install`), and `proxsynth_context`.
- **Alternative Modes:** `power` (12 tools), `ultra`/`compact` (1 universal dispatcher), or `full` (106 granular tools) via `PROXSYNTH_TOOL_MODE`.

### Stage 4: Multi-Domain Tool-First Execution (Native Kali Zero-Docker, Stock Kali, or GHCR Pre-Baked)
Targets route to specialized domain packs backed by real Kali Linux tools inside the long-lived `proxsynth-kali-worker` container (`docker exec`, zero-rebuild, automatic live detection via `is_live_mode()`, and per-command `HTTP_PROXY` + Root CA injection for `WEB` tools). Set `PROXSYNTH_KALI_IMAGE=ghcr.io/angganovryanputra/proxsynth-kali-worker:latest` for instant cold-start with core binaries pre-installed.

| Domain | Target Input | Primary Tools & Capabilities |
| :--- | :--- | :--- |
| **Web / API** | `http(s)://...`, OpenAPI | MITM proxy, `httpx`, `curl`, `testssl.sh`, `dig`, SPA spider, JS miner, fuzzer, BOLA/BFLA, JWT, race, OAST |
| **Network** | CIDR, host, `IP:port` | `nmap`, `nxc`, `smbclient`, `snmpwalk`, `showmount`, `testssl.sh`, `dig` |
| **Active Directory** | `ad://<domain>` | `bloodhound-python`, `certipy`, `impacket-*`, `ldapsearch`, ACL paths |
| **Mobile** | `.apk`, `.ipa`, `mobile://` | `aapt`, `jadx`, `adb`, `frida` (static manifest/secrets + dynamic hooks) |
| **Firmware** | `.bin`, `.img`, `firmware://` | `binwalk`, `unsquashfs`, `ubireader`, `cve-bin-tool`, `checksec`, QEMU |
| **OT / ICS** | `.pcap`, `ot://<host>` | `tshark`, Modbus/S7/DNP3/BACnet/EtherNet-IP/OPC-UA reads, Purdue model |

### Stage 5: Deterministic Oracle Verification & Governance
Before any finding is finalized or any state-changing action executes:
- **High-Risk Actions** pause at the **HITL Approval Gate** (`ot_write`, `modbus_write`, `ad_acl_write`, Tier-2 `tool_install`, destructive CLI).
- **Findings** pass through the **Unified Oracle Registry** (`backend/oracles/registry.py`, **75 deterministic oracles** across Web, Network, AD, Mobile, Firmware, and OT) and the **Anti-Hallucination Gate**, verifying real HTTP logs or SHA-256 artifact hashes.

### Stage 6: Unified Triage, Tamper-Evident Audit & Reporting
- **1-Click Promote to Finding:** Escalate suspicious HTTP transactions (Proxy Inspector), mutated responses (Repeater), or anomalous frames (WebSocket Viewer) directly into the Findings Hub with pre-filled context and same-project `log_id` binding.
- **Findings & Triage Hub:** Filter by severity, domain, or verification status; inspect DOM XSS screenshots and hash provenance badges; edit descriptions/remediations inline; apply bulk triage; and export to **OASIS SARIF 2.1.0**, **Markdown**, **Nuclei YAML**, or **CycloneDX SBOM**.
- **Audit Log Verification:** Every critical operator and AI action is appended to a lock-serialized, SHA-256 hash-chained `EngagementAuditLog` (`POST /api/audit/log/verify`).

---

## 4. Autonomous Engagement Orchestrator (Phases 0–7)

When an autonomous engagement is started (`proxsynth_autonomous_step(action="engage", ...)` or via the **Auto Campaign** workspace), `backend/engagement_orchestrator.py` executes an 8-phase durable task graph:

```mermaid
flowchart TB
    P0["Phase 0: Target Classification<br/>(Web · Network · AD · Mobile · Firmware · OT)"] --> P1["Phase 1: Recon Seeding<br/>(Spider · OpenAPI · JS Miner · Domain Pack)"]
    P1 --> P2["Phase 2: Surface Modeling<br/>(Feature Graph · Workflow State Machine)"]
    P2 --> P3["Phase 3: Behavior Baseline<br/>(Soft-403/404 · Length Variance >35% · Timing >4x)"]
    P3 --> P4["Phase 4: Durable Task DAG<br/>(plan_tasks -> AgentTask Rows)"]
    P4 --> P5["Phase 5: Parallel Worker Pool<br/>(Atomic Leases · 16 Web + 63 Domain Categories)"]
    P5 --> P6["Phase 6: Deterministic Oracle Gate<br/>(75 Oracles Verify Findings · Eliminate FPs)"]
    P6 --> P7["Phase 7: Exploit Chaining & Reporting<br/>(Kill Paths · Residual Gaps · SARIF / MD / Nuclei)"]
```

### Real-Time Operator Intervention (`Alt+J`)
Operators retain full authority over running autonomous engagements through the **Live Agent Terminal Drawer** (`Alt+J`) or **Auto Campaign** view:
- **Pause / Resume:** Halts worker lease loops cleanly (`POST /api/engagements/{id}/pause` & `/resume`).
- **Steer:** Injects operator guidance notes directly into the active campaign (`POST /api/engagements/{id}/steer`).
- **Cancel / Kill CLI:** Cancels queued `AgentTask` items (`POST /api/engagements/{id}/cancel`) or immediately terminates a stuck subprocess (`POST /api/commands/kill`).

---

## 5. Security Governance: HITL Gate & Anti-Hallucination Pipeline

```mermaid
flowchart LR
    ACT["High-Risk Action Request<br/>(OT Write · AD ACL · Tier-2 tool_install · CLI)"] --> FP["Validate & Compute SHA-256 Fingerprint<br/>(project + action + target + canonical details)"]
    FP --> Q["HITL Header/Sidebar Queue (PENDING)<br/>TTL: 600s · Live Counter Badge"]
    Q -- "Operator Approves" --> USE["Execute Once -> Status: CONSUMED<br/>(Replay Blocked · Argv Array Only)"]
    Q -- "Operator Denies / TTL Expires" --> BLK["Action Blocked<br/>(DENIED / EXPIRED)"]
    USE --> AUD["Append to SHA-256 Hash-Chained<br/>EngagementAuditLog & AgentArtifact"]
    BLK --> AUD
```

- **Tier-1 vs. Tier-2 Tool Provisioning:** Allowlisted capabilities in `backend/tool_catalog.py` auto-provision seamlessly (Tier 1). Any unlisted custom package (`tool_install` via `POST /api/tools/custom-install` or Hexagon `action="custom_install"`) is strictly regex-validated (`^[a-z0-9][a-z0-9.+\-]{0,63}$`), fails closed behind single-use HITL approval, and runs via argument-array `docker exec` without shell interpolation.
- **Replay Prevention:** Approvals for state-changing operations (`ot_write`, `modbus_write`, `ad_acl_write`, `tool_install`) are single-use and transition to `CONSUMED` immediately upon execution.
- **History Transparency:** The header/sidebar **HITL** drawer provides both **Pending** (with first-class `tool_install` package/source/container/reason/TTL cards) and **History** (`APPROVED`, `DENIED`, `CONSUMED`, `EXPIRED`) tabs with full timestamps and operator reasons.
- **Cross-Project Isolation:** `POST /api/findings/manual` strictly verifies that any attached `log_id` belongs to the target project, rejecting cross-project evidence linkage with `HTTP 400`.

---

## 6. Dashboard Workspace Reference (8 Consolidated Workspaces)

Navigate seamlessly using the collapsible left workspace rail (29 unique Lucide icons), the **`Ctrl+K` / `Cmd+K` Command Palette** (tabs, Dark/Light theme, sidebar toggle, **Connect AI**, **HITL Queue**, and project switch), URL hash deep links (`#proxy`, `#findings`, `#websocket_frames`, `#settings`), or keyboard shortcuts (`Alt+Shift+1` through `Alt+Shift+8`):

| Shortcut | Workspace | Sub-Tabs | Key Pentester Actions |
| :--- | :--- | :--- | :--- |
| `Alt+Shift+1` | **Traffic & Intercept** | Proxy Traffic, Intercept Trap, WebSockets | Live MITM capture, Visual WS Intercept (pause/edit/forward/drop), Hide Static Assets, JSON/JWT decode, Promote to Finding |
| `Alt+Shift+2` | **Manual Testing** | Repeater, Fuzzer, Match & Replace, Payload Vault, OpenAPI | Side-by-side response diff, `§PAYLOAD§` fuzzing, 280 Swissky payloads |
| `Alt+Shift+3` | **Findings** | Findings & Triage | Manual & 75-oracle verified findings, screenshot proof, bulk SARIF/MD/Nuclei export |
| `Alt+Shift+4` | **Attack Surface** | Surface Graph, Multi-Domain Console | Endpoint graph, 6-domain packs, Kali worker status, evidence pruning |
| `Alt+Shift+5` | **Autonomous Ops** | Auto Campaign, Hypothesis Ledger, BOLA Matrix, AI Activity | Launch Phase 0–7 orchestrator, BOLA role diff, Pause/Steer/Kill controls |
| `Alt+Shift+6` | **Auth & OAST** | OAST Engine, Session Cookies | Multi-role session vault, CSRF token cache, HTTP/DNS/LDAP OAST callbacks |
| `Alt+Shift+7` | **Audit & Compliance** | Security Audit, Audit Log | Tamper-evident SHA-256 audit log chain verification |
| `Alt+Shift+8` | **Scope & Settings** | Scope Guardrails, CA / mTLS / Bundle | Fail-closed scope rules, Root CA & Frida snippets, encrypted mTLS, `.zip` bundles |

---

## 7. Air-Gapped Collaboration & Portable `.zip` Bundle Workflow

Proxsynth runs **100% air-gapped** (all frontend assets, Alpine.js, Lucide icons, and fonts are vendored locally with zero external CDN requests) and supports full project portability between operators or isolated environments:

1. **Export:** In **Scope & Settings → Project Bundle**, export either a metadata-only `.json` bundle (`GET /api/projects/{name}/bundle/export`) or a complete `.zip` archive containing `bundle.json` plus all verified physical evidence files (`GET /api/projects/{name}/bundle/export?format=zip`).
2. **Import:** Upload either `.json` (`POST /api/projects/bundle/import`) or `.zip` (`POST /api/projects/bundle/import-zip`) with an optional target project override.
3. **Built-in `.zip` Import Defenses:**
   - **Chunked Upload & Zip-Bomb Guards:** Enforces compressed upload cap (`50 MB` default), uncompressed extraction cap (`150 MB`), entry limit (`500`), and compression-ratio guard (`200x`) before writing to disk.
   - **Zip Slip & Symlink Rejection:** Rejects absolute paths, drive prefixes, backslashes, `..` traversal segments, and symbolic links; confines all extracted files under `EVIDENCE_ROOT/<target_project>` via `is_safe_evidence_path(..., require_relative=True)`.
   - **Hash Integrity & Atomic Rollback:** Recomputes SHA-256 for every extracted evidence file against `bundle.json` metadata (skipping tampered entries) and automatically deletes extracted files if database persistence fails.
   - **Fail-Closed Scope Enforcement:** Restored projects always enforce `strict_mode=True` and `lab_permissive=False` unless explicitly reconfigured by the receiving operator.
