# Proxsynth Workflow Guide: End-to-End AI Pentesting, MITM Proxy & Multi-Domain Security Testing

**Proxsynth** combines an intercepting HTTP/WebSocket/SSE MITM proxy, a zero-rebuild Kali Linux Docker worker, and a token-efficient **Model Context Protocol (MCP)** gateway into a single evidence-first penetration testing platform. This guide documents the complete operational workflow—from project onboarding and manual traffic manipulation to autonomous 8-phase AI engagements, Human-in-the-Loop (HITL) approvals, deterministic oracle verification, and portable `.zip` handoff bundles.

> Looking for installation instructions, environment variables, or MCP tool schemas? See the main [README](../README.md).

---

## Table of Contents

1. [End-to-End Operational Workflow](#1-end-to-end-operational-workflow)
2. [Six-Stage Penetration Testing Lifecycle](#2-six-stage-penetration-testing-lifecycle)
3. [Autonomous Engagement Orchestrator (Phases 0–7)](#3-autonomous-engagement-orchestrator-phases-07)
4. [Security Governance: HITL Gate & Anti-Hallucination Pipeline](#4-security-governance-hitl-gate--anti-hallucination-pipeline)
5. [Dashboard Workspace Reference (8 Consolidated Workspaces)](#5-dashboard-workspace-reference-8-consolidated-workspaces)
6. [Air-Gapped Collaboration & Portable `.zip` Bundle Workflow](#6-air-gapped-collaboration--portable-zip-bundle-workflow)

---

## 1. End-to-End Operational Workflow

Launched with a single command (`proxsynth up`), the host **FastAPI Backend, SOC Dashboard & Mounted MCP Gateway (`:8000`)** serves **Streamable HTTP (`/mcp`)**, **SSE (`/mcp/sse`)**, and WebSocket telemetry alongside legacy `stdio` (`mcp_server.py`) over one SQLite WAL database (`proxsynth.db`) and a hash-verified `evidence/` store under `PROXSYNTH_HOME`.

```mermaid
flowchart LR
    A["Operator UI (:8000)<br/>& AI Harnesses (/mcp HTTP · SSE · stdio)"] --> B["Scope Policy & Tier-2 HITL Gate<br/>(Fail-Closed · SHA-256 · Single-Use)"]
    B --> C["MITM Proxy (:8088) & OAST<br/>(HTTP · WS · SSE · mTLS)"]
    C --> D["Kali Worker (Auto-Live Docker Exec)<br/>(6 Domains · WEB Proxy/CA Inject)"]
    D --> E["Oracle & Verification Gate<br/>(Anti-Hallucination · SHA-256)"]
    E --> F["Findings Hub, Audit Log<br/>& Portable Bundle (.zip / SARIF)"]
    F -. "Promote / Re-test / Steer" .-> A
```

### Core Architectural Invariants
- **Read/Write Project Scoping:** Read views may inspect `ALL` projects, while every write operation (proxy logs, findings, scope updates, mTLS keys, bundle imports) resolves to a concrete project—never `ALL`.
- **Fail-Closed Defaults:** New projects and imported bundles default to `strict_mode=true` and `lab_permissive=false`, blocking out-of-scope non-loopback targets until explicitly allowlisted.
- **Evidence-First Truthfulness:** Every finding must link either to a same-project `HttpLog` or a SHA-256 verified `EvidenceRecord` confined inside `EVIDENCE_ROOT`.
- **Host-Native Security Boundary:** The dashboard, proxy, and MCP gateway run on the host (zero `/var/run/docker.sock` mount), while containerized `WEB` tools receive per-command `HTTP_PROXY` and read-only Root CA injection (`/work/ca`) without routing `apt`/`pipx` provisioning through MITM.

---

## 2. Six-Stage Penetration Testing Lifecycle

### Stage 1: Engagement Onboarding, Scope & Device Trust
1. **Launch the 4-Step New Engagement Wizard** via `+ NEW` in the sidebar to define target/platform, strict `EngagementScope` allowlists (hosts, CIDRs, ports, domains, SIDs, mobile packages, firmware hashes, OT endpoints/registers), optional authentication/cookies/cURL import, and execution mode.
2. **Install the Proxsynth Root CA** from **Scope & Settings → CA / mTLS / Bundle** (download PEM `.crt`, DER `.cer`, or Android `<subject_hash_old>.0` system CA).
3. **Configure Mobile & mTLS Targets:** Select a Frida SSL-pinning bypass preset (`127.0.0.1` local, `10.0.2.2` Android AVD, or custom host LAN IP) synced to the live proxy port, and upload per-project mTLS client certificates/keys (AES-encrypted at rest; loaded only into short-lived temporary files that are zero-overwritten and unlinked immediately after use).

### Stage 2: Traffic Interception, Inspection & Manual Testing
Route browser, mobile, API client, or Python subprocess traffic (`sitecustomize.py`) through the forward MITM proxy on `:8088`:
- **Protocol Coverage:** Full HTTP/HTTPS interception, `ws://`/`wss://` WebSocket MITM frame relay (`WebSocketFrameLog`), chunked pass-through Server-Sent Events (`X-Proxsynth-Protocol: SSE`), and gRPC detection/header preservation (`X-Proxsynth-Protocol: GRPC`).
- **Docked Split-Pane Inspector:** Toggle `Bottom`, `Right`, or `Modal` layout (`j/k` or arrows to navigate, `Enter` to expand, `Esc` to close, `Ctrl+R` to send to Repeater). Filter static asset/CORS preflight noise with the persisted **Hide Static Assets** toggle.
- **Built-in Safe Decoders:** View pretty-printed JSON with DOM-safe syntax highlighting and inspect auto-detected JWTs (header/claims), Base64 payloads, and URL-encoded parameters inline.
- **Active Manual Exploitation:**
  - **Repeater:** Pin any response as a baseline and compare mutations using the line-level **Side-by-Side LCS Diff**.
  - **Parameter Fuzzer:** Inject differential payloads using `§PAYLOAD§` markers.
  - **Payload Vault:** Search 280 seeded Swissky vectors by category/stack, quick-test reflection through the proxy, or send directly to Fuzzer/Repeater.
  - **BOLA Matrix:** Replay multi-role access matrices and open inline side-by-side diffs comparing primary vs. vulnerable role responses.
  - **WebSocket Frames Viewer:** Filter captured frames by direction, opcode, or server-side full-text search across all persisted frames.

### Stage 3: Autonomous AI Pentesting via Dual-Transport MCP
Connect any MCP-compatible AI harness (**Claude Code, OpenCode, Cursor, Windsurf, Hermes, Oh-My-Pi, DeepSeek, or Generic**) via `proxsynth connect <harness> --install` or the dashboard **Connect AI** modal (`GET /api/mcp/info`):
- **Streamable HTTP (`/mcp`, recommended)** and **SSE (`/mcp/sse`)** work seamlessly across Windows/WSL/macOS/Linux without virtualenv path friction; `mcp_server.py` (`stdio`) remains supported as a fallback.
- **Default `hexagon` Mode (8 Super-Tools, ~2.8k tokens):** `proxsynth_recon`, `proxsynth_traffic`, `proxsynth_audit`, `proxsynth_session`, `proxsynth_verify_and_export`, `proxsynth_execute`, `proxsynth_autonomous_step` (including `recommend_capabilities` & HITL-gated `custom_install`), and `proxsynth_context`.
- **Alternative Modes:** `power` (12 tools), `ultra`/`compact` (1 universal dispatcher), or `full` (106 granular tools) via `PROXSYNTH_TOOL_MODE`.

### Stage 4: Multi-Domain Tool-First Execution (Auto-Live + Proxy/CA Injection)
Targets route to specialized domain packs backed by real Kali Linux tools inside the long-lived `proxsynth-kali-worker` container (`docker exec`, zero-rebuild, automatic live detection via `is_live_mode()`, and per-command `HTTP_PROXY` + Root CA injection for `WEB` tools):

| Domain | Target Input | Primary Tools & Capabilities |
| :--- | :--- | :--- |
| **Web / API** | `http(s)://...`, OpenAPI | MITM proxy, `httpx`, `curl`, `testssl.sh`, `dig`, SPA spider, JS miner, fuzzer, BOLA/BFLA, JWT, race, OAST |
| **Network** | CIDR, host, `IP:port` | `nmap`, `nxc`, `smbclient`, `snmpwalk`, `showmount`, `testssl.sh`, `dig` |
| **Active Directory** | `ad://<domain>` | `bloodhound-python`, `certipy`, `impacket-*`, `ldapsearch`, ACL paths |
| **Mobile** | `.apk`, `.ipa`, `mobile://` | `aapt`, `jadx`, `adb`, `frida` (static manifest/secrets + dynamic hooks) |
| **Firmware** | `.bin`, `.img`, `firmware://` | `binwalk`, `unsquashfs`, `ubireader`, `cve-bin-tool`, `checksec`, QEMU |
| **OT / ICS** | `.pcap`, `ot://<host>` | `tshark`, Modbus/S7/DNP3/BACnet/EtherNet-IP/OPC-UA reads, Purdue model |

### Stage 5: Verification, Anti-Hallucination & Governance
Before any finding is finalized or any state-changing action executes:
- **High-Risk Actions** pause at the **HITL Approval Gate** (`ot_write`, `modbus_write`, `ad_acl_write`, destructive CLI).
- **Findings** pass through the **Oracle Registry** (`backend/oracles/`) and **Anti-Hallucination Gate**, verifying real HTTP logs or SHA-256 artifact hashes.

### Stage 6: Unified Triage, Tamper-Evident Audit & Reporting
- **1-Click Promote to Finding:** Escalate suspicious HTTP transactions (Proxy Inspector), mutated responses (Repeater), or anomalous frames (WebSocket Viewer) directly into the Findings Hub with pre-filled context and same-project `log_id` binding.
- **Findings & Triage Hub:** Filter by severity, domain, or verification status; inspect DOM XSS screenshots and hash provenance badges; edit descriptions/remediations inline; apply bulk triage; and export to **OASIS SARIF 2.1.0**, **Markdown**, **Nuclei YAML**, or **CycloneDX SBOM**.
- **Audit Log Verification:** Every critical operator and AI action is appended to a lock-serialized, SHA-256 hash-chained `EngagementAuditLog` (`POST /api/audit/log/verify`).

---

## 3. Autonomous Engagement Orchestrator (Phases 0–7)

When an autonomous engagement is started (`proxsynth_autonomous_step(action="engage", ...)` or via the **Auto Campaign** workspace), `backend/engagement_orchestrator.py` executes an 8-phase durable task graph:

```mermaid
flowchart TB
    P0["Phase 0: Target Classification<br/>(Web · Network · AD · Mobile · Firmware · OT)"] --> P1["Phase 1: Recon Seeding<br/>(Spider · OpenAPI · JS Miner · Domain Pack)"]
    P1 --> P2["Phase 2: Surface Modeling<br/>(Feature Graph · Workflow State Machine)"]
    P2 --> P3["Phase 3: Behavior Baseline<br/>(Soft-403/404 · Length Variance >35% · Timing >4x)"]
    P3 --> P4["Phase 4: Durable Task DAG<br/>(plan_tasks -> AgentTask Rows)"]
    P4 --> P5["Phase 5: Parallel Worker Pool<br/>(Atomic Leases · 16 Web + 63 Domain Categories)"]
    P5 --> P6["Phase 6: Deterministic Oracle Gate<br/>(Verify Unverified Findings · Eliminate FPs)"]
    P6 --> P7["Phase 7: Exploit Chaining & Reporting<br/>(Kill Paths · Residual Gaps · SARIF / MD / Nuclei)"]
```

### Real-Time Operator Intervention (`Alt+J`)
Operators retain full authority over running autonomous engagements through the **Live Agent Terminal Drawer** (`Alt+J`) or **Auto Campaign** view:
- **Pause / Resume:** Halts worker lease loops cleanly (`POST /api/engagements/{id}/pause` & `/resume`).
- **Steer:** Injects operator guidance notes directly into the active campaign (`POST /api/engagements/{id}/steer`).
- **Cancel / Kill CLI:** Cancels queued `AgentTask` items (`POST /api/engagements/{id}/cancel`) or immediately terminates a stuck subprocess (`POST /api/commands/kill`).

---

## 4. Security Governance: HITL Gate & Anti-Hallucination Pipeline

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

## 5. Dashboard Workspace Reference (8 Consolidated Workspaces)

Navigate seamlessly using the collapsible left workspace rail, the **`Ctrl+K` / `Cmd+K` Command Palette** (tabs, Dark/Light theme, sidebar toggle, **Connect AI**, **HITL Queue**, and project switch), URL hash deep links (`#proxy`, `#findings`, `#websocket_frames`, `#settings`), or keyboard shortcuts (`Alt+Shift+1` through `Alt+Shift+8`):

| Shortcut | Workspace | Sub-Tabs | Key Pentester Actions |
| :--- | :--- | :--- | :--- |
| `Alt+Shift+1` | **Traffic & Intercept** | Proxy Traffic, Intercept Trap, WebSockets | Live MITM capture, Hide Static Assets, JSON/JWT decode, Promote to Finding |
| `Alt+Shift+2` | **Manual Testing** | Repeater, Fuzzer, Match & Replace, Payload Vault, OpenAPI | Side-by-side response diff, `§PAYLOAD§` fuzzing, 280 Swissky payloads |
| `Alt+Shift+3` | **Findings** | Findings & Triage | Manual & oracle-verified findings, screenshot proof, bulk SARIF/MD/Nuclei export |
| `Alt+Shift+4` | **Attack Surface** | Surface Graph, Multi-Domain Console | Endpoint graph, 6-domain packs, Kali worker status, evidence pruning |
| `Alt+Shift+5` | **Autonomous Ops** | Auto Campaign, Hypothesis Ledger, BOLA Matrix, AI Activity | Launch Phase 0–7 orchestrator, BOLA role diff, Pause/Steer/Kill controls |
| `Alt+Shift+6` | **Auth & OAST** | OAST Engine, Session Cookies | Multi-role session vault, CSRF token cache, HTTP/DNS/LDAP OAST callbacks |
| `Alt+Shift+7` | **Audit & Compliance** | Security Audit, Audit Log | Tamper-evident SHA-256 audit log chain verification |
| `Alt+Shift+8` | **Scope & Settings** | Scope Guardrails, CA / mTLS / Bundle | Fail-closed scope rules, Root CA & Frida snippets, encrypted mTLS, `.zip` bundles |

---

## 6. Air-Gapped Collaboration & Portable `.zip` Bundle Workflow

Proxsynth runs **100% air-gapped** (all frontend assets, Alpine.js, Lucide icons, and fonts are vendored locally with zero external CDN requests) and supports full project portability between operators or isolated environments:

1. **Export:** In **Scope & Settings → Project Bundle**, export either a metadata-only `.json` bundle (`GET /api/projects/{name}/bundle/export`) or a complete `.zip` archive containing `bundle.json` plus all verified physical evidence files (`GET /api/projects/{name}/bundle/export?format=zip`).
2. **Import:** Upload either `.json` (`POST /api/projects/bundle/import`) or `.zip` (`POST /api/projects/bundle/import-zip`) with an optional target project override.
3. **Built-in `.zip` Import Defenses:**
   - **Chunked Upload & Zip-Bomb Guards:** Enforces compressed upload cap (`50 MB` default), uncompressed extraction cap (`150 MB`), entry limit (`500`), and compression-ratio guard (`200x`) before writing to disk.
   - **Zip Slip & Symlink Rejection:** Rejects absolute paths, drive prefixes, backslashes, `..` traversal segments, and symbolic links; confines all extracted files under `EVIDENCE_ROOT/<target_project>` via `is_safe_evidence_path(..., require_relative=True)`.
   - **Hash Integrity & Atomic Rollback:** Recomputes SHA-256 for every extracted evidence file against `bundle.json` metadata (skipping tampered entries) and automatically deletes extracted files if database persistence fails.
   - **Fail-Closed Scope Enforcement:** Restored projects always enforce `strict_mode=True` and `lab_permissive=False` unless explicitly reconfigured by the receiving operator.
