# ⚡ PROXSYNTH: Autonomous AI Security Interception Proxy & Cognitive Bug Bounty Gateway

> **An Agent-First HTTP/HTTPS Interception Proxy, FastMCP 2.3+ Security Gateway, and Autonomous Bug Bounty Powerhouse.**  
> Built from the ground up for Autonomous AI Pentesting Agents (*Claude Code*, *Cursor*, *Windsurf*, *OpenCode*, *Hermes*, and *Antigravity*) communicating over the **Model Context Protocol (FastMCP 2.3+)**.

[![Release](https://img.shields.io/badge/Release-v0.4.0--powerhouse-orange.svg)](#-overview)
[![CI Pipeline](https://img.shields.io/badge/CI%20Pipeline-Passing%20(Linux%20%7C%20Windows)-brightgreen.svg)](#-github-actions-cicd-pipeline)
[![Tests](https://img.shields.io/badge/Tests-129%2F129%20Passing%20(100%25)-brightgreen.svg)](#-rigorous-testing--verification-129-tests-passing)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://python.org)
[![FastMCP](https://img.shields.io/badge/FastMCP-2.3%2B%20JSON--RPC-8b5cf6.svg)](#-complete-fastmcp-tools-reference)
[![Cognitive Hexagon](https://img.shields.io/badge/Cognitive%20Hexagon-8%20Super--Tools%20(88%25%20Token%20Cut)-ec4899.svg)](#1-the-cognitive-pentest-hexagon-88-prompt-token-cut)
[![Swissky Vault](https://img.shields.io/badge/Swissky%20Payloads-273%20Curated%20Vectors-f59e0b.svg)](#2-curated-swissky-payload-vault-payloadsallthethings)
[![Anti-Hallucination](https://img.shields.io/badge/Anti--Hallucination-Ground--Truth%20Oracles-06b6d4.svg)](#5-deterministic-ground-truth-oracles--anti-hallucination-gates)
[![Passive Auth Sniffer](https://img.shields.io/badge/Passive%20Auth-JWT%20%26%20Bearer%20Sniffer-10b981.svg)](#9-passive-jwt--bearer-auth-sniffer-zero-prompt-injection)
[![Workflow Tracker](https://img.shields.io/badge/Workflow%20Engine-Dynamic%20Entity%20Tracker-38bdf8.svg)](#10-dynamic-workflow-entity-tracker-state-dependency-engine)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](#-license--ethics)

---

## 📑 Table of Contents
- [📌 Why Proxsynth? (Traditional Proxies vs. Proxsynth)](#-why-proxsynth-traditional-proxies-vs-proxsynth)
- [🏗️ System Architecture & Workflow](#️-system-architecture--workflow)
- [🔥 Core Capabilities: Powerhouse v4](#-core-capabilities-powerhouse-v4)
  - [1. The Cognitive Pentest Hexagon (Default, 88% Prompt Token Cut)](#1-the-cognitive-pentest-hexagon-88-prompt-token-cut)
  - [2. Curated Swissky Payload Vault (273 Vectors)](#2-curated-swissky-payload-vault-273-vectors)
  - [3. Autonomous BOLA / IDOR Matrix with Neighbor Offset Replay](#3-autonomous-bola--idor-matrix-with-neighbor-offset-replay)
  - [4. In-House Multi-Protocol OAST Listener (HTTP, DNS :5353, LDAP :1390)](#4-in-house-multi-protocol-oast-listener-http-dns-5353-ldap-1390)
  - [5. Deterministic Ground-Truth Oracles & Anti-Hallucination Gates](#5-deterministic-ground-truth-oracles--anti-hallucination-gates)
  - [6. Match & Replace Dynamic Engine & WAF Evasion Presets](#6-match--replace-dynamic-engine--waf-evasion-presets)
  - [7. Enterprise SARIF v2.1.0 & Reproducible Nuclei Exports](#7-enterprise-sarif-v210--reproducible-nuclei-exports)
  - [8. Multi-Hop Exploit Chainer & PoC Generator](#8-multi-hop-exploit-chainer--poc-generator)
  - [9. Passive JWT & Bearer Auth Sniffer (Zero-Prompt Injection)](#9-passive-jwt--bearer-auth-sniffer-zero-prompt-injection)
  - [10. Dynamic Workflow Entity Tracker (State Dependency Engine)](#10-dynamic-workflow-entity-tracker-state-dependency-engine)
  - [11. 1-Click Target Onboarding (`proxsynth_context`)](#11-1-click-target-onboarding-proxsynth_context)
  - [12. Visual Swissky Vault Tab & Live Agent Drawer (`Alt+J`)](#12-visual-swissky-vault-tab--live-agent-drawer-altj)
- [🔄 In-Place Auto-Update Architecture (Zero Re-Clone)](#-in-place-auto-update-architecture-zero-re-clone)
- [🖥️ Cyberpunk SOC Web Dashboard](#️-cyberpunk-soc-web-dashboard)
- [🚀 Quick Start (3 Minutes)](#-quick-start-3-minutes)
- [🔌 MCP Client Integrations (Claude Code, Cursor, Windsurf, OpenCode, Hermes, Antigravity)](#-mcp-client-integrations)
- [🛠️ Complete FastMCP Tools Reference](#️-complete-fastmcp-tools-reference)
- [🧪 Rigorous Testing & Verification (59 Tests Passing)](#-rigorous-testing--verification-59-tests-passing)
- [🤖 GitHub Actions CI/CD Pipeline](#-github-actions-cicd-pipeline)
- [⚖️ License & Ethics](#️-license--ethics)

---

## 📌 Why Proxsynth? (Traditional Proxies vs. Proxsynth)

Traditional penetration testing proxies (*Burp Suite*, *Caido*, *mitmproxy*, *OWASP ZAP*) were designed decades ago for manual point-and-click human operators. When hooked to modern autonomous LLM agents, they trigger severe bottlenecks:

| Operational Bottleneck | Burp Suite / Caido / ZAP | PROXSYNTH Autonomous Powerhouse |
| :--- | :--- | :--- |
| **Token Exhaustion** | Dumps 100KB–1MB raw HTML/CSS/JS bodies into context. | **90–97% Token Compression:** Semantic Distiller auto-extracts high-value forms, inputs, and reflected strings (`proxsynth_traffic(action="distill")` or `proxsynth_context(action="compress")`). |
| **Prompt Bloat (Schema)** | Massive 114+ tool schemas consume ~39,600 prompt tokens per turn (measured 158,345 chars). | **Default Hexagon Mode:** 8 super-tools at **10,514 chars (~2.6k tokens)** — an 88% schema cut. `PROXSYNTH_TOOL_MODE=ultra` drops to a single dispatcher (**715 chars, ~180 tokens**). |
| **Hallucinated Findings ("AI Slop")** | LLM guesses vulnerabilities from reflected strings without proof. | **Deterministic Verification Oracles:** Headless Playwright DOM screenshot proof (`evidence/xss_proof_{hash}.png`), 3-point diff, and OAST correlation stamps `VERIFIED_BY_ORACLE`. |
| **Fictitious Path Guessing** | Agent invents nonexistent URLs, wasting dozens of rounds. | **Pre-Flight Route Reality Filter:** Intercepts speculative URLs and rejects unobserved paths before any network round-trip. |
| **BOLA / IDOR Testing** | Requires manual multi-account session setup and manual cookie swapping. | **Autonomous Neighbor Replay:** Automatically mutates integer IDs (`id + 1`, `id - 1`, `1`) and tabulates cross-role access matrix with secondary identities. |
| **Payload Ingestion** | Generic payloads that ignore the target tech stack. | **Curated Swissky Vault:** 273 production-tested vectors (Spring, Express, Flask, Django, Laravel, Rails, Go) mapped by parameter semantic context. |
| **Out-of-Band (OAST) Setup** | External setup needed (interactsh / Collaborator). | **In-House Multi-Protocol OAST:** Built-in HTTP, DNS (`:5353`), and LDAP (`:1390`) listeners with **HMAC-SHA256 Webhook Dispatch**. |
| **Subprocess Proxy Bypass** | CLI tools (`curl`, `nmap`, `sqlmap`, Python scripts) bypass proxy. | **Transparent Interception:** `sitecustomize.py` and `proxy_tunnel_wrapper.py` automatically route subprocesses through `:8088` and trust generated CA. |
| **Session Expiration** | Expired tokens cause cascading 401 Unauthorized crashes. | **Session Auto-Refresher & Passive Sniffer:** Monitors stream, auto-captures Bearer tokens, executes auth macros, and retries with auto-injected tokens. |
| **WAF Bans & Rate Limits** | Immediate 429/403 blocks abort pentest runs. | **Forward Proxy Auto-Healing:** Exponential backoff on 429/503 and auto-spoofed evasion headers on 403/406 with `X-Proxsynth-AutoHealed: TRUE`. |
| **DevSecOps Integration** | Proprietary or raw text reports. | **Enterprise OASIS SARIF v2.1.0 & Nuclei YAML:** Direct ingestion into GitHub Advanced Security, GitLab Dashboards, and CI/CD pipelines. |
| **Code Updates & Maintenance** | Requires repetitive cloning, wiping DB and certs. | **In-Place Zero Re-Clone Architecture:** 1-command updater (`./run.sh --update`), UI 1-click modal, and FastMCP self-updating tool (`proxsynth_system_update`). |

---

## 🏗️ System Architecture & Workflow

### End-to-End Autonomous Closed-Loop Pentest Architecture

```mermaid
flowchart TD
    subgraph S1["1. INGESTION & INTERFACE TIER"]
        A1["AI Pentesting Agents<br/>(Claude Code / Cursor / Windsurf / Antigravity)"] -->|FastMCP 2.3 JSON-RPC| B["PROXSYNTH GATEWAY (:8000)"]
        A2["Human Security Operator<br/>(Cyberpunk SOC Web Console)"] -->|REST API / WebSockets| B
        A3["External CLI Tools<br/>(curl / nmap / nuclei / sqlmap)"] -->|proxsynth-exec & sitecustomize| C1["Forward MITM Proxy (:8088)"]
    end

    subgraph S2["2. GUARDRAILS & INPUT GATE"]
        B --> G1{"Scope & Guardrails<br/>URL Evaluator"}
        G1 -->|Blocked Pattern / Dangerous Route| G2["Reject: 403 Scope Restricted<br/>(/delete-account, /reset-db, /purge, /logout)"]
        G1 -->|Authorized In-Scope| G3{"Idempotency & Rate Gate"}
        G3 -->|Duplicate Key In-Progress| G4["409 Conflict / 422 Mismatch"]
        G3 -->|Valid Request| HEX
    end

    subgraph S3["3. COGNITIVE ORCHESTRATION ENGINE"]
        HEX["Cognitive Pentest Hexagon<br/>(PROXSYNTH_TOOL_MODE=hexagon, Default, 88% Token Cut)"]
        HEX --- H1["proxsynth_context<br/>(Scope, Proxy Env, Onboarding, Manifest, Harness State)"]
        HEX --- H2["proxsynth_recon<br/>(Passive CT, Port Scan, JS Miner, Tech Fingerprint)"]
        HEX --- H3["proxsynth_traffic<br/>(Semantic Diffing, Distiller, WAF Auto-Heal, Reality Filter)"]
        HEX --- H4["proxsynth_audit<br/>(Intent Audit + batch + autonomous engine)"]
        HEX --- H5["proxsynth_session<br/>(3-Way Identity Swap: User A / User B / Anon)"]
        HEX --- H6["proxsynth_verify_and_export<br/>(DOM Oracle Proof, Nuclei YAML, SARIF v2.1.0)"]
        HEX --- H7["proxsynth_autonomous_step<br/>(Step, Campaign, Autopilot, Swarm, Guidance)"]
        HEX --- H8["proxsynth_execute<br/>(Proxied CLI & Custom Script Execution)"]
        HEX --- H9["proxsynth_dispatch<br/>(ULTRA Mode: call | list | schema — 1 tool total)"]
    end

    subgraph S4["4. EXECUTION & ACTIVE TESTING CORE"]
        HEX --> C1
        C1 -->|Passive Auth Sniffer| CR["Bearer / JWT Auto-Injector<br/>(Zero-Prompt Injection)"]
        C1 -->|Dynamic Workflow Engine| WFE["Entity Tracker Interpolator<br/>({{basket_id}}, {{user_id}})"]
        CR --> TGT["Target Systems & APIs<br/>(Web, REST, GraphQL, Microservices)"]
        WFE --> TGT
        HEX --> OAST["In-House OAST Engine<br/>(DNS :5353 / LDAP :1390 / HTTP)"]
        TGT -.->|Blind SSRF / JNDI Callback| OAST
    end

    subgraph S5["5. DETERMINISTIC VERIFICATION GATE"]
        TGT --> VG["Verification Gate"]
        VG -->|XSS Candidate| DOM["Sandboxed Chromium DOM Oracle<br/>(Alert/Sink Execution + Screenshot Proof)"]
        VG -->|BOLA / Logic Delta| ORAC["Structural & Statistical Differential Oracle<br/>(Welch's t-test + Soft-Error Evaluation)"]
        VG -->|OAST Blind Hit| CORR["Async OAST Correlation Oracle<br/>(Token matching & VERIFIED_BY_ORACLE)"]
        DOM -->|Immutable Evidence| EV["evidence/xss_proof_{hash}.png"]
    end

    subgraph S6["6. PERSISTENCE & LIVE OBSERVABILITY"]
        VG --> DB[("SQLite WAL State Store<br/>(proxsynth.db)")]
        DB --> WS["Real-time WebSocket Broadcaster<br/>(/ws, /ws/terminal)"]
        WS --> UI["Cyberpunk SOC Dashboard (:8000)<br/>- Swissky Vault Tab (273 Vectors)<br/>- Terminal Drawer (Alt+J)<br/>- Command Palette (Ctrl+K)<br/>- Ambient Auto-Update Banner & Header Pill"]
        DB --> EXP["Export Engine<br/>- ProjectDiscovery Nuclei v2/v3 YAML<br/>- Standalone Python PoC Scripts<br/>- Bug Bounty Markdown (CVSS v4.0 & MITRE ATT&CK)<br/>- OASIS SARIF v2.1.0 Compliance"]
    end
```

---

## 🔥 Core Capabilities: Powerhouse v4

### 1. The Cognitive Pentest Hexagon (Default, 88% Prompt Token Cut)
Running 106 individual tools (88,628 serialized chars ≈ 22k tokens) causes catastrophic LLM context exhaustion. ProxSynth solves this via **Hexagon Mode** (`PROXSYNTH_TOOL_MODE=hexagon`, active by default):
* Consolidates the entire engagement into **8 intent-driven super-tools** — measured **10,514 chars ≈ 2,629 tokens** of tool schema (88% reduction).
* **Power Mode** (`power`, 12 tools, 15,355 chars ≈ 3,839 tokens) adds four domain managers: `manage_attack_surface`, `manage_interception_rules`, `manage_oast_and_tunnels`, `manage_testing_agenda`.
* **Ultra Mode** (`ultra` or `compact`) exposes exactly **one tool**, `proxsynth_dispatch` (715 chars ≈ 179 tokens), with `action="call" | "list" | "schema"` for on-demand schema loading.
* Employs internal heuristic routers that autonomously select optimal execution sub-engines.
* Compact JSON return shapes (`separators=(",", ":")`) save an additional **~15% output tokens per call**, and outputs larger than `PROXSYNTH_MAX_OUTPUT_CHARS` (default 6,000) are replaced with a **valid JSON truncation summary plus cursor hint** — never a mid-token cut.

---

### 2. Curated Swissky Payload Vault (273 Vectors)
Integrated directly with **273 curated vectors** from *Swissky's PayloadsAllTheThings*, seeded into an indexed SQLite database (`fuzzer_payload_vault`):
* **30+ Supported Tech Stacks**: Java/Spring, Node/Express, Python/Flask/Django, PHP/Laravel, ASP.NET, Ruby on Rails, Go.
* **21 Attack Categories**: SQLi, Blind SSRF, LFI/Path Traversal, Stored/Reflected XSS, Command Injection, Prototype Pollution, SSTI, XXE, CRLF, and Auth Bypass.
* **Semantic Context Matching**: Automatically maps parameter types (`URL_REDIRECT`, `CODE_TEMPLATE`, `PATH_FILE`, `COMMAND`, `NUMERIC`, `JSON_OBJECT`, `STRING`) directly to highest-probability attack payloads.

---

### 3. Autonomous BOLA / IDOR Matrix with Neighbor Offset Replay
Broken Object Level Authorization (OWASP API #1) testing completely automated:
* **Autonomous Neighbor Permutation**: When only a single authenticated session is available, ProxSynth detects numeric and UUID resource paths and probes offsets (`id + 1`, `id - 1`, and `1`).
* **Semantic Response Oracle**: Evaluates body similarity, detects soft-403 errors, and verifies if the owner's object ID is reflected in unauthorized responses.
* **Cross-Role Matrix**: Cross-tabulates access states across `primary`, `secondary`, and `unauthenticated` identities.

---

### 4. In-House Multi-Protocol OAST Listener (HTTP, DNS :5353, LDAP :1390)
Zero dependency on external third-party services:
* **Multi-Protocol Listeners**: Native HTTP callback server, DNS server on port `:5353`, and LDAP server on port `:1390`.
* **HMAC-SHA256 Webhooks**: Instant notification dispatch upon out-of-band hit detection.
* **Asynchronous Auto-Correlation**: Matches delayed DNS/HTTP callback tokens back to the original `HttpLog` entry and marks findings with `VERIFIED_BY_ORACLE`.

---

### 5. Deterministic Ground-Truth Oracles & Anti-Hallucination Gates
No more hallucinations or AI Slop findings:
* **Chromium DOM Oracle**: Headless Playwright executes potential XSS vectors in an isolated sandbox, confirms JavaScript execution dialogs, and captures physical screenshot evidence (`evidence/xss_proof_{hash}.png`).
* **3-Point Differential Oracle**: Confirms SQLi/SSTI through mathematical baseline, true-predicate, and false-predicate divergence scoring.
* **Ground-Truth Gate**: Every finding submitted by the agent must correspond to a verified, recorded `log_id` in SQLite. Unobserved or fabricated traffic is strictly rejected with `ANTI_HALLUCINATION_GATE_REJECTED`.

---

### 6. Match & Replace Dynamic Engine & WAF Evasion Presets
Intercept and modify traffic on the fly with live variable expansion:
* **Dynamic Template Variables**: `{{TIMESTAMP}}`, `{{UUID}}`, `{{RANDOM_IP}}`, `{{RANDOM_INT:min:max}}`.
* **WAF Evasion Presets**: `WAF_IP_BYPASS` (spoofs `X-Forwarded-For`, `X-Real-IP`, etc.), `DROP_CACHE_CONTROL`.

---

### 7. Enterprise SARIF v2.1.0 & Reproducible Nuclei Exports
Turn confirmed vulnerabilities into production DevSecOps artifacts:
* **OASIS SARIF v2.1.0 Export**: Direct compliance with GitHub Code Scanning, GitLab Security Dashboards, DefectDojo, and SonarQube.
* **Nuclei v2/v3 YAML PoCs**: Generates self-contained, reproducible Nuclei templates directly from confirmed findings.
* **Executive Markdown Dossiers**: HackerOne-ready vulnerability reports with CVSS v4.0 scoring and MITRE ATT&CK matrix references.

---

### 8. Multi-Hop Exploit Chainer & PoC Generator
Autonomous kill-chain synthesis:
* Correlates separate vulnerabilities into severe multi-stage exploit paths (e.g., *Open Redirect ➔ Blind SSRF ➔ AWS IMDSv2 Token Acquisition ➔ IAM Role Exfiltration*).
* Generates standalone, production-ready Python exploit scripts with automated session handling and error checking.

---

### 9. Passive JWT & Bearer Auth Sniffer (Zero-Prompt Injection)
Eliminates token extraction friction for autonomous agents:
* As requests flow through Forward Proxy `:8088`, ProxSynth passively inspects incoming headers and query parameters.
* Automatically captures and caches `Authorization: Bearer <token>`, `X-API-Key`, or session cookies into the active project session vault.
* **Zero-Prompt Re-Injection**: Subsequent unauthenticated agent requests to the target domain are automatically injected with the freshest valid Bearer token without requiring the LLM to manage tokens in prompt context!

---

### 10. Dynamic Workflow Entity Tracker (State Dependency Engine)
Enables autonomous multi-step exploit chaining where later API requests depend on entities returned by earlier calls:
* Extracts dynamic response IDs (e.g., `basket_id`, `order_id`, `user_id`, `account_number`) into an in-memory workflow state store.
* Allows operators and agents to use template interpolations (e.g., `/api/baskets/{{basket_id}}/checkout`) that auto-resolve to live entity values during proxy transmission.

---

### 11. 1-Click Target Onboarding (`proxsynth_init_target`)
Automate scope whitelisting, project creation, and baseline connectivity in a single tool call:
* Automatically resolves host/IP, creates project workspace, configures non-destructive scope guardrails, fingerprints tech stack, and returns ready-to-use proxy environment variables.

---

### 12. Visual Swissky Vault Tab & Live Agent Drawer (`Alt+J`)
Integrated into the Cyberpunk SOC Web Dashboard:
* **Swissky Payload Vault Tab**: Search, filter by tech stack or category, view descriptions, and fire test payloads directly with live reflection badges.
* **Live Agent Terminal Drawer (`Alt+J`)**: Slide-over drawer streaming agent command executions, stdout/stderr, durations, and tool outputs over WebSockets in real time.
* **Universal Command Palette (`Ctrl+K`)**: Rapid navigation and trigger shortcuts across the entire security suite.

---

## 🔄 In-Place Auto-Update Architecture (Zero Re-Clone)

### Why Re-Cloning is Obsolete
When using ProxSynth in an AI Agent harness (Claude Code, Cursor, OpenCode, Hermes, Antigravity):
1. **Local Path Binding**: The agent harness executes `mcp_server.py` directly from your local clone. Whenever the agent starts or reconnects, Python executes the latest code in the directory.
2. **Preserving Local Data**: Re-cloning wipes your local SQLite database (`proxsynth.db`), findings, captured payloads, and generated Root CA certificates (`.proxsynth_ca/`).
3. **Seamless In-Place Synchronization**: ProxSynth provides three frictionless update channels that preserve all local state:

```mermaid
flowchart LR
    A["Channel 1: CLI Launcher<br/>(./run.sh --update / .\\run.ps1 -Update)"] --> P["In-Place Pull & Sync"]
    B["Channel 2: Web SOC UI<br/>(1-Click Banner / Header Pill)"] --> P
    C["Channel 3: AI Agent Super-Tool<br/>(proxsynth_system_update)"] --> P
    P --> U["git pull --ff-only origin main<br/>+ pip install -r requirements.txt<br/>+ py_compile gate"]
    U --> R["Instant Activation<br/>(Zero Re-Clone, Data Intact)"]
```

### 1. Terminal CLI Updater (One-Command)
```bash
# On Linux / WSL2 / macOS:
./run.sh --update

# On Windows PowerShell:
.\run.ps1 -Update

# On Windows Command Prompt:
run.bat update
```

### 2. Autonomous Agent Self-Update via FastMCP
Inside your agent harness chat prompt, instruct:
> *"Update ProxSynth to the latest upstream version."*

The agent calls `proxsynth_system_update(force=True)`:
```json
{
  "success": true,
  "message": "Proxsynth & MCP Server successfully updated to commit #a1b2c3d!",
  "new_commit": "a1b2c3d",
  "version": "0.4.0",
  "logs": [
    "[INIT] Starting Proxsynth system & MCP server auto-update...",
    "[GIT_PULL] Git pull completed successfully",
    "[DEPENDENCIES] Dependencies verified and updated successfully.",
    "[COMPLETE] Proxsynth & MCP Server successfully updated!"
  ]
}
```

### 3. Cyberpunk Web UI (1-Click Update Banner & Header Pill)
* Click the **Persistent Version Pill** (`v0.4.0`) in the Top Command Bar anytime to check remote status.
* When an update is ready, the pill glows cyan with an ambient pulse, and an **Ambient Cyberpunk Toast Banner** slides into view with a 1-click **Update Now** trigger.

---

## 🖥️ Cyberpunk SOC Web Dashboard

Access the interactive web console at `http://127.0.0.1:8000`:
* **Persistent Update Pill & Ambient Toasts**: Real-time update checks and non-intrusive notifications.
* **Dual-Pane Split Inspector**: Draggable divider separating HTTP Request and Response streams with raw and parsed viewing modes.
* **Visual Swissky Vault Tab**: 273 curated vectors categorized by technology and vulnerability type.
* **Live Agent Terminal Drawer (`Alt+J`)**: Streaming CLI tool logs and execution telemetry.
* **Universal Command Palette (`Ctrl+K`)**: Rapid navigation, search, and action triggers.
* **Interactive Cytoscape Attack Surface Graph**: Dynamic visualization of assets, services, and discovered endpoints.
* **Tactile Micro-Interactions**: Tabular numbers (`tabular-nums`) and tactile button feedback (`active:scale-[0.96]`).

---

## 🚀 Quick Start (3 Minutes)

### 1. Installation
```bash
git clone https://github.com/your-org/proxsynth.git
cd proxsynth

# On Windows:
.\install.bat
# (Or PowerShell: powershell.exe -ExecutionPolicy Bypass -File .\install.ps1)

# On Linux / macOS / WSL2:
chmod +x install.sh run.sh
./install.sh
```

### 2. Launching Services
```bash
# Start Web Dashboard & Forward Proxy (:8000 and :8088)
./run.sh dashboard      # Linux / WSL2
.\run.ps1 dashboard    # Windows

# Start FastMCP Server (for AI Agents communicating via stdio)
./run.sh mcp            # Linux / WSL2
.\run.ps1 mcp          # Windows

# Start Both Concurrently
./run.sh all            # Linux / WSL2
.\run.ps1 all          # Windows

# In-Place Update (Zero Re-Clone)
./run.sh --update       # Linux / WSL2
.\run.ps1 -Update      # Windows
```

---

## 🔌 MCP Client Integrations

Connect your AI Coding and Pentesting Agents to ProxSynth FastMCP:

### A. Claude Code CLI & Claude Desktop
Add to `~/.claude.json` or `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "proxsynth": {
      "command": "d:/0x3. Projects/proxsynth/venv/Scripts/python.exe",
      "args": ["d:/0x3. Projects/proxsynth/mcp_server.py"],
      "env": {
        "PROXSYNTH_TOOL_MODE": "hexagon",
        "PROXSYNTH_BACKEND_URL": "http://127.0.0.1:8000",
        "PROXSYNTH_PROJECT": "default",
        "PYTHONIOENCODING": "utf-8"
      }
    }
  }
}
```

### B. Cursor IDE
Add to `.cursor/mcp.json` or Cursor Settings > MCP:
```json
{
  "mcpServers": {
    "proxsynth": {
      "command": "d:/0x3. Projects/proxsynth/venv/Scripts/python.exe",
      "args": ["d:/0x3. Projects/proxsynth/mcp_server.py"],
      "env": {
        "PROXSYNTH_TOOL_MODE": "hexagon",
        "PROXSYNTH_BACKEND_URL": "http://127.0.0.1:8000",
        "PROXSYNTH_PROJECT": "default"
      }
    }
  }
}
```

### C. OpenCode & Hermes Agent
Add to `opencode.json` or `~/.config/opencode/opencode.json`:
```json
{
  "mcp": {
    "servers": {
      "proxsynth": {
        "command": "d:/0x3. Projects/proxsynth/venv/Scripts/python.exe",
        "args": ["d:/0x3. Projects/proxsynth/mcp_server.py"],
        "env": {
          "PROXSYNTH_TOOL_MODE": "hexagon",
          "PROXSYNTH_BACKEND_URL": "http://127.0.0.1:8000",
          "PROXSYNTH_PROJECT": "default"
        }
      }
    }
  }
}
```

### D. Windsurf IDE
Add to `~/.codeium/windsurf/mcp_config.json`:
```json
{
  "mcpServers": {
    "proxsynth": {
      "command": "python",
      "args": ["/absolute/path/to/proxsynth/mcp_server.py"],
      "env": {
        "PROXSYNTH_TOOL_MODE": "hexagon",
        "PROXSYNTH_BACKEND_URL": "http://127.0.0.1:8000",
        "PROXSYNTH_PROJECT": "default"
      }
    }
  }
}
```

---

## 🛠️ Complete FastMCP Tools Reference

<details open>
<summary><b>1. Cognitive Pentest Hexagon (8 Super-Tools — Default, 88% Token Cut)</b></summary>
<br/>

| Tool Name | Category | Primary Function |
| :--- | :--- | :--- |
| `proxsynth_context` | Context & Onboarding | Hub for `get`/`set` project scope, `proxy_env`, `manifest`, `init_target` (1-click onboarding + stack fingerprint), `harness_state`, `compress`, `coverage`, and `system_update`. |
| `proxsynth_recon` | Reconnaissance | Targets IP/domain/URL/OpenAPI; runs port scans, JS miners, passive CT, and stack fingerprinting. |
| `proxsynth_traffic` | Traffic Analysis | Sends/replays HTTP, semantic diffs, distills responses, searches logs, and serves vault payloads. |
| `proxsynth_audit` | Vulnerability Audit | Intent-routed audits (Swissky fuzzing, BOLA matrix, BFLA, logic); `action="batch"` for parallel endpoints, `action="autonomous"` for the end-to-end engine. |
| `proxsynth_session` | Identity & Auth | Multi-role identity vault, CSRF cache, and 401 auto-refresh. |
| `proxsynth_verify_and_export` | Verification & Export | DOM screenshot / 3-point diff / OAST oracles, then Nuclei YAML, Markdown dossier, SARIF v2.1.0, CI report. |
| `proxsynth_execute` | Sandboxed CLI | Runs local CLI tools (`curl`, `nmap`) or inline scripts through the `:8088` proxy; logged in AI Activity. |
| `proxsynth_autonomous_step` | Autonomous Orchestration | One next-best-action step, full campaign, autonomous audit, autopilot, swarm, status/guidance, plus the 8-phase sub-agent harness (`action="engage"`, `engagement_status`, `engagements`, `agents`, `delegate`, `complete_task`, `resume`, `cancel`). |

</details>

<details>
<summary><b>2. Power Mode (12 Tools — 8 Hexagon Super-Tools + 4 Domain Managers)</b></summary>
<br/>

Adds `manage_attack_surface` (asset graph, scope recon, exploit chains), `manage_interception_rules` (match & replace), `manage_oast_and_tunnels` (canary spraying, tunnel lifecycle), and `manage_testing_agenda` (hypothesis ledger).

</details>

<details>
<summary><b>3. Ultra Mode (1 Tool — `proxsynth_dispatch`)</b></summary>
<br/>

`proxsynth_dispatch(action="call"|"list"|"schema", tool="<name>", arguments={...})` — a single 715-char tool that can invoke any of the 107 Proxsynth callables in-process, list them by category, or return an on-demand input schema. Schema cost stays flat while capability stays complete.

</details>

<details>
<summary><b>4. Full Mode (106 Granular FastMCP Tools)</b></summary>
<br/>

Exposes granular fine-grained tools across 15 distinct functional modules (`traffic`, `injection`, `authz`, `oast`, `browser`, `intercept`, `report`, `autonomous`, `network`, `session`, `agenda`, etc.) when `PROXSYNTH_TOOL_MODE=full` is set. Measured 88,628 schema chars ≈ 22k tokens.

</details>

---

## 🧪 Rigorous Testing & Verification (59 Tests Passing)

ProxSynth enforces a zero-regression, zero-bug quality policy. Every release is verified through comprehensive test suites:

```bash
# Execute full test suite:
.\venv\Scripts\python.exe -m unittest discover -s tests

----------------------------------------------------------------------
Ran 129 tests in 138.879s: OK (100% Pass Rate)

✓ tests/test_cognitive_powerhouse_v3.py (Swissky Vault, BOLA Offset, Match & Replace, OAST Correlation)
✓ tests/test_autonomous_engine.py (Full 7-phase Zero-Human-Interaction campaign validation)
✓ tests/test_cognitive_harness_v2.py (Verification status migration, Anti-hallucination gates)
✓ tests/test_tech_fingerprinter.py (Tech stack heuristics and cookie/header signatures)
✓ tests/test_payload_database.py (SQLite vault queries and context prioritization)
✓ tests/test_context_fuzzer.py (Parameter context inference and differential injection)
✓ tests/test_coverage_matrix.py (Attack surface matrix building and tracking)
✓ tests/test_harness_state.py (Token economy frontier compression)
✓ tests/test_route_reality_and_oracles.py (Route reality filtering and soft-error detection)
✓ tests/test_red_team_enhancements.py (BFLA tampering, JWT cracking, Mass assignment)
✓ tests/test_token_compression.py (Semantic body distillation)
✓ test_cognitive_hexagon.py (8-Phase Cognitive Pentest Hexagon TDD Verification)
✓ scripts/self_test.py (Acceptance Gate Self-Test)
```

---

## 🤖 GitHub Actions CI/CD Pipeline

ProxSynth features automated continuous integration via `.github/workflows/ci.yml`:
* **Multi-OS Matrix**: `ubuntu-latest` and `windows-latest`.
* **Multi-Python Matrix**: `3.10`, `3.11`, `3.12`, and `3.13`.
* **Pipeline Gates**:
  1. Automated dependency installation and Playwright Chromium provisioning.
  2. Bytecode syntax compilation gate (`py_compile`).
  3. Full 129 unit tests execution.
  4. Acceptance gate self-test (`self_test.py`).
  5. Cognitive Pentest Hexagon verification (`test_cognitive_hexagon.py`).
  6. Git hygiene and secret leak check (ensures clean repo, zero untracked runtime artifacts).

---

## ⚖️ License & Ethics

ProxSynth is released under the **MIT License**.

> **⚠️ Legal Notice & Authorized Usage Directive**:  
> ProxSynth is engineered exclusively for authorized security audits, internal penetration testing, academic research, and bug bounty programs on targets where you have explicit, written authorization. Scanning, intercepting, or fuzzing targets without prior permission is strictly illegal. The authors assume no liability for misuse.

---

## Multi-Domain Expansion (Network, AD, Mobile, Firmware, OT) — tool-first

- MCP stays 8 hexagon tools; `proxsynth_recon`, `proxsynth_audit`, `proxsynth_autonomous_step`, `proxsynth_context` accept `platform: auto|web|network|ad|mobile|firmware|ot`. Actions: `proxsynth_autonomous_step(action="capabilities"|"provision")`, `proxsynth_context(action="capabilities")`. Resources: `resource://surface/{network,ad,mobile,firmware,ot}`, `resource://tools/catalog`, `resource://campaigns/{cid}/capability-gaps`.
- Foundation: `backend/evidence_store.py` (`EvidenceRecord`, `ProtocolExchange`, hash verification), `backend/scope_policy.py` (per-domain scope + `check_ot_write`), `backend/oracles/` (registry + per-domain oracles), `backend/domain_coverage.py` + `backend/coverage_taxonomy.py` (63 categories), `backend/target_classifier.py`, `backend/finding_store.py`, `backend/domain_intake.py`.
- Tool layer: `backend/tool_catalog.py` (capability allowlist), `backend/tool_provisioner.py` (`PROXSYNTH_TOOL_PROVIDER=docker|local|mock|auto`, `PROXSYNTH_TOOL_AUTOPROVISION`, `PROXSYNTH_KALI_CONTAINER`, `PROXSYNTH_TOOL_OFFLINE`), `docker/kali-worker.Dockerfile`, `docker/docker-compose.yml`, `docker/versions.lock`.
- Domain packs: `backend/domain_network.py`, `backend/ad_graph.py`, `backend/mobile_static.py` + `backend/mobile_dynamic.py`, `backend/firmware_pipeline.py` + `backend/cve_correlator.py`, `backend/ot_pcap.py` + `backend/domain_ot.py`; oracles in `backend/oracles/<domain>_oracle.py`.
- Orchestrator: `TARGET_CLASSIFICATION → CAPABILITY_PREFLIGHT → (domain) PLANNING → WORKER_POOL → VERIFICATION → REPORTING`; `_execute_task` dispatches `net:`, `ad:`, `mobile:`, `fw:`, `ot:` roles; `plan_tasks(platform=..., target=...)`.
- Reporting/API: `backend/domain_report.py`; `POST /api/engagements/upload`, `GET /api/engagements/{cid}/domain-summary`, `GET /api/evidence/{id}`, `GET /api/tools/capabilities`, `GET /api/engagements/{cid}/report/sarif|markdown`; `frontend/js/domains.js`.

---

## Docker Worker (zero-rebuild) & live tool execution

The Kali worker is a long-lived stock container; Proxsynth code stays on the host (Windows), so
application updates never require an image rebuild.

```powershell
docker compose -f docker/docker-compose.yml up -d
# equivalent one-liner:
docker run -d --name proxsynth-kali-worker --restart unless-stopped `
  -v "${PWD}/evidence:/work/evidence" -v "${PWD}/docker/state/pipx:/root/.local" `
  -w /work kalilinux/kali-rolling sleep infinity
```

- Provider: `PROXSYNTH_TOOL_PROVIDER=auto` picks `docker` when the container is running, else `local`.
- Auto-provision: in docker mode, missing tools are installed on demand via `apt-get` / `pipx` inside the container
  (`PROXSYNTH_TOOL_AUTOPROVISION` defaults to true for docker, false for local; `PROXSYNTH_TOOL_OFFLINE=1` disables installs).
  The bare image gets bootstrapped once (python3/pipx/curl/file/unzip/jq) before pipx installs.
- Execution bridge: `backend/worker_exec.py` runs commands via `docker exec -i -w /work [-e ...] proxsynth-kali-worker ...`.
  Host `evidence/` is mounted at `/work/evidence`; arbitrary host files are staged into
  `evidence/_worker_stage/<sha12>/<name>` and passed as `/work/evidence/_worker_stage/...`.
- Live adapters routed through the bridge (with `PROXSYNTH_LIVE=1`):
  network discovery (`nmap -oX -`), AD collection (`dig`, `ldapsearch`, `nxc`, `impacket-GetNPUsers/GetUserSPUs`,
  `bloodhound-python`, `certipy`), mobile static (`aapt`, optional `jadx` decompile), mobile dynamic (`adb`;
  set `ADB_SERVER_SOCKET=tcp:host.docker.internal:5037` with a host `adb -a -P 5037 server nodaemon`),
  firmware extraction (`unsquashfs`, `ubireader_extract_*`), OT PCAP enrichment (`tshark -T json`).
- Generic CLI: `proxsynth_execute(command="nmap ...")` runs inside the worker when Docker is active
  (`PROXSYNTH_EXECUTE_VIA_WORKER=auto|0`; local scripts with `script_content` still run on host).
- Diagnostics: `GET /api/tools/capabilities` includes `worker` status (`provider`, `container_running`, mount roots);
  `proxsynth_autonomous_step(action="capabilities"|"provision", platform=...)` reports/provisions tools.
- Optional production image: `docker/kali-worker.Dockerfile` (pinned packages) remains available for offline/prod builds,
  but is not required for development.
