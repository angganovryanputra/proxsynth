# Proxsynth Developer Guide

This guide covers local setup, the checks CI enforces, and the conventions to follow
when adding features or fixing bugs. Product-level usage lives in
[`README.md`](../README.md) and the architecture guide in [`WORKFLOW.md`](WORKFLOW.md).

## 1. Local environment

```powershell
# Windows
.\install.ps1
.\run.ps1 dashboard

# Linux / macOS / WSL
./install.sh
./run.sh dashboard
```

The backend uses the virtualenv interpreter directly:

```powershell
venv\Scripts\python.exe -m unittest discover -s tests
```

Python 3.10–3.13 is supported. Live worker / Playwright tests are opt-in (`PROXSYNTH_LIVE=1`,
`PROXSYNTH_UI_E2E=1`) and the default suite runs fully offline with
`PROXSYNTH_TOOL_PROVIDER=mock`.

## 2. Fast local verification loop

Run these before opening a PR (the same gates run in `.github/workflows/ci.yml`):

```powershell
# 1. Syntax / bytecode gate
venv\Scripts\python.exe -m compileall -q mcp_server.py backend mcp_core tests

# 2. Bug-catching lint gate (installed via requirements-dev.txt)
venv\Scripts\python.exe -m pip install -r requirements-dev.txt
venv\Scripts\python.exe -m ruff check .

# 3. Focused tests while iterating (example)
venv\Scripts\python.exe -m unittest tests.test_scope_unified tests.test_custom_headers tests.test_bounty_program tests.test_http2_grpc -v

# 4. Full offline suite
venv\Scripts\python.exe -m unittest discover -s tests

# 5. Frontend syntax check (requires Node.js 20+)
node --check frontend\js\bounty_ui.js
```

`requirements-dev.txt` adds Ruff on top of `requirements.txt`. The Ruff configuration in
`pyproject.toml` enables the high-signal bug-catching rules (`F821` undefined names,
`F823` referenced-before-assignment, `F811` shadowed imports, duplicate keys/arguments, etc.).
It is intentionally scoped: unused imports, formatting, and broad modernization rules are
not enforced repo-wide yet, so new code should still avoid dead imports and keep functions
small and focused.

Inline scripts in `frontend/index.html` are syntax-checked by the CI Node gate; run the same
check locally when touching inline Alpine code.

## 3. Architecture map

| Area | Location | Notes |
| --- | --- | --- |
| FastAPI app + legacy endpoints | `backend/app.py` | App factory, middleware, WebSockets, legacy route surface. Prefer adding new route groups under `backend/routers/`. |
| Modular routers | `backend/routers/` | `APIRouter` modules included via `ALL_ROUTERS` in `backend/routers/__init__.py` (`bounty_routes.py` for custom headers + bounty-program import/duplicates/reports). Keep routers thin; put domain logic in `backend/` modules. |
| Database models & migrations | `backend/database.py` | SQLAlchemy models, `init_db`, `_run_migrations`. Add indexes/migrations for new columns. |
| Scope enforcement | `backend/scope_policy.py`, `backend/intercept_manager.py`, `backend/scoped_http.py` | Strict `EngagementScope` fails closed; `async_check_scope` combines legacy project scope + strict scope. All outbound paths must call it before sending. |
| Custom headers & bounty programs | `backend/custom_headers.py`, `backend/bounty_program.py` | Secrets are encrypted at rest (`ENC:`), masked in API/logs/evidence, injected missing-only with per-request > session auth > project precedence. |
| Proxy & protocols | `backend/forward_proxy.py`, `backend/http2_support.py`, `backend/grpc_codec.py` | HTTP/1.1 default; optional HTTP/2 MITM (`PROXSYNTH_HTTP2_MITM=1`), outbound HTTP/2 (`PROXSYNTH_HTTP2=0` disables), gRPC frame/trailer helpers. |
| Engines & orchestration | `backend/autonomous_engine.py`, `engagement_orchestrator.py`, `agent_runtime.py`, `cognitive_hexagon.py` | Task leases, verification gate, scope checks per outbound attempt. |
| Multi-domain packs | `backend/domain_*.py`, `ad_graph.py`, `mobile_*.py`, `firmware_pipeline.py`, `oracles/` | Tool-first worker execution; scope policy hooks in adapters. |
| MCP layer | `mcp_core/` | `server.py` builds FastMCP; `gateway.py` dispatches to backend over HTTP with SQLite fallback; `tool_meta.py` is the source of truth for tool annotations; `tools/` grouped by domain. `mcp_server.py` is a compatibility shim only. |
| Frontend | `frontend/index.html`, `frontend/js/**` | Zero-build Alpine + vanilla modules; pinned vendor assets. No `innerHTML`/external CDN. `index.html` must stay under the 720,000-byte static budget; prefer adding new logic to `frontend/js/` modules (see `bounty_ui.js`, `views/`, `modals/`). |

## 4. Conventions that matter

- **Fail closed on scope.** Any new HTTP client/subprocess path must resolve a concrete project
  (writes never target `ALL`) and check scope before sending. Reuse `scope_policy.check_outbound_scope`
  / `intercept_manager.async_check_scope`; do not add ad-hoc allowlist logic.
- **Never leak secrets.** Custom-header secrets must be encrypted at rest, masked by `to_dict()`,
  redacted from request/response logs and evidence, and rehydrated only at send time via
  `custom_headers.apply_custom_headers` (never forward the `***` sentinel).
- **Database sessions.** Use `SessionLocal()` with `try/finally: db.close()` or FastAPI's
  `Depends(get_db)`; roll back on exceptions and clean up test rows.
- **Test isolation.** Tests must be offline/deterministic, use unique project prefixes, and delete
  rows they create. Python `unittest` is the test framework.
- **Router modularity.** Add new API groups as `backend/routers/<group>_routes.py` and register in
  `ALL_ROUTERS`; avoid growing `backend/app.py` when a new domain group is self-contained.
- **Errors and observability.** Prefer specific exceptions; when a best-effort block intentionally
  swallows an error, log at `debug`/`warning` with context rather than leaving a bare `pass`.
- **Frontend safety.** Build DOM with `document.createElement` + `textContent` (no `innerHTML`/`x-html`
  with untrusted data), keep assets pinned locally, and watch the `index.html` size limit enforced by tests.

## 5. Adding a route or MCP tool

1. For HTTP routes, add a handler in the appropriate `backend/routers/*` module (or create a new one),
   validate input with Pydantic, resolve project names with existing helpers, and keep responses JSON-safe.
2. For MCP tools, update `mcp_core/tool_meta.py` (permissions/annotations) and implement in `mcp_core/tools/*`;
   update `tests/test_mcp_surface_consolidation.py` expectations if the public surface changes.
3. Add focused offline tests under `tests/` and run the focused suite plus the full suite before committing.

## 6. Known architectural debt / follow-ups

These are tracked, intentionally deferred refactors (do not block unrelated work):

- `backend/app.py` still hosts legacy route groups; extract further cohesive groups into `backend/routers/`
  incrementally when touching them.
- `frontend/index.html` inline script (~4.9k lines) is the main frontend monolith; new code goes into
  `frontend/js/**`, and incremental extraction of Alpine helpers is welcome as long as static markers and
  the 720 KB budget remain intact.
- Legacy HTTP/1.1 proxy request bodies are decoded as UTF-8 (binary gRPC request bodies over HTTP/1.1 can
  be lossy; HTTP/2 lane and HTTP/1.1 response forwarding preserve bytes).
- `project_bundle` exports/imports scope, findings, evidence and traffic, but does not yet carry
  `ProjectHeader` or `BountyProgram` rows.
- HTTP/2 support: opt-in TLS ALPN + prior-knowledge H2C inbound, sequential stream processing;
  no `Upgrade: h2c`, extended CONNECT, server push, or upstream H2C prior knowledge.
