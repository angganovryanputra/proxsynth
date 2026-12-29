/* Proxsynth "Connect AI" onboarding modal + topbar worker status.
   Live discovery from GET /api/mcp/info; never exposes secret API keys.
   All DOM is built with safe createElement/textContent APIs. */
(function () {
  if (window.proxsynthConnectAi) return;

  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function copyText(text) { return window.proxsynthUi.copyText(text); }

  var HARNESSES = [
    { id: "claude", label: "Claude Code", cli: "claude" },
    { id: "opencode", label: "OpenCode", cli: "opencode" },
    { id: "cursor", label: "Cursor", cli: "cursor" },
    { id: "hermes", label: "Hermes", cli: "hermes" },
    { id: "oh-my-pi", label: "Oh-My-Pi", cli: "oh-my-pi" },
    { id: "deepseek", label: "DeepSeek", cli: "deepseek" },
    { id: "generic", label: "Generic JSON", cli: "generic" },
  ];

  var CLI_COMMAND_TEMPLATE = "proxsynth connect <harness> --install";

  var state = {
    open: false,
    activeHarness: "claude",
    info: null,
    error: "",
    fetchedAt: 0,
  };
  var modal = null;
  var opener = null;

  function defaultMcpUrl() {
    try { return window.location.protocol + "//" + window.location.host + "/mcp"; }
    catch (e) { return "http://127.0.0.1:8000/mcp"; }
  }

  function defaultSseUrl() {
    try { return window.location.protocol + "//" + window.location.host + "/mcp/sse"; }
    catch (e) { return "http://127.0.0.1:8000/mcp/sse"; }
  }

  function normalizeInfo(info) {
    info = info || {};
    var httpUrl = String(info.http_url || defaultMcpUrl());
    var workerMode = info.worker_mode ? String(info.worker_mode) : (info.worker_live ? "docker" : "web_only");
    return {
      tool_mode: String(info.tool_mode || "hexagon"),
      tool_count: Number(info.tool_count || 0),
      transports: Array.isArray(info.transports) ? info.transports : ["http", "sse", "stdio"],
      http_url: httpUrl,
      sse_url: String(info.sse_url || defaultSseUrl()),
      auth_required: !!info.auth_required,
      worker_live: !!info.worker_live || workerMode === "docker" || workerMode === "native_local",
      worker_mode: workerMode,
      native_os_id: String(info.native_os_id || ""),
      native_pentest_os: !!info.native_pentest_os || workerMode === "native_local",
      raw: info,
    };
  }

  function capitalizeWord(value) {
    var s = String(value || "");
    if (!s) return "";
    return s.charAt(0).toUpperCase() + s.slice(1);
  }

  function workerModeLabel(data) {
    if (data && data.worker_mode === "native_local") {
      var localLabel = data.native_os_id ? capitalizeWord(data.native_os_id) : "Kali";
      return "Native " + localLabel; /* e.g. Native Kali (Zero-Docker) */
    }
    if (data && (data.worker_mode === "docker" || data.worker_live)) return "Worker Online";
    return "Web-Only";
  }

  function workerModeDescription(data) {
    if (data && data.worker_mode === "native_local") {
      return "Native Kali host mode: local security tools active (Docker not required)";
    }
    if (data && data.worker_mode === "docker") {
      return "Kali worker container is running (auto-live mode enabled)";
    }
    return "Web-only mode: Kali worker offline (in-process fallback available)";
  }

  function workerModeIsOnline(data) {
    return !!(data && (data.worker_mode === "native_local" || data.worker_mode === "docker" || data.worker_live));
  }

  function buildConfig(harnessId, info) {
    var data = normalizeInfo(info || state.info);
    var entry = { type: "http", url: data.http_url };
    if (data.auth_required) {
      entry.headers = { "X-Proxsynth-Key": "<YOUR_API_KEY>" };
    }
    var server = { proxsynth: entry };
    if (harnessId === "opencode") {
      return JSON.stringify({ mcp: { servers: server }, mcpServers: server }, null, 2);
    }
    return JSON.stringify({ mcpServers: server }, null, 2);
  }

  function buildCli(harnessId) {
    var found = HARNESSES.filter(function (h) { return h.id === harnessId; })[0] || HARNESSES[HARNESSES.length - 1];
    return "proxsynth connect " + found.cli + " --install";
  }

  function wslTip(harnessId) {
    var found = HARNESSES.filter(function (h) { return h.id === harnessId; })[0] || HARNESSES[HARNESSES.length - 1];
    return "If the agent runs inside WSL and Proxsynth on Windows, use: proxsynth connect " + found.cli + " --host <WINDOWS_IP> --install";
  }

  function copyWithFeedback(btn, value, label) {
    copyText(value);
    btn.textContent = "Copied!";
    setTimeout(function () { if (btn.isConnected) btn.textContent = label; }, 1600);
  }

  function copyBlock(title, hint, text, label, primary) {
    var btn = el("button", { type: "button", class: "ds-btn" + (primary ? " ds-btn--primary" : ""), text: label, "aria-live": "polite", onclick: function () { copyWithFeedback(btn, text, label); } });
    return el("section", { class: "ds-fieldset" }, [
      el("h3", { class: "ds-block__title ds-flush", text: title }), el("p", { class: "ds-text-dim", text: hint }),
      el("pre", { class: "ds-codeview", text: text }), el("div", { class: "ds-toolbar" }, [btn]),
    ]);
  }

  function render() {
    if (!state.open) {
      if (modal && modal.parentNode) modal.parentNode.removeChild(modal);
      modal = null;
      return;
    }
    var first = !modal;
    if (first) {
      modal = el("div", { id: "connectAiModal", class: "ds-modal", role: "dialog", "aria-modal": "true", "aria-label": "Connect an AI agent" });
      modal.addEventListener("mousedown", function (ev) { if (ev.target === modal) close(); });
      document.body.appendChild(modal);
    }
    var keepTab = modal.contains(document.activeElement) && document.activeElement.getAttribute("role") === "tab";
    clear(modal);
    var data = normalizeInfo(state.info);
    var active = HARNESSES.filter(function (h) { return h.id === state.activeHarness; })[0] || HARNESSES[0];
    var cliText = buildCli(active.id);
    var facts = [
      ["Address", data.http_url],
      ["Address for older agents (SSE)", data.sse_url],
      ["Tools offered", data.tool_count ? data.tool_count + " (" + data.tool_mode + " mode)" : data.tool_mode + " mode"],
      ["Security tools", workerModeDescription(data)],
      ["API key", data.auth_required ? "Needed" : "Not needed"],
    ];
    modal.appendChild(el("div", { class: "ds-modal__card ds-modal__card--wide" }, [
      el("h2", { class: "ds-modal__title", text: "Connect an AI agent" }),
      state.error ? el("p", { class: "ds-banner ds-banner--warn", role: "status", text: "The server did not answer (" + state.error + "). The usual addresses are shown." }) : null,
      el("div", { class: "ds-tabs", role: "tablist", "aria-label": "Agent" }, HARNESSES.map(function (h) {
        return el("button", { type: "button", role: "tab", class: "ds-tab", "aria-selected": state.activeHarness === h.id ? "true" : "false", text: h.label, onclick: function () { state.activeHarness = h.id; render(); } });
      })),
      copyBlock("Run one command", "It writes the settings of " + active.label + " for you. " + wslTip(active.id), cliText, "Copy CLI", true),
      copyBlock("Or add the settings yourself", data.auth_required ? "Replace <YOUR_API_KEY> with the PROXSYNTH_API_KEY of this server." : "Paste this into the MCP settings of " + active.label + ".", buildConfig(active.id, data), "Copy JSON"),
      el("details", { class: "ds-more" }, [el("summary", { text: "Connection details" }), el("table", { class: "ds-kv ds-kv--named" }, [el("tbody", {}, facts.map(function (f) {
        return el("tr", {}, [el("td", { class: "k", text: f[0] }), el("td", { class: "v", text: String(f[1]) })]);
      }))])]),
      el("div", { class: "ds-modal__foot" }, [el("button", { type: "button", class: "ds-btn", text: "Close", onclick: close })]),
    ]));
    if (first || keepTab) { var t = modal.querySelector('[role="tab"][aria-selected="true"]'); if (t) t.focus(); }
  }

  function updateWorkerPill(info) {
    var pill = document.getElementById("workerStatusPill");
    if (!pill) return;
    var data = normalizeInfo(info || state.info);
    var online = workerModeIsOnline(data);
    var label = workerModeLabel(data);
    var description = workerModeDescription(data);
    pill.classList.toggle("is-online", online);
    var txt = document.getElementById("workerStatusText");
    if (txt) txt.textContent = label;
    pill.title = description;
    pill.setAttribute("title", description);
    pill.setAttribute("aria-label", "Kali Worker status: " + label + " - " + description);
  }

  function fetchInfo() {
    return api("/api/mcp/info").then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    }).then(function (data) {
      state.info = data || {};
      state.error = "";
      state.fetchedAt = Date.now();
      updateWorkerPill(state.info);
      if (state.open) render();
      return state.info;
    }).catch(function (err) {
      state.error = err && err.message ? err.message : String(err);
      if (state.open) render();
      return null;
    });
  }

  function open() {
    if (state.open) return;
    opener = document.activeElement;
    state.open = true;
    state.error = "";
    render();
    fetchInfo();
  }

  function close() {
    state.open = false;
    render();
    try { if (opener && opener.isConnected) opener.focus(); } catch (e) { }
  }

  function toggle() {
    if (state.open) close(); else open();
  }

  window.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && state.open) {
      ev.preventDefault();
      close();
    }
  });
  window.addEventListener("proxsynth-auth-changed", function () { fetchInfo(); });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      updateWorkerPill(null);
      fetchInfo();
    });
  } else {
    updateWorkerPill(null);
    fetchInfo();
  }

  window.proxsynthConnectAi = {
    open: open,
    close: close,
    toggle: toggle,
    refresh: function () { return fetchInfo(); },
    state: state,
    harnesses: HARNESSES,
    buildConfig: buildConfig,
    buildCli: buildCli,
    cliTemplate: CLI_COMMAND_TEMPLATE,
    wslTip: wslTip,
    normalizeInfo: normalizeInfo,
    workerModeLabel: workerModeLabel,
    workerModeDescription: workerModeDescription,
  };
})();
