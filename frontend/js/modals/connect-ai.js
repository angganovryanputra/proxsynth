/* Proxsynth "Connect AI" onboarding modal + topbar worker status.
   Live discovery from GET /api/mcp/info; never exposes secret API keys.
   All DOM is built with safe createElement/textContent APIs. */
(function () {
  if (window.proxsynthConnectAi) return;

  function api(path, opts) { return window.proxsynthUi.api(path, opts); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }
  function refreshIcons(root) { return window.proxsynthUi.refreshIcons(root); }
  function copyText(text) { return window.proxsynthUi.copyText(text); }
  function toast(title, message, type) { return window.proxsynthUi.toast(title, message, type); }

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
    loading: false,
    error: "",
    fetchedAt: 0,
  };
  var modal = null;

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
    return "WSL tip: if Proxsynth runs on Windows and the agent runs inside WSL, use the Windows host IP: proxsynth connect " + found.cli + " --host <WINDOWS_IP> --install";
  }

  function infoCard(label, value, mono) {
    var card = el("div", { class: "cai-info-card" });
    card.appendChild(el("div", { class: "cai-info-label", text: label }));
    card.appendChild(el("div", { class: "cai-info-value", style: mono === false ? { fontFamily: "var(--ds-sans)" } : {}, text: String(value) }));
    return card;
  }

  function copyWithFeedback(btn, value, label) {
    copyText(value);
    var original = label;
    btn.textContent = "Copied!";
    try { btn.setAttribute("aria-live", "polite"); } catch (e) { }
    setTimeout(function () {
      if (btn && btn.isConnected) btn.textContent = original;
    }, 1600);
  }

  function ensureModal() {
    if (modal) return modal;
    modal = el("div", {
      id: "connectAiModal",
      class: "cai-overlay",
      role: "dialog",
      "aria-modal": "true",
      "aria-label": "Connect AI agent to Proxsynth MCP",
      style: { display: "none" },
    });
    modal.addEventListener("mousedown", function (ev) {
      if (ev.target === modal) close();
    });
    document.body.appendChild(modal);
    return modal;
  }

  function render() {
    var root = ensureModal();
    clear(root);
    if (!state.open) {
      root.style.display = "none";
      return;
    }
    root.style.display = "flex";
    var data = normalizeInfo(state.info);

    var dialog = el("div", { class: "cai-dialog" });
    var head = el("div", { class: "cai-head" });
    var titleWrap = el("div");
    titleWrap.appendChild(el("h2", { class: "cai-title", text: "Connect AI Agent" }));
    titleWrap.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-ink-dim)", marginTop: "2px" }, text: "Point any MCP-compatible agent at the live Proxsynth gateway." }));
    head.appendChild(titleWrap);
    head.appendChild(el("button", { type: "button", class: "ds-btn", text: "Close", onclick: close }));
    dialog.appendChild(head);

    var body = el("div", { class: "cai-body" });

    if (state.loading) {
      body.appendChild(el("div", { style: { fontSize: "11px", color: "var(--ds-ink-dim)" }, text: "Discovering live MCP endpoint..." }));
    }
    if (state.error) {
      body.appendChild(el("div", { class: "ds-banner ds-banner--warn", style: { fontSize: "11px" }, text: "Live discovery failed (" + state.error + "). Showing local defaults." }));
    }

    var grid = el("div", { class: "cai-info-grid" });
    grid.appendChild(infoCard("MCP HTTP URL", data.http_url));
    grid.appendChild(infoCard("MCP SSE URL", data.sse_url));
    grid.appendChild(infoCard("Tool Mode", data.tool_mode, false));
    grid.appendChild(infoCard("Tool Count", String(data.tool_count), false));
    grid.appendChild(infoCard("Kali Worker", workerModeLabel(data), false));
    grid.appendChild(infoCard("Auth Required", data.auth_required ? "Yes (API key header)" : "No", false));
    body.appendChild(grid);

    var tabs = el("div", { class: "cai-tabs", role: "tablist", "aria-label": "Agent harnesses" });
    HARNESSES.forEach(function (h) {
      var tab = el("button", {
        type: "button",
        role: "tab",
        class: "cai-tab" + (state.activeHarness === h.id ? " is-active" : ""),
        "aria-selected": state.activeHarness === h.id ? "true" : "false",
        text: h.label,
        onclick: function () { state.activeHarness = h.id; render(); },
      });
      tabs.appendChild(tab);
    });
    body.appendChild(tabs);

    var active = HARNESSES.filter(function (h) { return h.id === state.activeHarness; })[0] || HARNESSES[0];
    var jsonText = buildConfig(active.id, data);
    var cliText = buildCli(active.id);

    var jsonLabel = el("div", { class: "cai-label", text: active.label + " \u2014 MCP JSON config" });
    body.appendChild(jsonLabel);
    var jsonPre = el("pre", { class: "cai-code", text: jsonText });
    body.appendChild(jsonPre);
    var jsonActions = el("div", { class: "cai-actions" });
    var copyJsonBtn = el("button", { type: "button", class: "ds-btn ds-btn--primary", text: "Copy JSON" });
    copyJsonBtn.addEventListener("click", function () { copyWithFeedback(copyJsonBtn, jsonText, "Copy JSON"); });
    jsonActions.appendChild(copyJsonBtn);
    body.appendChild(jsonActions);

    var cliLabel = el("div", { class: "cai-label", text: active.label + " \u2014 one-line CLI" });
    body.appendChild(cliLabel);
    body.appendChild(el("pre", { class: "cai-code", text: cliText }));
    var cliActions = el("div", { class: "cai-actions" });
    var copyCliBtn = el("button", { type: "button", class: "ds-btn", text: "Copy CLI" });
    copyCliBtn.addEventListener("click", function () { copyWithFeedback(copyCliBtn, cliText, "Copy CLI"); });
    cliActions.appendChild(copyCliBtn);
    var hint = el("span", { style: { fontSize: "10px", color: "var(--ds-ink-mute)" }, text: "Writes the config to your agent automatically." });
    cliActions.appendChild(hint);
    body.appendChild(cliActions);

    body.appendChild(el("div", { class: "cai-tip", text: wslTip(active.id) }));
    if (data.auth_required) {
      body.appendChild(el("div", { style: { fontSize: "10px", color: "var(--ds-ink-mute)" }, text: "Auth is enabled: replace <YOUR_API_KEY> with the PROXSYNTH_API_KEY configured on this server. Secrets are never shown here." }));
    }

    dialog.appendChild(body);
    root.appendChild(dialog);
    refreshIcons(root);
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

  function fetchInfo(showLoading) {
    if (showLoading) {
      state.loading = true;
      render();
    }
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
      if (showLoading) toast("MCP discovery failed", "Using local defaults: " + state.error, "warning");
      if (state.open) render();
      return null;
    }).then(function (val) {
      state.loading = false;
      if (state.open) render();
      return val;
    });
  }

  function open() {
    state.open = true;
    state.error = "";
    render();
    fetchInfo(true);
  }

  function close() {
    state.open = false;
    render();
  }

  function toggle() {
    if (state.open) close(); else open();
  }

  function bindTopbar() {
    var btn = document.getElementById("connectAiBtn");
    if (btn && !btn.__proxsynthBound) {
      btn.__proxsynthBound = true;
      btn.addEventListener("click", function () { open(); });
    }
  }

  window.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && state.open) {
      ev.preventDefault();
      close();
    }
  });
  window.addEventListener("proxsynth-auth-changed", function () { fetchInfo(false); });
  window.addEventListener("proxsynth-theme-changed", function () { if (state.open) refreshIcons(modal); });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      bindTopbar();
      updateWorkerPill(null);
      fetchInfo(false);
    });
  } else {
    bindTopbar();
    updateWorkerPill(null);
    fetchInfo(false);
  }

  window.proxsynthConnectAi = {
    open: open,
    close: close,
    toggle: toggle,
    refresh: function () { return fetchInfo(false); },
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
