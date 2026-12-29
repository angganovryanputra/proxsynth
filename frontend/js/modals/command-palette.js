/* Proxsynth Command Palette (Ctrl+K / Cmd+K) — safe DOM-only, template-driven.
   Screens first, then actions and projects. Every action of the menus can be found here. */
(function () {
  if (window.proxsynthCommandPalette) return;

  function el(tag, attrs, children) {
    if (window.proxsynthUi && window.proxsynthUi.el) return window.proxsynthUi.el(tag, attrs, children);
    return null;
  }
  function clear(n) {
    if (window.proxsynthUi && window.proxsynthUi.clear) return window.proxsynthUi.clear(n);
    while (n && n.firstChild) n.removeChild(n.firstChild);
  }
  function refreshIcons(root) {
    if (window.proxsynthUi && window.proxsynthUi.refreshIcons) return window.proxsynthUi.refreshIcons(root);
  }
  function getApp() {
    return (window.proxsynthUi && window.proxsynthUi.getApp) ? window.proxsynthUi.getApp() : null;
  }
  function currentProject() {
    return (window.proxsynthUi && window.proxsynthUi.currentProject) ? window.proxsynthUi.currentProject() : "ALL";
  }

  var state = { open: false, query: "", activeIndex: 0, items: [] };
  var host = null;
  var overlay = null;
  var input = null;
  var listEl = null;

  function ensureHost() {
    if (host && host.isConnected) return host;
    host = el("div", { id: "proxsynthCommandPaletteHost" });
    var tpl = document.getElementById("command-palette-template");
    if (tpl && tpl.content) {
      host.appendChild(tpl.content.cloneNode(true));
    } else {
      return null;
    }
    document.body.appendChild(host);
    overlay = host.querySelector("[data-cp-overlay]");
    input = host.querySelector("[data-cp-input]");
    listEl = host.querySelector("[data-cp-list]");
    if (overlay) {
      overlay.addEventListener("mousedown", function (ev) {
        if (ev.target === overlay) close();
      });
    }
    if (input) {
      input.addEventListener("input", function () {
        state.query = String(input.value || "");
        state.activeIndex = 0;
        renderList();
      });
      input.addEventListener("keydown", function (ev) {
        if (ev.key === "ArrowDown") {
          ev.preventDefault();
          move(1);
        } else if (ev.key === "ArrowUp") {
          ev.preventDefault();
          move(-1);
        } else if (ev.key === "Enter") {
          ev.preventDefault();
          executeActive();
        } else if (ev.key === "Escape") {
          ev.preventDefault();
          close();
        }
      });
    }
    return host;
  }

  function switchTab(tab) {
    if (window.proxsynthStore && typeof window.proxsynthStore.setTab === "function") {
      window.proxsynthStore.setTab(tab);
      return;
    }
    var a = getApp();
    if (a) a.currentAppTab = tab;
  }

  function switchProject(name) {
    var a = getApp();
    var target = String(name || "").trim();
    if (!a || !target) return;
    a.selectedProject = target;
    try { localStorage.setItem("proxsynth_selected_project", target); } catch (e) { }
    try {
      if (typeof a.onProjectChange === "function") a.onProjectChange();
      window.dispatchEvent(new CustomEvent("proxsynth-project-changed", { detail: { project: target } }));
    } catch (e) { }
  }

  // Words from the earlier menu, so that people still find a screen by its old name.
  var OLD_NAMES = {
    proxy: "traffic history http", rules: "match replace interception", attack_surface: "attack surface graph map endpoints", domains: "multi domain network active directory mobile firmware ot",
    payload_vault: "vault", bola_matrix: "bola bfla authorization", oast: "oast out of band dns ldap listener", ci_audit: "ci cd pipeline compliance",
    campaign: "auto campaign autopilot", hypotheses: "ledger memory", ai_activity: "cli commands", settings: "ca bundle mtls frida", scope: "guardrail strict engagement"
  };

  function buildCommands() {
    var cmds = [];
    var store = window.proxsynthStore;
    if (store && Array.isArray(store.workspaces)) {
      store.workspaces.forEach(function (ws) {
        (ws.tabs || []).forEach(function (t) {
          if (t.action) return;
          cmds.push({
            id: "tab:" + t.tab,
            title: t.label,
            subtitle: ws.label,
            category: "Screen",
            icon: t.icon || ws.icon || "arrow-right",
            keywords: (t.tab + " go to " + (OLD_NAMES[t.tab] || "")).toLowerCase(),
            run: function () { switchTab(t.tab); },
          });
        });
      });
    }
    var a = getApp();
    // [id, title, icon, extra search words, what it does]
    [
      ["wizard", "Set up a project", "folder-plus", "new engagement wizard create target onboarding", function () { if (window.proxsynthWizard) window.proxsynthWizard.open(); }],
      ["intercept", "Turn intercept on or off", "crosshair", "pause hold trap ctrl+i", function () { a.toggleIntercept(); }],
      ["connect-ai", "Connect an AI agent", "plug", "mcp onboarding claude opencode cursor hermes", function () { window.proxsynthConnectAi.open(); }],
      ["hitl", "Approvals", "shield-alert", "hitl queue pending operator human", function () { window.proxsynthHitl.open(); }],
      ["sessions", "Sessions", "cookie", "cookies sign in login auth token inject", function () { a.openSessionModal(); }],
      ["terminal", "Live terminal", "terminal", "agent drawer alt+j", function () { window.proxsynthAgentControls.open(); }],
      ["certificate", "Trust the certificate", "file-check-2", "root ca https tls install", function () { a.openCaWizard(); }],
      ["tunnel", a && a.tunnelStatus && a.tunnelStatus.active ? "Close the public address" : "Open a public address for callbacks", "globe", "tunnel cloudflare ingress oast", function () { a.toggleTunnel(); }],
      ["har", "Export traffic as HAR", "download", "archive save", function () { a.exportHar(); }],
      ["markdown", "Export the report as Markdown", "download", "save", function () { a.exportReport(); }],
      ["sarif", "Export findings as SARIF", "download", "save ci", function () { a.downloadSarifReport(); }],
      ["openapi", "Export the API as OpenAPI", "download", "save swagger", function () { a.exportOpenAPI(); }],
      ["apikey", "API key", "key-round", "auth proxsynth_api_key lock unlock password", function () { window.proxsynthApi.openAuthModal(); }],
      ["lock", "Forget the API key", "lock", "clear logout remove", function () { window.proxsynthApi.clearKey(); }],
      ["update", "Check for an update", "refresh-cw", "version upgrade", function () { a.checkForUpdates(true); a.showUpdateModal = true; }],
      ["theme", "Switch between light and dark", "sun-moon", "theme color appearance mode", function () { window.proxsynthUi.toggleTheme(); }],
      ["sidebar", "Fold or unfold the menu", "panel-left", "sidebar collapse navigation ctrl+b", function () { a.toggleSidebar(); }],
      ["shortcuts", "Keyboard shortcuts", "keyboard", "help keys", function () { a.showHotkeysModal = true; }],
      ["clear", "Delete requests and findings", "trash-2", "clear history reset", function () { a.clearLogs(); }],
    ].forEach(function (c) {
      cmds.push({ id: "action:" + c[0], title: c[1], subtitle: "", category: "Action", icon: c[2], keywords: c[3], run: c[4] });
    });
    var projects = (a && Array.isArray(a.projects)) ? a.projects : [];
    var names = ["ALL"];
    projects.forEach(function (p) {
      var n = p && typeof p === "object" ? (p.name || "") : String(p || "");
      if (n && names.indexOf(n) === -1) names.push(n);
    });
    if (names.indexOf(currentProject()) === -1 && currentProject() !== "ALL") names.push(currentProject());
    names.forEach(function (name) {
      cmds.push({
        id: "project:" + name,
        title: name === "ALL" ? "All projects" : name,
        subtitle: currentProject() === name ? "Selected" : "",
        category: "Project",
        icon: "folder-open",
        keywords: ("project switch " + name).toLowerCase(),
        run: function () { switchProject(name); },
      });
    });
    return cmds;
  }

  function filteredCommands() {
    var q = String(state.query || "").trim().toLowerCase();
    var all = buildCommands();
    if (!q) return all;
    return all.filter(function (c) {
      return (c.title + " " + c.subtitle + " " + c.category + " " + (c.keywords || "")).toLowerCase().indexOf(q) !== -1;
    });
  }

  function renderList() {
    if (!listEl || !state.open) return;
    state.items = filteredCommands();
    if (state.activeIndex >= state.items.length) state.activeIndex = Math.max(0, state.items.length - 1);
    clear(listEl);
    if (!state.items.length) {
      listEl.appendChild(el("div", { class: "ds-state", text: "Nothing found. Try another word." }));
      return;
    }
    state.items.forEach(function (cmd, idx) {
      var active = idx === state.activeIndex;
      var btn = el("button", {
        type: "button",
        class: "cp-item" + (active ? " is-active" : ""),
        role: "option",
        "aria-selected": active ? "true" : "false",
        tabindex: "-1",
      });
      btn.appendChild(el("i", { "data-lucide": cmd.icon || "terminal", "aria-hidden": "true" }));
      btn.appendChild(el("span", { class: "cp-item-title", text: cmd.title }));
      btn.appendChild(el("span", { class: "cp-item-sub", text: [cmd.category, cmd.subtitle].filter(Boolean).join(", ") }));
      btn.addEventListener("mouseenter", function () {
        if (state.activeIndex !== idx) {
          state.activeIndex = idx;
          Array.prototype.forEach.call(listEl.children, function (node, i) {
            if (!node.classList || !node.classList.contains("cp-item")) return;
            node.classList.toggle("is-active", i === idx);
            node.setAttribute("aria-selected", i === idx ? "true" : "false");
          });
        }
      });
      btn.addEventListener("click", function () { execute(idx); });
      listEl.appendChild(btn);
    });
    refreshIcons(listEl);
    try {
      var activeEl = listEl.children[state.activeIndex];
      if (activeEl && activeEl.scrollIntoView) activeEl.scrollIntoView({ block: "nearest" });
    } catch (e) { }
  }

  function move(delta) {
    if (!state.items.length) return;
    state.activeIndex = (state.activeIndex + delta + state.items.length) % state.items.length;
    renderList();
  }

  function execute(index) {
    var cmd = state.items[index];
    if (!cmd) return;
    close();
    try { cmd.run(); } catch (e) { window.proxsynthUi.toast(cmd.title + " did not work", e.message, "error"); }
  }

  function executeActive() { execute(state.activeIndex); }

  function open() {
    ensureHost();
    state.open = true;
    state.query = "";
    state.activeIndex = 0;
    if (host) host.style.display = "block";
    if (input) input.value = "";
    renderList();
    try { if (input) { input.focus(); input.select(); } } catch (e) { }
  }

  function close() {
    state.open = false;
    if (host) host.style.display = "none";
  }

  function toggle() {
    if (state.open) close(); else open();
  }

  window.addEventListener("keydown", function (ev) {
    if ((ev.ctrlKey || ev.metaKey) && String(ev.key || "").toLowerCase() === "k") {
      if (ev.defaultPrevented) return;
      ev.preventDefault();
      try { ev.stopImmediatePropagation(); } catch (e) { }
      toggle();
      return;
    }
    if (ev.key === "Escape" && state.open) {
      ev.preventDefault();
      close();
    }
  }, true);

  window.addEventListener("proxsynth-tab-changed", function () {
    if (state.open) renderList();
  });
  window.addEventListener("proxsynth-project-changed", function () {
    if (state.open) renderList();
  });

  window.proxsynthCommandPalette = {
    open: open,
    close: close,
    toggle: toggle,
    isOpen: function () { return state.open; },
    move: move,
    executeActive: executeActive,
    commands: buildCommands,
  };
})();
