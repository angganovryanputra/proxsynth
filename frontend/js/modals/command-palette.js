/* Proxsynth Command Palette (Ctrl+K / Cmd+K) — safe DOM-only, template-driven.
   Supports navigation, theme/sidebar toggles, Connect AI, HITL queue, project switch. */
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
      // Safe fallback if the inline template is unavailable.
      var ov = el("div", { class: "cp-overlay", "data-cp-overlay": "" });
      var dlg = el("div", { class: "cp-dialog", role: "dialog", "aria-modal": "true", "aria-label": "Command Palette" });
      var row = el("div", { class: "cp-input-row" });
      row.appendChild(el("i", { "data-lucide": "search", class: "w-4 h-4", style: { color: "var(--ds-signal)" } }));
      row.appendChild(el("input", { class: "cp-input", "data-cp-input": "", type: "text", placeholder: "Search commands, views, actions...", "aria-label": "Search commands", autocomplete: "off", spellcheck: "false" }));
      dlg.appendChild(row);
      dlg.appendChild(el("div", { class: "cp-list", "data-cp-list": "", role: "listbox", "aria-label": "Commands" }));
      ov.appendChild(dlg);
      host.appendChild(ov);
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

  function buildCommands() {
    var cmds = [];
    var store = window.proxsynthStore;
    if (store && Array.isArray(store.workspaces)) {
      store.workspaces.forEach(function (ws) {
        (ws.tabs || []).forEach(function (t) {
          if (t.action) return;
          cmds.push({
            id: "tab:" + t.tab,
            title: "Go to " + t.label,
            subtitle: ws.label,
            category: "Navigate",
            icon: t.icon || ws.icon || "arrow-right",
            keywords: (t.tab + " " + t.label + " " + ws.label).toLowerCase(),
            run: function () { switchTab(t.tab); },
          });
        });
      });
    }
    cmds.push({
      id: "action:theme",
      title: "Toggle Light / Dark Theme",
      subtitle: "Switch interface color theme",
      category: "Appearance",
      icon: "sun-moon",
      keywords: "theme light dark appearance toggle",
      run: function () {
        if (window.proxsynthUi && window.proxsynthUi.toggleTheme) window.proxsynthUi.toggleTheme();
      },
    });
    cmds.push({
      id: "action:sidebar",
      title: "Toggle Sidebar",
      subtitle: "Collapse or expand navigation rail (Ctrl+B)",
      category: "Appearance",
      icon: "panel-left",
      keywords: "sidebar collapse expand rail navigation",
      run: function () {
        var a = getApp();
        if (a && typeof a.toggleSidebar === "function") a.toggleSidebar();
      },
    });
    cmds.push({
      id: "action:connect-ai",
      title: "Open Connect AI",
      subtitle: "Configure MCP endpoint for your agent",
      category: "Actions",
      icon: "plug",
      keywords: "connect ai mcp onboarding claude opencode cursor hermes",
      run: function () {
        if (window.proxsynthConnectAi && window.proxsynthConnectAi.open) window.proxsynthConnectAi.open();
      },
    });
    cmds.push({
      id: "action:sessions",
      title: "Session Cookies",
      subtitle: "Configure & inject session cookies",
      category: "Actions",
      icon: "cookie",
      keywords: "session cookies auth inject token",
      run: function () {
        var app = getApp();
        if (app && typeof app.openSessionModal === "function") app.openSessionModal();
      },
    });
    cmds.push({
      id: "action:apikey",
      title: "Configure API Key",
      subtitle: "Set or update PROXSYNTH_API_KEY for REST and WebSocket auth",
      category: "Actions",
      icon: "key-round",
      keywords: "api key auth xsrf mcp token lock",
      run: function () {
        if (window.proxsynthApi && window.proxsynthApi.openAuthModal) window.proxsynthApi.openAuthModal();
      },
    });
    cmds.push({
      id: "action:lock",
      title: "Lock / Clear Stored API Key",
      subtitle: "Remove the API key from this browser session",
      category: "Actions",
      icon: "lock",
      keywords: "lock clear logout api key auth",
      run: function () {
        if (window.proxsynthApi && window.proxsynthApi.clearKey) window.proxsynthApi.clearKey();
      },
    });
    cmds.push({
      id: "action:hitl",
      title: "Open HITL Approval Queue",
      subtitle: "Review pending high-risk actions",
      category: "Actions",
      icon: "shield-alert",
      keywords: "hitl approval queue pending operator human",
      run: function () {
        if (window.proxsynthHitl && window.proxsynthHitl.open) window.proxsynthHitl.open();
      },
    });
    var a = getApp();
    var projects = (a && Array.isArray(a.projects)) ? a.projects : [];
    var names = ["ALL"];
    projects.forEach(function (p) {
      var n = p && typeof p === "object" ? (p.name || "") : String(p || "");
      if (n && names.indexOf(n) === -1) names.push(n);
    });
    if (names.indexOf(currentProject()) === -1 && currentProject() !== "ALL") names.push(currentProject());
    names.forEach(function (name) {
      var label = name === "ALL" ? "ALL PROJECTS" : name;
      cmds.push({
        id: "project:" + name,
        title: "Switch project: " + label,
        subtitle: currentProject() === name ? "Current workspace scope" : "Change active project context",
        category: "Projects",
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
      listEl.appendChild(el("div", { style: { padding: "18px", textAlign: "center", color: "var(--ds-ink-mute)", fontSize: "11px" }, text: "No commands match your search." }));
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
      var left = el("span", { style: { display: "flex", alignItems: "center", gap: "8px", minWidth: "0" } });
      left.appendChild(el("i", { "data-lucide": cmd.icon || "terminal", class: "w-3.5 h-3.5", style: { color: active ? "var(--ds-signal)" : "var(--ds-ink-mute)", flexShrink: "0" } }));
      var textWrap = el("span", { style: { display: "flex", flexDirection: "column", minWidth: "0", gap: "1px" } });
      textWrap.appendChild(el("span", { class: "cp-item-title", text: cmd.title }));
      textWrap.appendChild(el("span", { class: "cp-item-sub", text: cmd.category + " \u00b7 " + cmd.subtitle }));
      left.appendChild(textWrap);
      btn.appendChild(left);
      if (active) btn.appendChild(el("i", { "data-lucide": "corner-down-left", class: "w-3.5 h-3.5", style: { color: "var(--ds-signal)" } }));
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
    try { cmd.run(); } catch (e) { }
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

  document.addEventListener("proxsynth-tab-changed", function () {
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
