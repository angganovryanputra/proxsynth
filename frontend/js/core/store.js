/* Proxsynth core store + consolidated workspace navigation (P3).
   - 8 grouped workspaces with nested sub-tabs (replaces 14 flat sidebar items)
   - hash deep links (#proxy, #findings, #domains, #audit_log, #settings, ...)
   - keyboard shortcuts Alt+Shift+1..8
   - consistent project-change / WS telemetry events across modules
   Zero-build, no external dependencies. */
(function () {
  if (window.proxsynthStore) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function getApp() { return window.proxsynthUi.getApp(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }

  var WORKSPACES = [
    {
      id: "traffic", label: "Traffic & Intercept", icon: "radar",
      tabs: [
        { tab: "proxy", label: "Proxy Traffic", icon: "arrow-left-right" },
        { tab: "intercept", label: "Intercept Trap", icon: "crosshair" },
        { tab: "websocket_frames", label: "WebSockets", icon: "cable" },
      ],
    },
    {
      id: "manual", label: "Manual Testing", icon: "flask-conical",
      tabs: [
        { tab: "repeater", label: "Repeater", icon: "repeat-2" },
        { tab: "fuzzer", label: "Fuzzer", icon: "zap" },
        { tab: "rules", label: "Match & Replace", icon: "replace" },
        { tab: "payload_vault", label: "Payload Vault", icon: "package" },
        { tab: "openapi_explorer", label: "OpenAPI Sandbox", icon: "file-code-2" },
      ],
    },
    {
      id: "findings", label: "Findings", icon: "bug",
      tabs: [
        { tab: "findings", label: "Findings & Triage", icon: "shield-alert" },
      ],
    },
    {
      id: "surface", label: "Attack Surface", icon: "compass",
      tabs: [
        { tab: "attack_surface", label: "Surface Graph", icon: "share-2" },
        { tab: "domains", label: "Multi-Domain Console", icon: "globe" },
      ],
    },
    {
      id: "autonomous", label: "Autonomous Ops", icon: "cpu",
      tabs: [
        { tab: "campaign", label: "Auto Campaign", icon: "bot" },
        { tab: "hypotheses", label: "Hypothesis Ledger", icon: "brain-circuit" },
        { tab: "bola_matrix", label: "BOLA Matrix", icon: "grid-3x3" },
        { tab: "ai_activity", label: "AI Activity", icon: "terminal" },
      ],
    },
    {
      id: "auth", label: "Auth & OAST", icon: "key-round",
      tabs: [
        { tab: "oast", label: "OAST Engine", icon: "radio" },
        { tab: "sessions", label: "Session Cookies", icon: "cookie", action: "sessions" },
      ],
    },
    {
      id: "audit", label: "Audit & Compliance", icon: "file-check-2",
      tabs: [
        { tab: "ci_audit", label: "Security Audit", icon: "clipboard-check" },
        { tab: "audit_log", label: "Audit Log", icon: "scroll-text" },
      ],
    },
    {
      id: "settings", label: "Scope & Settings", icon: "sliders-horizontal",
      tabs: [
        { tab: "scope", label: "Scope Guardrails", icon: "shield-check" },
        { tab: "settings", label: "CA / mTLS / Bundle", icon: "lock" },
      ],
    },
  ];

  var app = null;
  var renderScheduled = false;
  var LAST_TAB_KEY = "proxsynth_workspace_last_tab";


  function findWorkspaceByTab(tab) {
    for (var i = 0; i < WORKSPACES.length; i++) {
      for (var j = 0; j < WORKSPACES[i].tabs.length; j++) {
        if (WORKSPACES[i].tabs[j].tab === tab) return WORKSPACES[i];
      }
    }
    return null;
  }

  function workspaceById(id) {
    for (var i = 0; i < WORKSPACES.length; i++) if (WORKSPACES[i].id === id) return WORKSPACES[i];
    return null;
  }

  function saveLastTab(wsId, tab) {
    try {
      var map = JSON.parse(localStorage.getItem(LAST_TAB_KEY) || "{}") || {};
      map[wsId] = tab;
      localStorage.setItem(LAST_TAB_KEY, JSON.stringify(map));
    } catch (e) { }
  }
  function lastTab(wsId, fallback) {
    try {
      var map = JSON.parse(localStorage.getItem(LAST_TAB_KEY) || "{}") || {};
      return map[wsId] || fallback;
    } catch (e) { return fallback; }
  }

  function afterTabSwitch(tab) {
    var a = getApp();
    if (!a) return;
    var run = function () {
      try {
        if (tab === "findings" && window.proxsynthFindings) window.proxsynthFindings.refresh();
        if (tab === "payload_vault" && window.proxsynthVault) window.proxsynthVault.refresh();
        if (tab === "websocket_frames" && window.proxsynthWebSockets) window.proxsynthWebSockets.refresh();
        if (tab === "audit_log" && window.proxsynthAudit) window.proxsynthAudit.refresh();
        if (tab === "settings" && window.proxsynthSettings) window.proxsynthSettings.refresh();
        if (tab === "campaign" && typeof a.fetchCampaignData === "function") a.fetchCampaignData();
        if (tab === "domains") {
          var tries = 0;
          (function openDomainsWhenReady() {
            var host = document.getElementById("domainsWorkspaceMount");
            if (host && window.proxsynthDomains) {
              window.proxsynthDomains.open();
              return;
            }
            tries += 1;
            if (tries < 30) setTimeout(openDomainsWhenReady, 30);
          })();
        }
        if (tab === "ci_audit" && typeof a.runCiAudit === "function") a.runCiAudit();
        if (tab === "oast" && typeof a.fetchOastEvents === "function") a.fetchOastEvents();
        if (tab === "hypotheses" && typeof a.fetchHypotheses === "function") a.fetchHypotheses();
        if (tab === "bola_matrix" && typeof a.fetchBolaMatrix === "function") a.fetchBolaMatrix();
        if (tab === "attack_surface" && typeof a.fetchAttackSurface === "function") a.fetchAttackSurface();
        if (tab === "rules" && typeof a.fetchInterceptionRules === "function") a.fetchInterceptionRules();
        if (tab === "ai_activity" && typeof a.fetchCommands === "function") { a.fetchCommands(); a.fetchPayloads(); }
        if (tab === "openapi_explorer" && typeof a.fetchOpenApiExplorer === "function") a.fetchOpenApiExplorer();
        if (tab === "intercept" && typeof a.fetchInterceptStatus === "function") a.fetchInterceptStatus();
        if (tab === "scope" && typeof a.fetchScopeConfig === "function") a.fetchScopeConfig();
      } catch (e) { }
    };
    // Alpine x-if mounts view DOM on the next reactive flush — wait briefly so
    // module mount points exist before refresh renders into them.
    setTimeout(run, 90);
  }

  function setTab(tab, opts) {
    opts = opts || {};
    var a = getApp();
    if (!a) return;
    if (tab === "sessions") {
      if (typeof a.openSessionModal === "function") a.openSessionModal();
      return;
    }
    var ws = findWorkspaceByTab(tab);
    if (ws) saveLastTab(ws.id, tab);
    a.currentAppTab = tab;
    try { window.dispatchEvent(new CustomEvent("proxsynth-tab-changed", { detail: { tab: tab, workspace: ws ? ws.id : "" } })); } catch (e) { }
    if (!opts.noHash) {
      try {
        if (window.location.hash !== "#" + tab) {
          window.history.replaceState(null, "", window.location.pathname + window.location.search + "#" + tab);
        }
      } catch (e) { }
    }
    afterTabSwitch(tab);
    scheduleRender();
  }

  function openWorkspace(wsId, preferredTab) {
    var ws = workspaceById(wsId);
    if (!ws) return;
    var tab = preferredTab || lastTab(wsId, ws.tabs[0].tab);
    // Avoid opening a special action tab as a view
    if (!ws.tabs.some(function (t) { return t.tab === tab && !t.action; })) tab = ws.tabs[0].tab;
    setTab(tab);
  }


  function navHost() {
    var mount = document.getElementById("proxsynth-nav-rail");
    if (mount) return mount;
    var aside = document.querySelector('aside[aria-label="Application Navigation Rail"]');
    if (!aside) return null;
    return aside.querySelector(".overflow-y-auto");
  }

  function countForTab(a, tab) {
    try {
      if (tab === "proxy") return Array.isArray(a.logs) ? a.logs.length : null;
      if (tab === "intercept") return a.interceptPending && a.interceptPending.length ? a.interceptPending.length : null;
      if (tab === "repeater") return a.repeaterTabs && a.repeaterTabs.length > 1 ? a.repeaterTabs.length : null;
      if (tab === "rules") return a.interceptionRules && a.interceptionRules.length ? a.interceptionRules.length : null;
      if (tab === "findings") return ((a.stats && a.stats.confirmed_findings) || 0) + ((a.stats && a.stats.potential_findings) || 0) + ((a.stats && a.stats.domain_findings) || 0) || null;
      if (tab === "oast") return a.oastEvents && a.oastEvents.length ? a.oastEvents.length : null;
      if (tab === "hypotheses") return (a.hypothesisAgenda && a.hypothesisAgenda.total_hypotheses) || null;
      if (tab === "bola_matrix") return (a.bolaMatrixData && a.bolaMatrixData.vulnerabilities_detected) || null;
      if (tab === "attack_surface") return a.attackSurfaceData && a.attackSurfaceData.summary ? a.attackSurfaceData.summary.total_endpoints : null;
      if (tab === "openapi_explorer") return a.openApiEndpointsCount || null;
      if (tab === "ai_activity") return ((a.stats && a.stats.total_commands) || 0) + ((a.stats && a.stats.total_payloads) || 0) || null;
    } catch (e) { }
    return null;
  }

  function renderNav() {
    var a = getApp();
    var host = navHost();
    if (!a || !host) return;
    var expanded = a.sidebarExpanded !== false;
    var current = a.currentAppTab || "proxy";
    var activeWs = findWorkspaceByTab(current);
    host.setAttribute("data-active-tab", current);
    clear(host);

    host.appendChild(el("div", { class: "ds-rail-group mt-1", style: { display: expanded ? "" : "none" }, text: "Workspaces" }));
    if (!expanded) host.appendChild(el("div", { class: "h-px mx-2 mb-2", style: { background: "var(--ds-line)" } }));

    WORKSPACES.forEach(function (ws, idx) {
      var isActive = activeWs && activeWs.id === ws.id;
      var btn = el("button", {
        type: "button",
        class: "ds-nav" + (isActive ? " is-active" : ""),
        title: ws.label + " (Alt+Shift+" + (idx + 1) + ")",
        "aria-label": ws.label,
        "aria-current": isActive ? "page" : "false",
        style: expanded ? {} : { justifyContent: "center" },
        onclick: function () { openWorkspace(ws.id); },
      });
      var iconWrap = el("span", { class: "ds-nav__icon-wrap", "aria-hidden": "true" });
      iconWrap.appendChild(el("i", { "data-lucide": ws.icon, class: "ds-nav__icon" }));
      btn.appendChild(iconWrap);
      if (expanded) btn.appendChild(el("span", { class: "ds-nav__label", text: ws.label }));
      host.appendChild(btn);

      if (expanded && isActive) {
        var sub = el("div", { style: { display: "flex", flexDirection: "column", gap: "2px", margin: "2px 0 6px 14px", paddingLeft: "8px", borderLeft: "1px solid var(--ds-line)" } });
        ws.tabs.forEach(function (t) {
          var tabActive = current === t.tab;
          var count = t.action ? null : countForTab(a, t.tab);
          var sbtn = el("button", {
            type: "button",
            "aria-current": tabActive ? "page" : "false",
            style: {
              display: "flex", alignItems: "center", gap: "6px", width: "100%", textAlign: "left",
              padding: "4px 7px", borderRadius: "6px", cursor: "pointer", fontSize: "11px",
              fontFamily: "var(--ds-mono)", border: "1px solid " + (tabActive ? "var(--ds-signal-line)" : "transparent"),
              background: tabActive ? "var(--ds-signal-wash)" : "transparent",
              color: tabActive ? "var(--ds-signal)" : "var(--ds-ink-dim)",
            },
            title: t.label,
            "aria-label": t.label,
            onclick: function () {
              if (t.action === "sessions") { if (typeof a.openSessionModal === "function") a.openSessionModal(); }
              else setTab(t.tab);
            },
          });
          sbtn.appendChild(el("i", { "data-lucide": t.icon, style: { width: "12px", height: "12px", flexShrink: "0" } }));
          sbtn.appendChild(el("span", { style: { flex: "1", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }, text: t.label }));
          if (count) sbtn.appendChild(el("span", { class: "ds-nav__count", style: { marginLeft: "auto" }, text: String(count) }));
          sub.appendChild(sbtn);
        });
        host.appendChild(sub);
      }
    });

    if (window.proxsynthUi && window.proxsynthUi.refreshIcons) {
      try { window.proxsynthUi.refreshIcons(host); } catch (e) { }
    }
  }

  var wsQueue = [];
  var wsFlushScheduled = false;
  var wsLastFlushAt = 0;

  function flushWsQueue() {
    wsFlushScheduled = false;
    wsLastFlushAt = Date.now();
    var batch = wsQueue.splice(0, wsQueue.length);
    if (!batch.length) return;
    var needsNavRender = false;
    var refreshCampaigns = false;
    batch.forEach(function (msg) {
      var type = (msg && msg.type) || "";
      if (type === "FINDING_CREATED" || type === "FINDING_UPDATED" || type === "FINDING_DELETED" ||
          type === "NEW_LOG" || type === "NEW_FINDING" || type === "LOG_UPDATED") {
        needsNavRender = true;
      }
      if (type === "ENGAGEMENT_CONTROL" || type === "ENGAGEMENT_STEERING_NOTE" || type === "WS_FRAME") {
        refreshCampaigns = true;
      }
    });
    if (needsNavRender) scheduleRender();
    if (refreshCampaigns && window.proxsynthCampaigns && typeof window.proxsynthCampaigns.refresh === "function") {
      try { window.proxsynthCampaigns.refresh(); } catch (e) { }
    }
    try { window.dispatchEvent(new CustomEvent("proxsynth-ws-batch", { detail: { messages: batch } })); } catch (e) { }
  }

  function enqueueWsMessage(msg) {
    wsQueue.push(msg || {});
    if (wsFlushScheduled) return;
    wsFlushScheduled = true;
    var delay = Math.max(0, 100 - (Date.now() - wsLastFlushAt));
    if (delay > 0) {
      setTimeout(flushWsQueue, delay);
    } else if (window.requestAnimationFrame) {
      window.requestAnimationFrame(flushWsQueue);
    } else {
      setTimeout(flushWsQueue, 16);
    }
  }

  function scheduleRender() {
    if (renderScheduled) return;
    renderScheduled = true;
    var run = function () { renderScheduled = false; try { renderNav(); } catch (e) { } };
    if (window.requestAnimationFrame) window.requestAnimationFrame(run); else setTimeout(run, 30);
  }

  function syncHashToTab() {
    var a = getApp();
    if (!a) return;
    var raw = (window.location.hash || "").replace(/^#/, "").trim();
    if (!raw) return;
    var tab = raw;
    if (tab === "domains" || tab === "audit_log" || tab === "settings") { setTab(tab, { noHash: true }); return; }
    var ws = findWorkspaceByTab(tab);
    if (ws) setTab(tab, { noHash: true });
  }

  function patchProjectEvents() {
    var a = getApp();
    if (!a || a.__proxsynthStorePatched) return;
    a.__proxsynthStorePatched = true;
    window.proxsynthAppInstance = a;
    var origChange = a.onProjectChange ? a.onProjectChange.bind(a) : null;
    a.onProjectChange = function () {
      var r = origChange ? origChange.apply(null, arguments) : undefined;
      try {
        window.dispatchEvent(new CustomEvent("proxsynth-project-changed", { detail: { project: a.selectedProject } }));
      } catch (e) { }
      if (a.currentAppTab === "domains" && window.proxsynthDomains) {
        setTimeout(function () { try { window.proxsynthDomains.refresh(a.selectedProject === "ALL" ? "all" : a.selectedProject); } catch (e) { } }, 120);
      }
      if (a.currentAppTab === "audit_log" && window.proxsynthAudit) window.proxsynthAudit.refresh();
      if (a.currentAppTab === "settings" && window.proxsynthSettings) window.proxsynthSettings.refresh();
      if (a.currentAppTab === "findings" && window.proxsynthFindings) window.proxsynthFindings.refresh();
      return r;
    };
    // Proxy the Alpine template setter for selectedProject? onProjectChange covers UI select.
  }

  function bindKeys() {
    window.addEventListener("keydown", function (e) {
      if (!e.altKey || !e.shiftKey) return;
      var n = parseInt(e.key, 10);
      if (isNaN(n) || n < 1 || n > WORKSPACES.length) return;
      e.preventDefault();
      e.stopPropagation();
      openWorkspace(WORKSPACES[n - 1].id);
    }, true);
  }

  function install() {
    var a = getApp();
    if (!a) return;
    patchProjectEvents();
    try {
      if (window.Alpine && typeof Alpine.effect === "function") {
        Alpine.effect(function () {
          void a.currentAppTab; void a.sidebarExpanded; void a.logs; void a.stats; void a.interceptPending;
          scheduleRender();
        });
      }
    } catch (e) { }
    // Remove legacy floating domains launcher (native workspace integration replaces it).
    var legacyLauncher = document.getElementById("pxd-launcher");
    if (legacyLauncher && legacyLauncher.parentNode) legacyLauncher.parentNode.removeChild(legacyLauncher);
    try {
      var map = { proxy: "traffic", intercept: "traffic", websocket_frames: "traffic", repeater: "manual", fuzzer: "manual", rules: "manual", payload_vault: "manual", findings: "findings", attack_surface: "surface", domains: "surface", campaign: "autonomous", hypotheses: "autonomous", bola_matrix: "autonomous", ai_activity: "autonomous", oast: "auth", ci_audit: "audit", audit_log: "audit", scope: "settings", settings: "settings", openapi_explorer: "manual" };
      var wsId = map[a.currentAppTab];
      if (wsId) saveLastTab(wsId, a.currentAppTab);
    } catch (e) { }
    renderNav();
    syncHashToTab();
    window.addEventListener("hashchange", syncHashToTab);
    window.addEventListener("proxsynth-ws-message", function (ev) {
      enqueueWsMessage((ev && ev.detail) || {});
    });
    window.addEventListener("proxsynth-project-changed", function () {
      if (navHost()) scheduleRender();
    });
    window.addEventListener("proxsynth-tab-changed", function () {
      if (navHost()) scheduleRender();
    });
    // Visibility-aware fallback: only repairs missing/stale nav state, never re-renders blindly.
    if (window.proxsynthUi && window.proxsynthUi.startVisibleInterval) {
      window.proxsynthUi.startVisibleInterval(function () {
        if (document.hidden) return;
        var app = getApp();
        if (!app) return;
        var host = navHost();
        if (!host) {
          patchProjectEvents();
          scheduleRender();
        } else if (host.getAttribute("data-active-tab") !== (app.currentAppTab || "proxy")) {
          scheduleRender();
        }
      }, 2500);
    }
  }

  function boot() {
    var tries = 0;
    (function check() {
      tries += 1;
      var a = getApp();
      if (a) { install(); return; }
      if (tries <= 60) setTimeout(check, 100);
    })();
  }

  window.proxsynthStore = {
    workspaces: WORKSPACES,
    setTab: setTab,
    openWorkspace: openWorkspace,
    getApp: getApp,
    afterTabSwitch: afterTabSwitch,
    currentWorkspace: function () { var a = getApp(); return a ? findWorkspaceByTab(a.currentAppTab) : null; },
    refreshNav: scheduleRender,
    enqueueWsMessage: enqueueWsMessage,
    flushWsQueue: flushWsQueue,
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
