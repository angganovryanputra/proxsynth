/* Proxsynth core store + consolidated workspace navigation (P3).
   - 6 groups, always open, so every screen is one click away
   - the same groups drive the bottom bar in a narrow window
   - hash deep links (#proxy, #findings, #domains, #audit_log, #settings, ...)
   - keyboard shortcuts Alt+Shift+1..8 (unchanged destinations)
   - consistent project-change / WS telemetry events across modules
   Zero-build, no external dependencies. */
(function () {
  if (window.proxsynthStore) return;

  // Shared UI core (core/ui.js) — consume proxsynthUi instead of duplicating boilerplate.
  function getApp() { return window.proxsynthUi.getApp(); }
  function el(tag, attrs, children) { return window.proxsynthUi.el(tag, attrs, children); }
  function clear(n) { return window.proxsynthUi.clear(n); }

  /* The menu. `keys` keeps the original Alt+Shift+1..8 destinations. */
  var WORKSPACES = [
    {
      id: "traffic", label: "Traffic", icon: "arrow-left-right",
      tabs: [
        { tab: "proxy", label: "Requests", icon: "list", keys: 1 },
        { tab: "intercept", label: "Intercept", icon: "crosshair" },
        { tab: "websocket_frames", label: "WebSockets", icon: "cable" },
        { tab: "rules", label: "Rewrite rules", icon: "replace" },
      ],
    },
    {
      id: "surface", label: "Targets", icon: "network",
      tabs: [
        { tab: "attack_surface", label: "Website and API", icon: "globe", keys: 4 },
        { tab: "domains", label: "Other systems", icon: "server" },
      ],
    },
    {
      id: "manual", label: "Test", icon: "flask-conical",
      tabs: [
        { tab: "repeater", label: "Repeater", icon: "repeat-2", keys: 2 },
        { tab: "fuzzer", label: "Fuzzer", icon: "zap" },
        { tab: "payload_vault", label: "Payloads", icon: "package" },
        { tab: "bola_matrix", label: "Access matrix", icon: "grid-3x3" },
        { tab: "oast", label: "Callbacks", icon: "radio", keys: 6 },
        { tab: "sessions", label: "Sessions", icon: "cookie", action: "sessions" },
      ],
    },
    {
      id: "findings", label: "Findings", icon: "shield-alert",
      tabs: [
        { tab: "findings", label: "Findings", icon: "bug", keys: 3 },
        { tab: "ci_audit", label: "Security audit", icon: "clipboard-check", keys: 7 },
      ],
    },
    {
      id: "autonomous", label: "Agent", icon: "bot",
      tabs: [
        { tab: "campaign", label: "Campaigns", icon: "play", keys: 5 },
        { tab: "hypotheses", label: "Hypotheses", icon: "brain-circuit" },
        { tab: "ai_activity", label: "Activity", icon: "terminal" },
        { tab: "terminal", label: "Live terminal", icon: "square-terminal", action: "terminal" },
        { tab: "audit_log", label: "Audit log", icon: "scroll-text" },
      ],
    },
    {
      id: "settings", label: "Settings", icon: "sliders-horizontal",
      tabs: [
        { tab: "scope", label: "Scope", icon: "shield-check", keys: 8 },
        { tab: "settings", label: "Certificates and files", icon: "lock" },
      ],
    },
  ];

  // Screens that moved: old links and bookmarks still land in the right place.
  var MOVED_TABS = { openapi_explorer: "attack_surface" };
  var OLD_WORKSPACES = { auth: "oast", audit: "ci_audit" };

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

  function tabInfo(tab) {
    var ws = findWorkspaceByTab(tab);
    return ws ? ws.tabs.filter(function (t) { return t.tab === tab; })[0] : null;
  }

  function labelFor(tab) {
    var info = tabInfo(MOVED_TABS[tab] || tab);
    return info ? info.label : "";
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
        if (tab === "attack_surface" && typeof a.openTargets === "function") a.openTargets();
        if (tab === "rules" && typeof a.fetchInterceptionRules === "function") a.fetchInterceptionRules();
        if (tab === "ai_activity" && typeof a.fetchCommands === "function") { a.fetchCommands(); a.fetchPayloads(); }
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
    var asked = tab;
    tab = MOVED_TABS[tab] || tab;
    var ws = findWorkspaceByTab(tab);
    if (ws) saveLastTab(ws.id, tab);
    a.navOpen = false;
    a.currentAppTab = tab;
    if (asked !== tab) { try { window.dispatchEvent(new CustomEvent("proxsynth-moved-tab", { detail: { from: asked } })); } catch (e) { } }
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
    if (OLD_WORKSPACES[wsId]) { setTab(preferredTab || OLD_WORKSPACES[wsId]); return; }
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
      if (tab === "ai_activity") return ((a.stats && a.stats.total_commands) || 0) + ((a.stats && a.stats.total_payloads) || 0) || null;
    } catch (e) { }
    return null;
  }

  // The menu is a full sheet in a narrow window, so it is never collapsed there.
  var narrow = window.matchMedia ? window.matchMedia("(max-width: 899px)") : { matches: false };

  function openTab(a, t) {
    a.navOpen = false;
    if (t.action === "sessions") { if (typeof a.openSessionModal === "function") a.openSessionModal(); }
    else if (t.action === "terminal") { if (window.proxsynthAgentControls) window.proxsynthAgentControls.open(); }
    else setTab(t.tab);
  }

  function navItem(a, t, current) {
    var active = current === t.tab;
    var count = t.action ? null : countForTab(a, t.tab);
    var btn = el("button", {
      type: "button", class: "ds-nav" + (active ? " is-active" : ""),
      title: t.keys ? "Alt+Shift+" + t.keys : t.action === "terminal" ? "Alt+J" : null,
      "aria-current": active ? "page" : null,
      onclick: function () { openTab(a, t); },
    }, [el("span", { class: "ds-nav__label", text: t.label })]);
    if (count) btn.appendChild(el("span", { class: "ds-nav__count" + (t.tab === "intercept" ? " is-waiting" : ""), text: String(count) }));
    return btn;
  }

  function renderNav() {
    var a = getApp();
    var host = navHost();
    if (!a || !host) return;
    var current = a.currentAppTab || "proxy";
    var activeWs = findWorkspaceByTab(current);
    var expanded = narrow.matches || a.sidebarExpanded !== false;
    host.setAttribute("data-active-tab", current);
    clear(host);

    // In a narrow window the bottom bar already opens the first four groups, so the other two come first here.
    var groups = narrow.matches ? WORKSPACES.slice(4).concat(WORKSPACES.slice(0, 4)) : WORKSPACES;
    groups.forEach(function (ws) {
      var isActive = activeWs === ws;
      if (expanded) {
        var group = el("div", { role: "group", "aria-label": ws.label }, [el("div", { class: "ds-rail-group", text: ws.label })]);
        ws.tabs.forEach(function (t) { group.appendChild(navItem(a, t, current)); });
        host.appendChild(group);
        return;
      }
      host.appendChild(el("button", {
        type: "button", class: "ds-nav" + (isActive ? " is-active" : ""), title: ws.label, "aria-label": ws.label,
        "aria-current": isActive ? "page" : null,
        onclick: function () { openWorkspace(ws.id); },
      }, [el("span", { class: "ds-nav__icon-wrap" }, [el("i", { "data-lucide": ws.icon, class: "ds-nav__icon" })])]));
    });
    renderBottomNav(a, activeWs);
    try { window.proxsynthUi.refreshIcons(host); } catch (e) { }
  }

  function renderBottomNav(a, activeWs) {
    var host = document.getElementById("proxsynth-bottom-nav");
    if (!host) return;
    clear(host);
    var inBar = ["traffic", "surface", "manual", "findings"].map(workspaceById);
    var more = a.navOpen || (activeWs && inBar.indexOf(activeWs) === -1);
    inBar.forEach(function (ws) {
      var active = activeWs === ws && !a.navOpen;
      host.appendChild(el("button", {
        type: "button", class: active ? "is-active" : "", "aria-current": active ? "page" : null,
        onclick: function () { a.navOpen = false; openWorkspace(ws.id); scheduleRender(); },
      }, [el("i", { "data-lucide": ws.icon }), el("span", { text: ws.label })]));
    });
    host.appendChild(el("button", {
      type: "button", id: "moreNavBtn", class: more ? "is-active" : "", "aria-expanded": a.navOpen ? "true" : "false",
      onclick: function () { a.navOpen = !a.navOpen; scheduleRender(); },
    }, [el("i", { "data-lucide": a.navOpen ? "x" : "menu" }), el("span", { text: a.navOpen ? "Close" : "More" })]));
    try { window.proxsynthUi.refreshIcons(host); } catch (e) { }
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
    if (findWorkspaceByTab(MOVED_TABS[tab] || tab)) setTab(tab, { noHash: true });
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
      // With Shift held the key itself reads "!" or "@", so use the position of the key.
      var n = parseInt((/^(?:Digit|Numpad)(\d)$/.exec(e.code || "") || [])[1] || e.key, 10);
      var target = null;
      WORKSPACES.forEach(function (ws) { ws.tabs.forEach(function (t) { if (t.keys === n) target = t.tab; }); });
      if (!target) return;
      e.preventDefault();
      e.stopPropagation();
      setTab(target);
    }, true);
  }

  function install() {
    var a = getApp();
    if (!a) return;
    patchProjectEvents();
    try {
      if (window.Alpine && typeof Alpine.effect === "function") {
        Alpine.effect(function () {
          void a.currentAppTab; void a.sidebarExpanded; void a.navOpen; void a.logs; void a.stats; void a.interceptPending;
          scheduleRender();
        });
      }
    } catch (e) { }
    // Remove legacy floating domains launcher (native workspace integration replaces it).
    var legacyLauncher = document.getElementById("pxd-launcher");
    if (legacyLauncher && legacyLauncher.parentNode) legacyLauncher.parentNode.removeChild(legacyLauncher);
    try {
      var ws = findWorkspaceByTab(a.currentAppTab);
      if (ws) saveLastTab(ws.id, a.currentAppTab);
    } catch (e) { }
    bindKeys();
    if (narrow.addEventListener) narrow.addEventListener("change", scheduleRender);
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
    labelFor: labelFor,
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
