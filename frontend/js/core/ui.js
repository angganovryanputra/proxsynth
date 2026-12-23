/* Proxsynth shared frontend UI core — zero-build, XSS-safe DOM helpers.
   Loaded right after core/api.js; consumed by views/* and modals/* via window.proxsynthUi. */
(function () {
  if (window.proxsynthUi) return;

  function api(path, opts) {
    if (window.proxsynthApi && typeof window.proxsynthApi.apiFetch === "function") {
      return window.proxsynthApi.apiFetch(path, opts);
    }
    return fetch(path, opts);
  }

  function getApp() {
    try {
      if (window.proxsynthAppInstance) return window.proxsynthAppInstance;
      if (window.Alpine && typeof Alpine.$data === "function") {
        return Alpine.$data(document.querySelector("[x-data]"));
      }
    } catch (e) { }
    return null;
  }

  function currentProject() {
    var a = getApp();
    var p = a && a.selectedProject ? a.selectedProject : "ALL";
    return p || "ALL";
  }

  function isGlobalProject() {
    return String(currentProject()).toUpperCase() === "ALL";
  }

  function concreteProject(fallback) {
    var p = currentProject();
    if (p && String(p).toUpperCase() !== "ALL") return p;
    return fallback || "default";
  }

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      var v = attrs[k];
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k === "style" && typeof v === "object") Object.assign(node.style, v);
      else if (k === "dataset" && typeof v === "object") Object.keys(v).forEach(function (d) { node.dataset[d] = String(v[d]); });
      else if (k.indexOf("on") === 0 && typeof v === "function") node.addEventListener(k.slice(2), v);
      else if (k === "disabled" || k === "checked" || k === "hidden" || k === "selected") node[k] = Boolean(v);
      else if (k === "value") node.value = v;
      else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
    });
    (children || []).forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      if (typeof c === "string" || typeof c === "number") node.appendChild(document.createTextNode(String(c)));
      else if (c.nodeType) node.appendChild(c);
    });
    return node;
  }

  function clear(n) {
    if (!n) return;
    while (n.firstChild) n.removeChild(n.firstChild);
  }

  function toast(title, message, type) {
    var a = getApp();
    if (a && typeof a.showToast === "function") {
      try { a.showToast({ title: title, message: message, type: type || "info" }); return; } catch (e) { }
    }
    // Non-blocking fallback when Alpine isn't ready.
    try { console.info("[proxsynth]", title, message); } catch (e) { }
  }

  function copyText(text) {
    var value = String(text === null || text === undefined ? "" : text);
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = value;
      ta.setAttribute("readonly", "readonly");
      ta.style.position = "fixed";
      ta.style.top = "-1000px";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); toast("Copied", "Copied to clipboard.", "success"); } catch (e) { }
      document.body.removeChild(ta);
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(value).then(function () {
        toast("Copied", "Copied to clipboard.", "success");
      }).catch(fallback);
    } else {
      fallback();
    }
  }

  function badge(text, tone) {
    var tones = {
      critical: ["var(--ds-confirmed)", "var(--ds-confirmed-wash)"],
      high: ["var(--ds-confirmed)", "var(--ds-confirmed-wash)"],
      medium: ["var(--ds-potential)", "var(--ds-potential-wash)"],
      low: ["var(--ds-signal)", "var(--ds-signal-wash)"],
      info: ["var(--ds-ink-dim)", "var(--ds-overlay)"],
      verified: ["var(--ds-verified)", "var(--ds-verified-wash)"],
      danger: ["var(--ds-confirmed)", "var(--ds-confirmed-wash)"],
      neutral: ["var(--ds-ink-dim)", "var(--ds-overlay)"],
      agent: ["var(--ds-agent)", "var(--ds-agent-wash)"],
      pending: ["var(--ds-potential)", "var(--ds-potential-wash)"],
    };
    var c = tones[String(tone || text || "").toLowerCase()] || tones.neutral;
    return el("span", {
      class: "ds-pill",
      style: {
        display: "inline-flex", alignItems: "center", padding: "2px 7px", borderRadius: "5px",
        fontSize: "10px", fontFamily: "var(--ds-mono)", fontWeight: "700", letterSpacing: "0.03em",
        color: c[0], background: c[1], border: "1px solid " + c[0], whiteSpace: "nowrap",
      },
      text: String(text || ""),
    });
  }

  /* Non-blocking styled confirmation modal replacing native window.confirm/alert. */
  function confirmDialog(opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      var overlay = el("div", {
        class: "ds-confirm-overlay",
        role: "dialog", "aria-modal": "true", "aria-label": opts.title || "Confirm action",
      });
      var card = el("div", { class: "ds-card ds-confirm-card" });
      card.appendChild(el("h3", { class: "ds-confirm-title", text: opts.title || "Confirm action" }));
      if (opts.message) card.appendChild(el("p", { class: "ds-confirm-message", text: String(opts.message) }));
      if (opts.detail) card.appendChild(el("pre", { class: "ds-codeview ds-confirm-detail", text: String(opts.detail) }));
      var row = el("div", { class: "ds-confirm-actions" });
      var done = false;
      function finish(val) {
        if (done) return;
        done = true;
        try { document.removeEventListener("keydown", onKey, true); } catch (e) { }
        if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
        resolve(val);
      }
      function onKey(ev) {
        if (ev.key === "Escape") { ev.preventDefault(); finish(false); }
        else if (ev.key === "Enter" && ev.target && ev.target.dataset && ev.target.dataset.confirmPrimary === "1") { ev.preventDefault(); finish(true); }
      }
      var cancelBtn = el("button", {
        type: "button", class: "ds-btn", text: opts.cancelText || "Cancel",
        onclick: function () { finish(false); },
      });
      var okBtn = el("button", {
        type: "button", class: "ds-btn " + (opts.danger ? "ds-btn--danger" : "ds-btn--primary"),
        text: opts.confirmText || "Confirm", dataset: { confirmPrimary: "1" },
        onclick: function () { finish(true); },
      });
      row.appendChild(cancelBtn);
      row.appendChild(okBtn);
      card.appendChild(row);
      overlay.appendChild(card);
      overlay.addEventListener("mousedown", function (ev) { if (ev.target === overlay) finish(false); });
      document.addEventListener("keydown", onKey, true);
      document.body.appendChild(overlay);
      try { okBtn.focus(); } catch (e) { }
    });
  }

  /* Inline warning banner for views that silently target project "default" while ALL is selected. */
  function renderAllProjectBanner(parent) {
    if (!isGlobalProject()) return null;
    var banner = el("div", {
      class: "ds-banner ds-banner--warn",
      role: "status",
      style: { margin: "8px 12px", display: "flex", flexWrap: "wrap", alignItems: "center", gap: "8px", fontFamily: "var(--ds-mono)", fontSize: "11px" },
    });
    banner.appendChild(el("span", {
      class: "ds-pill ds-pill--potential",
      style: { fontWeight: "700" },
      text: "GLOBAL SCOPE",
    }));
    banner.appendChild(el("span", {
      style: { flex: "1 1 240px", color: "var(--ds-ink)", lineHeight: "1.45" },
      text: "Global scope (ALL PROJECTS) is selected — changes here apply to project 'default'. Select a specific project in the sidebar to target it.",
    }));
    var a = getApp();
    var projects = (a && Array.isArray(a.projects)) ? a.projects : [];
    var sel = el("select", { class: "ds-select", "aria-label": "Quick switch project", style: { fontSize: "11px", minWidth: "150px" } });
    sel.appendChild(el("option", { value: "", text: "Switch project..." }));
    var seen = {};
    projects.forEach(function (p) {
      var name = p && p.name ? String(p.name) : String(p || "");
      if (!name || seen[name]) return;
      seen[name] = true;
      sel.appendChild(el("option", { value: name, text: name }));
    });
    if (!Object.keys(seen).length) sel.appendChild(el("option", { value: "default", text: "default" }));
    sel.addEventListener("change", function () {
      var target = String(sel.value || "").trim();
      if (!target) return;
      var app = getApp();
      if (app) {
        app.selectedProject = target;
        try { localStorage.setItem("proxsynth_selected_project", target); } catch (e) { }
        if (typeof app.onProjectChange === "function") app.onProjectChange();
        try { window.dispatchEvent(new CustomEvent("proxsynth-project-changed", { detail: { project: target } })); } catch (e) { }
      } else {
        try { localStorage.setItem("proxsynth_selected_project", target); } catch (e) { }
        try { window.location.reload(); } catch (e) { }
      }
    });
    banner.appendChild(sel);
    if (parent && parent.appendChild) parent.appendChild(banner);
    return banner;
  }

  /* Scoped Lucide renderer: transforms only icons inside rootEl instead of
     rescanning the whole document on every reactive update. */
  function refreshIcons(rootEl) {
    var root = rootEl || document.body || document;
    if (!window.lucide) return;
    var nodes = [];
    try {
      if (root && root.querySelectorAll) nodes = root.querySelectorAll("[data-lucide]");
      if (!nodes.length && root && root.getAttribute && root.getAttribute("data-lucide")) nodes = [root];
    } catch (e) { nodes = []; }
    if (!nodes.length) return;
    var icons = window.lucide.icons;
    var createIcon = window.lucide.createElement;
    if (icons && typeof createIcon === "function") {
      Array.prototype.slice.call(nodes).forEach(function (node) {
        try {
          var name = node.getAttribute("data-lucide");
          if (!name || !node.parentNode) return;
          var pascal = name.replace(/(\w)(\w*)(_|-|\s*)/g, function (_, a, b, c) { return a.toUpperCase() + b.toLowerCase(); });
          var icon = icons[pascal];
          if (!icon) return;
          var svg = createIcon(icon);
          var classes = ["lucide", "lucide-" + name];
          Array.prototype.slice.call(node.attributes).forEach(function (attr) {
            if (attr.name === "data-lucide" || attr.name === "icon-name") return;
            if (attr.name === "class") {
              String(attr.value || "").split(/\s+/).forEach(function (c) { if (c) classes.push(c); });
              return;
            }
            svg.setAttribute(attr.name, attr.value);
          });
          svg.setAttribute("class", classes.filter(function (v, i, arr) { return arr.indexOf(v) === i; }).join(" "));
          node.parentNode.replaceChild(svg, node);
        } catch (e) { }
      });
      return;
    }
    /* Fallback for Lucide builds that accept a scoped root option. */
    try {
      window.lucide.createIcons({
        nameAttr: "data-lucide",
        attrs: { "stroke-width": 2, "aria-hidden": "true" },
        root: root
      });
    } catch (e) { }
  }

  var THEME_KEY = "proxsynth_theme";
  function getTheme() {
    try {
      var dt = document.documentElement.dataset ? document.documentElement.dataset.theme : "";
      if (dt === "light" || dt === "dark") return dt;
      return localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark";
    } catch (e) { return "dark"; }
  }
  function updateThemeButtons(theme) {
    var btns = document.querySelectorAll("#themeToggleBtn, [data-theme-toggle]");
    Array.prototype.forEach.call(btns, function (btn) {
      var label = theme === "light" ? "Switch to dark theme" : "Switch to light theme";
      btn.setAttribute("title", label);
      btn.setAttribute("aria-label", label);
      btn.setAttribute("aria-pressed", theme === "light" ? "true" : "false");
      var icon = btn.querySelector("[data-lucide]");
      if (icon) icon.setAttribute("data-lucide", theme === "light" ? "moon" : "sun");
    });
    refreshIcons(document.querySelector("header") || document.body);
  }
  function applyTheme(theme, persist) {
    var next = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    document.documentElement.classList.toggle("dark", next !== "light");
    try { document.documentElement.style.colorScheme = next; } catch (e) { }
    if (persist !== false) {
      try { localStorage.setItem(THEME_KEY, next); } catch (e) { }
    }
    updateThemeButtons(next);
    try { window.dispatchEvent(new CustomEvent("proxsynth-theme-changed", { detail: { theme: next } })); } catch (e) { }
    return next;
  }
  function toggleTheme() { return applyTheme(getTheme() === "light" ? "dark" : "light", true); }

  var STATUS_LABELS = {
    PENDING_HITL: "Awaiting Approval", PENDING: "Awaiting Approval", PENDING_APPROVAL: "Awaiting Approval",
    HITL_APPROVAL_REQUIRED: "Awaiting Approval", AWAITING_APPROVAL: "Awaiting Approval",
    CONSUMED: "Used (Single-Use)", RUNNING: "Worker Online", ONLINE: "Worker Online",
    OFFLINE: "Web-Only Mode", WEB_ONLY: "Web-Only Mode", APPROVED: "Approved", DENIED: "Denied",
    EXPIRED: "Expired", READY: "Ready", INSTALLED: "Installed", FALLBACK: "Python Fallback",
    MISSING: "Not Installed", SKIPPED_NO_TOOL: "Not Installed", BLOCKED: "Blocked",
    COMPLETED: "Completed", ACTIVE: "Active", IDLE: "Idle", ERROR: "Error", FAILED: "Failed",
    TIMEOUT: "Timed Out", VERIFIED: "Verified", FALSE_POSITIVE: "False Positive",
    UNVERIFIED: "Unverified", MANUAL_OPERATOR: "Manual Operator", CONFIRMED: "Confirmed",
    POTENTIAL: "Potential", CLEAN: "Clean", EXECUTED: "Executed", REFLECTED: "Reflected"
  };
  function humanStatus(raw) {
    var key = String(raw === null || raw === undefined ? "" : raw).trim().toUpperCase().replace(/[\s-]+/g, "_");
    if (STATUS_LABELS[key]) return STATUS_LABELS[key];
    if (!key) return "Unknown";
    return String(raw).replace(/_/g, " ");
  }
  function statusTone(raw) {
    var k = String(raw || "").trim().toUpperCase().replace(/[\s-]+/g, "_");
    if (/PENDING|AWAITING/.test(k)) return "pending";
    if (/APPROVED|READY|INSTALLED|VERIFIED|CONFIRMED|ONLINE|RUNNING|COMPLETED|ACTIVE|SUCCESS/.test(k)) return "verified";
    if (/DENIED|ERROR|FAILED|TIMEOUT|BLOCKED|FALSE_POSITIVE/.test(k)) return "danger";
    if (/CONSUMED/.test(k)) return "agent";
    if (/OFFLINE|MISSING|UNVERIFIED|EXPIRED|CLEAN|IDLE/.test(k)) return "neutral";
    return "info";
  }
  function statusPill(raw) {
    return badge(humanStatus(raw), statusTone(raw));
  }

  /* Visibility-aware interval helper: pauses background polling while the tab
     is hidden and refreshes immediately when the user returns. */
  function startVisibleInterval(fn, ms, opts) {
    opts = opts || {};
    var timer = null;
    function isActive() { return !document.hidden; }
    function tick() {
      if (!isActive()) return;
      try { fn(); } catch (e) { }
    }
    function start() {
      if (timer === null && isActive()) timer = setInterval(tick, Math.max(250, ms || 1000));
    }
    function stop() {
      if (timer !== null) { clearInterval(timer); timer = null; }
    }
    function onVisibility() {
      if (isActive()) {
        tick();
        start();
      } else {
        stop();
      }
    }
    document.addEventListener("visibilitychange", onVisibility);
    start();
    return {
      refresh: tick,
      stop: function () { stop(); document.removeEventListener("visibilitychange", onVisibility); },
      isPaused: function () { return timer === null; }
    };
  }

  function emptyState(opts) {
    opts = opts || {};
    var wrap = el("div", { class: "ds-state" });
    wrap.appendChild(el("i", { "data-lucide": opts.icon || "inbox", class: "ds-state__icon" }));
    wrap.appendChild(el("p", { class: "ds-state__title", text: opts.title || "Nothing here yet" }));
    if (opts.hint) wrap.appendChild(el("p", { class: "ds-state__hint", text: opts.hint }));
    if (opts.actions && opts.actions.length) {
      var row = el("div", { class: "ds-state__actions" });
      opts.actions.forEach(function (a) {
        if (!a) return;
        row.appendChild(el("button", {
          type: "button",
          class: "ds-btn" + (a.primary ? " ds-btn--primary" : ""),
          text: a.label || "Action",
          onclick: a.onclick || function () { }
        }));
      });
      wrap.appendChild(row);
    }
    refreshIcons(wrap);
    return wrap;
  }

  function openConnectAi() {
    if (window.proxsynthConnectAi && typeof window.proxsynthConnectAi.open === "function") {
      window.proxsynthConnectAi.open();
    }
  }

  window.proxsynthUi = {
    api: api,
    getApp: getApp,
    currentProject: currentProject,
    concreteProject: concreteProject,
    isGlobalProject: isGlobalProject,
    el: el,
    clear: clear,
    toast: toast,
    copyText: copyText,
    badge: badge,
    confirmDialog: confirmDialog,
    renderAllProjectBanner: renderAllProjectBanner,
    refreshIcons: refreshIcons,
    getTheme: getTheme,
    applyTheme: applyTheme,
    toggleTheme: toggleTheme,
    humanStatus: humanStatus,
    statusTone: statusTone,
    statusPill: statusPill,
    startVisibleInterval: startVisibleInterval,
    emptyState: emptyState,
    openConnectAi: openConnectAi,
  };

  // Apply persisted theme once core UI is ready (head script already set it pre-paint).
  try {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", function () { applyTheme(getTheme(), false); });
    } else {
      applyTheme(getTheme(), false);
    }
  } catch (e) { }
})();
