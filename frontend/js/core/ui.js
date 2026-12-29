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

  /* One word on a tinted background. Red is risk, amber needs checking, green is verified. */
  var TONES = {
    critical: "confirmed", high: "confirmed", danger: "confirmed", medium: "potential", pending: "potential",
    verified: "verified", agent: "agent", signal: "signal"
  };
  function badge(text, tone) {
    return el("span", { class: "ds-pill ds-pill--" + (TONES[String(tone || text || "").toLowerCase()] || "neutral"), text: String(text || "") });
  }
  function severityPill(sev) { return badge(humanStatus(sev || "INFO"), String(sev || "info").toLowerCase()); }

  function field(label, control, hint) {
    return el("label", { class: "ds-field" }, [el("span", { text: label }), control, hint ? el("small", { text: hint }) : null]);
  }
  function selectOf(options, value, attrs) {
    var node = el("select", Object.assign({ class: "ds-select" }, attrs || {}), options.map(function (o) {
      return el("option", { value: Array.isArray(o) ? o[0] : o, text: Array.isArray(o) ? o[1] : o });
    }));
    if (value !== undefined && value !== null) node.value = value;
    return node;
  }

  /* A form in a dialog. onSubmit may return a promise: the dialog closes when it
     resolves, and stays open with the message when it rejects. */
  function dialog(opts) {
    var opener = document.activeElement;
    var error = el("p", { class: "ds-banner ds-banner--error", role: "alert", hidden: true });
    var submit = opts.submitText ? el("button", { type: "submit", class: "ds-btn " + (opts.danger ? "ds-btn--danger" : "ds-btn--primary"), text: opts.submitText }) : null;
    var card = el("form", { class: "ds-modal__card" + (opts.wide ? " ds-modal__card--wide" : ""), novalidate: "" }, [
      el("h2", { class: "ds-modal__title", text: opts.title })
    ].concat(opts.body || [], [error, el("div", { class: "ds-modal__foot" }, (opts.foot || []).concat([
      el("button", { type: "button", class: "ds-btn", text: opts.cancelText || (submit ? "Cancel" : "Close"), onclick: function () { close(); } }), submit
    ]))]));
    var root = el("div", { class: "ds-modal", role: "dialog", "aria-modal": "true", "aria-label": opts.title }, [card]);
    function fail(message) { error.textContent = message; error.hidden = !message; if (message) error.scrollIntoView({ block: "nearest" }); }
    function close() {
      if (!root.parentNode) return;
      root.parentNode.removeChild(root);
      if (opts.onClose) opts.onClose();
      try { if (opener && opener.isConnected) opener.focus(); } catch (e) { }
    }
    card.addEventListener("submit", function (ev) {
      ev.preventDefault();
      if (!opts.onSubmit) return close();
      fail("");
      if (submit) submit.disabled = true;
      Promise.resolve().then(opts.onSubmit).then(close, function (err) { fail(err && err.message ? err.message : String(err)); })
        .then(function () { if (submit) submit.disabled = false; });
    });
    root.addEventListener("mousedown", function (ev) { if (ev.target === root) close(); });
    root.addEventListener("keydown", function (ev) { if (ev.key === "Escape") { ev.stopPropagation(); close(); } });
    document.body.appendChild(root);
    focusFirst(root);
    refreshIcons(root);
    return { root: root, card: card, close: close, fail: fail };
  }

  /* ---- Keyboard focus inside dialogs ------------------------------------ */
  var FOCUSABLE = "button, input, select, textarea, a[href], summary, [tabindex='0']";
  function focusables(root) {
    return Array.prototype.filter.call(root.querySelectorAll(FOCUSABLE), function (n) { return !n.disabled && n.type !== "hidden" && n.offsetParent !== null; });
  }
  function focusFirst(root) {
    var all = focusables(root);
    var first = all.filter(function (n) { return /^(INPUT|SELECT|TEXTAREA)$/.test(n.tagName); })[0] || all[0];
    try { if (first) first.focus({ preventScroll: true }); } catch (e) { }
  }
  /* Dialogs written in index.html call this when they open and close: the focus goes
     into the dialog, and back to the button that opened it. */
  var openers = new Map();
  function trackDialog(root, open) {
    if (open && !openers.has(root)) {
      openers.set(root, document.activeElement);
      window.requestAnimationFrame(function () { if (root.getClientRects().length && !root.contains(document.activeElement)) focusFirst(root); });
    } else if (!open && openers.has(root)) {
      var opener = openers.get(root);
      openers.delete(root);
      try { if (opener && opener.isConnected) opener.focus({ preventScroll: true }); } catch (e) { }
    }
  }
  // Tab stays inside the dialog that is on top.
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Tab") return;
    var open = Array.prototype.filter.call(document.querySelectorAll('[aria-modal="true"]'), function (n) { return n.getClientRects().length; });
    var top = open[open.length - 1];
    var all = top ? focusables(top) : [];
    if (!all.length) return;
    var edge = ev.shiftKey ? all[0] : all[all.length - 1];
    if (top.contains(document.activeElement) && document.activeElement !== edge) return;
    ev.preventDefault();
    (ev.shiftKey ? all[all.length - 1] : all[0]).focus();
  });

  /* Headers typed as JSON or as "Name: value" lines. `bad` lists lines that are neither. */
  function parseHeaders(raw) {
    var out = { headers: {}, bad: [] };
    var source = String(raw || "").trim();
    if (!source) return out;
    try {
      var json = JSON.parse(source);
      if (json && typeof json === "object" && !Array.isArray(json)) { out.headers = json; return out; }
    } catch (e) { /* not JSON, read it line by line */ }
    source.split(/\r?\n/).forEach(function (line) {
      if (!line.trim()) return;
      var m = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+)\s*:\s?(.*)$/.exec(line.trim());
      if (m) out.headers[m[1]] = m[2]; else out.bad.push(line.trim());
    });
    return out;
  }

  /* Register ranges as text: "0-10", or "coil:0-10" for one register type. */
  function rangesToText(list) {
    return (list || []).map(function (r) { return r && typeof r === "object" ? (r.function ? r.function + ":" : "") + r.start + "-" + r.end : String(r); }).join("\n");
  }
  function textToRanges(text) {
    var out = { ranges: [], bad: [] };
    String(text || "").split(/[\n,]+/).forEach(function (line) {
      var v = line.trim();
      var m = /^(?:([a-z_]+):)?(\d+)(?:-(\d+))?$/i.exec(v);
      if (!v) return;
      if (!m || (m[3] && +m[3] < +m[2])) return out.bad.push(v);
      out.ranges.push(m[1] ? { function: m[1].toLowerCase(), start: +m[2], end: +(m[3] || m[2]) } : m[2] + "-" + (m[3] || m[2]));
    });
    return out;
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
      if (opts.field) card.appendChild(opts.field);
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
        if (ev.key === "Escape") { ev.preventDefault(); ev.stopPropagation(); finish(false); }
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
      try { (opts.field ? opts.field.querySelector("select, input") : okBtn).focus(); } catch (e) { }
    });
  }

  /* Same dialog with one list to pick from. Resolves to the value, or null when cancelled. */
  function chooseDialog(opts) {
    var select = el("select", { class: "ds-select" });
    (opts.options || []).forEach(function (o) { select.appendChild(el("option", { value: o.value, text: o.label || o.value })); });
    if (opts.value) select.value = opts.value;
    var field = el("label", { class: "ds-field" }, [el("span", { text: opts.label || "Choose one" }), select]);
    return confirmDialog(Object.assign({}, opts, { field: field })).then(function (ok) { return ok ? select.value : null; });
  }

  /* Inline warning banner for views that silently target project "default" while ALL is selected. */
  /* `target`: the project this screen really writes to while every project is selected. */
  function renderAllProjectBanner(parent, target) {
    if (!isGlobalProject()) return null;
    var banner = el("div", { class: "ds-banner ds-banner--warn ds-toolbar", role: "status" }, [
      el("span", { class: "ds-fill", text: "Every project is selected. Changes on this screen apply to the project “" + (target || "default") + "”." }),
    ]);
    var a = getApp();
    var projects = (a && Array.isArray(a.projects)) ? a.projects : [];
    var sel = el("select", { class: "ds-select", "aria-label": "Switch project" });
    sel.appendChild(el("option", { value: "", text: "Switch project" }));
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
    PENDING_HITL: "Awaiting approval", PENDING: "Awaiting approval", PENDING_APPROVAL: "Awaiting approval",
    HITL_APPROVAL_REQUIRED: "Awaiting approval", AWAITING_APPROVAL: "Awaiting approval",
    CONSUMED: "Used once", RUNNING: "Worker online", ONLINE: "Worker online",
    OFFLINE: "Web-Only", WEB_ONLY: "Web-Only",
    FALLBACK: "Built-in fallback", READY_WITH_FALLBACK: "Ready, built-in fallback",
    MISSING: "Not installed", SKIPPED_NO_TOOL: "Not installed", TIMEOUT: "Timed out",
    VERIFIED_BY_ORACLE: "Verified", MANUAL_REVIEW_REQUIRED: "Needs review", MANUAL_OPERATOR: "Added by hand",
    NOT_TESTED: "Not tested"
  };
  var ACRONYMS = "acl ad api asp aws bfla bola ca cors crlf csp csrf cve dns gcp hsts html http https id idor ip json jwt ldap lfi oast ot php rce sarif smb snmp sql ssrf ssti tcp tls udp url waf xss xxe".split(" ");
  // Anything else reads as normal words: FALSE_POSITIVE becomes "False positive".
  function humanStatus(raw) {
    var key = String(raw === null || raw === undefined ? "" : raw).trim().toUpperCase().replace(/[\s-]+/g, "_");
    if (STATUS_LABELS[key]) return STATUS_LABELS[key];
    if (!key) return "Unknown";
    var words = String(raw).trim().replace(/_/g, " ");
    if (words === words.toUpperCase()) {
      words = words.toLowerCase().replace(/[a-z]+/g, function (w) { return ACRONYMS.indexOf(w) === -1 ? w : w.toUpperCase(); });
    }
    return words.charAt(0).toUpperCase() + words.slice(1);
  }
  function statusTone(raw) {
    var k = String(raw || "").trim().toUpperCase().replace(/[\s-]+/g, "_");
    // Negated words contain their positive form (UNVERIFIED, NOT_INSTALLED), so test them first.
    if (/PENDING|AWAITING|UNVERIFIED|POTENTIAL|MANUAL_REVIEW|HITL_APPROVAL/.test(k)) return "pending";
    if (/OFFLINE|MISSING|EXPIRED|CLEAN|IDLE|INACTIVE|NOT_INSTALLED|FALSE_POSITIVE|REJECTED/.test(k)) return "neutral";
    if (/APPROVED|READY|INSTALLED|VERIFIED|CONFIRMED|ONLINE|RUNNING|COMPLETED|ACTIVE|SUCCESS/.test(k)) return "verified";
    if (/DENIED|ERROR|FAILED|TIMEOUT|BLOCKED/.test(k)) return "danger";
    if (/CONSUMED/.test(k)) return "agent";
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
    dialog: dialog, field: field, selectOf: selectOf, severityPill: severityPill, focusFirst: focusFirst, trackDialog: trackDialog, parseHeaders: parseHeaders, rangesToText: rangesToText, textToRanges: textToRanges,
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
    chooseDialog: chooseDialog,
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
