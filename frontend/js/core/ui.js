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
  };
})();
