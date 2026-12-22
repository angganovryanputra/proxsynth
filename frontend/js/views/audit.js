/* Proxsynth Engagement Audit Log view (P2.3): read-only table + SHA-256 hash-chain check. */
(function () {
  if (window.proxsynthAudit) return;
  var state = { entries: [], integrity: null, loading: false, error: "" };

  function api(path, opts) {
    if (window.proxsynthApi && window.proxsynthApi.apiFetch) return window.proxsynthApi.apiFetch(path, opts);
    return fetch(path, opts);
  }
  function getApp() {
    try { if (window.Alpine && Alpine.$data) return Alpine.$data(document.querySelector("[x-data]")); } catch (e) { }
    return null;
  }
  function currentProject() {
    var a = getApp();
    var p = a ? a.selectedProject : "ALL";
    return (!p || p === "ALL") ? "default" : p;
  }
  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "class") node.className = attrs[k];
      else if (k === "text") node.textContent = attrs[k];
      else if (k === "style" && typeof attrs[k] === "object") Object.assign(node.style, attrs[k]);
      else if (k.indexOf("on") === 0 && typeof attrs[k] === "function") node.addEventListener(k.slice(2), attrs[k]);
      else if (k === "disabled") node.disabled = !!attrs[k];
      else if (attrs[k] !== null && attrs[k] !== undefined) node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) {
      if (c === null || c === undefined) return;
      if (typeof c === "string" || typeof c === "number") node.appendChild(document.createTextNode(String(c)));
      else node.appendChild(c);
    });
    return node;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  function refresh() {
    var mount = document.getElementById("auditLogMount");
    if (!mount) return;
    state.loading = true; state.error = "";
    render();
    var proj = currentProject();
    api("/api/audit/log?project=" + encodeURIComponent(proj) + "&limit=500").then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    }).then(function (data) {
      state.entries = data.entries || [];
      state.integrity = data.integrity || null;
      state.loading = false;
      render();
    }).catch(function (err) {
      state.loading = false;
      state.error = "Failed to load audit log: " + (err && err.message ? err.message : err);
      render();
    });
  }

  function verify() {
    var proj = currentProject();
    api("/api/audit/log/verify?project=" + encodeURIComponent(proj), { method: "POST" }).then(function (r) { return r.json(); }).then(function (d) {
      state.integrity = d.integrity || null;
      render();
    }).catch(function () { });
  }

  function render() {
    var mount = document.getElementById("auditLogMount");
    if (!mount) return;
    clear(mount);
    var wrap = el("div", { style: { display: "flex", flexDirection: "column", height: "100%", background: "var(--ds-void)", color: "var(--ds-ink)", fontFamily: "var(--ds-mono)" } });
    var head = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "8px", alignItems: "center", padding: "10px 12px", borderBottom: "1px solid var(--ds-line)", background: "var(--ds-raised)" } });
    head.appendChild(el("div", { style: { fontSize: "13px", fontWeight: "700" }, text: "Engagement Audit Log (append-only, hash-chained)" }));
    head.appendChild(el("span", { style: { fontSize: "11px", color: "var(--ds-ink-dim)" }, text: "project: " + currentProject() }));
    var valid = state.integrity && state.integrity.valid;
    var badgeTone = !state.integrity ? "var(--ds-ink-dim)" : (valid ? "var(--ds-verified)" : "var(--ds-confirmed)");
    head.appendChild(el("span", { style: { padding: "2px 8px", borderRadius: "999px", border: "1px solid " + badgeTone, color: badgeTone, fontSize: "10px", fontWeight: "700" }, text: !state.integrity ? "NO DATA" : (valid ? "CHAIN VALID (" + state.integrity.entries + ")" : "CHAIN CORRUPTED") }));
    head.appendChild(el("button", { class: "ds-btn", text: "Refresh", onclick: refresh }));
    head.appendChild(el("button", { class: "ds-btn ds-btn--primary", text: "Verify Hash Chain", onclick: verify }));
    wrap.appendChild(head);

    if (state.error) wrap.appendChild(el("div", { style: { padding: "8px 12px", color: "var(--ds-confirmed)", background: "var(--ds-confirmed-wash)", fontSize: "11px" }, text: state.error }));
    if (state.integrity && !state.integrity.valid) {
      wrap.appendChild(el("div", { style: { padding: "8px 12px", color: "var(--ds-confirmed)", background: "var(--ds-confirmed-wash)", fontSize: "11px" }, text: "Integrity check failed: " + JSON.stringify(state.integrity.problems || []) }));
    }

    var body = el("div", { style: { flex: "1", overflow: "auto" } });
    if (state.loading && !state.entries.length) {
      body.appendChild(el("div", { style: { padding: "20px", fontSize: "12px", color: "var(--ds-ink-dim)" }, text: "Loading audit log…" }));
    } else if (!state.entries.length) {
      body.appendChild(el("div", { style: { padding: "20px", fontSize: "12px", color: "var(--ds-ink-dim)" }, text: "No audit entries recorded for this project yet. Scope changes, HITL decisions, finding transitions, high-risk commands, project clears and exports are appended here." }));
    } else {
      var table = el("table", { class: "ds-table" });
      var thead = el("thead");
      var htr = el("tr");
      ["#", "Timestamp", "Actor", "Action", "Resource", "Details", "Prev Hash", "Entry Hash"].forEach(function (h) { htr.appendChild(el("th", { text: h })); });
      thead.appendChild(htr); table.appendChild(thead);
      var tbody = el("tbody");
      state.entries.slice().reverse().forEach(function (e) {
        var tr = el("tr");
        tr.appendChild(el("td", { text: String(e.id) }));
        tr.appendChild(el("td", { text: String(e.created_at || "").replace("T", " ").slice(0, 19) }));
        tr.appendChild(el("td", { text: String(e.actor_type || "") + ":" + String(e.actor_id || "") }));
        tr.appendChild(el("td", { style: { color: "var(--ds-signal)", fontWeight: "700" }, text: e.action || "" }));
        tr.appendChild(el("td", { text: String(e.resource_type || "") + " " + String(e.resource_id || "") }));
        tr.appendChild(el("td", { style: { whiteSpace: "normal", maxWidth: "360px", wordBreak: "break-word" }, text: JSON.stringify(e.details || {}) }));
        tr.appendChild(el("td", { title: e.prev_hash || "", style: { color: "var(--ds-ink-mute)" }, text: String(e.prev_hash || "").slice(0, 12) }));
        tr.appendChild(el("td", { title: e.entry_hash || "", style: { color: "var(--ds-verified)" }, text: String(e.entry_hash || "").slice(0, 12) }));
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      body.appendChild(table);
    }
    wrap.appendChild(body);
    mount.appendChild(wrap);
  }

  window.proxsynthAudit = { refresh: refresh, verify: verify, state: state };
  window.addEventListener("proxsynth-project-changed", function () { if (document.getElementById("auditLogMount")) refresh(); });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(function () { if (document.getElementById("auditLogMount")) refresh(); }, 800); });
})();
