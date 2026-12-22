/* Proxsynth HITL Approval Gate UI — pending high-risk action drawer + toast.
   Polls /api/hitl/approvals?status=PENDING and listens for HITL_* WebSocket events. */
(function () {
  if (window.proxsynthHitl) return;

  var approvals = [];
  var open = false;
  var seen = {};
  var wrap = null;
  var pollTimer = null;

  function api(path, opts) {
    if (window.proxsynthApi && window.proxsynthApi.apiFetch) return window.proxsynthApi.apiFetch(path, opts);
    return fetch(path, opts);
  }
  function getApp() {
    try { if (window.Alpine && Alpine.$data) return Alpine.$data(document.querySelector("[x-data]")); } catch (e) { }
    return null;
  }
  function currentProject() {
    var app = getApp();
    var p = app ? app.selectedProject : "ALL";
    return p || "ALL";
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
  function toast(title, message, type) {
    var app = getApp();
    if (app && typeof app.showToast === "function") app.showToast({ title: title, message: message, type: type || "warning" });
  }

  function ensureWrap() {
    if (wrap) return wrap;
    wrap = el("div", { id: "hitlApprovalMount" });
    document.body.appendChild(wrap);
    return wrap;
  }

  function poll() {
    api("/api/hitl/approvals?status=PENDING&limit=50").then(function (res) {
      if (!res.ok) return null;
      return res.json();
    }).then(function (data) {
      if (!data) return;
      var list = data.approvals || [];
      list.forEach(function (a) {
        if (!seen[a.request_id]) {
          seen[a.request_id] = true;
          toast("HITL Approval Required",
            String(a.action_type || "high-risk action") + " → " + String(a.target || "unknown") + " (request " + String(a.request_id).slice(0, 8) + "). Open the approval drawer.",
            "warning");
        }
      });
      approvals = list;
      render();
    }).catch(function () { });
  }

  function decide(requestId, decision) {
    var reasonEl = document.getElementById("hitlReason_" + requestId);
    var reason = reasonEl ? reasonEl.value : "";
    api("/api/hitl/approvals/" + encodeURIComponent(requestId) + "/decide", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision: decision, reason: reason, actor: "operator" }),
    }).then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    }).then(function () {
      delete seen[requestId];
      toast("HITL " + decision, "Approval request " + String(requestId).slice(0, 8) + " " + decision.toLowerCase() + ".", "success");
      poll();
    }).catch(function (e) {
      window.alert("Decision failed: " + e.message);
    });
  }

  function render() {
    if (!wrap) return;
    clear(wrap);
    var app = getApp();
    var proj = currentProject();
    var visible = approvals.filter(function (a) { return proj === "ALL" || !a.project || a.project === proj; });
    var count = visible.length;

    // Floating badge/button (bottom-left, above toasts)
    var fab = el("button", {
      id: "hitlApprovalFab",
      type: "button",
      title: "Human-in-the-Loop approval queue",
      style: {
        position: "fixed", left: "12px", bottom: "12px", zIndex: "10000",
        display: "flex", alignItems: "center", gap: "6px", padding: "7px 11px", borderRadius: "999px",
        border: "1px solid " + (count ? "var(--ds-potential)" : "var(--ds-line)"),
        background: count ? "var(--ds-potential-wash)" : "var(--ds-raised)",
        color: count ? "var(--ds-potential)" : "var(--ds-ink-dim)",
        fontFamily: "var(--ds-mono)", fontSize: "11px", fontWeight: "700", cursor: "pointer",
        boxShadow: "var(--ds-shadow-pop)",
      },
      onclick: function () { open = !open; render(); },
    });
    fab.appendChild(document.createTextNode("HITL"));
    if (count) {
      fab.appendChild(el("span", {
        style: { padding: "1px 6px", borderRadius: "999px", background: "var(--ds-potential)", color: "#1a1205", fontSize: "10px" },
        text: String(count),
      }));
    }
    wrap.appendChild(fab);

    if (!open) return;

    var drawer = el("div", {
      id: "hitlApprovalDrawer", role: "dialog", "aria-label": "HITL Approval Queue",
      style: {
        position: "fixed", left: "12px", bottom: "52px", zIndex: "10001",
        width: "min(420px, calc(100vw - 24px))", maxHeight: "70vh", overflowY: "auto",
        background: "var(--ds-raised)", color: "var(--ds-ink)", border: "1px solid var(--ds-line-strong)",
        borderRadius: "12px", padding: "12px", fontFamily: "var(--ds-mono)", fontSize: "11px",
        boxShadow: "var(--ds-shadow-pop)",
      },
    });
    var head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" } });
    head.appendChild(el("div", { style: { fontWeight: "700", fontSize: "12px" }, text: "HITL Approval Queue (" + count + " pending)" }));
    head.appendChild(el("button", { class: "ds-btn", text: "✕", onclick: function () { open = false; render(); } }));
    drawer.appendChild(head);

    if (!count) {
      drawer.appendChild(el("div", { style: { color: "var(--ds-ink-dim)", padding: "8px 0" }, text: "No pending high-risk actions. OT writes, live AD ACL changes and exploit/destructive CLI commands pause here for operator approval." }));
    }

    visible.forEach(function (a) {
      var card = el("div", { style: { padding: "9px", borderRadius: "8px", border: "1px solid var(--ds-line)", background: "var(--ds-void)", marginBottom: "8px" } });
      var top = el("div", { style: { display: "flex", flexWrap: "wrap", gap: "5px", alignItems: "center", marginBottom: "5px" } });
      top.appendChild(el("span", { style: { padding: "1px 6px", borderRadius: "5px", background: "var(--ds-confirmed-wash)", color: "var(--ds-confirmed)", fontWeight: "700", fontSize: "10px" }, text: a.risk_level || "HIGH" }));
      top.appendChild(el("span", { style: { fontWeight: "700" }, text: a.action_type || "action" }));
      top.appendChild(el("span", { style: { color: "var(--ds-ink-dim)" }, text: "project: " + (a.project || "default") }));
      card.appendChild(top);
      card.appendChild(el("div", { style: { color: "var(--ds-ink)", wordBreak: "break-word", marginBottom: "3px" }, text: "Target: " + (a.target || "—") }));
      if (a.campaign_id) card.appendChild(el("div", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", marginBottom: "3px" }, text: "campaign: " + a.campaign_id }));
      if (a.details && Object.keys(a.details).length) {
        card.appendChild(el("pre", { style: { margin: "0 0 6px", padding: "5px 6px", borderRadius: "5px", background: "var(--ds-sunken)", color: "var(--ds-ink-dim)", fontSize: "10px", whiteSpace: "pre-wrap", wordBreak: "break-word", maxHeight: "90px", overflow: "auto" }, text: JSON.stringify(a.details, null, 2) }));
      }
      card.appendChild(el("div", { style: { color: "var(--ds-ink-mute)", fontSize: "10px", marginBottom: "5px" }, text: "request_id: " + a.request_id + " · requested_by: " + (a.requested_by || "agent") }));
      var reason = el("input", { id: "hitlReason_" + a.request_id, type: "text", placeholder: "Decision reason (optional)…", style: { width: "100%", boxSizing: "border-box", background: "var(--ds-sunken)", color: "var(--ds-ink)", border: "1px solid var(--ds-line)", borderRadius: "6px", padding: "5px 7px", fontFamily: "var(--ds-mono)", fontSize: "10px", marginBottom: "6px" } });
      card.appendChild(reason);
      var row = el("div", { style: { display: "flex", gap: "6px" } });
      row.appendChild(el("button", { class: "ds-btn ds-btn--primary", style: { fontSize: "10px", padding: "4px 9px" }, text: "Approve", onclick: function () { decide(a.request_id, "APPROVED"); } }));
      row.appendChild(el("button", { class: "ds-btn ds-btn--danger", style: { fontSize: "10px", padding: "4px 9px" }, text: "Deny", onclick: function () { decide(a.request_id, "DENIED"); } }));
      card.appendChild(row);
      drawer.appendChild(card);
    });
    wrap.appendChild(drawer);
  }

  function init() {
    ensureWrap();
    render();
    poll();
    if (!pollTimer) pollTimer = setInterval(poll, 5000);
  }

  window.addEventListener("proxsynth-ws-message", function (ev) {
    var msg = ev.detail || {};
    if (msg.type === "HITL_APPROVAL_REQUIRED") {
      open = true;
      poll();
    } else if (msg.type === "HITL_APPROVAL_DECIDED") {
      poll();
    }
  });
  window.addEventListener("proxsynth-auth-changed", function () { poll(); });
  document.addEventListener("DOMContentLoaded", function () { setTimeout(init, 700); });

  window.proxsynthHitl = { refresh: poll, open: function () { open = true; poll(); render(); }, close: function () { open = false; render(); } };
})();
